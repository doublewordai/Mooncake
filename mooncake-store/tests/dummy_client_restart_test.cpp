// dummy_client_restart_test.cpp
// A RealClient that restarts at the same address faster than one ping
// interval must still be noticed by an attached DummyClient, which then
// re-registers its shared memory so puts work again.

#include <gflags/gflags.h>
#include <glog/logging.h>
#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <sys/mman.h>
#include <unistd.h>
#include <vector>

#include "common/network.h"
#include "dummy_client.h"
#include "real_client.h"
#include "test_server_helpers.h"
#include "uds_transport.h"

namespace mooncake {
namespace testing {

static constexpr size_t kMB = 1024ULL * 1024;
static constexpr size_t kSegmentSize = 64 * kMB;
static constexpr size_t kLocalBufSize = 16 * kMB;
static constexpr size_t kPoolSize = 16 * kMB;

class DummyClientRestartTest : public ::testing::Test {
   protected:
    static void SetUpTestSuite() {
        google::InitGoogleLogging("DummyClientRestartTest");
        FLAGS_logtostderr = 1;
    }
    static void TearDownTestSuite() { google::ShutdownGoogleLogging(); }

    void TearDown() override {
        easylog::set_min_severity(easylog::Severity::FATAL);
        if (second_dummy_) second_dummy_->tearDownAll();
        if (dummy_client_) dummy_client_->tearDownAll();
        StopRealClient();
        master_.Stop();
        easylog::set_min_severity(easylog::Severity::WARN);
        for (auto &[name, value] : saved_env_) {
            if (value) {
                setenv(name.c_str(), value->c_str(), 1);
            } else {
                unsetenv(name.c_str());
            }
        }
    }

    void SetEnv(const std::string &name, const std::string &value) {
        const char *prev = std::getenv(name.c_str());
        saved_env_.emplace_back(name, prev ? std::optional<std::string>(prev)
                                           : std::nullopt);
        setenv(name.c_str(), value.c_str(), 1);
    }

    // A shared-memory hot cache in the RealClient, as in
    // dummy_client_get_buffer_test (16 blocks of 2 MB).
    void EnableHotCache() {
        SetEnv("MC_STORE_LOCAL_HOT_CACHE_SIZE", std::to_string(32 * kMB));
        SetEnv("MC_STORE_LOCAL_HOT_BLOCK_SIZE", std::to_string(2 * kMB));
        SetEnv("MC_STORE_LOCAL_HOT_CACHE_USE_SHM", "1");
    }

    // with_instance_id=false registers the handlers an older RealClient
    // build has, i.e. without get_instance_id_internal.
    bool StartRealClient(bool with_instance_id) {
        real_client_ = RealClient::create();
        if (real_client_->setup_real(
                "localhost:" + std::to_string(te_port_), "P2PHANDSHAKE",
                kSegmentSize, kLocalBufSize, "tcp", "",
                master_.master_address(), nullptr, ipc_path_) != 0) {
            return false;
        }
        rpc_server_ = std::make_unique<coro_rpc::coro_rpc_server>(
            /*thread_num=*/2, /*port=*/rpc_port_, /*address=*/"127.0.0.1",
            std::chrono::seconds(0), /*tcp_no_delay=*/true);
        auto &rc = *real_client_;
        rpc_server_->register_handler<&RealClient::service_ready_internal>(&rc);
        rpc_server_->register_handler<&RealClient::ping>(&rc);
        if (with_instance_id) {
            // Added with the instance id, so absent from older builds too.
            rpc_server_
                ->register_handler<&RealClient::get_instance_id_internal>(&rc);
            rpc_server_
                ->register_handler<&RealClient::acquire_hot_cache_checked>(&rc);
            rpc_server_->register_handler<
                &RealClient::batch_acquire_hot_cache_checked>(&rc);
            rpc_server_
                ->register_handler<&RealClient::release_hot_cache_checked>(&rc);
        }
        rpc_server_->register_handler<&RealClient::map_shm_internal>(&rc);
        rpc_server_->register_handler<&RealClient::unmap_shm_internal>(&rc);
        rpc_server_->register_handler<&RealClient::is_shm_mapped_internal>(
            &rc);
        rpc_server_->register_handler<&RealClient::put_dummy_helper>(&rc);
        rpc_server_->register_handler<&RealClient::isExist_internal>(&rc);
        rpc_server_->register_handler<&RealClient::acquire_hot_cache>(&rc);
        rpc_server_->register_handler<&RealClient::release_hot_cache>(&rc);
        rpc_server_->register_handler<&RealClient::batch_acquire_hot_cache>(
            &rc);
        rpc_server_->register_handler<&RealClient::acquire_buffer_dummy>(&rc);
        rpc_server_->register_handler<&RealClient::release_buffer_dummy>(&rc);
        rpc_server_->register_handler<&RealClient::batch_acquire_buffer_dummy>(
            &rc);
        rpc_server_->register_handler<&RealClient::allocate_buffer_dummy>(&rc);
        rpc_server_->register_handler<&RealClient::batch_put_from_dummy_helper>(
            &rc);
        rpc_server_->register_handler<&RealClient::get_into_range_shm_helper>(
            &rc);
        rpc_server_
            ->register_handler<&RealClient::unregister_shm_buffer_internal>(
                &rc);
        auto ec = rpc_server_->async_start();
        if (ec.hasResult()) return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        return true;
    }

    void StopRealClient() {
        if (rpc_server_) rpc_server_->stop();
        rpc_server_.reset();
        if (real_client_) real_client_->tearDownAll();
        real_client_.reset();
    }

    bool SetupStack(bool with_instance_id) {
        if (!master_.Start(InProcMasterConfigBuilder().build())) return false;
        rpc_port_ = getFreeTcpPort();
        te_port_ = getFreeTcpPort();
        ipc_path_ = "@dummy_restart_test_" + std::to_string(getpid()) + ".sock";
        if (!StartRealClient(with_instance_id)) return false;
        dummy_client_ = std::make_shared<DummyClient>();
        return dummy_client_->setup_dummy(
                   kPoolSize, kLocalBufSize,
                   "127.0.0.1:" + std::to_string(rpc_port_), ipc_path_) == 0;
    }

    int Put(const std::string &key) {
        const std::string data(4096, 'r');
        ReplicateConfig config;
        config.replica_num = 1;
        return dummy_client_->put(key, std::span<const char>(data), config);
    }

    int PutFill(DummyClient &dummy, const std::string &key, size_t size,
                char fill) {
        const std::string data(size, fill);
        ReplicateConfig config;
        config.replica_num = 1;
        return dummy.put(key, std::span<const char>(data), config);
    }

    static bool AllBytes(const BufferHandle &handle, char fill) {
        const char *p = static_cast<const char *>(handle.ptr());
        return std::all_of(p, p + handle.size(),
                           [fill](char c) { return c == fill; });
    }

    // Put through the RealClient itself, then read it there until its hot
    // cache admits it (CMS admission needs repeated reads; the fill is async).
    void PutAndWarmOnRealClient(const std::string &key, size_t size,
                                char fill) {
        const std::string data(size, fill);
        ReplicateConfig config;
        config.replica_num = 1;
        ASSERT_EQ(real_client_->put(key, std::span<const char>(data), config),
                  0);
        for (int i = 0; i < 3; ++i) {
            ASSERT_NE(real_client_->get_buffer(key), nullptr);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(2000));
    }

    // Seconds until fn() returns true, or -1 after timeout_s.
    template <typename Fn>
    static double SecondsUntil(Fn fn, double timeout_s) {
        auto t0 = std::chrono::steady_clock::now();
        while (true) {
            double elapsed = std::chrono::duration<double>(
                                 std::chrono::steady_clock::now() - t0)
                                 .count();
            if (elapsed > timeout_s) return -1;
            if (fn()) return elapsed;
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }

    // Restart the RealClient at the same RPC port and IPC socket with no
    // gap, i.e. well inside one 1 s ping interval.
    void FastRestart(bool with_instance_id) {
        StopRealClient();
        ASSERT_TRUE(StartRealClient(with_instance_id));
    }

    // Seconds until a put succeeds, or -1 after timeout_s.
    double SecondsUntilPutSucceeds(const std::string &prefix,
                                   double timeout_s) {
        auto t0 = std::chrono::steady_clock::now();
        for (int i = 0;; ++i) {
            double elapsed = std::chrono::duration<double>(
                                 std::chrono::steady_clock::now() - t0)
                                 .count();
            if (elapsed > timeout_s) return -1;
            if (Put(prefix + std::to_string(i)) == 0) return elapsed;
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }

    InProcMaster master_;
    std::shared_ptr<RealClient> real_client_;
    std::shared_ptr<DummyClient> dummy_client_;
    std::shared_ptr<DummyClient> second_dummy_;
    std::vector<std::pair<std::string, std::optional<std::string>>> saved_env_;
    std::unique_ptr<coro_rpc::coro_rpc_server> rpc_server_;
    int rpc_port_ = 0;
    int te_port_ = 0;
    std::string ipc_path_;
};

// End-to-end regression: a zero-gap restart at the same address must end in
// a working dummy. In-process the restart also breaks the pooled RPC
// connection, so this can recover through the ping-failure path as well as
// through the instance id; the test below pins down the new trigger.
TEST_F(DummyClientRestartTest, FastRestartRecovers) {
    ASSERT_TRUE(SetupStack(/*with_instance_id=*/true));
    ASSERT_EQ(Put("before"), 0);

    FastRestart(/*with_instance_id=*/true);

    double recovered = SecondsUntilPutSucceeds("after-", 10.0);
    ASSERT_GE(recovered, 0) << "dummy never recovered after a fast restart";
    LOG(INFO) << "recovered " << recovered << " s after the restart";
    for (int i = 0; i < 20; ++i) {
        EXPECT_EQ(Put("steady-" + std::to_string(i)), 0)
            << "put failed after recovery";
    }
}

// The RealClient drops the dummy's mappings while the connection, the ping
// and the instance id all stay the same: only the CLIENT_NOT_FOUND answer can
// tell the dummy, and it must re-register without waiting for a failed ping.
class DummyClientForgottenTest : public DummyClientRestartTest,
                                 public ::testing::WithParamInterface<bool> {};

TEST_P(DummyClientForgottenTest, ClientNotFoundTriggersReregistration) {
    const bool with_instance_id = GetParam();
    ASSERT_TRUE(SetupStack(with_instance_id));
    ASSERT_EQ(Put("before"), 0);

    ASSERT_TRUE(real_client_->unmap_shm_internal(dummy_client_->client_id())
                    .has_value());

    EXPECT_EQ(Put("first-after"), toInt(ErrorCode::CLIENT_NOT_FOUND))
        << "an unknown client_id must be reported as CLIENT_NOT_FOUND";
    double recovered = SecondsUntilPutSucceeds("after-", 5.0);
    ASSERT_GE(recovered, 0) << "CLIENT_NOT_FOUND did not trigger recovery";
    // Well inside the 1 s ping interval: the trigger, not a ping, did it.
    EXPECT_LT(recovered, 1.0);
    for (int i = 0; i < 20; ++i) {
        EXPECT_EQ(Put("steady-" + std::to_string(i)), 0)
            << "put failed after recovery";
    }
}

// A read-only workload must recover too: allocator-backed get_buffer and
// batch_get_buffer report the unknown client as CLIENT_NOT_FOUND, which
// triggers re-registration without any put.
TEST_P(DummyClientForgottenTest, ReadOnlyWorkloadTriggersReregistration) {
    const bool with_instance_id = GetParam();
    ASSERT_TRUE(SetupStack(with_instance_id));
    ASSERT_EQ(PutFill(*dummy_client_, "readonly", 64 * 1024, 'q'), 0);
    ASSERT_NE(dummy_client_->get_buffer("readonly"), nullptr);

    ASSERT_TRUE(real_client_->unmap_shm_internal(dummy_client_->client_id())
                    .has_value());

    double recovered = SecondsUntil(
        [&] {
            auto handle = dummy_client_->get_buffer("readonly");
            return handle && AllBytes(*handle, 'q');
        },
        5.0);
    ASSERT_GE(recovered, 0) << "get_buffer never recovered";
    EXPECT_LT(recovered, 1.0);

    ASSERT_TRUE(real_client_->unmap_shm_internal(dummy_client_->client_id())
                    .has_value());
    recovered = SecondsUntil(
        [&] {
            auto handles = dummy_client_->batch_get_buffer({"readonly"});
            return handles.size() == 1 && handles[0] &&
                   AllBytes(*handles[0], 'q');
        },
        5.0);
    ASSERT_GE(recovered, 0) << "batch_get_buffer never recovered";
    EXPECT_LT(recovered, 1.0);
}

// true: current RealClient; false: one without get_instance_id_internal, as
// from an older build (the mixed-version case).
INSTANTIATE_TEST_SUITE_P(WithAndWithoutInstanceId, DummyClientForgottenTest,
                         ::testing::Bool());

// Two RealClient instances whose hot caches hold different bytes at the same
// offsets. After the restart the dummy must never read the new instance's
// offsets through the old instance's mapping, and a hot-cache handle taken
// before the restart must keep its own bytes.
TEST_F(DummyClientRestartTest, HotCacheNeverReadsAnotherInstancesSegment) {
    EnableHotCache();
    ASSERT_TRUE(SetupStack(/*with_instance_id=*/true));
    constexpr size_t kSize = 1 * kMB;

    PutAndWarmOnRealClient("hot-a", kSize, 'A');
    auto held = dummy_client_->get_buffer("hot-a");
    ASSERT_NE(held, nullptr);
    ASSERT_TRUE(dummy_client_->is_hot_cache_ptr(held->ptr()))
        << "precondition: the first read must come from the hot cache";
    ASSERT_TRUE(AllBytes(*held, 'A'));

    FastRestart(/*with_instance_id=*/true);
    // The new instance caches different bytes, in the same (first) block.
    PutAndWarmOnRealClient("hot-b", kSize, 'B');

    // Whether or not the dummy has noticed the restart yet, a read returns
    // the right bytes or nothing: never the old segment at the new offset.
    for (int i = 0; i < 30; ++i) {
        auto handle = dummy_client_->get_buffer("hot-b");
        if (handle) {
            ASSERT_EQ(handle->size(), kSize);
            ASSERT_TRUE(AllBytes(*handle, 'B'))
                << "read another instance's bytes at attempt " << i;
        }
        auto batch = dummy_client_->batch_get_buffer({"hot-b"});
        ASSERT_EQ(batch.size(), 1u);
        if (batch[0]) {
            ASSERT_TRUE(AllBytes(*batch[0], 'B'))
                << "batch read another instance's bytes at attempt " << i;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    // Once re-registered, the new instance's hot cache is mapped and used.
    double mapped = SecondsUntil(
        [&] {
            auto handle = dummy_client_->get_buffer("hot-b");
            return handle && dummy_client_->is_hot_cache_ptr(handle->ptr()) &&
                   AllBytes(*handle, 'B');
        },
        10.0);
    EXPECT_GE(mapped, 0) << "the new instance's hot cache was never used";

    // The pre-restart handle still reads its own bytes, and releasing it
    // touches nothing of the new instance.
    EXPECT_TRUE(AllBytes(*held, 'A'));
    held.reset();
    auto again = dummy_client_->get_buffer("hot-b");
    ASSERT_NE(again, nullptr);
    EXPECT_TRUE(AllBytes(*again, 'B'));
}

// An allocator-backed handle held across a restart keeps its bytes: the new
// RealClient's allocator must not hand its address out again, and releasing
// it must not free anything of the new RealClient's.
TEST_F(DummyClientRestartTest, AllocatorHandleHeldAcrossRestart) {
    ASSERT_TRUE(SetupStack(/*with_instance_id=*/true));
    constexpr size_t kSize = 256 * 1024;
    void *segment_before = dummy_client_->local_buffer_base();
    ASSERT_NE(segment_before, nullptr);

    ASSERT_EQ(PutFill(*dummy_client_, "alloc-1", kSize, 'a'), 0);
    auto held = dummy_client_->get_buffer("alloc-1");
    ASSERT_NE(held, nullptr);
    ASSERT_TRUE(AllBytes(*held, 'a'));

    FastRestart(/*with_instance_id=*/true);
    ASSERT_GE(SecondsUntil(
                  [&] {
                      return PutFill(*dummy_client_, "alloc-2", kSize, 'b') ==
                             0;
                  },
                  10.0),
              0)
        << "dummy never recovered";
    EXPECT_NE(dummy_client_->local_buffer_base(), segment_before)
        << "the allocator segment must be replaced after a restart";

    auto second = dummy_client_->get_buffer("alloc-2");
    ASSERT_NE(second, nullptr);
    EXPECT_TRUE(AllBytes(*second, 'b'));
    EXPECT_TRUE(AllBytes(*held, 'a'))
        << "a new allocation overwrote a handle held across the restart";

    // Dropping the old handle must not release the new one on the RealClient:
    // a third allocation must not land on (and overwrite) the second's bytes.
    held.reset();
    ASSERT_EQ(PutFill(*dummy_client_, "alloc-3", kSize, 'c'), 0);
    auto third = dummy_client_->get_buffer("alloc-3");
    ASSERT_NE(third, nullptr);
    EXPECT_TRUE(AllBytes(*third, 'c'));
    EXPECT_TRUE(AllBytes(*second, 'b'))
        << "releasing a pre-restart handle freed a post-restart allocation";
}

// A RealClient replaced by an older build (no instance id) and back: the
// dummy renegotiates on each replacement and keeps working.
TEST_F(DummyClientRestartTest, ReplacementByOlderAndNewerBuildRecovers) {
    ASSERT_TRUE(SetupStack(/*with_instance_id=*/true));
    ASSERT_EQ(Put("before"), 0);

    FastRestart(/*with_instance_id=*/false);
    ASSERT_GE(SecondsUntilPutSucceeds("older-", 10.0), 0)
        << "dummy never recovered after a rollback to an older RealClient";
    for (int i = 0; i < 10; ++i) {
        EXPECT_EQ(Put("older-steady-" + std::to_string(i)), 0);
    }

    FastRestart(/*with_instance_id=*/true);
    ASSERT_GE(SecondsUntilPutSucceeds("newer-", 10.0), 0)
        << "dummy never recovered after moving back to a current RealClient";
    for (int i = 0; i < 10; ++i) {
        EXPECT_EQ(Put("newer-steady-" + std::to_string(i)), 0);
    }
}

// Only one DummyClient may be set up per process: a second is refused with
// a clear error, and destroying the refused object is safe and leaves the
// first one serving.
TEST_F(DummyClientRestartTest, SecondDummyInProcessIsRefusedAndSafeToDestroy) {
    ASSERT_TRUE(SetupStack(/*with_instance_id=*/true));
    const std::string rpc = "127.0.0.1:" + std::to_string(rpc_port_);
    {
        auto refused = std::make_shared<DummyClient>();
        EXPECT_NE(refused->setup_dummy(kPoolSize, kLocalBufSize, rpc,
                                       ipc_path_),
                  0);
        // Destroyed here, never having connected.
    }
    for (int i = 0; i < 5; ++i) {
        EXPECT_EQ(Put("first-still-works-" + std::to_string(i)), 0);
    }
    auto handle = dummy_client_->get_buffer("first-still-works-0");
    ASSERT_NE(handle, nullptr);
}

// Dummies set up one after the other in a process: a caller-owned buffer the
// first registered must be registered again, for the second's client id,
// and work for transfers.
TEST_F(DummyClientRestartTest, SequentialDummiesReRegisterCallerBuffers) {
    ASSERT_TRUE(SetupStack(/*with_instance_id=*/true));
    const std::string rpc = "127.0.0.1:" + std::to_string(rpc_port_);
    constexpr size_t kSize = 1 * kMB;
    void *buffer = reinterpret_cast<void *>(
        dummy_client_->alloc_from_mem_pool(kSize));
    ASSERT_NE(buffer, nullptr);
    ASSERT_EQ(dummy_client_->register_buffer(buffer, kSize), 0);
    memset(buffer, 'p', kSize);
    ASSERT_EQ(dummy_client_->put_from("seq-1", buffer, kSize), 0);

    dummy_client_->tearDownAll();
    dummy_client_.reset();

    second_dummy_ = std::make_shared<DummyClient>();
    ASSERT_EQ(second_dummy_->setup_dummy(kPoolSize, kLocalBufSize, rpc,
                                         ipc_path_),
              0);
    ASSERT_EQ(second_dummy_->register_buffer(buffer, kSize), 0);
    auto mapped = real_client_->is_shm_mapped_internal(
        reinterpret_cast<uint64_t>(buffer), second_dummy_->client_id());
    ASSERT_TRUE(mapped.has_value());
    EXPECT_TRUE(mapped.value())
        << "the buffer was taken for registered without sending its fd";

    memset(buffer, 0, kSize);
    EXPECT_EQ(second_dummy_->get_into("seq-1", buffer, kSize),
              static_cast<int64_t>(kSize));
    EXPECT_EQ(static_cast<const char *>(buffer)[0], 'p');
    EXPECT_EQ(static_cast<const char *>(buffer)[kSize - 1], 'p');
    memset(buffer, 'q', kSize);
    EXPECT_EQ(second_dummy_->put_from("seq-2", buffer, kSize), 0);
}

// Registering memory can take longer than the RealClient's client TTL (10 s)
// when it pins a large buffer for RDMA, and a re-registering dummy sends no
// pings meanwhile. With the expiry monitor on, a replay of two registrations
// of 7 s each must still complete, instead of the monitor dropping the
// context half way and the replay starting over forever.
TEST_F(DummyClientRestartTest, SlowRegistrationOutlivesTheLease) {
    ASSERT_TRUE(SetupStack(/*with_instance_id=*/true));
    ASSERT_EQ(real_client_->start_dummy_client_monitor(), 0);
    constexpr size_t kSize = 1 * kMB;
    void *buffer = reinterpret_cast<void *>(
        dummy_client_->alloc_from_mem_pool(kSize));
    ASSERT_NE(buffer, nullptr);
    ASSERT_EQ(dummy_client_->register_buffer(buffer, kSize), 0);
    ASSERT_EQ(Put("lease-before"), 0);
    void *old_base = dummy_client_->local_buffer_base();

    real_client_->set_ipc_registration_delay_for_testing(
        std::chrono::milliseconds(7000));
    dummy_client_->request_reregister_for_testing();
    const double recovered = SecondsUntil(
        [&] {
            return dummy_client_->local_buffer_base() != old_base &&
                   Put("lease-after") == 0;
        },
        60.0);
    real_client_->set_ipc_registration_delay_for_testing(
        std::chrono::milliseconds(0));
    ASSERT_GE(recovered, 0) << "replay never completed under the lease";
    EXPECT_GE(recovered, 14.0) << "the delay did not apply";

    const UUID id = dummy_client_->client_id();
    EXPECT_TRUE(real_client_
                    ->is_shm_mapped_internal(
                        reinterpret_cast<uint64_t>(
                            dummy_client_->local_buffer_base()),
                        id)
                    .value_or(false));
    EXPECT_TRUE(real_client_
                    ->is_shm_mapped_internal(
                        reinterpret_cast<uint64_t>(buffer), id)
                    .value_or(false));
    // And it stays: pings keep the lease alive afterwards.
    std::this_thread::sleep_for(std::chrono::seconds(12));
    EXPECT_EQ(Put("lease-later"), 0);
}

// Recovery while the RealClient still holds the context (nothing was lost,
// e.g. a transient RPC failure) still never reinstalls the existing
// allocator segment: a handle held across it keeps its bytes, and the old
// segment is gone from the RealClient.
TEST_F(DummyClientRestartTest, RecoveryNeverReinstallsTheAllocatorSegment) {
    ASSERT_TRUE(SetupStack(/*with_instance_id=*/true));
    constexpr size_t kSize = 256 * 1024;
    ASSERT_EQ(PutFill(*dummy_client_, "keep-1", kSize, 'a'), 0);
    auto held = dummy_client_->get_buffer("keep-1");
    ASSERT_NE(held, nullptr);
    void *old_base = dummy_client_->local_buffer_base();

    dummy_client_->request_reregister_for_testing();
    ASSERT_GE(SecondsUntil(
                  [&] {
                      return dummy_client_->local_buffer_base() != old_base &&
                             PutFill(*dummy_client_, "keep-2", kSize, 'b') ==
                                 0;
                  },
                  10.0),
              0)
        << "no recovery onto a fresh allocator segment";
    auto old_mapped = real_client_->is_shm_mapped_internal(
        reinterpret_cast<uint64_t>(old_base), dummy_client_->client_id());
    ASSERT_TRUE(old_mapped.has_value());
    EXPECT_FALSE(old_mapped.value())
        << "the old allocator segment is still mapped by the RealClient";

    auto second = dummy_client_->get_buffer("keep-2");
    ASSERT_NE(second, nullptr);
    EXPECT_TRUE(AllBytes(*second, 'b'));
    EXPECT_TRUE(AllBytes(*held, 'a'));
    held.reset();
    ASSERT_EQ(PutFill(*dummy_client_, "keep-3", kSize, 'c'), 0);
    auto third = dummy_client_->get_buffer("keep-3");
    ASSERT_NE(third, nullptr);
    EXPECT_TRUE(AllBytes(*third, 'c'));
    EXPECT_TRUE(AllBytes(*second, 'b'));
}

// The RealClient drops the context in the middle of re-registration, right
// after the fresh allocator segment was registered (controlled with the test
// hook). The replay must notice and start over; it must not end with buffers
// registered into a context that has no allocator.
TEST_F(DummyClientRestartTest, ContextDroppedDuringReplayIsReplayedAgain) {
    ASSERT_TRUE(SetupStack(/*with_instance_id=*/true));
    constexpr size_t kSize = 64 * 1024;
    ASSERT_EQ(PutFill(*dummy_client_, "mid-1", kSize, 'm'), 0);
    auto held = dummy_client_->get_buffer("mid-1");
    ASSERT_NE(held, nullptr);

    std::atomic<int> drops{0};
    auto real = real_client_;
    const UUID id = dummy_client_->client_id();
    dummy_client_->set_test_hook_for_testing([&, real, id](const char *point) {
        if (std::string(point) == "after_local_registered" &&
            drops.fetch_add(1) == 0) {
            (void)real->unmap_shm_internal(id);
        }
    });
    dummy_client_->request_reregister_for_testing();

    ASSERT_GE(SecondsUntil(
                  [&] {
                      if (drops.load() == 0) return false;
                      auto handle = dummy_client_->get_buffer("mid-1");
                      return handle && AllBytes(*handle, 'm');
                  },
                  15.0),
              0)
        << "never recovered after a context drop during replay";
    dummy_client_->set_test_hook_for_testing(nullptr);
    EXPECT_GE(drops.load(), 2) << "the replay was not started over";
    auto mapped = real_client_->is_shm_mapped_internal(
        reinterpret_cast<uint64_t>(dummy_client_->local_buffer_base()), id);
    ASSERT_TRUE(mapped.has_value());
    EXPECT_TRUE(mapped.value());
    ASSERT_EQ(PutFill(*dummy_client_, "mid-2", kSize, 'n'), 0);
    auto second = dummy_client_->get_buffer("mid-2");
    ASSERT_NE(second, nullptr);
    EXPECT_TRUE(AllBytes(*second, 'n'));
    EXPECT_TRUE(AllBytes(*held, 'm'));
}

// A registration acknowledged by an IPC peer that isn't the RPC peer is
// rejected, on recovery as on setup: the dummy stays disconnected until the
// acknowledgements match again.
TEST_F(DummyClientRestartTest, MismatchedRegistrationAckIsRejected) {
    ASSERT_TRUE(SetupStack(/*with_instance_id=*/true));
    ASSERT_EQ(Put("before"), 0);

    real_client_->set_ipc_instance_id_for_testing(0x1234);
    dummy_client_->request_reregister_for_testing();
    // Give the replay a few attempts: none may succeed.
    std::this_thread::sleep_for(std::chrono::seconds(5));
    EXPECT_NE(Put("during"), 0)
        << "recovered although every acknowledgement named another instance";

    // A fresh dummy can't set up against the mismatched peer either.
    second_dummy_ = std::make_shared<DummyClient>();
    dummy_client_->tearDownAll();
    dummy_client_.reset();
    EXPECT_NE(second_dummy_->setup_dummy(
                  kPoolSize, kLocalBufSize,
                  "127.0.0.1:" + std::to_string(rpc_port_), ipc_path_),
              0);

    real_client_->set_ipc_instance_id_for_testing(0);
    second_dummy_ = std::make_shared<DummyClient>();
    ASSERT_EQ(second_dummy_->setup_dummy(
                  kPoolSize, kLocalBufSize,
                  "127.0.0.1:" + std::to_string(rpc_port_), ipc_path_),
              0);
    EXPECT_EQ(PutFill(*second_dummy_, "after", 4096, 'z'), 0);
}

// A hot cache fd whose sender names another instance is not mapped; reads
// fall back to the allocator path with the right bytes.
TEST_F(DummyClientRestartTest, HotCacheFdFromAnotherInstanceIsNotUsed) {
    EnableHotCache();
    ASSERT_TRUE(SetupStack(/*with_instance_id=*/true));
    constexpr size_t kSize = 1 * kMB;
    PutAndWarmOnRealClient("fd-check", kSize, 'F');
    auto first = dummy_client_->get_buffer("fd-check");
    ASSERT_NE(first, nullptr);
    ASSERT_TRUE(dummy_client_->is_hot_cache_ptr(first->ptr()))
        << "precondition: the hot cache is mapped and used";
    first.reset();

    real_client_->set_hot_cache_fd_instance_id_for_testing(0x5678);
    dummy_client_->request_reregister_for_testing();
    // Recovery completes (registrations are fine), but the fd is refused.
    ASSERT_GE(SecondsUntil(
                  [&] {
                      auto handle = dummy_client_->get_buffer("fd-check");
                      return handle && !dummy_client_->is_hot_cache_ptr(
                                           handle->ptr()) &&
                             AllBytes(*handle, 'F');
                  },
                  10.0),
              0);
    for (int i = 0; i < 10; ++i) {
        auto handle = dummy_client_->get_buffer("fd-check");
        ASSERT_NE(handle, nullptr);
        EXPECT_FALSE(dummy_client_->is_hot_cache_ptr(handle->ptr()));
        EXPECT_TRUE(AllBytes(*handle, 'F'));
    }

    real_client_->set_hot_cache_fd_instance_id_for_testing(0);
    dummy_client_->request_reregister_for_testing();
    EXPECT_GE(SecondsUntil(
                  [&] {
                      auto handle = dummy_client_->get_buffer("fd-check");
                      return handle &&
                             dummy_client_->is_hot_cache_ptr(handle->ptr()) &&
                             AllBytes(*handle, 'F');
                  },
                  10.0),
              0);
}

// Handles may outlive their DummyClient (Python keeps them after dropping
// the store): they keep their bytes, and releasing them afterwards is a
// no-op rather than a call into a destroyed client.
TEST_F(DummyClientRestartTest, HandlesOutliveTheirDummyClient) {
    EnableHotCache();
    ASSERT_TRUE(SetupStack(/*with_instance_id=*/true));
    constexpr size_t kSize = 1 * kMB;
    ASSERT_EQ(PutFill(*dummy_client_, "outlive-alloc", 64 * 1024, 'o'), 0);
    auto alloc_handle = dummy_client_->get_buffer("outlive-alloc");
    ASSERT_NE(alloc_handle, nullptr);
    PutAndWarmOnRealClient("outlive-hot", kSize, 'h');
    auto hot_handle = dummy_client_->get_buffer("outlive-hot");
    ASSERT_NE(hot_handle, nullptr);
    ASSERT_TRUE(dummy_client_->is_hot_cache_ptr(hot_handle->ptr()));

    dummy_client_->tearDownAll();
    dummy_client_.reset();  // destroyed

    EXPECT_TRUE(AllBytes(*alloc_handle, 'o'));
    EXPECT_TRUE(AllBytes(*hot_handle, 'h'));
    alloc_handle.reset();  // must not touch the destroyed client
    hot_handle.reset();
}

// A RealClient whose IPC side accepts and then stalls must not hold
// teardown: the exchange in progress is shut down.
TEST_F(DummyClientRestartTest, TeardownDuringStalledIpcIsPrompt) {
    ASSERT_TRUE(SetupStack(/*with_instance_id=*/true));
    ASSERT_EQ(Put("before"), 0);

    // Swap the RealClient's IPC listener for one that accepts and stalls.
    real_client_->stop_ipc_server();
    std::atomic<bool> release{false};
    std::atomic<int> stalled{0};
    UdsAcceptor staller(ipc_path_);
    staller.registerHandler([&](UdsConnection &) {
        stalled.fetch_add(1);
        for (int i = 0; i < 600 && !release.load(); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    });
    ASSERT_TRUE(staller.start());

    dummy_client_->request_reregister_for_testing();
    ASSERT_GE(SecondsUntil([&] { return stalled.load() > 0; }, 10.0), 0)
        << "re-registration never reached the stalled peer";

    auto t0 = std::chrono::steady_clock::now();
    EXPECT_EQ(dummy_client_->tearDownAll(), 0);
    const double took = std::chrono::duration<double>(
                            std::chrono::steady_clock::now() - t0)
                            .count();
    EXPECT_LT(took, 10.0) << "teardown waited on a stalled IPC peer";
    dummy_client_.reset();
    release = true;
    staller.stop();
}

// A dummy that dies after registering memory but before its first ping must
// still expire: the registration itself starts the expiry clock. Simulated
// with a raw IPC registration under a client id that never pings.
TEST_F(DummyClientRestartTest, RegistrationWithoutPingExpires) {
    ASSERT_TRUE(SetupStack(/*with_instance_id=*/true));
    ASSERT_EQ(real_client_->start_dummy_client_monitor(), 0);
    const UUID ghost{0x6768'6f73'7400'0001ULL, 0x6768'6f73'7400'0002ULL};
    constexpr size_t kSize = 4 * kMB;
    int memfd = memfd_create("ghost_dummy", MFD_CLOEXEC);
    ASSERT_GE(memfd, 0);
    ASSERT_EQ(ftruncate(memfd, kSize), 0);
    void *base =
        mmap(nullptr, kSize, PROT_READ | PROT_WRITE, MAP_SHARED, memfd, 0);
    ASSERT_NE(base, MAP_FAILED);
    {
        auto connection = UdsConnector(ipc_path_).connect();
        ASSERT_TRUE(connection) << connection.error();
        IpcRequestType type = IPC_SHM_REGISTER;
        ASSERT_EQ((*connection)->sendRaw(&type, sizeof(type)), 0);
        ShmRegisterRequest req{};
        req.client_id_first = ghost.first;
        req.client_id_second = ghost.second;
        req.dummy_base_addr = reinterpret_cast<uintptr_t>(base);
        req.shm_size = kSize;
        req.device_id = kInvalidPhysicalDeviceId;
        req.is_local_buffer = true;
        ASSERT_EQ((*connection)->sendFd(memfd, &req, sizeof(req)), 0);
        int status = -1;
        ASSERT_EQ((*connection)->recvRaw(&status, sizeof(status)), 0);
        ASSERT_EQ(status, 0);
    }
    const auto ghost_base = reinterpret_cast<uint64_t>(base);
    ASSERT_TRUE(
        real_client_->is_shm_mapped_internal(ghost_base, ghost).value_or(
            false));

    const double gone = SecondsUntil(
        [&] {
            auto mapped = real_client_->is_shm_mapped_internal(ghost_base,
                                                               ghost);
            return mapped.has_value() && !mapped.value();
        },
        30.0);
    ASSERT_GE(gone, 0) << "a registered client that never pinged never expired";
    EXPECT_GE(gone, 8.0) << "expired before its TTL";

    // The live dummy, which pings, is unaffected.
    EXPECT_EQ(Put("live-after-ghost"), 0);
    munmap(base, kSize);
    close(memfd);
}

// Tearing a dummy down while it is trying to reconnect stops the
// re-registration before freeing the segments it replays.
TEST_F(DummyClientRestartTest, TeardownDuringReconnectIsClean) {
    ASSERT_TRUE(SetupStack(/*with_instance_id=*/true));
    ASSERT_EQ(Put("before"), 0);
    StopRealClient();
    std::this_thread::sleep_for(std::chrono::milliseconds(1500));
    auto t0 = std::chrono::steady_clock::now();
    EXPECT_EQ(dummy_client_->tearDownAll(), 0);
    EXPECT_LT(std::chrono::duration<double>(std::chrono::steady_clock::now() -
                                            t0)
                  .count(),
              15.0);
    dummy_client_.reset();
}

}  // namespace testing
}  // namespace mooncake

int main(int argc, char **argv) {
    ::testing::InitGoogleTest(&argc, argv);
    gflags::ParseCommandLineFlags(&argc, &argv, false);
    return RUN_ALL_TESTS();
}
