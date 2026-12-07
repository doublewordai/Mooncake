// real_client_shutdown_test.cpp
// The standalone mooncake_client must not tear its RealClient down under RPC
// handlers that are still running. RealClientService owns the RPC server and
// orders shutdown: close admission, drain, stop the server, and only then
// tear the client down, which unmounts its segment from the master.
//
// Each test holds one admitted RPC on a barrier, requests shutdown as SIGTERM
// would, and checks that teardown (client_ reset, unmount, backing release)
// cannot begin until the handler has finished with the client.

#include <gflags/gflags.h>
#include <glog/logging.h>
#include <gtest/gtest.h>

#include <async_simple/coro/SyncAwait.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <future>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

#include <ylt/coro_io/coro_io.hpp>
#include <ylt/coro_rpc/coro_rpc_client.hpp>

#include "common/network.h"
#include "real_client.h"
#include "real_client_service.h"
#include "test_server_helpers.h"

namespace mooncake {
namespace testing {

namespace {

constexpr size_t kMB = 1024ULL * 1024;
constexpr size_t kSegmentSize = 16 * kMB;
constexpr size_t kLocalBufSize = 4 * kMB;

// Ordered record of shutdown phases and handler milestones.
class EventLog {
   public:
    void Add(const std::string &event) {
        std::lock_guard<std::mutex> lock(mutex_);
        events_.push_back(event);
    }
    std::vector<std::string> Snapshot() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return events_;
    }
    bool Contains(const std::string &event) const {
        std::lock_guard<std::mutex> lock(mutex_);
        return std::find(events_.begin(), events_.end(), event) !=
               events_.end();
    }
    // -1 if absent.
    int IndexOf(const std::string &event) const {
        std::lock_guard<std::mutex> lock(mutex_);
        for (size_t i = 0; i < events_.size(); ++i) {
            if (events_[i] == event) return static_cast<int>(i);
        }
        return -1;
    }

   private:
    mutable std::mutex mutex_;
    std::vector<std::string> events_;
};

// RPC handlers that hold on a barrier, then use the RealClient: the handler
// is admitted and running when shutdown is requested.
class HeldProbe {
   public:
    HeldProbe(RealClient *client, EventLog *log) : client_(client), log_(log) {}

    // Synchronous handler: runs on the RPC server's IO thread.
    int held_batch_is_exist(std::vector<std::string> keys) {
        return HoldThenUseClient(keys);
    }

    // Handler whose work is posted to another pool, as batch reads are. It
    // takes an admission ticket, as RealClient's own posted handlers do.
    async_simple::coro::Lazy<int> held_posted_batch_is_exist(
        std::vector<std::string> keys) {
        auto ticket = client_->AdmitPostedRpc();
        if (!ticket) {
            log_->Add("posted_rpc_refused");
            co_return -1;
        }
        posted_keys_ = std::move(keys);
        HeldProbe *self = this;
        auto result = co_await coro_io::post(
            [self]() { return self->HoldThenUseClient(self->posted_keys_); });
        co_return result.value();
    }

    void WaitEntered() {
        std::unique_lock<std::mutex> lock(mutex_);
        cv_.wait(lock, [this] { return entered_; });
    }
    void Release() {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            released_ = true;
        }
        cv_.notify_all();
    }
    // Keys the held handler found the client able to answer for.
    int ok_results() const { return ok_results_.load(); }

   private:
    int HoldThenUseClient(const std::vector<std::string> &keys) {
        {
            std::unique_lock<std::mutex> lock(mutex_);
            entered_ = true;
            cv_.notify_all();
            cv_.wait(lock, [this] { return released_; });
        }
        log_->Add("handler_using_client");
        // With client_ reset this returns an error for every key.
        auto results = client_->batchIsExist_internal(keys);
        int ok = 0;
        for (const auto &r : results) {
            if (r.has_value()) ++ok;
        }
        ok_results_ = ok;
        log_->Add("handler_finished");
        return ok;
    }

    RealClient *client_;
    EventLog *log_;
    std::mutex mutex_;
    std::condition_variable cv_;
    bool entered_ = false;
    bool released_ = false;
    std::atomic<int> ok_results_{-1};
    std::vector<std::string> posted_keys_;
};

std::string PhaseEvent(RealClientService::Phase phase) {
    return RealClientService::PhaseName(phase);
}

}  // namespace

class RealClientShutdownTest : public ::testing::Test {
   protected:
    static void SetUpTestSuite() {
        google::InitGoogleLogging("RealClientShutdownTest");
        FLAGS_logtostderr = 1;
    }
    static void TearDownTestSuite() { google::ShutdownGoogleLogging(); }

    void TearDown() override {
        service_.reset();
        if (client_) client_->tearDownAll();
        client_.reset();
        master_.Stop();
        if (!ssd_dir_.empty()) std::filesystem::remove_all(ssd_dir_);
    }

    void SetUpStack(bool enable_ssd_offload) {
        ASSERT_TRUE(master_.Start(InProcMasterConfigBuilder()
                                      .set_enable_offload(enable_ssd_offload)
                                      .build()));
        te_port_ = getFreeTcpPort();
        rpc_port_ = getFreeTcpPort();
        segment_name_ = "127.0.0.1:" + std::to_string(te_port_);
        if (enable_ssd_offload) {
            ssd_dir_ =
                std::filesystem::temp_directory_path() /
                ("real_client_shutdown_test_" + std::to_string(getpid()));
            std::filesystem::create_directories(ssd_dir_);
        }
        client_ = RealClient::create();
        ASSERT_EQ(
            client_->setup_real(
                segment_name_, "P2PHANDSHAKE", kSegmentSize, kLocalBufSize,
                "tcp", "", master_.master_address(), nullptr,
                "@real_client_shutdown_test_" + std::to_string(getpid()),
                enable_ssd_offload, ssd_dir_.string()),
            0);
        ASSERT_TRUE(SegmentVisible());

        RealClientService::Options options;
        options.threads = 2;
        options.port = static_cast<uint16_t>(rpc_port_);
        options.address = "127.0.0.1";
        options.drain_timeout = std::chrono::seconds(20);
        service_ = std::make_unique<RealClientService>(client_, options);
        probe_ = std::make_unique<HeldProbe>(client_.get(), &log_);
        service_->server().register_handler<&HeldProbe::held_batch_is_exist>(
            probe_.get());
        service_->server()
            .register_handler<&HeldProbe::held_posted_batch_is_exist>(
                probe_.get());
        service_->set_phase_observer([this](RealClientService::Phase phase) {
            log_.Add(PhaseEvent(phase));
        });
        ASSERT_FALSE(service_->Start());
    }

    bool SegmentVisible() {
        auto visible = CheckSegmentVisible(master_, segment_name_);
        EXPECT_TRUE(visible.has_value());
        return visible.value_or(false);
    }

    // Calls `Handler` from a fresh RPC client on a background thread.
    template <auto Handler>
    std::thread CallInBackground(std::atomic<int> *rpc_result) {
        return std::thread([this, rpc_result]() {
            coro_rpc::coro_rpc_client cli;
            auto ec = async_simple::coro::syncAwait(
                cli.connect("127.0.0.1", std::to_string(rpc_port_)));
            if (ec) {
                *rpc_result = -100;
                return;
            }
            auto r = async_simple::coro::syncAwait(
                cli.call<Handler>(std::vector<std::string>{"k0", "k1"}));
            *rpc_result = r.has_value() ? r.value() : -200;
        });
    }

    // Requests shutdown as the SIGTERM route does, then holds the admitted
    // handler for `hold`, checking teardown cannot start in that time.
    void ExpectTeardownWaitsForHeldHandler(std::thread &rpc_thread) {
        probe_->WaitEntered();

        std::promise<int> shutdown_rc;
        auto shutdown_future = shutdown_rc.get_future();
        std::thread shutdown_thread([this, &shutdown_rc]() {
            shutdown_rc.set_value(service_->WaitAndShutdown());
        });
        service_->RequestShutdown(SIGTERM);

        // Shutdown has started and closed admission...
        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (!log_.Contains(
                   PhaseEvent(RealClientService::Phase::kAdmissionClosed)) &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        ASSERT_TRUE(log_.Contains(
            PhaseEvent(RealClientService::Phase::kAdmissionClosed)));

        // ...but while the handler is held, nothing is torn down: the
        // segment is still mounted on the master and teardown never began.
        std::this_thread::sleep_for(std::chrono::milliseconds(1500));
        EXPECT_FALSE(log_.Contains(
            PhaseEvent(RealClientService::Phase::kTeardownStarted)));
        EXPECT_FALSE(log_.Contains(
            PhaseEvent(RealClientService::Phase::kServerStopped)));
        EXPECT_TRUE(SegmentVisible());
        EXPECT_EQ(shutdown_future.wait_for(std::chrono::milliseconds(0)),
                  std::future_status::timeout);

        // Release: the handler still finds the client intact, then shutdown
        // completes cleanly.
        probe_->Release();
        ASSERT_EQ(shutdown_future.wait_for(std::chrono::seconds(30)),
                  std::future_status::ready);
        EXPECT_EQ(shutdown_future.get(), 0);
        shutdown_thread.join();
        rpc_thread.join();

        EXPECT_EQ(probe_->ok_results(), 2)
            << "the held handler lost the client mid-request";
        const int finished = log_.IndexOf("handler_finished");
        const int teardown = log_.IndexOf(
            PhaseEvent(RealClientService::Phase::kTeardownStarted));
        const int stopped =
            log_.IndexOf(PhaseEvent(RealClientService::Phase::kServerStopped));
        ASSERT_GE(finished, 0);
        ASSERT_GE(teardown, 0);
        ASSERT_GE(stopped, 0);
        EXPECT_LT(finished, stopped);
        EXPECT_LT(stopped, teardown);
        EXPECT_TRUE(log_.Contains(
            PhaseEvent(RealClientService::Phase::kTeardownFinished)));

        // Teardown unmounted the segment from the master itself: no
        // liveness timeout needed.
        EXPECT_FALSE(SegmentVisible());
    }

    InProcMaster master_;
    std::shared_ptr<RealClient> client_;
    std::unique_ptr<RealClientService> service_;
    std::unique_ptr<HeldProbe> probe_;
    EventLog log_;
    int te_port_ = 0;
    int rpc_port_ = 0;
    std::string segment_name_;
    std::filesystem::path ssd_dir_;
};

TEST_F(RealClientShutdownTest, HeldSyncHandlerDelaysTeardown) {
    SetUpStack(/*enable_ssd_offload=*/false);
    std::atomic<int> rpc_result{0};
    auto rpc_thread =
        CallInBackground<&HeldProbe::held_batch_is_exist>(&rpc_result);
    ExpectTeardownWaitsForHeldHandler(rpc_thread);
}

TEST_F(RealClientShutdownTest, HeldPostedWorkDelaysTeardownAndReplies) {
    SetUpStack(/*enable_ssd_offload=*/false);
    std::atomic<int> rpc_result{0};
    auto rpc_thread =
        CallInBackground<&HeldProbe::held_posted_batch_is_exist>(&rpc_result);
    ExpectTeardownWaitsForHeldHandler(rpc_thread);
    // Posted work is drained before the server stops, so its reply arrives.
    EXPECT_EQ(rpc_result.load(), 2);
    // Teardown also waited for the posted work: it was not still in flight.
    EXPECT_LT(
        log_.IndexOf("handler_finished"),
        log_.IndexOf(PhaseEvent(RealClientService::Phase::kPostedWorkDrained)));
}

TEST_F(RealClientShutdownTest, AdmissionClosedRefusesNewPostedWork) {
    SetUpStack(/*enable_ssd_offload=*/false);
    client_->CloseRpcAdmission();
    std::atomic<int> rpc_result{0};
    auto rpc_thread =
        CallInBackground<&HeldProbe::held_posted_batch_is_exist>(&rpc_result);
    rpc_thread.join();
    EXPECT_EQ(rpc_result.load(), -1);
    EXPECT_TRUE(log_.Contains("posted_rpc_refused"));
    service_->RequestShutdown(SIGTERM);
    EXPECT_EQ(service_->WaitAndShutdown(), 0);
    EXPECT_FALSE(SegmentVisible());
}

// FileStorage keeps its own Client reference, so dropping RealClient's
// client_ does not run ~Client(). Teardown must still unmount the segment
// from the master explicitly.
TEST_F(RealClientShutdownTest, SsdOffloadOwnerUnmountsOnShutdown) {
    SetUpStack(/*enable_ssd_offload=*/true);
    std::atomic<int> rpc_result{0};
    auto rpc_thread =
        CallInBackground<&HeldProbe::held_batch_is_exist>(&rpc_result);
    ExpectTeardownWaitsForHeldHandler(rpc_thread);
}

TEST_F(RealClientShutdownTest, IdleShutdownUnmounts) {
    SetUpStack(/*enable_ssd_offload=*/false);
    service_->RequestShutdown(SIGTERM);
    EXPECT_EQ(service_->WaitAndShutdown(), 0);
    EXPECT_FALSE(SegmentVisible());
    // Repeated requests and waits are harmless.
    service_->RequestShutdown(SIGTERM);
    EXPECT_EQ(service_->WaitAndShutdown(), 0);
}

}  // namespace testing
}  // namespace mooncake
