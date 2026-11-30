// A store client follows its masters across an etcd that is replaced by an
// empty one (a stateless member that restarted): the new etcd restarts
// revisions near 1, so the new leader's master_view carries a lower version
// than the one the client last saw.
//
// The decision itself is unit-tested; the end-to-end cases run a real etcd,
// wipe it, and check a client with a mounted segment (heartbeat path) and one
// without (leader monitor path) both end up on the new leader, and that a
// client stays on an old master for as long as it answers.
//
// The end-to-end cases need an etcd binary: MC_TEST_ETCD_BIN=/path/to/etcd
// (they are skipped without it, so a test job must set it; the DW-1288 Spark
// runs do).

#include <gtest/gtest.h>
#include <glog/logging.h>

#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <functional>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "client_service.h"
#include "common/client_buffer_allocation.h"
#include "etcd_helper.h"
#include "ha/leadership/backends/etcd/etcd_leader_coordinator.h"
#include "ha/leadership/leader_view_switch.h"
#include "test_server_helpers.h"

namespace mooncake {
namespace testing {
namespace {

using ha::DecideLeaderViewAction;
using ha::LeaderViewAction;
using ha::MasterView;

TEST(LeaderViewActionTest, NoCurrentViewConnects) {
    EXPECT_EQ(LeaderViewAction::kConnect,
              DecideLeaderViewAction(std::nullopt, {"a:1", 5}, true));
}

TEST(LeaderViewActionTest, SameViewOnAnAnsweringMasterIsKept) {
    EXPECT_EQ(LeaderViewAction::kKeep,
              DecideLeaderViewAction(MasterView{"a:1", 5}, {"a:1", 5}, true));
    EXPECT_EQ(LeaderViewAction::kConnect,
              DecideLeaderViewAction(MasterView{"a:1", 5}, {"a:1", 5}, false));
}

TEST(LeaderViewActionTest, NewerViewConnects) {
    EXPECT_EQ(LeaderViewAction::kConnect,
              DecideLeaderViewAction(MasterView{"a:1", 5}, {"b:1", 9}, true));
    EXPECT_EQ(LeaderViewAction::kConnect,
              DecideLeaderViewAction(MasterView{"a:1", 5}, {"a:1", 9}, true));
}

TEST(LeaderViewActionTest, OlderViewIsStaleOnlyWhileTheMasterAnswers) {
    // A monitor holding an older read than the heartbeat installed.
    EXPECT_EQ(LeaderViewAction::kKeep,
              DecideLeaderViewAction(MasterView{"b:1", 9}, {"a:1", 5}, true));
    // The backend was reset: the current master is gone, the view the
    // backend serves now is the leader, whatever its version.
    EXPECT_EQ(
        LeaderViewAction::kConnect,
        DecideLeaderViewAction(MasterView{"b:1", 900}, {"a:1", 2}, false));
    // The same master re-elected on the new backend: record its view (else
    // the monitor waits on a version the backend no longer has).
    EXPECT_EQ(LeaderViewAction::kConnect,
              DecideLeaderViewAction(MasterView{"a:1", 900}, {"a:1", 2}, true));
}

// ------------------------------------------------------------ real etcd --

class EtcdResetTest : public ::testing::Test {
   protected:
    void SetUp() override {
        const char* bin = std::getenv("MC_TEST_ETCD_BIN");
        if (!bin || !*bin || access(bin, X_OK) != 0) {
            GTEST_SKIP() << "set MC_TEST_ETCD_BIN to an etcd binary";
        }
        bin_ = bin;
        char pattern[] = "/tmp/mooncake-etcd-reset-XXXXXX";
        ASSERT_NE(nullptr, mkdtemp(pattern));
        dir_ = pattern;
        // The etcd client is process-global and bound to its first
        // endpoints, so every test reuses one pair of ports.
        static const std::vector<int> ports = getFreeTcpPorts(2);
        ASSERT_EQ(2u, ports.size());
        client_port_ = ports[0];
        peer_port_ = ports[1];
        endpoints_ = "127.0.0.1:" + std::to_string(client_port_);
        ASSERT_TRUE(StartEtcd());
        ASSERT_EQ(ErrorCode::OK,
                  EtcdHelper::ConnectToEtcdStoreClient(endpoints_));
        ASSERT_TRUE(WaitFor([&] { return Put("probe", "1"); }, 20));
        setenv("MC_STORE_CLUSTER_ID", kCluster, 1);
        view_key_ =
            ha::backends::etcd::EtcdLeaderCoordinator::BuildMasterViewKey(
                kCluster);
    }

    void TearDown() override {
        unsetenv("MC_STORE_CLUSTER_ID");
        StopEtcd();
        if (!dir_.empty()) std::filesystem::remove_all(dir_);
    }

    bool StartEtcd() {
        const std::string data = dir_ + "/data";
        const std::string client_url =
            "http://127.0.0.1:" + std::to_string(client_port_);
        const std::string peer_url =
            "http://127.0.0.1:" + std::to_string(peer_port_);
        const std::string cluster = "reset-etcd=" + peer_url;
        const std::string log = dir_ + "/etcd.log";
        pid_ = fork();
        if (pid_ == 0) {
            FILE* f = freopen(log.c_str(), "a", stdout);
            (void)f;
            dup2(STDOUT_FILENO, STDERR_FILENO);
            execl(bin_.c_str(), bin_.c_str(), "--name", "reset-etcd",
                  "--data-dir", data.c_str(), "--listen-client-urls",
                  client_url.c_str(), "--advertise-client-urls",
                  client_url.c_str(), "--listen-peer-urls", peer_url.c_str(),
                  "--initial-advertise-peer-urls", peer_url.c_str(),
                  "--initial-cluster", cluster.c_str(), nullptr);
            _exit(127);
        }
        return pid_ > 0;
    }

    void StopEtcd() {
        if (pid_ > 0) {
            kill(pid_, SIGKILL);
            waitpid(pid_, nullptr, 0);
            pid_ = -1;
        }
    }

    // The member restarts with the same name, URLs and cluster token but an
    // empty data directory: same cluster id, revisions from 1.
    void WipeEtcd() {
        StopEtcd();
        std::filesystem::remove_all(dir_ + "/data");
        ASSERT_TRUE(StartEtcd());
        ASSERT_TRUE(WaitFor([&] { return Put("probe", "1"); }, 30));
    }

    bool Put(const std::string& key, const std::string& value) {
        return EtcdHelper::Put(key.c_str(), key.size(), value.c_str(),
                               value.size()) == ErrorCode::OK;
    }

    ViewVersionId PublishView(const std::string& address) {
        EXPECT_TRUE(Put(view_key_, address));
        std::string value;
        ViewVersionId version = 0;
        EXPECT_EQ(ErrorCode::OK,
                  EtcdHelper::Get(view_key_.c_str(), view_key_.size(), value,
                                  version));
        return version;
    }

    static bool WaitFor(const std::function<bool()>& done, int seconds) {
        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
        while (std::chrono::steady_clock::now() < deadline) {
            if (done()) return true;
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
        }
        return false;
    }

    std::shared_ptr<Client> MakeClient(const std::string& hostname) {
        auto client = Client::Create(hostname, "P2PHANDSHAKE", "tcp",
                                     std::nullopt, "etcd://" + endpoints_);
        return client ? client.value() : nullptr;
    }

    // An old leader on an etcd that has seen many revisions, then the etcd is
    // replaced by an empty one and another master leads at a lower version.
    void ResetUnder(const std::function<void()>& before_reset,
                    bool stop_old_master = true) {
        ASSERT_TRUE(a_.Start(InProcMasterConfigBuilder().build()));
        ASSERT_TRUE(b_.Start(InProcMasterConfigBuilder().build()));
        for (int i = 0; i < 200; ++i) Put("filler/" + std::to_string(i), "x");
        old_version_ = PublishView(a_.master_address());
        ASSERT_GT(old_version_, 100);
        before_reset();
        if (stop_old_master) a_.Stop();
        WipeEtcd();
        new_version_ = PublishView(b_.master_address());
        ASSERT_LT(new_version_, old_version_);
    }

    static constexpr const char* kCluster = "etcdreset";
    std::string bin_, dir_, endpoints_, view_key_;
    int client_port_ = 0, peer_port_ = 0;
    pid_t pid_ = -1;
    InProcMaster a_, b_;
    ViewVersionId old_version_ = 0, new_version_ = 0;
};

TEST_F(EtcdResetTest, ClientWithSegmentsFollowsTheNewLeader) {
    const std::string hostname =
        "127.0.0.1:" + std::to_string(getFreeTcpPort());
    std::shared_ptr<Client> client;
    const size_t size = 16 * 1024 * 1024;
    void* segment = allocate_buffer_allocator_memory(size);
    ASSERT_NE(nullptr, segment);
    ResetUnder([&] {
        client = MakeClient(hostname);
        ASSERT_NE(nullptr, client);
        ASSERT_TRUE(client->MountSegment(segment, size).has_value());
        ASSERT_TRUE(WaitFor(
            [&] { return CheckSegmentVisible(a_, hostname).value_or(false); },
            10));
    });
    // The heartbeat notices the old master is gone, reads the new view and
    // must follow it (it used to keep the old address: lower version) and
    // remount there.
    EXPECT_TRUE(WaitFor(
        [&] { return CheckSegmentVisible(b_, hostname).value_or(false); }, 60))
        << "client did not move to the new leader " << b_.master_address();
    EXPECT_TRUE(client->IsExist("no-such-key").has_value());
    ASSERT_TRUE(client->UnmountSegment(segment, size).has_value());
    client.reset();
    free(segment);
}

// The old master is still alive and answering when the new etcd publishes
// another master at a lower version: the lower version may be a stale read,
// so the client stays where it is served. Once the old master stops
// answering, the client follows the view etcd serves.
TEST_F(EtcdResetTest, ClientStaysOnAnAnsweringMasterThenFollows) {
    const std::string hostname =
        "127.0.0.1:" + std::to_string(getFreeTcpPort());
    std::shared_ptr<Client> client;
    const size_t size = 16 * 1024 * 1024;
    void* segment = allocate_buffer_allocator_memory(size);
    ASSERT_NE(nullptr, segment);
    ResetUnder(
        [&] {
            client = MakeClient(hostname);
            ASSERT_NE(nullptr, client);
            ASSERT_TRUE(client->MountSegment(segment, size).has_value());
            ASSERT_TRUE(WaitFor(
                [&] {
                    return CheckSegmentVisible(a_, hostname).value_or(false);
                },
                10));
        },
        /*stop_old_master=*/false);
    // Several re-checks (every ~3 s) later, still on the old master.
    std::this_thread::sleep_for(std::chrono::seconds(10));
    EXPECT_TRUE(client->is_ping_healthy());
    EXPECT_FALSE(CheckSegmentVisible(b_, hostname).value_or(false));
    a_.Stop();
    EXPECT_TRUE(WaitFor(
        [&] { return CheckSegmentVisible(b_, hostname).value_or(false); }, 60))
        << "client did not move to " << b_.master_address()
        << " after the old master stopped";
    ASSERT_TRUE(client->UnmountSegment(segment, size).has_value());
    client.reset();
    free(segment);
}

TEST_F(EtcdResetTest, ClientWithoutSegmentsFollowsTheNewLeader) {
    std::shared_ptr<Client> client;
    ResetUnder([&] {
        client = MakeClient("127.0.0.1:" + std::to_string(getFreeTcpPort()));
        ASSERT_NE(nullptr, client);
        ASSERT_TRUE(client->IsExist("no-such-key").has_value());
    });
    // No heartbeat runs: the leader monitor must judge the lower version by
    // asking the old master, find it gone, and switch. Its watch, resumed at
    // the old etcd's revision, sees nothing on the new one, so this takes up
    // to its 30 s re-sync.
    EXPECT_TRUE(
        WaitFor([&] { return client->IsExist("no-such-key").has_value(); }, 90))
        << "client did not move to the new leader " << b_.master_address();
}

}  // namespace
}  // namespace testing
}  // namespace mooncake
