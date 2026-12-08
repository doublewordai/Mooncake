// dummy_client_tenant_test.cpp
// A DummyClient set up with a tenant runs its operations under that tenant on
// the pool owner. Executable level: a real mooncake_master in strict
// multi-tenant mode (only the tenants in its quota policy may write) and a
// real mooncake_client whose own tenant is the unregistered "default", as in
// production. Checks:
//   - a dummy with a registered tenant can put/get/exist/remove (single and
//     batch), its bytes are charged to that tenant, and it keeps working
//     after the owner restarts at the same address;
//   - a dummy without a tenant, or with an unregistered one, cannot write
//     (TENANT_NOT_REGISTERED);
//   - two dummies of different tenants on one owner (two processes, as one
//     dummy per process is supported) do not see or overwrite each other's
//     keys, and each tenant is charged its own bytes;
//   - an owner with a local hot cache (keyed by raw key) refuses a dummy of
//     another tenant.
// Also unit checks for ScopedTenantOverride / MasterClient::tenant_id() and
// RealClientService::DrainTimeoutFromEnv().

#include <gflags/gflags.h>
#include <glog/logging.h>
#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <optional>
#include <regex>
#include <sstream>
#include <string>
#include <thread>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

#include "common/network.h"
#include "dummy_client.h"
#include "master_client.h"
#include "real_client_service.h"
#include "tenant_scope.h"
#include "types.h"

#ifndef MOONCAKE_CLIENT_BIN
#error "MOONCAKE_CLIENT_BIN must point at the mooncake_client executable"
#endif
#ifndef MOONCAKE_MASTER_BIN
#error "MOONCAKE_MASTER_BIN must point at the mooncake_master executable"
#endif

namespace mooncake {
namespace testing {
namespace {

namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;

constexpr size_t kMB = 1024ULL * 1024;
constexpr size_t kValueSize = 64 * 1024;
const char *kTenantA = "tenant-a";
const char *kTenantB = "tenant-b";

std::string EnvOr(const char *name, const std::string &fallback) {
    const char *v = std::getenv(name);
    return (v && *v) ? std::string(v) : fallback;
}

std::string ReadFile(const fs::path &path) {
    std::ifstream in(path);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

std::string Tail(const std::string &text, size_t lines) {
    size_t pos = text.size();
    for (size_t n = 0; n < lines && pos > 0; ++n) {
        pos = text.rfind('\n', pos - 1);
        if (pos == std::string::npos) return text;
    }
    return text.substr(pos);
}

bool WaitFor(const std::function<bool()> &fn, double timeout_s) {
    auto deadline = Clock::now() + std::chrono::duration<double>(timeout_s);
    while (Clock::now() < deadline) {
        if (fn()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    return false;
}

class ChildProcess {
   public:
    ChildProcess() = default;
    ChildProcess(const ChildProcess &) = delete;
    ChildProcess &operator=(const ChildProcess &) = delete;
    ~ChildProcess() { Kill(); }

    bool Start(const std::vector<std::string> &argv, const fs::path &log,
               const std::vector<std::pair<std::string, std::string>> &env) {
        log_ = log;
        reaped_ = false;
        pid_ = ::fork();
        if (pid_ < 0) return false;
        if (pid_ == 0) {
            int fd = ::open(log.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
            if (fd >= 0) {
                ::dup2(fd, STDOUT_FILENO);
                ::dup2(fd, STDERR_FILENO);
                ::close(fd);
            }
            sigset_t none;
            sigemptyset(&none);
            ::sigprocmask(SIG_SETMASK, &none, nullptr);
            for (const auto &[k, v] : env) ::setenv(k.c_str(), v.c_str(), 1);
            std::vector<char *> args;
            for (const auto &a : argv)
                args.push_back(const_cast<char *>(a.c_str()));
            args.push_back(nullptr);
            ::execv(args[0], args.data());
            ::_exit(127);
        }
        return true;
    }

    bool Running() {
        if (pid_ <= 0 || reaped_) return false;
        int status = 0;
        if (::waitpid(pid_, &status, WNOHANG) == pid_) {
            reaped_ = true;
            status_ = status;
            return false;
        }
        return true;
    }

    // Raw wait status, or nullopt on timeout.
    std::optional<int> Wait(double timeout_s) {
        if (!WaitFor([&] { return !Running(); }, timeout_s)) {
            return std::nullopt;
        }
        return status_;
    }

    void Signal(int sig) {
        if (pid_ > 0 && !reaped_) ::kill(pid_, sig);
    }

    void Kill() {
        if (pid_ > 0 && !reaped_) {
            ::kill(pid_, SIGKILL);
            int status = 0;
            ::waitpid(pid_, &status, 0);
            reaped_ = true;
        }
    }

    std::string Log() const { return ReadFile(log_); }

   private:
    pid_t pid_ = -1;
    bool reaped_ = false;
    int status_ = 0;
    fs::path log_;
};

// --- Child mode -------------------------------------------------------------
// The second dummy of the isolation test runs in its own process (one dummy
// per process): the parent re-executes this binary filtered to this test.

TEST(DummyClientTenantChild, Run) {
    const std::string action = EnvOr("MC_TENANT_TEST_CHILD", "");
    if (action.empty()) GTEST_SKIP() << "child mode only";
    const std::string rpc = EnvOr("MC_TENANT_TEST_RPC", "");
    const std::string socket = EnvOr("MC_TENANT_TEST_SOCKET", "");
    const std::string tenant = EnvOr("MC_TENANT_TEST_TENANT", "");
    const std::string key = EnvOr("MC_TENANT_TEST_KEY", "");
    const char fill = EnvOr("MC_TENANT_TEST_FILL", "b")[0];
    const size_t size = std::stoul(EnvOr("MC_TENANT_TEST_SIZE", "4096"));

    auto dummy = std::make_shared<DummyClient>();
    ASSERT_EQ(dummy->setup_dummy(16 * kMB, 16 * kMB, rpc, socket, tenant), 0);
    if (action == "isolate") {
        // The other tenant's key is invisible here, and writing the same
        // name creates this tenant's own object.
        EXPECT_EQ(dummy->isExist(key), 0);
        EXPECT_LT(dummy->getSize(key), 0);
        const std::string data(size, fill);
        ReplicateConfig config;
        config.replica_num = 1;
        EXPECT_EQ(dummy->put(key, std::span<const char>(data), config), 0);
        EXPECT_EQ(dummy->isExist(key), 1);
        EXPECT_EQ(dummy->getSize(key), static_cast<int64_t>(size));
    } else if (action == "check") {
        // This tenant's object survived the other tenant's remove.
        EXPECT_EQ(dummy->isExist(key), 1);
        auto handle = dummy->get_buffer(key);
        ASSERT_NE(handle, nullptr);
        ASSERT_EQ(handle->size(), size);
        const char *p = static_cast<const char *>(handle->ptr());
        EXPECT_TRUE(
            std::all_of(p, p + size, [&](char c) { return c == fill; }));
        handle.reset();
        EXPECT_EQ(dummy->remove(key, /*force=*/true), 0);
    } else {
        FAIL() << "unknown child action " << action;
    }
    dummy->tearDownAll();
}

// --- Stack ------------------------------------------------------------------

class DummyClientTenantTest : public ::testing::Test {
   protected:
    static void SetUpTestSuite() {
        google::InitGoogleLogging("DummyClientTenantTest");
        FLAGS_logtostderr = 1;
    }
    static void TearDownTestSuite() { google::ShutdownGoogleLogging(); }

    void SetUp() override {
        if (!EnvOr("MC_TENANT_TEST_CHILD", "").empty()) {
            GTEST_SKIP() << "child process";
        }
        client_bin_ = EnvOr("MC_TENANT_TEST_CLIENT_BIN", MOONCAKE_CLIENT_BIN);
        master_bin_ = EnvOr("MC_TENANT_TEST_MASTER_BIN", MOONCAKE_MASTER_BIN);
        ASSERT_TRUE(fs::exists(client_bin_)) << client_bin_;
        ASSERT_TRUE(fs::exists(master_bin_)) << master_bin_;
        const auto *info =
            ::testing::UnitTest::GetInstance()->current_test_info();
        work_dir_ =
            fs::temp_directory_path() /
            ("mc_tenant_test_" + std::to_string(getpid()) + "_" + info->name());
        fs::remove_all(work_dir_);
        fs::create_directories(work_dir_);
        socket_path_ = work_dir_ / "owner.sock";
    }

    void TearDown() override {
        if (dummy_) dummy_->tearDownAll();
        dummy_.reset();
        if (buffer_) ::munmap(buffer_, kBufSize);
        owner_.Kill();
        master_.Kill();
        if (!HasFailure() &&
            std::getenv("MC_TENANT_TEST_KEEP_LOGS") == nullptr) {
            fs::remove_all(work_dir_);
        } else {
            LOG(INFO) << "Kept logs in " << work_dir_;
        }
    }

    std::string AdminUrl(const std::string &path) const {
        return "http://127.0.0.1:" + std::to_string(metrics_port_) + path;
    }

    // offload: --enable_offload (SSD offload of every put); quota per tenant.
    void StartMaster(bool offload = false, size_t quota = 32 * kMB) {
        const fs::path policy = work_dir_ / "tenants.yaml";
        {
            // tenant-a and tenant-b are registered; "default" (the owner's
            // own tenant) and anything else are not.
            std::ofstream out(policy);
            out << "version: 1\n\ntenants:\n"
                << "  - name: \"" << kTenantA << "\"\n    quota: " << quota
                << "\n"
                << "  - name: \"" << kTenantB << "\"\n    quota: " << quota
                << "\n";
        }
        master_port_ = getFreeTcpPort();
        metrics_port_ = getFreeTcpPort();
        std::vector<std::string> argv = {
            master_bin_,
            "--rpc_port=" + std::to_string(master_port_),
            "--metrics_port=" + std::to_string(metrics_port_),
            "--enable_http_metadata_server=false",
            "--enable_multi_tenants=true",
            "--tenant_quota_connector_type=file",
            "--tenant_quota_connector_uri=" + policy.string(),
            "--logtostderr=1"};
        if (offload) argv.push_back("--enable_offload=true");
        ASSERT_TRUE(master_.Start(argv, work_dir_ / "master.log", {}));
        ASSERT_TRUE(WaitFor(
            [&] { return httpGet(AdminUrl("/get_all_segments")).has_value(); },
            20))
            << "master did not come up:\n"
            << Tail(master_.Log(), 40);
    }

    // The owner's own tenant stays "default", which the master never
    // registered.
    void StartOwner(
        const std::vector<std::pair<std::string, std::string>> &env = {},
        const std::vector<std::string> &extra_args = {},
        const std::string &segment_size = "64MB") {
        if (rpc_port_ == 0) {
            rpc_port_ = getFreeTcpPort();
            te_port_ = getFreeTcpPort();
        }
        const std::string segment = "127.0.0.1:" + std::to_string(te_port_);
        std::vector<std::string> argv = {
            client_bin_,
            "--host=" + segment,
            "--metadata_server=P2PHANDSHAKE",
            "--master_server_address=127.0.0.1:" + std::to_string(master_port_),
            "--protocol=tcp",
            "--port=" + std::to_string(rpc_port_),
            "--global_segment_size=" + segment_size,
            "--local_buffer_size=16MB",
            "--threads=4",
            "--ipc_socket_path=" + socket_path_.string(),
            "--ipc_socket_mode=0600",
            "--logtostderr=1"};
        argv.insert(argv.end(), extra_args.begin(), extra_args.end());
        ASSERT_TRUE(owner_.Start(
            argv,
            work_dir_ / ("owner" + std::to_string(owner_starts_++) + ".log"),
            env));
        ASSERT_TRUE(WaitFor(
            [&] {
                auto s = httpGet(AdminUrl("/get_all_segments"));
                return s && s->find(segment) != std::string::npos &&
                       fs::exists(socket_path_);
            },
            30))
            << "owner did not mount " << segment << ":\n"
            << Tail(owner_.Log(), 60);
    }

    // Stops the owner; the next one binds the same address and socket.
    // SIGTERM first, SIGKILL if it has not exited in 20 s: what matters here
    // is the dummy's recovery, and a clean SIGTERM exit is
    // real_client_sigterm_test's subject.
    void StopOwner() {
        owner_.Signal(SIGTERM);
        if (!owner_.Wait(20).has_value()) {
            LOG(WARNING) << "owner did not exit on SIGTERM within 20 s; "
                            "killing it. Log tail:\n"
                         << Tail(owner_.Log(), 40);
            owner_.Kill();
        }
        std::error_code ec;
        fs::remove(socket_path_, ec);
    }

    std::string Rpc() const { return "127.0.0.1:" + std::to_string(rpc_port_); }

    int SetupDummy(const std::string &tenant) {
        dummy_ = std::make_shared<DummyClient>();
        return dummy_->setup_dummy(32 * kMB, 16 * kMB, Rpc(),
                                   socket_path_.string(), tenant);
    }

    void RegisterBuffer() {
        buffer_ = ::mmap(nullptr, kBufSize, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        ASSERT_NE(buffer_, MAP_FAILED);
        ASSERT_EQ(dummy_->register_buffer(buffer_, kBufSize), 0);
    }

    int Put(const std::string &key, char fill, size_t size = 4096) {
        const std::string data(size, fill);
        ReplicateConfig config;
        config.replica_num = 1;
        return dummy_->put(key, std::span<const char>(data), config);
    }

    // Bytes the master charges to tenant, or -1.
    long long ChargedBytes(const std::string &tenant) {
        auto body =
            httpGet(AdminUrl("/api/v1/tenant_quotas?tenant_id=" + tenant));
        if (!body) return -1;
        std::smatch m;
        static const std::regex re("\"charged_bytes\"\\s*:\\s*(\\d+)");
        if (!std::regex_search(*body, m, re)) return -1;
        return std::stoll(m[1]);
    }

    // Runs the second dummy in its own process; true when it passed.
    bool RunChildDummy(const std::string &action, const std::string &tenant,
                       const std::string &key, char fill, size_t size,
                       std::string *log) {
        ChildProcess child;
        const fs::path self = fs::read_symlink("/proc/self/exe");
        const fs::path child_log =
            work_dir_ / ("child_" + action + "_" + tenant + ".log");
        if (!child.Start(
                {self.string(), "--gtest_filter=DummyClientTenantChild.Run"},
                child_log,
                {{"MC_TENANT_TEST_CHILD", action},
                 {"MC_TENANT_TEST_RPC", Rpc()},
                 {"MC_TENANT_TEST_SOCKET", socket_path_.string()},
                 {"MC_TENANT_TEST_TENANT", tenant},
                 {"MC_TENANT_TEST_KEY", key},
                 {"MC_TENANT_TEST_FILL", std::string(1, fill)},
                 {"MC_TENANT_TEST_SIZE", std::to_string(size)}})) {
            return false;
        }
        auto status = child.Wait(60);
        *log = child.Log();
        return status.has_value() && WIFEXITED(*status) &&
               WEXITSTATUS(*status) == 0;
    }

    static constexpr size_t kBufSize = 8 * kMB;

    std::string client_bin_, master_bin_;
    fs::path work_dir_, socket_path_;
    int master_port_ = 0, metrics_port_ = 0, rpc_port_ = 0, te_port_ = 0;
    int owner_starts_ = 0;
    ChildProcess master_, owner_;
    std::shared_ptr<DummyClient> dummy_;
    void *buffer_ = nullptr;
};

const int kTenantNotRegistered = toInt(ErrorCode::TENANT_NOT_REGISTERED);

// The bug this fixes: without a tenant a dummy writes as the owner's
// "default", which strict multi-tenant mode never registered.
TEST_F(DummyClientTenantTest, NoTenantCannotWriteInStrictMode) {
    StartMaster();
    StartOwner();
    ASSERT_EQ(SetupDummy(""), 0);
    EXPECT_EQ(Put("no-tenant", 'x'), kTenantNotRegistered);
    EXPECT_EQ(dummy_->isExist("no-tenant"), 0);
}

TEST_F(DummyClientTenantTest, RegisteredTenantReadsWritesAndSurvivesRestart) {
    StartMaster();
    StartOwner();
    ASSERT_EQ(SetupDummy(kTenantA), 0) << Tail(owner_.Log(), 40);
    EXPECT_EQ(dummy_->tenant_id(), kTenantA);
    EXPECT_EQ(ChargedBytes(kTenantA), 0);

    // Single-key put / exist / size / get / remove.
    ASSERT_EQ(Put("a-1", 'a', kValueSize), 0) << Tail(owner_.Log(), 40);
    EXPECT_EQ(dummy_->isExist("a-1"), 1);
    EXPECT_EQ(dummy_->getSize("a-1"), static_cast<int64_t>(kValueSize));
    {
        auto handle = dummy_->get_buffer("a-1");
        ASSERT_NE(handle, nullptr);
        ASSERT_EQ(handle->size(), kValueSize);
        const char *p = static_cast<const char *>(handle->ptr());
        EXPECT_TRUE(
            std::all_of(p, p + kValueSize, [](char c) { return c == 'a'; }));
    }
    EXPECT_GE(ChargedBytes(kTenantA), static_cast<long long>(kValueSize));
    // Nothing was charged to the owner's own (unregistered) tenant.
    EXPECT_LE(ChargedBytes("default"), 0);

    // Batch put / exist / get from a registered buffer.
    RegisterBuffer();
    char *buf = static_cast<char *>(buffer_);
    std::vector<std::string> keys;
    std::vector<void *> bufs;
    std::vector<size_t> sizes;
    for (int i = 0; i < 4; ++i) {
        keys.push_back("a-batch-" + std::to_string(i));
        std::memset(buf + i * kValueSize, 'A' + i, kValueSize);
        bufs.push_back(buf + i * kValueSize);
        sizes.push_back(kValueSize);
    }
    ReplicateConfig config;
    config.replica_num = 1;
    for (int rc : dummy_->batch_put_from(keys, bufs, sizes, config)) {
        EXPECT_EQ(rc, 0);
    }
    for (int rc : dummy_->batchIsExist(keys)) EXPECT_EQ(rc, 1);
    std::vector<void *> dst;
    for (int i = 0; i < 4; ++i) dst.push_back(buf + (4 + i) * kValueSize);
    std::memset(buf + 4 * kValueSize, 0, 4 * kValueSize);
    auto got = dummy_->batch_get_into(keys, dst, sizes);
    ASSERT_EQ(got.size(), keys.size());
    for (int i = 0; i < 4; ++i) {
        EXPECT_EQ(got[i], static_cast<int64_t>(kValueSize));
        const char *p = buf + (4 + i) * kValueSize;
        EXPECT_TRUE(std::all_of(p, p + kValueSize,
                                [i](char c) { return c == 'A' + i; }));
    }
    EXPECT_EQ(dummy_->get_into("a-1", buf + 8 * kValueSize, kValueSize),
              static_cast<int64_t>(kValueSize));

    // Reads just took a KV lease, so remove with force (the master still
    // finds the object only under tenant-a's scope).
    EXPECT_EQ(dummy_->remove("a-1", /*force=*/true), 0);
    EXPECT_EQ(dummy_->isExist("a-1"), 0);
    for (int rc : dummy_->batchRemove(keys, /*force=*/true)) {
        EXPECT_EQ(rc, 0);
    }
    for (int rc : dummy_->batchIsExist(keys)) EXPECT_EQ(rc, 0);

    // The owner restarts at the same address: the dummy re-registers and,
    // still as tenant-a, writes again.
    ASSERT_NO_FATAL_FAILURE(StopOwner());
    ASSERT_NO_FATAL_FAILURE(StartOwner());
    ASSERT_TRUE(WaitFor([&] { return Put("a-after-restart", 'r') == 0; }, 30))
        << "dummy did not recover after the owner restarted:\n"
        << Tail(owner_.Log(), 40);
    EXPECT_EQ(dummy_->isExist("a-after-restart"), 1);
    EXPECT_GE(ChargedBytes(kTenantA), 4096);
    EXPECT_NE(owner_.Log().find("runs as tenant tenant-a"), std::string::npos);
}

TEST_F(DummyClientTenantTest, UnregisteredTenantCannotWrite) {
    StartMaster();
    StartOwner();
    ASSERT_EQ(SetupDummy("tenant-unregistered"), 0);
    EXPECT_EQ(Put("u-1", 'u'), kTenantNotRegistered);
    EXPECT_EQ(dummy_->isExist("u-1"), 0);
    // A malformed tenant is refused at setup.
    dummy_->tearDownAll();
    dummy_ = std::make_shared<DummyClient>();
    EXPECT_NE(dummy_->setup_dummy(32 * kMB, 16 * kMB, Rpc(),
                                  socket_path_.string(), "_reserved"),
              0);
}

TEST_F(DummyClientTenantTest, TwoTenantsOnOneOwnerStayIsolated) {
    StartMaster();
    StartOwner();
    constexpr size_t kSizeA = 3 * kValueSize;
    constexpr size_t kSizeB = 5 * kValueSize;
    ASSERT_EQ(SetupDummy(kTenantA), 0);
    ASSERT_EQ(Put("shared", 'a', kSizeA), 0);
    const long long charged_a = ChargedBytes(kTenantA);
    EXPECT_GE(charged_a, static_cast<long long>(kSizeA));

    // tenant-b, from another process on the same owner, while tenant-a's
    // dummy stays attached: it does not see tenant-a's "shared" and writes
    // its own.
    std::string log;
    ASSERT_TRUE(RunChildDummy("isolate", kTenantB, "shared", 'b', kSizeB, &log))
        << Tail(log, 60);
    EXPECT_GE(ChargedBytes(kTenantB), static_cast<long long>(kSizeB));
    EXPECT_EQ(ChargedBytes(kTenantA), charged_a);

    // tenant-a's object is untouched.
    EXPECT_EQ(dummy_->getSize("shared"), static_cast<int64_t>(kSizeA));
    {
        auto handle = dummy_->get_buffer("shared");
        ASSERT_NE(handle, nullptr);
        ASSERT_EQ(handle->size(), kSizeA);
        const char *p = static_cast<const char *>(handle->ptr());
        EXPECT_TRUE(
            std::all_of(p, p + kSizeA, [](char c) { return c == 'a'; }));
    }
    // Removing it as tenant-a leaves tenant-b's.
    EXPECT_EQ(dummy_->remove("shared", /*force=*/true), 0);
    EXPECT_EQ(dummy_->isExist("shared"), 0);
    ASSERT_TRUE(RunChildDummy("check", kTenantB, "shared", 'b', kSizeB, &log))
        << Tail(log, 60);
}

TEST_F(DummyClientTenantTest, OwnerWithHotCacheRefusesOtherTenant) {
    StartMaster();
    StartOwner({{"MC_STORE_LOCAL_HOT_CACHE_SIZE", std::to_string(32 * kMB)},
                {"MC_STORE_LOCAL_HOT_BLOCK_SIZE", std::to_string(2 * kMB)}});
    EXPECT_NE(SetupDummy(kTenantA), 0);
    dummy_.reset();
    EXPECT_NE(owner_.Log().find("dummy_tenant_with_hot_cache"),
              std::string::npos)
        << Tail(owner_.Log(), 40);
    // Without a tenant nothing changes.
    EXPECT_EQ(SetupDummy(""), 0);
}

// Replicas of tenant's key as the master sees them (read-only: no lease, so
// the probe does not keep the object from being evicted).
struct ReplicaKinds {
    bool memory = false;
    bool local_disk = false;
};
std::optional<ReplicaKinds> QueryReplicas(MasterClient &master,
                                          const std::string &key,
                                          const std::string &tenant) {
    auto r = master.GetReplicaListReadOnly(key, tenant);
    if (!r) return std::nullopt;
    ReplicaKinds kinds;
    for (const auto &replica : r->replicas) {
        if (replica.is_memory_replica()) kinds.memory = true;
        if (replica.is_local_disk_replica()) kinds.local_disk = true;
    }
    return kinds;
}

// With SSD offload on, a tenant-a object whose memory replica was evicted
// lives only in the owner's offload files, scoped by tenant-a. Putting the
// same key again from tenant-a's dummy runs the dangling-replica check
// against those files: it must probe tenant-a's scope and keep the healthy
// SSD copy, not probe the owner's "default" scope, find nothing and evict
// it. Covers the single (put) and batch (batch_put_from) paths.
TEST_F(DummyClientTenantTest, OffloadedObjectIsNotEvictedOnReput) {
    constexpr size_t kObj = 1 * kMB;
    const fs::path ssd = work_dir_ / "ssd";
    fs::create_directories(ssd);
    StartMaster(/*offload=*/true, /*quota=*/1024 * kMB);
    // A small segment, so a few puts push the first objects out of memory.
    // File-per-key writes each object on the next heartbeat; the default
    // bucket backend waits to fill a bucket.
    StartOwner({{"MOONCAKE_OFFLOAD_FILE_STORAGE_PATH", ssd.string()},
                {"MOONCAKE_OFFLOAD_STORAGE_BACKEND_DESCRIPTOR",
                 "file_per_key_storage_backend"},
                {"MOONCAKE_OFFLOAD_HEARTBEAT_INTERVAL_SECONDS", "1"}},
               {"--enable_offload=true"}, "16MB");
    ASSERT_EQ(SetupDummy(kTenantA), 0) << Tail(owner_.Log(), 40);
    RegisterBuffer();

    MasterClient master(generate_uuid(), nullptr, kTenantA);
    ASSERT_EQ(master.Connect("127.0.0.1:" + std::to_string(master_port_)),
              ErrorCode::OK);

    const std::vector<std::string> keys = {"ssd-single", "ssd-batch"};
    for (const auto &key : keys) ASSERT_EQ(Put(key, 'a', kObj), 0);
    // Offloaded to SSD.
    ASSERT_TRUE(WaitFor(
        [&] {
            for (const auto &key : keys) {
                auto r = QueryReplicas(master, key, kTenantA);
                if (!r || !r->local_disk) return false;
            }
            return true;
        },
        60))
        << "objects were not offloaded; files under " << ssd << ": "
        << std::distance(fs::recursive_directory_iterator(ssd),
                         fs::recursive_directory_iterator())
        << "\nowner:\n"
        << Tail(owner_.Log(), 40) << "\nmaster:\n"
        << Tail(master_.Log(), 40);

    // Fill the segment until both have lost their memory replica.
    int filler = 0;
    ASSERT_TRUE(WaitFor(
        [&] {
            (void)Put("filler-" + std::to_string(filler++), 'f', kObj);
            for (const auto &key : keys) {
                auto r = QueryReplicas(master, key, kTenantA);
                if (!r || r->memory || !r->local_disk) return false;
            }
            return true;
        },
        120))
        << "objects never became SSD-only after " << filler << " fillers:\n"
        << Tail(owner_.Log(), 40);

    // Put both again as tenant-a, with other bytes.
    EXPECT_EQ(Put("ssd-single", 'z', kObj), 0);
    char *buf = static_cast<char *>(buffer_);
    std::memset(buf, 'z', kObj);
    ReplicateConfig config;
    config.replica_num = 1;
    auto rcs = dummy_->batch_put_from({"ssd-batch"}, {buf}, {kObj}, config);
    ASSERT_EQ(rcs.size(), 1u);
    EXPECT_EQ(rcs[0], 0);

    // The healthy SSD copies were kept (the put was a no-op), not evicted
    // and replaced by a new memory replica.
    for (const auto &key : keys) {
        auto r = QueryReplicas(master, key, kTenantA);
        ASSERT_TRUE(r.has_value()) << key;
        EXPECT_TRUE(r->local_disk) << key << ": SSD copy was evicted";
        EXPECT_FALSE(r->memory) << key << ": re-put wrote a new replica";
    }
}

// --- Units ------------------------------------------------------------------

TEST(ScopedTenantOverrideTest, MasterClientUsesInnermostScopeOnThisThread) {
    MasterClient master(generate_uuid(), nullptr, "owner");
    EXPECT_EQ(master.tenant_id(), "owner");
    {
        ScopedTenantOverride a("tenant-a");
        EXPECT_EQ(master.tenant_id(), "tenant-a");
        {
            ScopedTenantOverride none("");
            EXPECT_EQ(master.tenant_id(), "tenant-a");
            ScopedTenantOverride b("tenant-b");
            EXPECT_EQ(master.tenant_id(), "tenant-b");
        }
        EXPECT_EQ(master.tenant_id(), "tenant-a");
        std::string other_thread;
        std::thread([&] { other_thread = master.tenant_id(); }).join();
        EXPECT_EQ(other_thread, "owner");
        const std::string carried = ScopedTenantOverride::CurrentOrEmpty();
        std::thread([&] {
            ScopedTenantOverride scope(carried);
            other_thread = master.tenant_id();
        }).join();
        EXPECT_EQ(other_thread, "tenant-a");
    }
    EXPECT_EQ(master.tenant_id(), "owner");
    EXPECT_EQ(ScopedTenantOverride::Current(), nullptr);
}

TEST(DrainTimeoutTest, DefaultsTo15sAndReadsEnv) {
    const char *prev = std::getenv("MC_SHUTDOWN_DRAIN_TIMEOUT_S");
    std::optional<std::string> saved =
        prev ? std::optional<std::string>(prev) : std::nullopt;
    unsetenv("MC_SHUTDOWN_DRAIN_TIMEOUT_S");
    EXPECT_EQ(RealClientService::Options{}.drain_timeout,
              std::chrono::seconds(15));
    EXPECT_EQ(RealClientService::DrainTimeoutFromEnv(),
              std::chrono::seconds(15));
    setenv("MC_SHUTDOWN_DRAIN_TIMEOUT_S", "7", 1);
    EXPECT_EQ(RealClientService::DrainTimeoutFromEnv(),
              std::chrono::seconds(7));
    for (const char *bad : {"0", "-3", "abc", "5s", "100000"}) {
        setenv("MC_SHUTDOWN_DRAIN_TIMEOUT_S", bad, 1);
        EXPECT_EQ(RealClientService::DrainTimeoutFromEnv(),
                  std::chrono::seconds(15))
            << bad;
    }
    if (saved) {
        setenv("MC_SHUTDOWN_DRAIN_TIMEOUT_S", saved->c_str(), 1);
    } else {
        unsetenv("MC_SHUTDOWN_DRAIN_TIMEOUT_S");
    }
}

}  // namespace
}  // namespace testing
}  // namespace mooncake
