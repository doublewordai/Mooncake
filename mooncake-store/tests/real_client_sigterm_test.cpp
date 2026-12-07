// real_client_sigterm_test.cpp
// Executable-level check of the pool owner's SIGTERM path. It launches a real
// mooncake_master and mooncake_client (small TCP segment, filesystem IPC
// socket), attaches a DummyClient that drives batch puts, batch existence
// checks, batch reads and pings, sends SIGTERM under that load, and checks:
//   - the owner exits cleanly (status 0 or killed by SIGTERM; never SIGSEGV);
//   - its IPC socket is removed;
//   - its segment is gone from the master promptly, well before the master's
//     liveness timeout would remove it.
// Variants: DRAM, local SSD (--enable_offload with file storage), and an idle
// owner with no dummy attached.
//
// The binaries default to this build's; MC_SIGTERM_TEST_CLIENT_BIN and
// MC_SIGTERM_TEST_MASTER_BIN override them (e.g. to run against an older
// build), and MC_SIGTERM_TEST_ITERATIONS repeats each variant.

#include <gflags/gflags.h>
#include <glog/logging.h>
#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <optional>
#include <sstream>
#include <string>
#include <thread>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

#include "common/network.h"
#include "dummy_client.h"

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
// Well under the master's liveness expiry (active TTL plus suspicion TTL,
// about 30 s by default), which is what removes a segment that was never
// unmounted.
constexpr double kPromptUnmountSeconds = 5.0;

std::string EnvOr(const char *name, const std::string &fallback) {
    const char *v = std::getenv(name);
    return (v && *v) ? std::string(v) : fallback;
}

int Iterations() {
    return std::max(
        1, std::atoi(EnvOr("MC_SIGTERM_TEST_ITERATIONS", "1").c_str()));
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

class ChildProcess {
   public:
    ChildProcess() = default;
    ChildProcess(const ChildProcess &) = delete;
    ChildProcess &operator=(const ChildProcess &) = delete;
    ~ChildProcess() {
        if (pid_ > 0 && !reaped_) {
            ::kill(pid_, SIGKILL);
            int status = 0;
            ::waitpid(pid_, &status, 0);
        }
    }

    bool Start(const std::vector<std::string> &argv, const fs::path &log,
               const std::vector<std::pair<std::string, std::string>> &env) {
        log_ = log;
        pid_ = ::fork();
        if (pid_ < 0) return false;
        if (pid_ == 0) {
            int fd = ::open(log.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
            if (fd >= 0) {
                ::dup2(fd, STDOUT_FILENO);
                ::dup2(fd, STDERR_FILENO);
                ::close(fd);
            }
            // The test process blocks no signals the child needs, but reset
            // the mask and dispositions anyway.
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
        pid_t r = ::waitpid(pid_, &status, WNOHANG);
        if (r == pid_) {
            reaped_ = true;
            status_ = status;
            return false;
        }
        return true;
    }

    // Raw wait status, or nullopt on timeout.
    std::optional<int> Wait(double timeout_s) {
        auto deadline = Clock::now() + std::chrono::duration<double>(timeout_s);
        while (true) {
            if (!Running()) return status_;
            if (Clock::now() >= deadline) return std::nullopt;
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
    }

    void Signal(int sig) {
        if (pid_ > 0 && !reaped_) ::kill(pid_, sig);
    }
    pid_t pid() const { return pid_; }
    std::string Log() const { return ReadFile(log_); }

   private:
    pid_t pid_ = -1;
    bool reaped_ = false;
    int status_ = 0;
    fs::path log_;
};

std::string DescribeStatus(int status) {
    if (WIFEXITED(status)) return "exit " + std::to_string(WEXITSTATUS(status));
    if (WIFSIGNALED(status)) {
        return std::string("signal ") + std::to_string(WTERMSIG(status)) +
               " (" + strsignal(WTERMSIG(status)) + ")";
    }
    return "status " + std::to_string(status);
}

struct Variant {
    std::string name;
    bool ssd = false;
    bool attach_dummy = true;
};

struct CycleResult {
    std::optional<int> status;    // raw wait status
    double exit_seconds = -1;     // TERM -> exit
    double unmount_seconds = -1;  // TERM -> segment gone from master
    bool socket_removed = false;
    long dummy_ops = 0;
    long dummy_failed_ops = 0;
};

class RealClientSigtermTest : public ::testing::TestWithParam<Variant> {
   protected:
    static void SetUpTestSuite() {
        google::InitGoogleLogging("RealClientSigtermTest");
        FLAGS_logtostderr = 1;
    }
    static void TearDownTestSuite() { google::ShutdownGoogleLogging(); }

    void SetUp() override {
        client_bin_ = EnvOr("MC_SIGTERM_TEST_CLIENT_BIN", MOONCAKE_CLIENT_BIN);
        master_bin_ = EnvOr("MC_SIGTERM_TEST_MASTER_BIN", MOONCAKE_MASTER_BIN);
        ASSERT_TRUE(fs::exists(client_bin_)) << client_bin_;
        ASSERT_TRUE(fs::exists(master_bin_)) << master_bin_;
        work_dir_ = fs::temp_directory_path() /
                    ("mc_sigterm_test_" + std::to_string(getpid()) + "_" +
                     GetParam().name);
        fs::remove_all(work_dir_);
        fs::create_directories(work_dir_);
        LOG(INFO) << "client binary: " << client_bin_
                  << ", master binary: " << master_bin_ << ", logs in "
                  << work_dir_;
    }

    void TearDown() override {
        if (!HasFailure() &&
            std::getenv("MC_SIGTERM_TEST_KEEP_LOGS") == nullptr) {
            fs::remove_all(work_dir_);
        } else {
            LOG(INFO) << "Kept logs in " << work_dir_;
        }
    }

    // Segments the master currently lists, as its admin body.
    std::optional<std::string> Segments() {
        auto r = httpGet("http://127.0.0.1:" + std::to_string(metrics_port_) +
                         "/get_all_segments");
        if (!r) return std::nullopt;
        return r.value();
    }

    bool WaitFor(const std::function<bool()> &fn, double timeout_s) {
        auto deadline = Clock::now() + std::chrono::duration<double>(timeout_s);
        while (Clock::now() < deadline) {
            if (fn()) return true;
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        return false;
    }

    void RunCycle(int iteration, CycleResult *out) {
        const Variant &v = GetParam();
        const fs::path dir = work_dir_ / ("cycle" + std::to_string(iteration));
        fs::create_directories(dir);
        const int master_port = getFreeTcpPort();
        metrics_port_ = getFreeTcpPort();
        const int rpc_port = getFreeTcpPort();
        const int te_port = getFreeTcpPort();
        const fs::path socket_path = dir / "owner.sock";
        const fs::path ssd_dir = dir / "ssd";
        const std::string segment_name = "127.0.0.1:" + std::to_string(te_port);

        ChildProcess master;
        std::vector<std::string> master_argv = {
            master_bin_, "--rpc_port=" + std::to_string(master_port),
            "--metrics_port=" + std::to_string(metrics_port_),
            "--enable_http_metadata_server=false", "--logtostderr=1"};
        if (v.ssd) master_argv.push_back("--enable_offload=true");
        ASSERT_TRUE(master.Start(master_argv, dir / "master.log", {}));
        ASSERT_TRUE(WaitFor([&] { return Segments().has_value(); }, 20))
            << "master did not come up:\n"
            << Tail(master.Log(), 40);

        std::vector<std::pair<std::string, std::string>> owner_env;
        std::vector<std::string> owner_argv = {
            client_bin_,
            "--host=" + segment_name,
            "--metadata_server=P2PHANDSHAKE",
            "--master_server_address=127.0.0.1:" + std::to_string(master_port),
            "--protocol=tcp",
            "--port=" + std::to_string(rpc_port),
            "--global_segment_size=64MB",
            "--local_buffer_size=16MB",
            "--threads=4",
            "--ipc_socket_path=" + socket_path.string(),
            "--ipc_socket_mode=0600",
            "--logtostderr=1",
        };
        if (v.ssd) {
            fs::create_directories(ssd_dir);
            owner_argv.push_back("--enable_offload=true");
            owner_env.emplace_back("MOONCAKE_OFFLOAD_FILE_STORAGE_PATH",
                                   ssd_dir.string());
        }
        ChildProcess owner;
        ASSERT_TRUE(owner.Start(owner_argv, dir / "owner.log", owner_env));
        ASSERT_TRUE(WaitFor(
            [&] {
                auto s = Segments();
                return s && s->find(segment_name) != std::string::npos &&
                       fs::exists(socket_path);
            },
            30))
            << "owner did not mount " << segment_name << ":\n"
            << Tail(owner.Log(), 60);

        std::shared_ptr<DummyClient> dummy;
        std::atomic<bool> stop_load{false};
        std::atomic<long> ops{0}, failed_ops{0};
        std::vector<std::thread> load;
        void *buffer = nullptr;
        constexpr size_t kBufSize = 8 * kMB;
        constexpr size_t kValueSize = 64 * 1024;
        if (v.attach_dummy) {
            dummy = std::make_shared<DummyClient>();
            ASSERT_EQ(
                dummy->setup_dummy(32 * kMB, 16 * kMB,
                                   "127.0.0.1:" + std::to_string(rpc_port),
                                   socket_path.string()),
                0)
                << Tail(owner.Log(), 60);
            buffer = ::mmap(nullptr, kBufSize, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            ASSERT_NE(buffer, MAP_FAILED);
            std::memset(buffer, 0x5a, kBufSize);
            ASSERT_EQ(dummy->register_buffer(buffer, kBufSize), 0);

            // Writers: batch put from the registered buffer.
            for (int t = 0; t < 3; ++t) {
                load.emplace_back([&, t] {
                    long n = 0;
                    while (!stop_load) {
                        std::vector<std::string> keys;
                        std::vector<void *> bufs;
                        std::vector<size_t> sizes;
                        for (int k = 0; k < 8; ++k) {
                            keys.push_back("w" + std::to_string(t) + "_" +
                                           std::to_string(n++ % 256));
                            bufs.push_back(static_cast<char *>(buffer) +
                                           (t * 8 + k) * kValueSize);
                            sizes.push_back(kValueSize);
                        }
                        ReplicateConfig config;
                        config.replica_num = 1;
                        auto rc =
                            dummy->batch_put_from(keys, bufs, sizes, config);
                        ++ops;
                        for (int r : rc) {
                            if (r != 0) {
                                ++failed_ops;
                                std::this_thread::sleep_for(
                                    std::chrono::milliseconds(5));
                                break;
                            }
                        }
                    }
                });
            }
            // Readers: batch existence checks and batch reads (whose work the
            // owner posts to another pool).
            for (int t = 0; t < 3; ++t) {
                load.emplace_back([&, t] {
                    long n = 0;
                    while (!stop_load) {
                        std::vector<std::string> keys;
                        for (int k = 0; k < 16; ++k) {
                            keys.push_back("w" + std::to_string(k % 3) + "_" +
                                           std::to_string((n + k) % 256));
                        }
                        ++n;
                        auto exist = dummy->batchIsExist(keys);
                        ++ops;
                        if (exist.size() != keys.size() ||
                            std::any_of(exist.begin(), exist.end(),
                                        [](int r) { return r < 0; })) {
                            ++failed_ops;
                            std::this_thread::sleep_for(
                                std::chrono::milliseconds(5));
                        }
                        std::vector<std::string> get_keys(keys.begin(),
                                                          keys.begin() + 4);
                        std::vector<void *> bufs;
                        std::vector<size_t> sizes;
                        for (int k = 0; k < 4; ++k) {
                            bufs.push_back(static_cast<char *>(buffer) +
                                           (64 + t * 4 + k) * kValueSize);
                            sizes.push_back(kValueSize);
                        }
                        (void)dummy->batch_get_into(get_keys, bufs, sizes);
                        ++ops;
                    }
                });
            }
            // Let the load and the dummy's pings run before TERM.
            std::this_thread::sleep_for(std::chrono::milliseconds(2000));
            ASSERT_GT(ops.load(), 0);
        }

        const auto term_at = Clock::now();
        owner.Signal(SIGTERM);
        // Poll exit and master state together.
        while (out->status == std::nullopt || out->unmount_seconds < 0) {
            const double elapsed =
                std::chrono::duration<double>(Clock::now() - term_at).count();
            if (!out->status) {
                if (!owner.Running()) {
                    out->status = owner.Wait(0);
                    out->exit_seconds = elapsed;
                    // Nothing left to load: stop before the dummy floods
                    // the log with failures against a dead owner.
                    stop_load = true;
                }
            }
            if (out->unmount_seconds < 0) {
                auto s = Segments();
                if (s && s->find(segment_name) == std::string::npos) {
                    out->unmount_seconds = elapsed;
                }
            }
            if (elapsed > 45) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        stop_load = true;
        for (auto &th : load) th.join();
        out->dummy_ops = ops;
        out->dummy_failed_ops = failed_ops;
        if (dummy) {
            dummy->tearDownAll();
            dummy.reset();
        }
        if (buffer) ::munmap(buffer, kBufSize);
        out->socket_removed = !fs::exists(socket_path);
        if (!out->status) {
            owner.Signal(SIGKILL);
            out->status = owner.Wait(10);
        }
        master.Signal(SIGTERM);
        master.Wait(10);

        const std::string owner_log = owner.Log();
        LOG(INFO) << "[" << v.name << " cycle " << iteration << "] owner "
                  << (out->status ? DescribeStatus(*out->status) : "hung")
                  << " after " << out->exit_seconds << " s; segment "
                  << segment_name << " gone from master after "
                  << out->unmount_seconds << " s; socket "
                  << (out->socket_removed ? "removed" : "LEFT BEHIND")
                  << "; dummy ops " << out->dummy_ops << " ("
                  << out->dummy_failed_ops << " failed)";
        if (::testing::Test::HasFailure() || !out->status ||
            WIFSIGNALED(*out->status) && WTERMSIG(*out->status) != SIGTERM) {
            LOG(INFO) << "owner log tail:\n" << Tail(owner_log, 80);
        }
    }

    std::string client_bin_;
    std::string master_bin_;
    fs::path work_dir_;
    int metrics_port_ = 0;
};

TEST_P(RealClientSigtermTest, CleanExitSocketRemovedAndPromptUnmount) {
    const int iterations = Iterations();
    for (int i = 0; i < iterations; ++i) {
        SCOPED_TRACE("cycle " + std::to_string(i));
        CycleResult r;
        RunCycle(i, &r);
        if (HasFatalFailure()) return;

        ASSERT_TRUE(r.status.has_value()) << "owner did not exit after SIGTERM";
        const int status = *r.status;
        const bool clean_exit = WIFEXITED(status) && WEXITSTATUS(status) == 0;
        const bool term_exit =
            WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM;
        EXPECT_TRUE(clean_exit || term_exit)
            << "owner exited with " << DescribeStatus(status);
        EXPECT_FALSE(WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV)
            << "owner segfaulted on SIGTERM";
        EXPECT_TRUE(r.socket_removed) << "IPC socket left behind";
        EXPECT_GE(r.unmount_seconds, 0)
            << "segment still on the master 45 s after SIGTERM";
        EXPECT_LT(r.unmount_seconds, kPromptUnmountSeconds)
            << "segment removed only after " << r.unmount_seconds
            << " s: the owner did not unmount it, the master timed it out";
    }
}

INSTANTIATE_TEST_SUITE_P(
    Owners, RealClientSigtermTest,
    ::testing::Values(Variant{"dram", /*ssd=*/false, /*attach_dummy=*/true},
                      Variant{"ssd", /*ssd=*/true, /*attach_dummy=*/true},
                      Variant{"idle", /*ssd=*/false, /*attach_dummy=*/false}),
    [](const ::testing::TestParamInfo<Variant> &info) {
        return info.param.name;
    });

}  // namespace
}  // namespace testing
}  // namespace mooncake
