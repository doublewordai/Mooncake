#pragma once

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

#include <ylt/coro_rpc/coro_rpc_server.hpp>

#include "real_client.h"

namespace mooncake {

// Registers every RealClient RPC handler that the standalone mooncake_client
// serves on `server`.
void RegisterClientRpcService(coro_rpc::coro_rpc_server &server,
                              RealClient &real_client);

// Owns the standalone client's main RPC server and its ordered shutdown.
//
// A shutdown request (SIGTERM/SIGINT, routed here through ResourceTracker)
// never tears the client down under running handlers. WaitAndShutdown():
//   1. closes admission for RPC work posted to other pools, so new posted
//      work is refused;
//   2. waits for the posted work already admitted, while the RPC server is
//      still running so those handlers can complete and reply;
//   3. stops the RPC server: it stops accepting, closes its connections and
//      joins its IO threads, which drains every handler still running there;
//   4. only then calls RealClient::tearDownAll() once and checks its result.
// The client stays alive (and its client_ set) until step 4.
class RealClientService {
   public:
    enum class Phase {
        kShutdownRequested,
        kAdmissionClosed,
        kPostedWorkDrained,
        kServerStopped,
        kTeardownStarted,
        kTeardownFinished,
    };
    static const char *PhaseName(Phase phase);

    static constexpr std::chrono::milliseconds kDefaultDrainTimeout =
        std::chrono::seconds(15);
    // MC_SHUTDOWN_DRAIN_TIMEOUT_S (whole seconds, > 0) if set and valid,
    // else kDefaultDrainTimeout.
    static std::chrono::milliseconds DrainTimeoutFromEnv();

    struct Options {
        size_t threads = 1;
        uint16_t port = 0;
        std::string address = "0.0.0.0";
        // Bound on step 2; teardown proceeds (and logs) after it. Teardown
        // (step 4) can wait up to another 30 s on the same posted work, so
        // the grace period must cover both. See DrainTimeoutFromEnv().
        std::chrono::milliseconds drain_timeout = kDefaultDrainTimeout;
        // Register RegisterClientRpcService's handlers. Tests may register
        // their own on server() instead or in addition.
        bool register_client_handlers = true;
    };

    RealClientService(std::shared_ptr<RealClient> client, Options options);
    // Shuts down (as WaitAndShutdown would) if that has not happened yet.
    ~RealClientService();

    RealClientService(const RealClientService &) = delete;
    RealClientService &operator=(const RealClientService &) = delete;

    // Register extra handlers here before Start().
    coro_rpc::coro_rpc_server &server() { return *server_; }

    // Starts listening; returns the listen error, if any.
    coro_rpc::err_code Start();

    // Thread-safe and idempotent. Safe to call from the signal thread.
    void RequestShutdown(int signal);

    // Blocks until RequestShutdown() is called or the server quits on its
    // own, then runs the ordered shutdown. Returns 0 if teardown succeeded,
    // 1 otherwise. Runs the shutdown at most once.
    int WaitAndShutdown();

    // Observes each shutdown phase as it is reached (tests, logging).
    void set_phase_observer(std::function<void(Phase)> observer) {
        phase_observer_ = std::move(observer);
    }

   private:
    void Notify(Phase phase);
    int Shutdown();

    std::shared_ptr<RealClient> client_;
    Options options_;
    std::unique_ptr<coro_rpc::coro_rpc_server> server_;
    std::thread server_waiter_;
    std::function<void(Phase)> phase_observer_;

    std::mutex mutex_;
    std::condition_variable cv_;
    bool shutdown_requested_ = false;
    int shutdown_signal_ = 0;
    bool started_ = false;
    bool shut_down_ = false;
    int shutdown_rc_ = 0;
};

}  // namespace mooncake
