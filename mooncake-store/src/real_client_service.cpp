#include "real_client_service.h"

#include <glog/logging.h>

#include <cerrno>
#include <cstdlib>
#include <utility>

namespace mooncake {

void RegisterClientRpcService(coro_rpc::coro_rpc_server &server,
                              RealClient &real_client) {
    server.register_handler<&RealClient::put_dummy_helper>(&real_client);
    server.register_handler<&RealClient::put_batch_dummy_helper>(&real_client);
    server.register_handler<&RealClient::put_parts_dummy_helper>(&real_client);
    server.register_handler<&RealClient::remove_internal>(&real_client);
    server.register_handler<&RealClient::removeByRegex_internal>(&real_client);
    server.register_handler<&RealClient::removeAll_internal>(&real_client);
    server.register_handler<&RealClient::batchRemove_internal>(&real_client);
    server.register_handler<&RealClient::isExist_internal>(&real_client);
    server.register_handler<&RealClient::batchIsExist_internal>(&real_client);
    server.register_handler<&RealClient::probeKey_internal>(&real_client);
    server.register_handler<&RealClient::batchProbeKey_internal>(&real_client);
    server.register_handler<&RealClient::getSize_internal>(&real_client);
    server.register_handler<&RealClient::batch_put_from_dummy_helper>(
        &real_client);
    server.register_handler<
        &RealClient::batch_put_from_multi_buffers_dummy_helper>(&real_client);
    server.register_handler<&RealClient::batch_put_from_cuda_ipc_dummy_helper>(
        &real_client);
    server
        .register_handler<&RealClient::batch_upsert_from_cuda_ipc_dummy_helper>(
            &real_client);
    server.register_handler<
        &RealClient::batch_upsert_from_multi_buffers_dummy_helper>(
        &real_client);
    server.register_handler<&RealClient::upsert_dummy_helper>(&real_client);
    server.register_handler<&RealClient::upsert_from_dummy_helper>(
        &real_client);
    server.register_handler<&RealClient::upsert_parts_dummy_helper>(
        &real_client);
    server.register_handler<&RealClient::batch_upsert_from_dummy_helper>(
        &real_client);
    server.register_handler<&RealClient::upsert_batch_dummy_helper>(
        &real_client);
    server.register_handler<&RealClient::batch_get_into_dummy_helper>(
        &real_client);
    server.register_handler<
        &RealClient::batch_get_into_multi_buffers_dummy_helper>(&real_client);
    server.register_handler<&RealClient::batch_get_into_cuda_ipc_dummy_helper>(
        &real_client);
    server.register_handler<&RealClient::get_into_range_shm_helper>(
        &real_client);
    server.register_handler<&RealClient::get_into_ranges_shm_helper>(
        &real_client);
    server.register_handler<&RealClient::get_into_ranges_staged_shm_helper>(
        &real_client);
    server.register_handler<&RealClient::map_shm_internal>(&real_client);
    server.register_handler<&RealClient::ascend_shm_internal>(&real_client);
    server.register_handler<&RealClient::ascend_ipc_shm_internal>(&real_client);
    server.register_handler<&RealClient::ascend_unmap_shm_internal>(
        &real_client);
    server.register_handler<&RealClient::is_shm_mapped_internal>(&real_client);
    server.register_handler<&RealClient::unmap_shm_internal>(&real_client);
    server.register_handler<&RealClient::unregister_shm_buffer_internal>(
        &real_client);
    server.register_handler<&RealClient::service_ready_internal>(&real_client);
    server.register_handler<&RealClient::ping>(&real_client);
    server.register_handler<&RealClient::validate_dummy_tenant_internal>(
        &real_client);
    server.register_handler<&RealClient::get_instance_id_internal>(
        &real_client);
    server.register_handler<&RealClient::acquire_hot_cache>(&real_client);
    server.register_handler<&RealClient::release_hot_cache>(&real_client);
    server.register_handler<&RealClient::batch_acquire_hot_cache>(&real_client);
    server.register_handler<&RealClient::batch_release_hot_cache>(&real_client);
    server.register_handler<&RealClient::acquire_hot_cache_checked>(
        &real_client);
    server.register_handler<&RealClient::batch_acquire_hot_cache_checked>(
        &real_client);
    server.register_handler<&RealClient::release_hot_cache_checked>(
        &real_client);
    server.register_handler<&RealClient::acquire_buffer_dummy>(&real_client);
    server.register_handler<&RealClient::release_buffer_dummy>(&real_client);
    server.register_handler<&RealClient::batch_acquire_buffer_dummy>(
        &real_client);
    server.register_handler<&RealClient::allocate_buffer_dummy>(&real_client);
    server.register_handler<&RealClient::create_copy_task>(&real_client);
    server.register_handler<&RealClient::create_move_task>(&real_client);
    server.register_handler<&RealClient::query_task>(&real_client);
    server.register_handler<&RealClient::batch_get_offload_object>(
        &real_client);
    server.register_handler<&RealClient::batch_get_offload_object_ranges>(
        &real_client);
    server.register_handler<&RealClient::release_offload_buffer>(&real_client);
}

std::chrono::milliseconds RealClientService::DrainTimeoutFromEnv() {
    const char *env = std::getenv("MC_SHUTDOWN_DRAIN_TIMEOUT_S");
    if (env == nullptr || *env == '\0') return kDefaultDrainTimeout;
    char *end = nullptr;
    errno = 0;
    const long long seconds = std::strtoll(env, &end, 10);
    if (errno != 0 || end == env || *end != '\0' || seconds <= 0 ||
        seconds > 3600) {
        LOG(WARNING) << "Ignoring invalid MC_SHUTDOWN_DRAIN_TIMEOUT_S='" << env
                     << "' (expected whole seconds in 1..3600); using "
                     << kDefaultDrainTimeout.count() / 1000 << " s";
        return kDefaultDrainTimeout;
    }
    return std::chrono::seconds(seconds);
}

const char *RealClientService::PhaseName(Phase phase) {
    switch (phase) {
        case Phase::kShutdownRequested:
            return "shutdown_requested";
        case Phase::kAdmissionClosed:
            return "admission_closed";
        case Phase::kPostedWorkDrained:
            return "posted_work_drained";
        case Phase::kServerStopped:
            return "server_stopped";
        case Phase::kTeardownStarted:
            return "teardown_started";
        case Phase::kTeardownFinished:
            return "teardown_finished";
    }
    return "unknown";
}

RealClientService::RealClientService(std::shared_ptr<RealClient> client,
                                     Options options)
    : client_(std::move(client)), options_(std::move(options)) {
    server_ = std::make_unique<coro_rpc::coro_rpc_server>(
        options_.threads, options_.port, options_.address);
    if (options_.register_client_handlers) {
        RegisterClientRpcService(*server_, *client_);
    }
}

RealClientService::~RealClientService() {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!shut_down_) {
            shutdown_requested_ = true;
        }
    }
    (void)WaitAndShutdown();
}

coro_rpc::err_code RealClientService::Start() {
    auto future = server_->async_start();
    if (future.hasResult()) {
        // async_start resolves immediately only when listening failed.
        auto ec = std::move(future).get();
        if (ec) return ec;
    }
    {
        std::lock_guard<std::mutex> lock(mutex_);
        started_ = true;
    }
    // The future resolves when the server quits: on our own stop(), or on
    // an accept failure. Either way, run the ordered shutdown.
    server_waiter_ = std::thread([this, f = std::move(future)]() mutable {
        auto ec = std::move(f).get();
        bool already_requested;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            already_requested = shutdown_requested_;
        }
        if (!already_requested) {
            LOG(ERROR) << "Real client RPC server quit unexpectedly: "
                       << ec.message();
        }
        RequestShutdown(0);
    });
    return {};
}

void RealClientService::RequestShutdown(int signal) {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (shutdown_requested_) {
            if (signal != 0) {
                LOG(INFO) << "Shutdown already in progress; ignoring signal "
                          << signal;
            }
            return;
        }
        shutdown_requested_ = true;
        shutdown_signal_ = signal;
    }
    cv_.notify_all();
}

void RealClientService::Notify(Phase phase) {
    LOG(INFO) << "Real client shutdown: " << PhaseName(phase);
    if (phase_observer_) phase_observer_(phase);
}

int RealClientService::WaitAndShutdown() {
    {
        std::unique_lock<std::mutex> lock(mutex_);
        cv_.wait(lock, [this] { return shutdown_requested_; });
        if (shut_down_) return shutdown_rc_;
        shut_down_ = true;
    }
    int rc = Shutdown();
    {
        std::lock_guard<std::mutex> lock(mutex_);
        shutdown_rc_ = rc;
    }
    return rc;
}

int RealClientService::Shutdown() {
    int signal;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        signal = shutdown_signal_;
    }
    LOG(INFO) << "Real client shutdown requested"
              << (signal ? " by signal " + std::to_string(signal) : "")
              << "; draining RPCs before teardown";
    Notify(Phase::kShutdownRequested);

    // 1. New work posted to other pools is refused from here on.
    client_->CloseRpcAdmission();
    Notify(Phase::kAdmissionClosed);

    // 2. Admitted posted work finishes (and replies) while the server runs.
    if (!client_->DrainAdmittedRpcs(options_.drain_timeout)) {
        LOG(ERROR) << "Timed out after " << options_.drain_timeout.count()
                   << " ms waiting for " << client_->AdmittedRpcsInFlight()
                   << " posted RPC work item(s); continuing shutdown";
    }
    Notify(Phase::kPostedWorkDrained);

    // 3. Stop accepting, close connections, join the IO threads: every
    // handler running on them has returned once stop() does.
    server_->stop();
    if (server_waiter_.joinable()) server_waiter_.join();
    Notify(Phase::kServerStopped);

    // 4. Nothing serves the client any more: tear it down, once.
    Notify(Phase::kTeardownStarted);
    const int teardown_rc = client_->tearDownAll();
    Notify(Phase::kTeardownFinished);
    if (teardown_rc != 0) {
        LOG(ERROR) << "Real client teardown failed: " << teardown_rc;
        return 1;
    }
    LOG(INFO) << "Real client shut down cleanly";
    return 0;
}

}  // namespace mooncake
