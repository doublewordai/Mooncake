#include <async_simple/coro/SyncAwait.h>
#include <csignal>
#include <ylt/easylog/record.hpp>
#include <ylt/coro_rpc/coro_rpc_client.hpp>

#include <sys/mman.h>  // For shm_open, mmap, munmap
#include <sys/socket.h>  // For shutdown
#include <sys/stat.h>  // For S_IRUSR, S_IWUSR
#include <fcntl.h>     // For O_CREAT, O_RDWR
#include <unistd.h>    // For ftruncate, close, shm_unlink
#include <chrono>
#include <cstdlib>
#include <algorithm>
#include <limits>
#include <optional>

#include "real_client.h"
#include "dummy_client.h"
#include "common/client_buffer_allocation.h"
#include "uds_transport.h"
#include "common/result.h"
#include "common/scoped_vlog_timer.h"
#include "rpc_types.h"
#include "types.h"
#include "tenant_id.h"
#include "default_config.h"
#include "config.h"
#include "device/cuda_ipc_buffer.h"
#include "device/accelerator_registry.h"
#ifdef USE_ASCEND_DIRECT
#include "acl/acl_rt.h"
#include "ascend_allocator.h"
#endif

namespace {
size_t sum_value_sizes(const std::vector<std::span<const char>>& values) {
    size_t total = 0;
    for (const auto& value : values) {
        total += value.size_bytes();
    }
    return total;
}

size_t sum_sizes(const std::vector<size_t>& sizes) {
    size_t total = 0;
    for (size_t size : sizes) {
        total += size;
    }
    return total;
}

size_t sum_successful_sizes(const std::vector<int>& results,
                            const std::vector<size_t>& sizes) {
    size_t total = 0;
    for (size_t i = 0; i < results.size() && i < sizes.size(); ++i) {
        if (results[i] == 0) {
            total += sizes[i];
        }
    }
    return total;
}

size_t sum_successful_nested_sizes(
    const std::vector<int>& results,
    const std::vector<std::vector<size_t>>& nested_sizes) {
    size_t total = 0;
    for (size_t i = 0; i < results.size() && i < nested_sizes.size(); ++i) {
        if (results[i] == 0) {
            total += sum_sizes(nested_sizes[i]);
        }
    }
    return total;
}

size_t sum_successful_cuda_ipc_sizes(
    const std::vector<int>& results,
    const std::vector<mooncake::CudaIpcWriteRequest>& requests) {
    size_t total = 0;
    for (size_t i = 0; i < results.size() && i < requests.size(); ++i) {
        if (results[i] == 0) {
            total += requests[i].metadata.size + requests[i].payload.size;
        }
    }
    return total;
}

std::optional<std::vector<mooncake::CudaIpcBufferHandle>>
try_export_cuda_ipc_buffers(const std::vector<void*>& buffers,
                            const std::vector<size_t>& sizes) {
    if (buffers.size() != sizes.size() || buffers.empty()) return std::nullopt;

    std::vector<mooncake::CudaIpcBufferHandle> payloads;
    payloads.reserve(buffers.size());
    for (size_t i = 0; i < buffers.size(); ++i) {
        auto payload =
            mooncake::device::ExportCudaIpcBuffer(buffers[i], sizes[i]);
        if (!payload) return std::nullopt;
        payloads.push_back(*payload);
    }
    return payloads;
}

size_t sum_positive_results(const std::vector<int64_t>& results) {
    size_t total = 0;
    for (int64_t result : results) {
        if (result > 0) {
            total += static_cast<size_t>(result);
        }
    }
    return total;
}

size_t sum_positive_results(const std::vector<int>& results) {
    size_t total = 0;
    for (int result : results) {
        if (result > 0) {
            total += static_cast<size_t>(result);
        }
    }
    return total;
}

size_t sum_positive_ranges(
    const std::vector<std::vector<std::vector<int64_t>>>& results) {
    size_t total = 0;
    for (const auto& key_rows : results) {
        for (const auto& row : key_rows) {
            total += sum_positive_results(row);
        }
    }
    return total;
}

template <typename Result = int64_t, typename T>
std::vector<Result> expected_results_to_py(
    const std::vector<tl::expected<T, mooncake::ErrorCode>>& internal_results) {
    std::vector<Result> results;
    results.reserve(internal_results.size());
    for (const auto& result : internal_results) {
        results.push_back(static_cast<Result>(mooncake::to_py_ret(result)));
    }
    return results;
}

std::vector<uint64_t> void_ptrs_to_u64(const std::vector<void*>& ptrs) {
    std::vector<uint64_t> out;
    out.reserve(ptrs.size());
    for (void* p : ptrs) {
        out.push_back(reinterpret_cast<uint64_t>(p));
    }
    return out;
}

std::vector<std::vector<uint64_t>> void_ptr_rows_to_u64_nested(
    const std::vector<std::vector<void*>>& rows) {
    std::vector<std::vector<uint64_t>> nested;
    nested.reserve(rows.size());
    for (const auto& row : rows) {
        nested.push_back(void_ptrs_to_u64(row));
    }
    return nested;
}

// Sends one RPC, with the dummy's tenant as the request attachment when it
// has one: the RealClient runs the call under that tenant. With no tenant the
// request is exactly what earlier builds sent.
template <auto ServiceMethod, typename... Args>
auto send_with_tenant(coro_rpc::coro_rpc_client& client,
                      const std::string& tenant, Args&&... args) {
    if (tenant.empty()) {
        return client.send_request<ServiceMethod>(std::forward<Args>(args)...);
    }
    return client.send_request_with_attachment<ServiceMethod>(
        std::string_view(tenant), std::forward<Args>(args)...);
}

// Whether the last invoke_rpc on this thread failed because the RealClient
// has no handler for the method (an older build), as opposed to a transport
// or call failure.
thread_local bool tls_last_rpc_not_registered = false;

}  // namespace

namespace mooncake {

template <auto ServiceMethod>
constexpr bool can_invoke_when_disconnected() {
    using Method = std::remove_reference_t<decltype(ServiceMethod)>;
    return std::is_same_v<
               Method, std::remove_reference_t<decltype(&RealClient::ping)>> ||
           std::is_same_v<
               Method, std::remove_reference_t<
                           decltype(&RealClient::get_instance_id_internal)>> ||
           std::is_same_v<Method,
                          std::remove_reference_t<
                              decltype(&RealClient::service_ready_internal)>> ||
           std::is_same_v<Method,
                          std::remove_reference_t<
                              decltype(&RealClient::is_shm_mapped_internal)>> ||
           std::is_same_v<Method,
                          std::remove_reference_t<
                              decltype(&RealClient::unmap_shm_internal)>> ||
           std::is_same_v<
               Method, std::remove_reference_t<
                           decltype(&RealClient::ascend_unmap_shm_internal)>> ||
           std::is_same_v<Method,
                          std::remove_reference_t<
                              decltype(&RealClient::ascend_shm_internal)>> ||
           std::is_same_v<
               Method, std::remove_reference_t<
                           decltype(&RealClient::ascend_ipc_shm_internal)>> ||
           std::is_same_v<
               Method,
               std::remove_reference_t<
                   decltype(&RealClient::validate_dummy_tenant_internal)>>;
}

template <auto ServiceMethod, typename ReturnType, typename... Args>
tl::expected<ReturnType, ErrorCode> DummyClient::invoke_rpc(Args&&... args) {
    tls_last_rpc_not_registered = false;
    RpcDrainGuard::ScopedCall inflight(rpc_drain_);
    if (!inflight.ok()) {
        return tl::make_unexpected(ErrorCode::RPC_FAIL);
    }
    auto pool = client_accessor_.GetClientPool();
    if (!pool) {
        // Never connected (setup refused or not run): no RealClient to ask.
        return tl::make_unexpected(ErrorCode::RPC_FAIL);
    }

    if constexpr (!can_invoke_when_disconnected<ServiceMethod>()) {
        if (!connected_.load()) {
            LOG(ERROR) << "Dummy Client not connected";
            return tl::make_unexpected(ErrorCode::RPC_FAIL);
        }
    }

    // The coroutine may finish on another thread: record the outcome here
    // and publish it to this thread's flag after syncAwait returns.
    bool not_registered = false;
    auto outcome = async_simple::coro::syncAwait(
        [&]() -> async_simple::coro::Lazy<tl::expected<ReturnType, ErrorCode>> {
            auto ret = co_await pool->send_request(
                [&](coro_io::client_reuse_hint,
                    coro_rpc::coro_rpc_client& client) {
                    return send_with_tenant<ServiceMethod>(
                        client, tenant_id_, std::forward<Args>(args)...);
                });
            if (!ret.has_value()) {
                LOG(ERROR) << "Dummy Client not available";
                co_return tl::make_unexpected(ErrorCode::RPC_FAIL);
            }
            auto result = co_await std::move(ret.value());
            if (!result) {
                not_registered = result.error().code ==
                                 coro_rpc::errc::function_not_registered;
                if (!not_registered) {
                    LOG(ERROR) << "RPC call failed: " << result.error().msg;
                }
                co_return tl::make_unexpected(ErrorCode::RPC_FAIL);
            }
            tl::expected<ReturnType, ErrorCode> value = result->result();
            if (!value.has_value()) request_reregister(value.error());
            co_return value;
        }());
    tls_last_rpc_not_registered = not_registered;
    return outcome;
}

template <auto ServiceMethod, typename ResultType, typename... Args>
std::vector<tl::expected<ResultType, ErrorCode>> DummyClient::invoke_batch_rpc(
    size_t input_size, Args&&... args) {
    RpcDrainGuard::ScopedCall inflight(rpc_drain_);
    if (!inflight.ok()) {
        return std::vector<tl::expected<ResultType, ErrorCode>>(
            input_size, tl::make_unexpected(ErrorCode::RPC_FAIL));
    }
    auto pool = client_accessor_.GetClientPool();
    if (!pool) {
        return std::vector<tl::expected<ResultType, ErrorCode>>(
            input_size, tl::make_unexpected(ErrorCode::RPC_FAIL));
    }
    if (!connected_.load()) {
        LOG(ERROR) << "Dummy Client not connected";
        std::vector<tl::expected<ResultType, ErrorCode>> error_results;
        error_results.reserve(input_size);
        for (size_t i = 0; i < input_size; ++i) {
            error_results.emplace_back(
                tl::make_unexpected(ErrorCode::RPC_FAIL));
        }
        return error_results;
    }

    return async_simple::coro::syncAwait(
        [&]() -> async_simple::coro::Lazy<
                  std::vector<tl::expected<ResultType, ErrorCode>>> {
            auto ret = co_await pool->send_request(
                [&](coro_io::client_reuse_hint,
                    coro_rpc::coro_rpc_client& client) {
                    return send_with_tenant<ServiceMethod>(
                        client, tenant_id_, std::forward<Args>(args)...);
                });
            if (!ret.has_value()) {
                LOG(ERROR) << "Dummy Client not available";
                co_return std::vector<tl::expected<ResultType, ErrorCode>>(
                    input_size, tl::make_unexpected(ErrorCode::RPC_FAIL));
            }
            auto result = co_await std::move(ret.value());
            if (!result) {
                LOG(ERROR) << "Batch RPC call failed: " << result.error().msg;
                std::vector<tl::expected<ResultType, ErrorCode>> error_results;
                error_results.reserve(input_size);
                for (size_t i = 0; i < input_size; ++i) {
                    error_results.emplace_back(
                        tl::make_unexpected(ErrorCode::RPC_FAIL));
                }
                co_return error_results;
            }
            std::vector<tl::expected<ResultType, ErrorCode>> values =
                result->result();
            for (const auto& value : values) {
                if (!value.has_value()) request_reregister(value.error());
            }
            co_return values;
        }());
}

DummyClient::DummyClient()
    : client_accessor_(GetStoreRpcClientIoContextPool()),
      client_id_(generate_uuid()),
      metrics_(ClientMetric::Create(merge_labels({{"client_mode", "dummy"}}),
                                    false)) {
    // Initialize logging severity (leave as before)
    mooncake::init_ylt_log_level();
}

DummyClient::~DummyClient() {
    // Teardown-order invariant (review #3943): an in-flight RPC never touches
    // the members tearDownAll() resets. The RPC path holds a ScopedCall
    // across the whole round trip and otherwise touches only the client pool
    // (kept alive process-wide by the registry), atomic flags like
    // connected_, by-value arguments, and the drain's shared State.
    // shm_helper_, the registered-buffer tables, the local/hot-cache mappings
    // and the ping thread are only ever accessed synchronously on caller
    // threads, outside the drain's scope; a caller racing ~DummyClient is a
    // usage-level data race no teardown order can fix.
    //
    // The reverse order is impossible: unregister_shm() is itself an RPC and
    // the ping thread is only joined inside tearDownAll(), so draining first
    // would reject the unmap and spin the reconnection loop for the whole
    // wait (#3943 review).
    tearDownAll();
    // Never release the pool under a suspended request coroutine (#3909).
    if (!rpc_drain_.drain_for(std::chrono::seconds(30))) {
        LOG(ERROR) << "DummyClient teardown: RPCs still in flight after 30s "
                      "drain; releasing the pool regardless";
    }
}

void DummyClient::ObserveTransferMetric(TransferOperationKind kind,
                                        const char* op_name, size_t bytes,
                                        uint64_t latency_us, bool batch) {
    if (!metrics_) {
        return;
    }
    metrics_->ObserveTransferOperation(kind, op_name, bytes, latency_us);
    if (kind == TransferOperationKind::kRead) {
        metrics_->transfer_metric.total_read_bytes.inc(bytes);
        if (batch) {
            metrics_->transfer_metric.batch_get_latency_us.observe(latency_us);
        } else {
            metrics_->transfer_metric.get_latency_us.observe(latency_us);
        }
    } else {
        metrics_->transfer_metric.total_write_bytes.inc(bytes);
        if (batch) {
            metrics_->transfer_metric.batch_put_latency_us.observe(latency_us);
        } else {
            metrics_->transfer_metric.put_latency_us.observe(latency_us);
        }
    }
}

ErrorCode DummyClient::connect(const std::string& server_address) {
    ScopedVLogTimer timer(1, "DummyClient::Connect");
    timer.LogRequest("real_client_addr=", server_address);

    MutexLocker lock(&connect_mutex_);
    if (client_addr_param_ != server_address) {
        client_accessor_.GetOrCreateClientPool(server_address);
        client_addr_param_ = server_address;
    }
    // The client pool does not have native connection check method, so we need
    // to use custom ServiceReady API.
    auto result = invoke_rpc<&RealClient::service_ready_internal, void>();
    if (!result.has_value()) {
        timer.LogResponse("error_code=", result.error());
        return result.error();
    }
    timer.LogResponse("error_code=", ErrorCode::OK);
    connected_.store(true);
    return ErrorCode::OK;
}

int DummyClient::register_ascend_shm(const ShmHelper::ShmSegment* shm,
                                     bool is_local) {
#ifdef USE_ASCEND_DIRECT
    const auto dummy_base_addr = reinterpret_cast<uint64_t>(shm->base_addr);
    auto mapped_result = invoke_rpc<&RealClient::is_shm_mapped_internal, bool>(
        dummy_base_addr, client_id_);
    if (!mapped_result.has_value()) {
        LOG(WARNING) << "Failed to query real-side shared memory mapping, addr="
                     << shm->base_addr;
        return -1;
    }
    if (mapped_result.value()) {
        LOG(INFO) << "Real-side shared memory mapping already exists, addr="
                  << shm->base_addr << ", size=" << shm->size;
        return 0;
    }

    // Detect memory type: device memory uses IPC sharing
    aclrtPtrAttributes attributes;
    auto ret = aclrtPointerGetAttributes(shm->base_addr, &attributes);
    if (ret != ACL_ERROR_NONE) {
        LOG(ERROR) << "Failed to get pointer attributes, ret=" << ret;
        return -1;
    }
    // all device mem shared by ipc
    if (attributes.location.type == ACL_MEM_LOCATION_TYPE_DEVICE) {
        constexpr size_t kIPCKeyLen = 65;
        char ipc_key[kIPCKeyLen] = {0};
        ret = aclrtIpcMemGetExportKey(
            shm->base_addr, shm->size, ipc_key, kIPCKeyLen,
            ACL_RT_IPC_MEM_EXPORT_FLAG_DISABLE_PID_VALIDATION);
        if (ret != ACL_ERROR_NONE) {
            LOG(ERROR) << "aclrtIpcMemGetExportKey failed, ret=" << ret
                       << ", errmsg: " << aclGetRecentErrMsg();
            return -1;
        }

        std::string ipc_key_bytes(ipc_key, kIPCKeyLen);
        auto map_ret = invoke_rpc<&RealClient::ascend_ipc_shm_internal, void>(
            dummy_base_addr, shm->size, is_local, ipc_key_bytes, device_id_,
            client_id_);
        if (!map_ret.has_value()) {
            LOG(ERROR) << "Failed to map IPC buffer on real side";
            return -1;
        }
        LOG(INFO) << "Registered device memory via IPC, addr=" << shm->base_addr
                  << ", size=" << shm->size << ", device_id=" << device_id_;
        return 0;
    }
    if (!globalConfig().ascend_use_fabric_mem) {
        // Host: memfd + mmap (ShmHelper); register with Real like non-agent GPU
        // path.
        if (shm->fd < 0) {
            LOG(ERROR)
                << "Host POSIX shared memory requires memfd-backed allocation "
                   "(use ShmHelper::allocate / alloc_from_mem_pool)";
            return -1;
        }
        return register_shm_via_ipc(shm, is_local);
    }

    // Fabric host mem shared by vmm
    aclrtDrvMemHandle physical_handle =
        ascend_get_physical_handle_from_va(shm->base_addr);
    if (physical_handle == nullptr) {
        LOG(ERROR) << "Failed to get physical handle for va (memory must be "
                      "allocated via ascend_allocate_vmm_memory_direct)";
        return -1;
    }

    aclrtMemFabricHandle export_handle = {};
    ret = aclrtMemExportToShareableHandleV2(
        physical_handle, ACL_RT_VMM_EXPORT_FLAG_DISABLE_PID_VALIDATION,
        ACL_MEM_SHARE_HANDLE_TYPE_FABRIC, &export_handle);
    if (ret != ACL_ERROR_NONE) {
        LOG(ERROR) << "Failed to export shareable handle, ret=" << ret;
        return -1;
    }

    std::string handle_bytes(reinterpret_cast<char*>(&export_handle),
                             sizeof(export_handle));
    auto map_ret = invoke_rpc<&RealClient::ascend_shm_internal, void>(
        dummy_base_addr, shm->size, is_local, handle_bytes, device_id_,
        client_id_);
    if (!map_ret.has_value()) {
        LOG(ERROR) << "Failed to map VMM buffer on real side";
        return -1;
    }
    LOG(INFO) << "Registered memory suc, addr=" << shm->base_addr
              << ", size=" << shm->size << ", device_id=" << device_id_;
#endif
    return 0;
}

int DummyClient::register_shm_via_ipc(const ShmHelper::ShmSegment* shm,
                                      bool is_local) {
    return register_shm_via_ipc_checked(shm, is_local,
                                        expected_ipc_instance());
}

std::unique_ptr<UdsConnection> DummyClient::open_ipc_connection() {
    {
        std::lock_guard<std::mutex> lock(ipc_mutex_);
        if (ipc_cancelled_) return nullptr;
    }
    UdsConnector connector(ipc_socket_path_);
    auto connection_result = connector.connect();
    if (!connection_result) {
        LOG(ERROR) << "Failed to connect IPC socket '" << ipc_socket_path_
                   << "': " << connection_result.error();
        return nullptr;
    }
    auto connection = std::move(connection_result.value());
    auto timeout_result = connection->setRecvTimeout(ipc_timeout_);
    if (!timeout_result) {
        LOG(ERROR) << timeout_result.error();
        return nullptr;
    }
    std::lock_guard<std::mutex> lock(ipc_mutex_);
    if (ipc_cancelled_) return nullptr;
    active_ipc_fd_ = connection->fd();
    return connection;
}

void DummyClient::close_ipc_connection(
    std::unique_ptr<UdsConnection>& connection) {
    // Forget the fd before closing it, so cancel_ipc() never shuts down a
    // descriptor number that has been reused.
    {
        std::lock_guard<std::mutex> lock(ipc_mutex_);
        if (connection && active_ipc_fd_ == connection->fd()) {
            active_ipc_fd_ = -1;
        }
    }
    connection.reset();
}

void DummyClient::cancel_ipc() {
    std::lock_guard<std::mutex> lock(ipc_mutex_);
    ipc_cancelled_ = true;
    if (active_ipc_fd_ >= 0) ::shutdown(active_ipc_fd_, SHUT_RDWR);
}

void DummyClient::run_test_hook(const char* point) {
    std::function<void(const char*)> hook;
    {
        std::lock_guard<std::mutex> lock(test_hook_mutex_);
        hook = test_hook_;
    }
    if (hook) hook(point);
}

int DummyClient::register_shm_via_ipc_checked(const ShmHelper::ShmSegment* shm,
                                              bool is_local,
                                              uint64_t expected_instance_id) {
    if (shm->fd < 0) {
        LOG(ERROR) << "Invalid shm_fd during IPC registration";
        return -1;
    }

    LOG(INFO) << "Connecting to IPC socket: " << ipc_socket_path_;
    auto connection = open_ipc_connection();
    // This is expected if RealClient is down
    if (!connection) return -1;
    auto done = [&](int rc) {
        close_ipc_connection(connection);
        return rc;
    };

    // Send request type first
    IpcRequestType type = IPC_SHM_REGISTER;
    if (connection->sendRaw(&type, sizeof(type)) < 0) {
        LOG(ERROR) << "Failed to send IPC request type: " << strerror(errno);
        return done(-1);
    }

    ShmRegisterRequest req;
    req.client_id_first = client_id_.first;
    req.client_id_second = client_id_.second;
    req.dummy_base_addr = reinterpret_cast<uintptr_t>(shm->base_addr);
    req.shm_size = shm->size;
    req.device_id = globalConfig().ascend_agent_mode ? device_id_
                                                     : kInvalidPhysicalDeviceId;
    req.is_local_buffer = is_local;

    if (connection->sendFd(shm->fd, &req, sizeof(req)) < 0) {
        LOG(ERROR) << "Failed to send FD to RealClient: " << strerror(errno);
        return done(-1);
    }

    int status = -1;
    if (connection->recvRaw(&status, sizeof(status)) < 0) {
        LOG(ERROR) << "Failed to receive response from RealClient";
        return done(-1);
    }

    if (status != 0) {
        LOG(ERROR) << "RealClient failed to map shared memory, error code: "
                   << status;
        return done(-1);
    }

    // A current RealClient follows the status with its instance id; an older
    // one closes the connection, which leaves the id at 0.
    uint64_t acked_instance_id = 0;
    if (connection->recvRaw(&acked_instance_id, sizeof(acked_instance_id)) !=
        0) {
        acked_instance_id = 0;
    }
    close_ipc_connection(connection);
    if (expected_instance_id != 0 &&
        acked_instance_id != expected_instance_id) {
        // The IPC peer is not the RealClient this dummy talks RPC to (it was
        // replaced, or two are live): the memory may be mapped in the wrong
        // process. Re-registration sorts it out.
        LOG(ERROR) << "Registration of " << shm->base_addr
                   << " was acknowledged by RealClient " << std::hex
                   << acked_instance_id << ", expected " << expected_instance_id
                   << std::dec;
        request_reregister(ErrorCode::CLIENT_NOT_FOUND);
        return -1;
    }

    LOG(INFO) << "Successfully registered SHM via IPC, base: "
              << shm->base_addr;
    return 0;
}

namespace {
// The process's set-up DummyClient (see DummyClient::claim_process_slot).
std::atomic<const void*> g_process_dummy{nullptr};
}  // namespace

bool DummyClient::claim_process_slot() {
    const void* expected = nullptr;
    if (g_process_dummy.compare_exchange_strong(expected, this)) return true;
    return expected == this;
}

void DummyClient::release_process_slot() {
    const void* expected = this;
    g_process_dummy.compare_exchange_strong(expected, nullptr);
}

int DummyClient::setup_dummy(size_t mem_pool_size, size_t local_buffer_size,
                             const std::string& server_address,
                             const std::string& ipc_socket_path,
                             const std::string& tenant_id) {
    // "default" is what an unset tenant means everywhere: the RealClient's
    // own, with requests exactly as before.
    std::string tenant =
        tenant_id == TenantId::kDefaultValue ? std::string() : tenant_id;
    if (!tenant.empty() && !TenantId(tenant).IsValid()) {
        LOG(ERROR) << "Invalid tenant_id '" << tenant
                   << "': must be non-empty printable ASCII not starting "
                      "with '_'";
        return -1;
    }
    if (!claim_process_slot()) {
        LOG(ERROR) << "Another DummyClient is already set up in this process; "
                      "only one is supported (tear it down first)";
        return -1;
    }
    tenant_id_ = std::move(tenant);
    int rc = setup_dummy_impl(mem_pool_size, local_buffer_size, server_address,
                              ipc_socket_path);
    if (rc != 0) release_process_slot();
    return rc;
}

int DummyClient::setup_dummy_impl(size_t mem_pool_size,
                                  size_t local_buffer_size,
                                  const std::string& server_address,
                                  const std::string& ipc_socket_path) {
    {
        std::unique_lock<std::shared_mutex> lock(release_ctx_->mutex);
        release_ctx_->client = this;
    }
    {
        std::lock_guard<std::mutex> lock(ipc_mutex_);
        ipc_cancelled_ = false;
    }
    if (const char* timeout_env = std::getenv("MC_DUMMY_IPC_TIMEOUT_S")) {
        const long seconds = std::strtol(timeout_env, nullptr, 10);
        if (seconds > 0) ipc_timeout_ = std::chrono::seconds(seconds);
    }
    const char* use_fabric_mem_env =
        std::getenv("ASCEND_ENABLE_USE_FABRIC_MEM");
    if (use_fabric_mem_env && std::string(use_fabric_mem_env) == "1") {
        globalConfig().ascend_use_fabric_mem = true;
    }

    ErrorCode err = connect(server_address);
    if (err != ErrorCode::OK) {
        LOG(ERROR) << "Failed to connect to real client";
        return -1;
    }
    session_established_.store(true);
    if (!owner_accepts_tenant()) return -1;
    const auto instance = probe_real_instance_id();
    if (instance.kind == InstanceIdProbe::Kind::kId) {
        real_instance_id_.store(instance.id);
        instance_id_supported_.store(true);
        LOG(INFO) << "RealClient instance id: " << std::hex << instance.id
                  << std::dec;
    } else {
        // kUnsupported: an older RealClient with no get_instance_id_internal
        // handler. kUnavailable: the call failed; the ping thread asks again
        // and re-registers if an id turns up.
        instance_id_supported_.store(false);
        LOG(WARNING) << "RealClient did not report an instance id ("
                     << (instance.kind == InstanceIdProbe::Kind::kUnsupported
                             ? "older build"
                             : "call failed")
                     << "); a restart within one ping interval is detected "
                        "only through CLIENT_NOT_FOUND, and the hot cache is "
                        "not used";
    }

#ifdef USE_ASCEND_DIRECT
    // just set to true when USE_ASCEND_DIRECT
    globalConfig().ascend_agent_mode = true;
    int32_t logic_dev = 0;
    auto acl_ret = aclrtGetDevice(&logic_dev);
    if (acl_ret != ACL_ERROR_NONE) {
        LOG(ERROR) << "Failed to get current device, ret=" << acl_ret;
        return -1;
    }
    acl_ret = aclrtGetPhyDevIdByLogicDevId(logic_dev, &device_id_);
    if (acl_ret != ACL_ERROR_NONE) {
        LOG(ERROR) << "Failed to get physical device id, ret=" << acl_ret
                   << ", errmsg: " << aclGetRecentErrMsg();
        return -1;
    }
    LOG(INFO) << "Setup dummy: logic_dev=" << logic_dev
              << " physical_dev=" << device_id_;
#endif

    ipc_socket_path_ = ipc_socket_path;
    shm_helper_ = ShmHelper::getInstance();
    if (local_buffer_size > 0) {
        auto segment = create_local_segment(local_buffer_size);
        if (!segment) return -1;
        auto local_buffer_shm = shm_helper_->get_shm(segment->base);
        int rc = globalConfig().ascend_agent_mode
                     ? register_ascend_shm(local_buffer_shm.get(), true)
                     : register_shm_via_ipc(local_buffer_shm.get(), true);
        if (rc != 0) {
            LOG(ERROR) << "Failed to register SHM via IPC";
            return -1;  // ~LocalSegment frees it
        }
        {
            std::lock_guard<std::mutex> lock(local_segment_mutex_);
            local_segment_ = std::move(segment);
        }

        // Best-effort: map the RealClient's hot cache. Only with an instance
        // id, which every hot-cache read is checked against.
        if (instance_id_supported_.load()) {
            set_hot_cache(request_hot_cache_mapping(real_instance_id_.load()));
            if (!current_hot_cache()) {
                LOG(INFO) << "Hot cache shm not available (real client may "
                             "not have it)";
            }
        }
    }

    ping_running_ = true;
    ping_thread_ = std::thread([this]() mutable { this->ping_thread_main(); });
    return 0;
}

int DummyClient::tearDownAll() {
    // Stop the ping thread first: it re-registers segments and swaps the hot
    // cache mapping, so it must not run while they are torn down. An IPC
    // exchange it is blocked in is shut down, so the join is prompt.
    if (ping_running_) {
        ping_running_ = false;
        cancel_ipc();
        if (ping_thread_.joinable()) {
            ping_thread_.join();
        }
    }
    cancel_ipc();

    if (session_established_.exchange(false)) unregister_shm();
    {
        // Handles that outlive this point release nothing; they keep their
        // own mappings until they are dropped.
        std::unique_lock<std::shared_mutex> lock(release_ctx_->mutex);
        release_ctx_->client = nullptr;
    }
    {
        // Outstanding allocator-backed handles keep their segment alive;
        // otherwise ~LocalSegment frees it here.
        std::lock_guard<std::mutex> lock(local_segment_mutex_);
        local_segment_.reset();
    }
    set_hot_cache(nullptr);
    // The caller's buffers outlive this dummy: drop its claim on them, so a
    // later dummy in this process registers them again (for its own client
    // id) instead of taking them for registered.
    if (shm_helper_) {
        std::lock_guard<std::mutex> registration_lock(registration_mutex_);
        for (const auto& shm : shm_helper_->snapshot()) {
            if (shm->registered_by == this) {
                shm->registered = false;
                shm->registered_by = nullptr;
            }
        }
    }
    release_process_slot();

    connected_.store(false);
    last_ping_healthy_.store(false);
    std::lock_guard<std::mutex> lock(registered_external_buffers_mutex_);
    registered_external_buffers_.clear();
#if defined(USE_ASCEND_DIRECT)
    {
        std::lock_guard<std::mutex> lock(registered_device_buffers_mutex_);
        registered_device_buffers_.clear();
    }
#endif
    return 0;
}

DummyClient::LocalSegment::~LocalSegment() {
    if (helper && base && helper->get_shm(base) && helper->free(base) != 0) {
        LOG(ERROR) << "Failed to free dummy local shared memory";
    }
}

DummyClient::HotCacheMapping::~HotCacheMapping() {
    if (base) munmap(base, size);
    if (fd >= 0) close(fd);
}

std::shared_ptr<DummyClient::LocalSegment> DummyClient::current_local_segment()
    const {
    std::lock_guard<std::mutex> lock(local_segment_mutex_);
    return local_segment_;
}

std::shared_ptr<DummyClient::LocalSegment> DummyClient::create_local_segment(
    size_t size) {
    void* base = nullptr;
    try {
        base = shm_helper_->allocate(size);
    } catch (const std::exception& e) {
        LOG(ERROR) << "Failed to allocate shared memory: " << e.what();
        return nullptr;
    }
    auto shm = shm_helper_->get_shm(base);
    if (!shm) {
        LOG(ERROR) << "Failed to get shm segment for base address";
        shm_helper_->free(base);
        return nullptr;
    }
    auto segment = std::make_shared<LocalSegment>();
    segment->helper = shm_helper_;
    segment->base = base;
    segment->size = shm->size;
    // "Should be registered with the RealClient", by this dummy, as the
    // allocator's segment; re-registration replays it.
    shm->is_local = true;
    shm->registered = true;
    shm->registered_by = this;
    return segment;
}

std::optional<std::function<void()>> DummyClient::allocator_release(
    uint64_t dummy_addr, size_t size,
    const std::shared_ptr<LocalSegment>& before) {
    auto contains = [&](const std::shared_ptr<LocalSegment>& segment) {
        if (!segment) return false;
        const auto base = reinterpret_cast<uint64_t>(segment->base);
        return dummy_addr >= base && dummy_addr - base <= segment->size &&
               size <= segment->size - (dummy_addr - base);
    };
    // The address lies in the segment that was current when the request was
    // sent, or in the one re-registration installed while it was in flight.
    std::shared_ptr<LocalSegment> segment;
    if (contains(before)) {
        segment = before;
    } else if (auto now = current_local_segment(); contains(now)) {
        segment = now;
    }
    if (!segment) {
        LOG(ERROR) << "RealClient returned a buffer outside this dummy's "
                      "allocator segment: addr="
                   << std::hex << dummy_addr << std::dec << " size=" << size;
        (void)invoke_rpc<&RealClient::release_buffer_dummy, void>(dummy_addr,
                                                                  client_id_);
        return std::nullopt;
    }
    // The handle keeps its segment mapped. Its release goes to the RealClient
    // only while the segment is still current: once retired, the RealClient
    // that allocated from it has lost this dummy's context (and with it the
    // handle), and a newer one must never see the address.
    return std::function<void()>(
        [ctx = release_ctx_, dummy_addr, segment]() {
            with_live_client(ctx, [&](DummyClient& client) {
                if (segment == client.current_local_segment()) {
                    (void)client.invoke_rpc<&RealClient::release_buffer_dummy,
                                            void>(dummy_addr,
                                                  client.client_id_);
                }
            });
        });
}

std::shared_ptr<DummyClient::HotCacheMapping> DummyClient::current_hot_cache()
    const {
    std::lock_guard<std::mutex> lock(hot_cache_mutex_);
    return hot_cache_;
}

void DummyClient::set_hot_cache(std::shared_ptr<HotCacheMapping> mapping) {
    std::shared_ptr<HotCacheMapping> old;
    {
        std::lock_guard<std::mutex> lock(hot_cache_mutex_);
        old = std::move(hot_cache_);
        hot_cache_ = std::move(mapping);
    }
    // `old` is unmapped here unless a handle still holds it.
}

std::optional<BufferHandle> DummyClient::allocate_client_buffer(size_t size) {
    const auto before = current_local_segment();
    auto result = invoke_rpc<&RealClient::allocate_buffer_dummy,
                             std::tuple<uint64_t, size_t>>(size, client_id_);
    if (!result.has_value()) {
        return std::nullopt;
    }

    auto [dummy_addr, allocated_size] = result.value();
    auto release = allocator_release(dummy_addr, allocated_size, before);
    if (!release) return std::nullopt;
    void* local_ptr = reinterpret_cast<void*>(dummy_addr);
    return std::make_optional<BufferHandle>(local_ptr, allocated_size,
                                            std::move(*release));
}

bool DummyClient::is_dummy_shm_buffer(void* buffer, size_t size) const {
    if (buffer == nullptr || shm_helper_ == nullptr) return false;
    auto shm = shm_helper_->get_shm(buffer);
    if (!shm) return false;
    const uintptr_t base = reinterpret_cast<uintptr_t>(shm->base_addr);
    const uintptr_t address = reinterpret_cast<uintptr_t>(buffer);
    if (address < base || address - base > shm->size) return false;
    return size <= shm->size - (address - base);
}

bool DummyClient::is_device_buffer(void* buffer) const {
    return device::GetAcceleratorRegistry()
               .RuntimeAccelerators()
               .FindDeviceForPointer(buffer) != nullptr;
}

std::optional<size_t> DummyClient::external_buffer_remaining(
    void* buffer) const {
    const uintptr_t address = reinterpret_cast<uintptr_t>(buffer);
    {
        std::lock_guard<std::mutex> lock(registered_external_buffers_mutex_);
        for (const auto& [base, registration] : registered_external_buffers_) {
            if (address >= base && address - base <= registration.size) {
                return registration.size - (address - base);
            }
        }
    }

#if defined(USE_ASCEND_DIRECT)
    // Ascend device allocations are registered through register_ascend_shm()
    // and tracked separately so they can be restored after reconnect.  Treat
    // those mappings as registered external buffers for all transfer paths.
    {
        std::lock_guard<std::mutex> lock(registered_device_buffers_mutex_);
        for (const auto& [base, registration] : registered_device_buffers_) {
            if (address >= base && address - base <= registration.size) {
                return registration.size - (address - base);
            }
        }
    }
#endif

    return std::nullopt;
}

bool DummyClient::is_registered_buffer(void* buffer, size_t size) const {
    if (buffer == nullptr) return size == 0;
    auto remaining = external_buffer_remaining(buffer);
    return remaining.has_value() && size <= *remaining;
}

DummyClient::BufferRegistrationAction DummyClient::retain_buffer_registration(
    BufferRegistrationMap& registrations, uintptr_t base, size_t size) {
    const uintptr_t end = base + size;
    for (const auto& [other_base, registration] : registrations) {
        const uintptr_t other_end = other_base + registration.size;
        if (base < other_end && other_base < end &&
            (base != other_base || size != registration.size)) {
            return BufferRegistrationAction::kReject;
        }
    }

    auto [it, inserted] =
        registrations.emplace(base, ExternalBufferRegistration{size, 1});
    if (inserted) return BufferRegistrationAction::kFirst;
    if (it->second.references == std::numeric_limits<size_t>::max()) {
        return BufferRegistrationAction::kReject;
    }
    ++it->second.references;
    return BufferRegistrationAction::kRetained;
}

DummyClient::BufferReleaseAction DummyClient::release_buffer_registration(
    BufferRegistrationMap& registrations, uintptr_t base) {
    auto it = registrations.find(base);
    if (it == registrations.end()) return BufferReleaseAction::kReject;
    if (it->second.references == 1) return BufferReleaseAction::kFinal;
    --it->second.references;
    return BufferReleaseAction::kRetained;
}

int DummyClient::register_external_buffer(void* buffer, size_t size) {
    if (buffer == nullptr || size == 0) return -1;

    const uintptr_t base = reinterpret_cast<uintptr_t>(buffer);
    if (size > std::numeric_limits<uintptr_t>::max() - base) return -1;

    std::lock_guard<std::mutex> lock(registered_external_buffers_mutex_);
    if (retain_buffer_registration(registered_external_buffers_, base, size) ==
        BufferRegistrationAction::kReject) {
        LOG(ERROR) << "Invalid or overlapping external buffer registration";
        return -1;
    }
    return 0;
}

int DummyClient::unregister_external_buffer(void* buffer) {
    if (buffer == nullptr) return -1;

    std::lock_guard<std::mutex> lock(registered_external_buffers_mutex_);
    const uintptr_t base = reinterpret_cast<uintptr_t>(buffer);
    const auto action =
        release_buffer_registration(registered_external_buffers_, base);
    if (action == BufferReleaseAction::kReject) return -1;
    if (action == BufferReleaseAction::kFinal)
        registered_external_buffers_.erase(base);
    return 0;
}

#if defined(USE_ASCEND_DIRECT)
std::optional<size_t> DummyClient::registered_ascend_buffer_remaining(
    void* buffer) const {
    const uintptr_t address = reinterpret_cast<uintptr_t>(buffer);
    std::lock_guard<std::mutex> lock(registered_device_buffers_mutex_);
    for (const auto& [base, registration] : registered_device_buffers_) {
        if (address >= base && address - base <= registration.size) {
            return registration.size - (address - base);
        }
    }
    return std::nullopt;
}
#endif

std::optional<DummyClient::PreparedBuffer> DummyClient::prepare_buffer(
    void* buffer, size_t size, bool copy_to_staging, bool copy_back) {
    if (buffer == nullptr && size != 0) return std::nullopt;
    if (buffer == nullptr) {
        return PreparedBuffer{nullptr, nullptr, 0, nullptr, false};
    }
#if defined(USE_ASCEND_DIRECT)
    if (auto remaining = registered_ascend_buffer_remaining(buffer)) {
        if (size > *remaining) return std::nullopt;
        return PreparedBuffer{buffer, buffer, size, nullptr, false};
    }
#endif
    if (shm_helper_ != nullptr) {
        auto shm = shm_helper_->get_shm(buffer);
        if (shm != nullptr && !is_device_buffer(buffer)) {
            if (!is_dummy_shm_buffer(buffer, size)) {
                return std::nullopt;
            } else {
                return PreparedBuffer{buffer, buffer, size, nullptr, false};
            }
        }
    }
    auto remaining = external_buffer_remaining(buffer);
    if (!remaining.has_value() || size > *remaining) return std::nullopt;

    auto allocation = allocate_client_buffer(std::max<size_t>(size, 1));
    if (!allocation) return std::nullopt;
    auto staging = std::make_unique<BufferHandle>(std::move(*allocation));
    if (copy_to_staging) {
        const auto& runtime =
            device::GetAcceleratorRegistry().RuntimeAccelerators();
        if (!runtime.CopyToHost(staging->ptr(), buffer, size))
            return std::nullopt;
    }
    return PreparedBuffer{buffer, staging->ptr(), size, std::move(staging),
                          copy_back || !copy_to_staging};
}

std::optional<DummyClient::PreparedBuffer>
DummyClient::prepare_ranged_read_buffer(
    void* buffer, std::vector<std::vector<size_t>>& dst_offsets,
    const std::vector<std::vector<size_t>>& sizes) {
    if (buffer == nullptr) {
        return PreparedBuffer{nullptr, nullptr, 0, nullptr, false};
    }
#if defined(USE_ASCEND_DIRECT)
    if (auto remaining = registered_ascend_buffer_remaining(buffer)) {
        return prepare_buffer(buffer, *remaining, false, true);
    }
#endif
    if (auto remaining = external_buffer_remaining(buffer)) {
        const size_t capacity = *remaining;
        size_t staging_size = 0;
        const size_t row_count = std::min(dst_offsets.size(), sizes.size());
        for (size_t i = 0; i < row_count; ++i) {
            const size_t fragment_count =
                std::min(dst_offsets[i].size(), sizes[i].size());
            for (size_t j = 0; j < fragment_count; ++j) {
                const size_t offset = dst_offsets[i][j];
                const size_t fragment_size = sizes[i][j];
                if (offset > capacity || fragment_size > capacity - offset) {
                    // Keep invalid destinations invalid after compaction, even
                    // for zero-length fragments. RealClient reports each error.
                    dst_offsets[i][j] = std::numeric_limits<size_t>::max();
                    continue;
                }
                if (fragment_size >
                    std::numeric_limits<size_t>::max() - staging_size) {
                    return std::nullopt;
                }
                dst_offsets[i][j] = staging_size;
                staging_size += fragment_size;
            }
        }
        // Reserve only fragment bytes, not the unused prefix or sparse gaps.
        // The original destination capacity remains the copy-back bound.
        auto allocation =
            allocate_client_buffer(std::max<size_t>(staging_size, 1));
        if (!allocation) return std::nullopt;
        auto staging = std::make_unique<BufferHandle>(std::move(*allocation));
        return PreparedBuffer{buffer, staging->ptr(), capacity,
                              std::move(staging), true};
    }
    if (shm_helper_ == nullptr) return std::nullopt;
    auto shm = shm_helper_->get_shm(buffer);
    if (shm == nullptr) return std::nullopt;

    const uintptr_t base = reinterpret_cast<uintptr_t>(shm->base_addr);
    const uintptr_t address = reinterpret_cast<uintptr_t>(buffer);
    if (address < base || address - base > shm->size) return std::nullopt;
    return prepare_buffer(buffer, shm->size - (address - base), false, true);
}

bool DummyClient::copy_from_staging(const PreparedBuffer& buffer, size_t size,
                                    size_t offset,
                                    size_t staging_offset) const {
    if (!buffer.copy_back || buffer.staging == nullptr || size == 0)
        return true;
    if (offset > buffer.size || size > buffer.size - offset ||
        staging_offset > buffer.staging->size() ||
        size > buffer.staging->size() - staging_offset)
        return false;
    const auto& runtime =
        device::GetAcceleratorRegistry().RuntimeAccelerators();
    auto* destination = static_cast<uint8_t*>(buffer.original) + offset;
    auto* source =
        static_cast<uint8_t*>(buffer.staging->ptr()) + staging_offset;
    return runtime.CopyFromHost(destination, source, size);
}

std::optional<DummyClient::PreparedMultiBuffers>
DummyClient::prepare_multi_buffers(
    const std::vector<std::vector<void*>>& all_buffers,
    const std::vector<std::vector<size_t>>& all_sizes, bool copy_to_staging,
    bool copy_back) {
    if (all_buffers.size() != all_sizes.size()) return std::nullopt;

    PreparedMultiBuffers prepared;
    prepared.dummy_buffers = void_ptr_rows_to_u64_nested(all_buffers);
    size_t total_buffers = 0;
    for (const auto& buffers : all_buffers) total_buffers += buffers.size();
    prepared.buffers.reserve(total_buffers);
    for (size_t i = 0; i < all_buffers.size(); ++i) {
        if (all_buffers[i].size() != all_sizes[i].size()) {
            return std::nullopt;
        }
        for (size_t j = 0; j < all_buffers[i].size(); ++j) {
            auto buffer = prepare_buffer(all_buffers[i][j], all_sizes[i][j],
                                         copy_to_staging, copy_back);
            if (!buffer) return std::nullopt;
            prepared.dummy_buffers[i][j] =
                reinterpret_cast<uint64_t>(buffer->dummy);
            prepared.buffers.emplace_back(std::move(*buffer));
        }
    }
    return prepared;
}

int64_t DummyClient::unregister_shm() {
    LOG(INFO) << "[unregister_shm] client_id=" << client_id_;
#if defined(USE_ASCEND_DIRECT)
    if (globalConfig().ascend_agent_mode) {
        return to_py_ret(
            invoke_rpc<&RealClient::ascend_unmap_shm_internal, void>(
                client_id_));
    }
#endif
    return to_py_ret(
        invoke_rpc<&RealClient::unmap_shm_internal, void>(client_id_));
}

#if defined(USE_ASCEND_DIRECT)
int DummyClient::register_device_buffer_for_reconnect(void* buffer,
                                                      size_t size) {
    const auto buffer_addr = reinterpret_cast<uintptr_t>(buffer);
    if (size == 0 ||
        size > std::numeric_limits<uintptr_t>::max() - buffer_addr) {
        LOG(ERROR) << "Device buffer registration overflows address range";
        return -1;
    }

    std::lock_guard<std::mutex> lock(registered_device_buffers_mutex_);
    const auto action = retain_buffer_registration(registered_device_buffers_,
                                                   buffer_addr, size);
    if (action == BufferRegistrationAction::kReject) {
        LOG(ERROR) << "Invalid or overlapping device buffer registration, "
                   << "buffer=" << buffer << ", size=" << size;
        return -1;
    }
    if (action == BufferRegistrationAction::kRetained) return 0;

    ShmHelper::ShmSegment shm{};
    shm.base_addr = buffer;
    shm.size = size;
    if (register_ascend_shm(&shm, false) != 0) {
        registered_device_buffers_.erase(buffer_addr);
        LOG(ERROR) << "Failed to register device buffer, buffer=" << buffer
                   << ", size=" << size;
        return -1;
    }

    return 0;
}

int DummyClient::unregister_device_buffer_for_reconnect(void* buffer) {
    const auto buffer_addr = reinterpret_cast<uintptr_t>(buffer);
    std::lock_guard<std::mutex> lock(registered_device_buffers_mutex_);
    const auto action =
        release_buffer_registration(registered_device_buffers_, buffer_addr);
    if (action == BufferReleaseAction::kReject) {
        LOG(ERROR) << "Device buffer is not registered with RealClient";
        return -1;
    }
    if (action == BufferReleaseAction::kRetained) return 0;

    auto ret = invoke_rpc<&RealClient::unregister_shm_buffer_internal, void>(
        static_cast<uint64_t>(buffer_addr), client_id_);
    // Same contract as unregister_buffer: the receiver removes the mapping on
    // INTERNAL_ERROR too (unmapped, or quarantined when the SPDK or transfer
    // engine unregister fails), and INVALID_PARAMS means the server has no such
    // mapping, so drop the local bookkeeping then; keep it on RPC_FAIL /
    // RPC_TIMEOUT where the server may not have run (see unregister_buffer).
    // No extra locking here: the function-scope lock above is already held.
    if (ret.has_value() ||
        (!ret.has_value() && (ret.error() == ErrorCode::INTERNAL_ERROR ||
                              ret.error() == ErrorCode::INVALID_PARAMS))) {
        registered_device_buffers_.erase(buffer_addr);
    }
    return to_py_ret(ret);
}

int DummyClient::reregister_fabric_buffers() {
    std::lock_guard<std::mutex> registration_lock(
        external_fabric_registration_mutex_);
    std::lock_guard<std::mutex> lock(registered_external_buffers_mutex_);
    for (const auto& [buffer_addr, registration] :
         registered_external_buffers_) {
        ShmHelper::ShmSegment shm{};
        shm.base_addr = reinterpret_cast<void*>(buffer_addr);
        shm.size = registration.size;
        if (register_ascend_shm(&shm, false) != 0) return -1;
    }
    return 0;
}

int DummyClient::reregister_device_buffers() {
    std::lock_guard<std::mutex> lock(registered_device_buffers_mutex_);
    for (const auto& [buffer_addr, registration] : registered_device_buffers_) {
        ShmHelper::ShmSegment shm{};
        shm.base_addr = reinterpret_cast<void*>(buffer_addr);
        shm.size = registration.size;
        if (register_ascend_shm(&shm, false) != 0) return -1;
    }
    return 0;
}
#endif

// Dummy only register buffer within the shared memory region
int DummyClient::register_buffer(void* buffer, size_t size) {
    if (buffer == nullptr || size == 0) {
        LOG(ERROR) << "Invalid buffer pointer";
        return -1;
    }
#if defined(USE_ASCEND_DIRECT)
    if (globalConfig().ascend_agent_mode) {
        aclrtPtrAttributes attributes{};
        auto acl_ret = aclrtPointerGetAttributes(buffer, &attributes);
        if (acl_ret != ACL_ERROR_NONE) {
            LOG(ERROR) << "Failed to get pointer attributes, ret=" << acl_ret;
            return -1;
        }
        if (attributes.location.type == ACL_MEM_LOCATION_TYPE_DEVICE) {
            return register_device_buffer_for_reconnect(buffer, size);
        }
        if (globalConfig().ascend_use_fabric_mem) {
            std::lock_guard<std::mutex> registration_lock(
                external_fabric_registration_mutex_);
            auto shm = std::make_shared<ShmHelper::ShmSegment>();
            shm->base_addr = buffer;
            shm->size = size;

            // Fabric host buffers are mapped by register_ascend_shm(), but
            // unlike Dummy SHM they are not discoverable through ShmHelper.
            // Track the range locally so put/get/ranged-read validation can
            // accept the same subranges after registration.
            if (register_external_buffer(buffer, size) != 0) {
                LOG(ERROR) << "Invalid or overlapping Fabric buffer"
                           << ", buffer=" << buffer << ", size=" << size;
                return -1;
            }
            if (register_ascend_shm(shm.get(), false) != 0) {
                (void)unregister_external_buffer(buffer);
                LOG(ERROR) << "Failed to register buffer, buffer=" << buffer
                           << ", size=" << size;
                return -1;
            }
            return 0;
        }
        // non-Fabric Host: same rules as shm
    }
#endif
    if (shm_helper_ == nullptr) return -1;
    auto shm = shm_helper_->get_shm(buffer);
    if (shm && is_device_buffer(buffer)) shm = nullptr;
    if (!shm) {
        return register_external_buffer(buffer, size);
    }
    if (shm_helper_->is_hugepage()) {
        const size_t alignment = get_hugepage_size_from_env();
        if (alignment != 0 &&
            size > std::numeric_limits<size_t>::max() - (alignment - 1)) {
            LOG(ERROR) << "Buffer size overflows hugepage alignment";
            return -1;
        }
        size = align_up(size, alignment);
    }
    // Check bounds. The buffer must be the segment base and the size must match
    // either the caller's original request (ShmSegment::requested_size) or the
    // padded mapping size (shm->size, aligned up to the hugepage/2MB boundary
    // for SPDK registration). Both are valid: IPC always sends shm->size, and
    // legacy callers may pass the padded size directly.
    if (reinterpret_cast<uint8_t*>(buffer) !=
            reinterpret_cast<uint8_t*>(shm->base_addr) ||
        (size != shm->requested_size && size != shm->size)) {
        LOG(ERROR) << "Invalid buffer address or size for registration: "
                      "Buffer addr: "
                   << buffer << ", need addr: " << shm->base_addr
                   << ", buffer size: " << size
                   << ", need size: " << shm->requested_size
                   << " (padded: " << shm->size << ")";
        return -1;
    }

    // If this shm is not registered with RealClient yet, do it now. Under
    // the registration lock, so a concurrent re-registration either replays
    // it or runs after it is done.
    std::lock_guard<std::mutex> registration_lock(registration_mutex_);
    if (!shm->registered) {
        // Hold off frees while the fd is in flight.
        auto pin = shm_helper_->pin_segments();
        if (register_shm_via_ipc(shm.get(), shm->is_local) != 0) {
            LOG(ERROR) << "Failed to implicitly register new SHM via IPC";
            return -1;
        }
        shm->registered = true;
        shm->registered_by = this;
    }

    return 0;
}

int DummyClient::unregister_buffer(void* buffer) {
    if (buffer == nullptr) {
        LOG(ERROR) << "Invalid buffer pointer";
        return -1;
    }

#if defined(USE_ASCEND_DIRECT)
    if (globalConfig().ascend_agent_mode) {
        if (globalConfig().ascend_use_fabric_mem) {
            std::lock_guard<std::mutex> registration_lock(
                external_fabric_registration_mutex_);
            const auto address = reinterpret_cast<uintptr_t>(buffer);
            std::lock_guard<std::mutex> lock(
                registered_external_buffers_mutex_);
            const auto action = release_buffer_registration(
                registered_external_buffers_, address);
            if (action != BufferReleaseAction::kReject) {
                if (action == BufferReleaseAction::kRetained) return 0;

                // Keep the local registration until the real-side mapping is
                // removed successfully.  This makes a failed unregister
                // retryable instead of silently losing the range.
                auto ret =
                    invoke_rpc<&RealClient::unregister_shm_buffer_internal,
                               void>(static_cast<uint64_t>(address),
                                     client_id_);
                if (ret.has_value())
                    registered_external_buffers_.erase(address);
                return to_py_ret(ret);
            }
        }
        aclrtPtrAttributes attributes{};
        auto acl_ret = aclrtPointerGetAttributes(buffer, &attributes);
        if (acl_ret == ACL_ERROR_NONE &&
            (attributes.location.type == ACL_MEM_LOCATION_TYPE_DEVICE ||
             globalConfig().ascend_use_fabric_mem)) {
            return unregister_device_buffer_for_reconnect(buffer);
        }
    }
#endif

    if (shm_helper_ == nullptr) return -1;
    auto shm = shm_helper_->get_shm(buffer);
    if (shm && is_device_buffer(buffer)) shm = nullptr;
    if (!shm) {
        return unregister_external_buffer(buffer);
    }
    std::lock_guard<std::mutex> registration_lock(registration_mutex_);
    if (!shm->registered) {
        LOG(ERROR) << "Buffer is not registered with RealClient";
        return -1;
    }
    if (reinterpret_cast<uint8_t*>(buffer) !=
        reinterpret_cast<uint8_t*>(shm->base_addr)) {
        LOG(ERROR) << "Invalid buffer address for unregistration";
        return -1;
    }
    auto ret = invoke_rpc<&RealClient::unregister_shm_buffer_internal, void>(
        reinterpret_cast<uint64_t>(buffer), client_id_);
    // INTERNAL_ERROR means the receiver still executed the teardown and removed
    // the segment from its active mappings: it unmaps normally, or -- when the
    // SPDK or transfer engine unregister fails -- quarantines the mapping
    // (retained, never reused for new registrations). Either way the old
    // mapping is no longer usable on the receiver, so drop the local flag for
    // INTERNAL_ERROR and for INVALID_PARAMS (server has no such mapping). Keep
    // it on RPC_FAIL / RPC_TIMEOUT: the RPC may never have reached the server,
    // or the receiver may have refused before touching anything (Ascend context
    // setup failure in unregister_shm_buffer_internal returns RPC_FAIL for
    // exactly that reason), so the mapping can still be alive and a retry must
    // reach the receiver.
    if (ret.has_value() ||
        (!ret.has_value() && (ret.error() == ErrorCode::INTERNAL_ERROR ||
                              ret.error() == ErrorCode::INVALID_PARAMS))) {
        shm->registered = false;
        shm->registered_by = nullptr;
    }
    return to_py_ret(ret);
}

uint64_t DummyClient::alloc_from_mem_pool(size_t size) {
    try {
        void* addr = shm_helper_->allocate(size);
        return reinterpret_cast<uint64_t>(addr);
    } catch (const std::exception& e) {
        LOG(ERROR) << "Failed to allocate from mem pool: " << e.what();
        return 0;
    }
}

int DummyClient::put(const std::string& key, std::span<const char> value,
                     const ReplicateConfig& config) {
    return invoke_observed_void_rpc<&RealClient::put_dummy_helper>(
        TransferOperationKind::kWrite, "put", value.size_bytes(), false, key,
        value, config, client_id_);
}

int DummyClient::put_batch(const std::vector<std::string>& keys,
                           const std::vector<std::span<const char>>& values,
                           const ReplicateConfig& config) {
    return invoke_observed_void_rpc<&RealClient::put_batch_dummy_helper>(
        TransferOperationKind::kWrite, "put_batch", sum_value_sizes(values),
        true, keys, values, config, client_id_);
}

int DummyClient::put_parts(const std::string& key,
                           std::vector<std::span<const char>> values,
                           const ReplicateConfig& config) {
    return invoke_observed_void_rpc<&RealClient::put_parts_dummy_helper>(
        TransferOperationKind::kWrite, "put_parts", sum_value_sizes(values),
        false, key, values, config, client_id_);
}

int DummyClient::upsert(const std::string& key, std::span<const char> value,
                        const ReplicateConfig& config) {
    return invoke_observed_void_rpc<&RealClient::upsert_dummy_helper>(
        TransferOperationKind::kWrite, "upsert", value.size_bytes(), false, key,
        value, config, client_id_);
}

int DummyClient::upsert_from(const std::string& key, void* buffer, size_t size,
                             const ReplicateConfig& config) {
    auto prepared = prepare_buffer(buffer, size, true);
    if (!prepared) return toInt(ErrorCode::INVALID_PARAMS);
    const uint64_t dummy_addr = reinterpret_cast<uint64_t>(prepared->dummy);
    return invoke_observed_void_rpc<&RealClient::upsert_from_dummy_helper>(
        TransferOperationKind::kWrite, "upsert_from", size, false, key,
        dummy_addr, size, config, client_id_);
}

std::vector<int> DummyClient::batch_upsert_from(
    const std::vector<std::string>& keys, const std::vector<void*>& buffer_ptrs,
    const std::vector<size_t>& sizes, const ReplicateConfig& config) {
    if (keys.size() != buffer_ptrs.size() || keys.size() != sizes.size()) {
        return std::vector<int>(keys.size(), toInt(ErrorCode::INVALID_PARAMS));
    }
    std::vector<PreparedBuffer> prepared;
    std::vector<uint64_t> buffers;
    prepared.reserve(keys.size());
    buffers.reserve(keys.size());
    for (size_t i = 0; i < keys.size(); ++i) {
        auto item = prepare_buffer(buffer_ptrs[i], sizes[i], true);
        if (!item) {
            return std::vector<int>(keys.size(),
                                    toInt(ErrorCode::INVALID_PARAMS));
        }
        buffers.push_back(reinterpret_cast<uint64_t>(item->dummy));
        prepared.push_back(std::move(*item));
    }
    const auto start_time = std::chrono::steady_clock::now();
    auto internal_results =
        invoke_batch_rpc<&RealClient::batch_upsert_from_dummy_helper, void>(
            keys.size(), keys, buffers, sizes, config, client_id_);
    std::vector<int> results;
    results.reserve(internal_results.size());
    for (const auto& result : internal_results) {
        results.push_back(to_py_ret(result));
    }
    const size_t successful_bytes = sum_successful_sizes(results, sizes);
    if (successful_bytes > 0) {
        ObserveTransferMetric(TransferOperationKind::kWrite,
                              "batch_upsert_from", successful_bytes,
                              elapsed_us_since(start_time), true);
    }
    return results;
}

int DummyClient::upsert_parts(const std::string& key,
                              std::vector<std::span<const char>> values,
                              const ReplicateConfig& config) {
    return invoke_observed_void_rpc<&RealClient::upsert_parts_dummy_helper>(
        TransferOperationKind::kWrite, "upsert_parts", sum_value_sizes(values),
        false, key, values, config, client_id_);
}

int DummyClient::upsert_batch(const std::vector<std::string>& keys,
                              const std::vector<std::span<const char>>& values,
                              const ReplicateConfig& config) {
    return invoke_observed_void_rpc<&RealClient::upsert_batch_dummy_helper>(
        TransferOperationKind::kWrite, "upsert_batch", sum_value_sizes(values),
        true, keys, values, config, client_id_);
}

int DummyClient::remove(const std::string& key, bool force) {
    return to_py_ret(
        invoke_rpc<&RealClient::remove_internal, void>(key, force));
}

long DummyClient::removeByRegex(const std::string& str, bool force) {
    return to_py_ret(
        invoke_rpc<&RealClient::removeByRegex_internal, long>(str, force));
}

long DummyClient::removeAll(bool force) {
    return to_py_ret(
        invoke_rpc<&RealClient::removeAll_internal, int64_t>(force));
}

std::vector<int> DummyClient::batchRemove(const std::vector<std::string>& keys,
                                          bool force) {
    auto internal_results =
        invoke_batch_rpc<&RealClient::batchRemove_internal, void>(keys.size(),
                                                                  keys, force);
    std::vector<int> results;
    results.reserve(internal_results.size());
    for (const auto& result : internal_results) {
        results.push_back(to_py_ret(result));
    }
    return results;
}

int DummyClient::isExist(const std::string& key) {
    auto result = invoke_rpc<&RealClient::isExist_internal, bool>(key);

    if (result.has_value()) {
        return *result ? 1 : 0;  // 1 if exists, 0 if not
    } else {
        return toInt(result.error());
    }
}

int DummyClient::isExist(const std::string& key, const ExistOptions& options) {
    if (options.prefetch_to_memory) {
        VLOG(1) << "SSD prefetch is not supported via DummyClient; "
                << "prefetch_to_memory ignored for key=" << key;
    }
    return isExist(key);
}

std::vector<int> DummyClient::batchIsExist(
    const std::vector<std::string>& keys) {
    auto internal_results =
        invoke_batch_rpc<&RealClient::batchIsExist_internal, bool>(keys.size(),
                                                                   keys);
    std::vector<int> results;
    results.reserve(internal_results.size());

    for (const auto& result : internal_results) {
        if (result.has_value()) {
            results.push_back(result.value() ? 1 : 0);
        } else {
            LOG(ERROR) << "Batch isExist failed: " << toString(result.error());
            results.push_back(-1);
        }
    }

    return results;
}

int DummyClient::probeKey(const std::string& key) {
    auto result = invoke_rpc<&RealClient::probeKey_internal, bool>(key);

    if (result.has_value()) {
        return *result ? 1 : 0;  // 1 if exists, 0 if not
    } else {
        return toInt(result.error());
    }
}

std::vector<int> DummyClient::batchProbeKey(
    const std::vector<std::string>& keys, const GrantLeasePolicy& policy) {
    auto internal_results =
        invoke_batch_rpc<&RealClient::batchProbeKey_internal, bool>(
            keys.size(), keys, policy);
    std::vector<int> results;
    results.reserve(internal_results.size());

    for (const auto& result : internal_results) {
        if (result.has_value()) {
            results.push_back(result.value() ? 1 : 0);
        } else {
            LOG(ERROR) << "Batch probeKey failed: " << toString(result.error());
            results.push_back(-1);
        }
    }

    return results;
}

std::vector<int> DummyClient::batchIsExist(const std::vector<std::string>& keys,
                                           const ExistOptions& options) {
    if (options.prefetch_to_memory) {
        VLOG(1) << "SSD prefetch is not supported via DummyClient; "
                << "prefetch_to_memory ignored";
    }
    return batchIsExist(keys);
}

int64_t DummyClient::getSize(const std::string& key) {
    return to_py_ret(invoke_rpc<&RealClient::getSize_internal, int64_t>(key));
}

std::shared_ptr<BufferHandle> DummyClient::get_buffer(const std::string& key) {
    const auto start_time = std::chrono::steady_clock::now();
    // Try the hot cache path if a RealClient's hot cache segment is mapped.
    // The RealClient answers only if it is the instance whose segment this
    // mapping is, so the offset always indexes the right memory.
    if (auto mapping = current_hot_cache()) {
        auto result = invoke_rpc<&RealClient::acquire_hot_cache_checked,
                                 std::tuple<uint64_t, size_t>>(
            key, client_id_, mapping->owner_instance_id);
        if (result.has_value()) {
            auto [offset, size] = result.value();
            const uint64_t instance_id = mapping->owner_instance_id;
            if (offset > mapping->size || size > mapping->size - offset) {
                LOG(ERROR) << "Hot cache offset out of bounds: offset="
                           << offset << " size=" << size
                           << " cache_size=" << mapping->size;
                (void)invoke_rpc<&RealClient::release_hot_cache_checked, void>(
                    key, instance_id);
                return nullptr;
            }
            void* local_ptr = static_cast<uint8_t*>(mapping->base) + offset;
            // The handle keeps the mapping alive, and its release reaches
            // only the RealClient instance that handed out the reference.
            auto release = [ctx = release_ctx_, key_copy = key, instance_id,
                            mapping]() {
                with_live_client(ctx, [&](DummyClient& client) {
                    (void)client.invoke_rpc<
                        &RealClient::release_hot_cache_checked, void>(
                        key_copy, instance_id);
                });
            };
            ObserveTransferMetric(TransferOperationKind::kRead, "get_buffer",
                                  size, elapsed_us_since(start_time), false);
            return std::make_shared<BufferHandle>(local_ptr, size,
                                                  std::move(release));
        }
    }

    // Fallback: allocator-backed buffer via shm
    const auto before = current_local_segment();
    auto result = invoke_rpc<&RealClient::acquire_buffer_dummy,
                             std::tuple<uint64_t, size_t>>(key, client_id_);
    if (!result.has_value()) {
        return nullptr;
    }

    auto [dummy_addr, size] = result.value();
    auto release = allocator_release(dummy_addr, size, before);
    if (!release) return nullptr;
    void* local_ptr = reinterpret_cast<void*>(dummy_addr);
    ObserveTransferMetric(TransferOperationKind::kRead, "get_buffer", size,
                          elapsed_us_since(start_time), false);
    return std::make_shared<BufferHandle>(local_ptr, size,
                                          std::move(*release));
}

std::vector<std::shared_ptr<BufferHandle>> DummyClient::batch_get_buffer(
    const std::vector<std::string>& keys) {
    const auto start_time = std::chrono::steady_clock::now();
    std::vector<std::shared_ptr<BufferHandle>> results(keys.size(), nullptr);
    if (keys.empty()) return results;

    // Phase 1: batch hot cache acquire (checked against the mapping's
    // RealClient instance, as in get_buffer)
    std::vector<size_t> miss_indices;
    if (auto mapping = current_hot_cache()) {
        const uint64_t instance_id = mapping->owner_instance_id;
        auto hot_results =
            invoke_batch_rpc<&RealClient::batch_acquire_hot_cache_checked,
                             std::tuple<uint64_t, size_t>>(
                keys.size(), keys, client_id_, instance_id);
        for (size_t i = 0; i < keys.size(); ++i) {
            if (i < hot_results.size() && hot_results[i].has_value()) {
                auto [offset, size] = hot_results[i].value();
                if (offset > mapping->size || size > mapping->size - offset) {
                    LOG(ERROR)
                        << "Hot cache offset out of bounds: offset=" << offset
                        << " size=" << size << " cache_size=" << mapping->size;
                    (void)invoke_rpc<&RealClient::release_hot_cache_checked,
                                     void>(keys[i], instance_id);
                    miss_indices.push_back(i);
                    continue;
                }
                void* ptr = static_cast<uint8_t*>(mapping->base) + offset;
                auto release = [ctx = release_ctx_, key = keys[i], instance_id,
                                mapping]() {
                    with_live_client(ctx, [&](DummyClient& client) {
                        (void)client.invoke_rpc<
                            &RealClient::release_hot_cache_checked, void>(
                            key, instance_id);
                    });
                };
                results[i] = std::make_shared<BufferHandle>(ptr, size,
                                                            std::move(release));
            } else {
                miss_indices.push_back(i);
            }
        }
    } else {
        for (size_t i = 0; i < keys.size(); ++i) miss_indices.push_back(i);
    }

    if (miss_indices.empty()) return results;

    // Phase 2: batch allocator acquire for misses
    std::vector<std::string> miss_keys;
    miss_keys.reserve(miss_indices.size());
    for (size_t idx : miss_indices) {
        miss_keys.push_back(keys[idx]);
    }

    const auto before = current_local_segment();
    auto alloc_results =
        invoke_batch_rpc<&RealClient::batch_acquire_buffer_dummy,
                         std::tuple<uint64_t, size_t>>(miss_keys.size(),
                                                       miss_keys, client_id_);

    for (size_t i = 0; i < miss_indices.size() && i < alloc_results.size();
         ++i) {
        if (!alloc_results[i].has_value()) continue;
        auto [dummy_addr, size] = alloc_results[i].value();
        auto release = allocator_release(dummy_addr, size, before);
        if (!release) continue;
        void* ptr = reinterpret_cast<void*>(dummy_addr);
        results[miss_indices[i]] =
            std::make_shared<BufferHandle>(ptr, size, std::move(*release));
    }

    size_t total_bytes = 0;
    for (const auto& result : results) {
        if (result != nullptr) {
            total_bytes += result->size();
        }
    }
    if (total_bytes > 0) {
        ObserveTransferMetric(TransferOperationKind::kRead, "batch_get_buffer",
                              total_bytes, elapsed_us_since(start_time), true);
    }

    return results;
}

int64_t DummyClient::get_into(const std::string& key, void* buffer,
                              size_t size) {
    if (is_registered_buffer(buffer, size)) {
        if (auto dst_buffer = try_export_cuda_ipc_buffers({buffer}, {size})) {
            std::vector<CudaIpcReadRequest> requests{
                CudaIpcReadRequest{
                    .key = key,
                    .destination = (*dst_buffer)[0],
                    .source_offset = 0,
                    .size = static_cast<uint64_t>(size),
                },
            };
            auto results = batch_get_into_cuda_ipc(requests);
            return results.empty() ? toInt(ErrorCode::INVALID_PARAMS)
                                   : results[0];
        }
    }

    auto prepared = prepare_buffer(buffer, size, false, true);
    if (!prepared) return toInt(ErrorCode::INVALID_PARAMS);
    const uint64_t dummy_addr = reinterpret_cast<uint64_t>(prepared->dummy);
    const auto start_time = std::chrono::steady_clock::now();
    auto result = invoke_rpc<&RealClient::get_into_range_shm_helper,
                             tl::expected<int64_t, ErrorCode>>(
        key, dummy_addr, 0, 0, size, true, true, client_id_);
    if (!result) return static_cast<int64_t>(toInt(result.error()));

    const int64_t bytes_read = to_py_ret(*result);
    if (bytes_read >= 0) {
        if (!copy_from_staging(*prepared, static_cast<size_t>(bytes_read))) {
            return toInt(ErrorCode::INTERNAL_ERROR);
        }
        ObserveTransferMetric(TransferOperationKind::kRead, "get_into",
                              static_cast<size_t>(bytes_read),
                              elapsed_us_since(start_time), false);
    }
    return bytes_read;
}

std::vector<std::vector<std::vector<int64_t>>> DummyClient::get_into_ranges(
    const std::vector<void*>& buffers,
    const std::vector<std::vector<std::string>>& all_keys,
    const std::vector<std::vector<std::vector<size_t>>>& all_dst_offsets,
    const std::vector<std::vector<std::vector<size_t>>>& all_src_offsets,
    const std::vector<std::vector<std::vector<size_t>>>& all_sizes,
    const QueryResultCache* query_result_cache) {
    if (buffers.size() != all_keys.size() ||
        buffers.size() != all_dst_offsets.size() ||
        buffers.size() != all_src_offsets.size() ||
        buffers.size() != all_sizes.size()) {
        return build_ranged_read_error_results(buffers.size(), all_keys,
                                               all_dst_offsets,
                                               ErrorCode::INVALID_PARAMS);
    }

    std::vector<PreparedBuffer> prepared;
    std::vector<uint64_t> dummy_buffers = void_ptrs_to_u64(buffers);
    std::vector<size_t> dummy_buffer_sizes;
    auto dummy_dst_offsets = all_dst_offsets;
    bool requires_staging = false;
    prepared.reserve(buffers.size());
    dummy_buffer_sizes.reserve(buffers.size());
    for (size_t i = 0; i < buffers.size(); ++i) {
        if (all_keys[i].size() != all_dst_offsets[i].size() ||
            all_keys[i].size() != all_src_offsets[i].size() ||
            all_keys[i].size() != all_sizes[i].size()) {
            return build_ranged_read_error_results(buffers.size(), all_keys,
                                                   all_dst_offsets,
                                                   ErrorCode::INVALID_PARAMS);
        }
        for (size_t j = 0; j < all_dst_offsets[i].size(); ++j) {
            if (all_dst_offsets[i][j].size() != all_src_offsets[i][j].size() ||
                all_dst_offsets[i][j].size() != all_sizes[i][j].size()) {
                return build_ranged_read_error_results(
                    buffers.size(), all_keys, all_dst_offsets,
                    ErrorCode::INVALID_PARAMS);
            }
        }

        auto item = prepare_ranged_read_buffer(buffers[i], dummy_dst_offsets[i],
                                               all_sizes[i]);
        if (!item) {
            return build_ranged_read_error_results(buffers.size(), all_keys,
                                                   all_dst_offsets,
                                                   ErrorCode::INVALID_PARAMS);
        }
        dummy_buffers[i] = reinterpret_cast<uint64_t>(item->dummy);
        dummy_buffer_sizes.push_back(item->staging ? item->staging->size()
                                                   : item->size);
        requires_staging |= item->staging != nullptr;
        prepared.push_back(std::move(*item));
    }

    auto cached_query_results =
        build_cached_query_results_from_query_result_cache(query_result_cache);
    const auto start_time = std::chrono::steady_clock::now();
    using RangedReadResults =
        std::vector<std::vector<std::vector<tl::expected<int64_t, ErrorCode>>>>;
    auto internal_results =
        requires_staging
            ? invoke_rpc<&RealClient::get_into_ranges_staged_shm_helper,
                         RangedReadResults>(
                  dummy_buffers, dummy_buffer_sizes, all_keys,
                  dummy_dst_offsets, all_src_offsets, all_sizes,
                  cached_query_results, device_id_, client_id_)
            : invoke_rpc<&RealClient::get_into_ranges_shm_helper,
                         RangedReadResults>(
                  dummy_buffers, all_keys, all_dst_offsets, all_src_offsets,
                  all_sizes, cached_query_results, device_id_, client_id_);

    if (!internal_results) {
        LOG(ERROR) << "get_into_ranges RPC failed";
        return build_ranged_read_error_results(buffers.size(), all_keys,
                                               all_dst_offsets,
                                               internal_results.error());
    }
    // A RealClient that doesn't know this client answers CLIENT_NOT_FOUND
    // inside the (successful) nested result; invoke_rpc doesn't look there.
    [&] {
        for (const auto& per_buffer : internal_results.value())
            for (const auto& per_key : per_buffer)
                for (const auto& fragment : per_key)
                    if (!fragment.has_value() &&
                        fragment.error() == ErrorCode::CLIENT_NOT_FOUND) {
                        request_reregister(ErrorCode::CLIENT_NOT_FOUND);
                        return;
                    }
    }();
    auto results = convert_ranged_read_results(internal_results.value());
    if (results.size() != prepared.size()) {
        LOG(ERROR) << "get_into_ranges response size mismatch: expected "
                   << prepared.size() << ", got " << results.size();
        return build_ranged_read_error_results(buffers.size(), all_keys,
                                               all_dst_offsets,
                                               ErrorCode::INTERNAL_ERROR);
    }
    for (size_t i = 0; i < results.size(); ++i) {
        if (results[i].size() != all_keys[i].size()) {
            LOG(ERROR) << "get_into_ranges response key count mismatch at " << i
                       << ": expected " << all_keys[i].size() << ", got "
                       << results[i].size();
            return build_ranged_read_error_results(buffers.size(), all_keys,
                                                   all_dst_offsets,
                                                   ErrorCode::INTERNAL_ERROR);
        }
        for (size_t j = 0; j < results[i].size(); ++j) {
            if (results[i][j].size() != all_sizes[i][j].size()) {
                LOG(ERROR)
                    << "get_into_ranges response fragment count mismatch at ["
                    << i << "][" << j << "]: expected "
                    << all_sizes[i][j].size() << ", got "
                    << results[i][j].size();
                return build_ranged_read_error_results(
                    buffers.size(), all_keys, all_dst_offsets,
                    ErrorCode::INTERNAL_ERROR);
            }
        }
    }

    for (size_t i = 0; i < results.size(); ++i) {
        for (size_t j = 0; j < results[i].size(); ++j) {
            for (size_t k = 0; k < results[i][j].size(); ++k) {
                auto& result = results[i][j][k];
                if (result < 0) continue;
                if (static_cast<uint64_t>(result) > all_sizes[i][j][k] ||
                    !copy_from_staging(prepared[i], static_cast<size_t>(result),
                                       all_dst_offsets[i][j][k],
                                       dummy_dst_offsets[i][j][k])) {
                    result = toInt(ErrorCode::INTERNAL_ERROR);
                }
            }
        }
    }
    const size_t total_bytes = sum_positive_ranges(results);
    if (total_bytes > 0) {
        ObserveTransferMetric(TransferOperationKind::kRead, "get_into_ranges",
                              total_bytes, elapsed_us_since(start_time), true);
    }
    return results;
}

std::vector<std::vector<std::vector<int64_t>>>
DummyClient::get_into_ranges_from_snapshot(
    const std::vector<void*>& buffers,
    const std::vector<std::vector<std::string>>& all_keys,
    const std::vector<std::vector<std::vector<size_t>>>& all_dst_offsets,
    const std::vector<std::vector<std::vector<size_t>>>& all_src_offsets,
    const std::vector<std::vector<std::vector<size_t>>>& all_sizes,
    const QueryResultCache& query_result_cache) {
    return get_into_ranges(buffers, all_keys, all_dst_offsets, all_src_offsets,
                           all_sizes, &query_result_cache);
}

std::vector<tl::expected<QueryResult, ErrorCode>> DummyClient::batch_query(
    const std::vector<std::string>& keys) {
    auto cached_results =
        invoke_rpc<&RealClient::batch_get_query_results,
                   std::vector<CachedQueryResultResponse>>(keys);
    if (!cached_results) {
        return std::vector<tl::expected<QueryResult, ErrorCode>>(
            keys.size(), tl::unexpected(cached_results.error()));
    }
    if (cached_results->size() != keys.size()) {
        LOG(ERROR) << "BatchQuery response size mismatch: expected "
                   << keys.size() << ", got " << cached_results->size();
        return std::vector<tl::expected<QueryResult, ErrorCode>>(
            keys.size(), tl::unexpected(ErrorCode::RPC_FAIL));
    }

    std::vector<tl::expected<QueryResult, ErrorCode>> results;
    results.reserve(keys.size());
    const auto now = std::chrono::steady_clock::now();
    for (const auto& cached_result : *cached_results) {
        results.emplace_back(
            from_cached_query_result_response(cached_result, now));
    }
    return results;
}

std::string DummyClient::get_hostname() const {
    // Dummy client does not have a hostname
    return "";
}

std::vector<int> DummyClient::batch_put_from(
    const std::vector<std::string>& keys, const std::vector<void*>& buffer_ptrs,
    const std::vector<size_t>& sizes, const ReplicateConfig& config) {
    if (keys.size() != buffer_ptrs.size() || keys.size() != sizes.size()) {
        return std::vector<int>(keys.size(), toInt(ErrorCode::INVALID_PARAMS));
    }
    // CUDA IPC requests carry a process-local allocation handle.  Only export
    // buffers that are currently registered with the Dummy client; otherwise
    // an unregistered allocation (or a stale pointer after unregister) would
    // bypass prepare_buffer()'s bounds and lifetime checks.
    bool all_buffers_registered = true;
    for (size_t i = 0; i < buffer_ptrs.size(); ++i) {
        if (!is_registered_buffer(buffer_ptrs[i], sizes[i])) {
            all_buffers_registered = false;
            break;
        }
    }
    if (all_buffers_registered) {
        if (auto payloads = try_export_cuda_ipc_buffers(buffer_ptrs, sizes);
            payloads && keys.size() == payloads->size()) {
            std::vector<CudaIpcWriteRequest> requests;
            requests.reserve(keys.size());
            for (size_t i = 0; i < keys.size(); ++i) {
                requests.push_back(CudaIpcWriteRequest{
                    .key = keys[i],
                    .metadata = CudaIpcShmBufferRef{},
                    .payload = (*payloads)[i],
                });
            }
            return batch_put_from_cuda_ipc(requests, config);
        }
    }

    std::vector<PreparedBuffer> prepared;
    std::vector<uint64_t> buffers;
    prepared.reserve(keys.size());
    buffers.reserve(keys.size());
    for (size_t i = 0; i < keys.size(); ++i) {
        auto item = prepare_buffer(buffer_ptrs[i], sizes[i], true);
        if (!item) {
            return std::vector<int>(keys.size(),
                                    toInt(ErrorCode::INVALID_PARAMS));
        }
        buffers.push_back(reinterpret_cast<uint64_t>(item->dummy));
        prepared.push_back(std::move(*item));
    }
    const auto start_time = std::chrono::steady_clock::now();
    auto internal_results =
        invoke_batch_rpc<&RealClient::batch_put_from_dummy_helper, void>(
            keys.size(), keys, buffers, sizes, config, device_id_, client_id_);
    std::vector<int> results;
    results.reserve(internal_results.size());

    for (const auto& result : internal_results) {
        results.push_back(to_py_ret(result));
    }

    const size_t successful_bytes = sum_successful_sizes(results, sizes);
    if (successful_bytes > 0) {
        ObserveTransferMetric(TransferOperationKind::kWrite, "batch_put_from",
                              successful_bytes, elapsed_us_since(start_time),
                              true);
    }

    return results;
}

int DummyClient::put_from(const std::string& key, void* buffer, size_t size,
                          const ReplicateConfig& config) {
    auto results = batch_put_from({key}, {buffer}, {size}, config);
    return results.empty() ? -1 : results[0];
}

std::vector<int64_t> DummyClient::batch_get_into(
    const std::vector<std::string>& keys, const std::vector<void*>& buffer_ptrs,
    const std::vector<size_t>& sizes) {
    if (keys.size() != buffer_ptrs.size() || keys.size() != sizes.size()) {
        return std::vector<int64_t>(keys.size(),
                                    toInt(ErrorCode::INVALID_PARAMS));
    }
    // Keep the CUDA IPC fast path subject to the same registration and range
    // checks as the staging path below.
    bool all_buffers_registered = true;
    for (size_t i = 0; i < buffer_ptrs.size(); ++i) {
        if (!is_registered_buffer(buffer_ptrs[i], sizes[i])) {
            all_buffers_registered = false;
            break;
        }
    }
    if (all_buffers_registered) {
        if (auto dst_buffers = try_export_cuda_ipc_buffers(buffer_ptrs, sizes);
            dst_buffers && keys.size() == dst_buffers->size()) {
            std::vector<CudaIpcReadRequest> requests;
            requests.reserve(keys.size());
            for (size_t i = 0; i < keys.size(); ++i) {
                requests.push_back(CudaIpcReadRequest{
                    .key = keys[i],
                    .destination = (*dst_buffers)[i],
                    .source_offset = 0,
                    .size = static_cast<uint64_t>(sizes[i]),
                });
            }
            return batch_get_into_cuda_ipc(requests);
        }
    }

    std::vector<PreparedBuffer> prepared;
    std::vector<uint64_t> buffers;
    prepared.reserve(keys.size());
    buffers.reserve(keys.size());
    for (size_t i = 0; i < keys.size(); ++i) {
        auto item = prepare_buffer(buffer_ptrs[i], sizes[i], false, true);
        if (!item) {
            return std::vector<int64_t>(keys.size(),
                                        toInt(ErrorCode::INVALID_PARAMS));
        }
        buffers.push_back(reinterpret_cast<uint64_t>(item->dummy));
        prepared.push_back(std::move(*item));
    }
    const auto start_time = std::chrono::steady_clock::now();
    auto internal_results =
        invoke_batch_rpc<&RealClient::batch_get_into_dummy_helper, int64_t>(
            keys.size(), keys, buffers, sizes, device_id_, client_id_);
    auto results = expected_results_to_py(internal_results);

    for (size_t i = 0; i < results.size() && i < prepared.size(); ++i) {
        if (results[i] >= 0 &&
            !copy_from_staging(prepared[i], static_cast<size_t>(results[i]))) {
            results[i] = toInt(ErrorCode::INTERNAL_ERROR);
        }
    }

    const size_t total_bytes = sum_positive_results(results);
    if (total_bytes > 0) {
        ObserveTransferMetric(TransferOperationKind::kRead, "batch_get_into",
                              total_bytes, elapsed_us_since(start_time), true);
    }

    return results;
}

std::vector<int64_t> DummyClient::batch_get_into_cuda_ipc(
    const std::vector<mooncake::CudaIpcReadRequest>& requests) {
    const auto start_time = std::chrono::steady_clock::now();
    auto internal_results =
        invoke_batch_rpc<&RealClient::batch_get_into_cuda_ipc_dummy_helper,
                         int64_t>(requests.size(), requests, client_id_);
    auto results = expected_results_to_py(internal_results);

    const size_t total_bytes = sum_positive_results(results);
    if (total_bytes > 0) {
        ObserveTransferMetric(TransferOperationKind::kRead,
                              "batch_get_into_cuda_ipc", total_bytes,
                              elapsed_us_since(start_time), true);
    }

    return results;
}

int DummyClient::put_from_with_metadata(const std::string& key, void* buffer,
                                        void* metadata_buffer, size_t size,
                                        size_t metadata_size,
                                        const ReplicateConfig& config) {
    std::vector<std::vector<void*>> buffers = {{metadata_buffer}};
    std::vector<std::vector<size_t>> sizes = {{metadata_size}};
    if (size > 0) {
        buffers[0].push_back(buffer);
        sizes[0].push_back(size);
    }
    auto results = batch_put_from_multi_buffers({key}, buffers, sizes, config);
    return results.empty() ? -1 : results[0];
}

std::vector<int> DummyClient::batch_put_from_multi_buffers(
    const std::vector<std::string>& keys,
    const std::vector<std::vector<void*>>& all_buffer_ptrs,
    const std::vector<std::vector<size_t>>& all_sizes,
    const ReplicateConfig& config) {
    if (keys.size() != all_buffer_ptrs.size() ||
        keys.size() != all_sizes.size()) {
        return std::vector<int>(keys.size(), toInt(ErrorCode::INVALID_PARAMS));
    }
    auto prepared = prepare_multi_buffers(all_buffer_ptrs, all_sizes);
    if (!prepared) {
        return std::vector<int>(keys.size(), toInt(ErrorCode::INVALID_PARAMS));
    }
    const auto start_time = std::chrono::steady_clock::now();
    auto internal_results =
        invoke_batch_rpc<&RealClient::batch_put_from_multi_buffers_dummy_helper,
                         void>(keys.size(), keys, prepared->dummy_buffers,
                               all_sizes, config, device_id_, client_id_);
    auto results = expected_results_to_py<int>(internal_results);
    const size_t successful_bytes =
        sum_successful_nested_sizes(results, all_sizes);
    if (successful_bytes > 0) {
        ObserveTransferMetric(TransferOperationKind::kWrite,
                              "batch_put_from_multi_buffers", successful_bytes,
                              elapsed_us_since(start_time), true);
    }
    return results;
}

std::vector<int> DummyClient::batch_put_from_cuda_ipc(
    const std::vector<mooncake::CudaIpcWriteRequest>& requests,
    const ReplicateConfig& config) {
    const auto start_time = std::chrono::steady_clock::now();
    auto internal_results =
        invoke_batch_rpc<&RealClient::batch_put_from_cuda_ipc_dummy_helper,
                         void>(requests.size(), requests, config, client_id_);
    auto results = expected_results_to_py<int>(internal_results);
    const size_t successful_bytes =
        sum_successful_cuda_ipc_sizes(results, requests);
    if (successful_bytes > 0) {
        ObserveTransferMetric(TransferOperationKind::kWrite,
                              "batch_put_from_cuda_ipc", successful_bytes,
                              elapsed_us_since(start_time), true);
    }
    return results;
}

std::vector<int> DummyClient::batch_upsert_from_cuda_ipc(
    const std::vector<mooncake::CudaIpcWriteRequest>& requests,
    const ReplicateConfig& config) {
    const auto start_time = std::chrono::steady_clock::now();
    auto internal_results =
        invoke_batch_rpc<&RealClient::batch_upsert_from_cuda_ipc_dummy_helper,
                         void>(requests.size(), requests, config, client_id_);
    auto results = expected_results_to_py<int>(internal_results);
    const size_t successful_bytes =
        sum_successful_cuda_ipc_sizes(results, requests);
    if (successful_bytes > 0) {
        ObserveTransferMetric(TransferOperationKind::kWrite,
                              "batch_upsert_from_cuda_ipc", successful_bytes,
                              elapsed_us_since(start_time), true);
    }
    return results;
}

std::vector<int> DummyClient::batch_upsert_from_multi_buffers(
    const std::vector<std::string>& keys,
    const std::vector<std::vector<void*>>& all_buffer_ptrs,
    const std::vector<std::vector<size_t>>& all_sizes,
    const ReplicateConfig& config) {
    if (keys.size() != all_buffer_ptrs.size() ||
        keys.size() != all_sizes.size()) {
        return std::vector<int>(keys.size(), toInt(ErrorCode::INVALID_PARAMS));
    }
    auto prepared = prepare_multi_buffers(all_buffer_ptrs, all_sizes);
    if (!prepared) {
        return std::vector<int>(keys.size(), toInt(ErrorCode::INVALID_PARAMS));
    }
    const auto start_time = std::chrono::steady_clock::now();
    auto internal_results = invoke_batch_rpc<
        &RealClient::batch_upsert_from_multi_buffers_dummy_helper, void>(
        keys.size(), keys, prepared->dummy_buffers, all_sizes, config,
        device_id_, client_id_);
    std::vector<int> results;
    results.reserve(internal_results.size());
    for (const auto& result : internal_results) {
        results.push_back(to_py_ret(result));
    }
    const size_t successful_bytes =
        sum_successful_nested_sizes(results, all_sizes);
    if (successful_bytes > 0) {
        ObserveTransferMetric(
            TransferOperationKind::kWrite, "batch_upsert_from_multi_buffers",
            successful_bytes, elapsed_us_since(start_time), true);
    }
    return results;
}

std::vector<int> DummyClient::batch_get_into_multi_buffers(
    const std::vector<std::string>& keys,
    const std::vector<std::vector<void*>>& all_buffer_ptrs,
    const std::vector<std::vector<size_t>>& all_sizes,
    bool prefer_alloc_in_same_node) {
    if (keys.size() != all_buffer_ptrs.size() ||
        keys.size() != all_sizes.size()) {
        return std::vector<int>(keys.size(), toInt(ErrorCode::INVALID_PARAMS));
    }
    auto prepared =
        prepare_multi_buffers(all_buffer_ptrs, all_sizes, false, true);
    if (!prepared) {
        return std::vector<int>(keys.size(), toInt(ErrorCode::INVALID_PARAMS));
    }
    const auto start_time = std::chrono::steady_clock::now();
    auto internal_results =
        invoke_batch_rpc<&RealClient::batch_get_into_multi_buffers_dummy_helper,
                         int64_t>(keys.size(), keys, prepared->dummy_buffers,
                                  all_sizes, prefer_alloc_in_same_node,
                                  device_id_, client_id_);
    std::vector<int> results;
    results.reserve(internal_results.size());
    for (const auto& result : internal_results) {
        results.push_back(to_py_ret(result));
    }

    if (internal_results.size() != all_sizes.size()) {
        LOG(ERROR) << "batch_get_into_multi_buffers response size mismatch: "
                   << "expected " << all_sizes.size() << ", got "
                   << internal_results.size();
        return std::vector<int>(keys.size(), toInt(ErrorCode::INTERNAL_ERROR));
    }

    size_t prepared_index = 0;
    for (size_t i = 0; i < all_sizes.size(); ++i) {
        size_t remaining = 0;
        const bool has_result = internal_results[i].has_value();
        bool copy_succeeded = false;
        if (has_result && internal_results[i].value() >= 0 &&
            static_cast<uint64_t>(internal_results[i].value()) <=
                std::numeric_limits<size_t>::max()) {
            remaining = static_cast<size_t>(internal_results[i].value());
            copy_succeeded = true;
        }
        for (size_t size : all_sizes[i]) {
            const size_t copy_size = std::min(size, remaining);
            if (!copy_from_staging(prepared->buffers[prepared_index],
                                   copy_size)) {
                copy_succeeded = false;
            }
            remaining -= copy_size;
            ++prepared_index;
        }
        if (has_result && (!copy_succeeded || remaining != 0)) {
            results[i] = toInt(ErrorCode::INTERNAL_ERROR);
        }
    }
    const size_t total_bytes = sum_positive_results(results);
    if (total_bytes > 0) {
        ObserveTransferMetric(TransferOperationKind::kRead,
                              "batch_get_into_multi_buffers", total_bytes,
                              elapsed_us_since(start_time), true);
    }
    return results;
}

std::map<std::string, std::vector<Replica::Descriptor>>
DummyClient::batch_get_replica_desc(const std::vector<std::string>& keys) {
    std::map<std::string, std::vector<Replica::Descriptor>> replica_list_map =
        {};
    auto batch_result =
        invoke_rpc<&RealClient::batch_get_replica_desc,
                   std::map<std::string, std::vector<Replica::Descriptor>>>(
            keys);
    if (!batch_result.has_value()) {
        LOG(ERROR) << "Batch get replica failed."
                   << "Error is: " << toString(batch_result.error());
        return replica_list_map;
    }
    replica_list_map = std::move(batch_result.value());
    return replica_list_map;
}

std::vector<Replica::Descriptor> DummyClient::get_replica_desc(
    const std::string& key) {
    std::vector<Replica::Descriptor> replica_list = {};
    auto result = invoke_rpc<&RealClient::get_replica_desc,
                             std::vector<Replica::Descriptor>>(key);
    if (!result.has_value()) {
        LOG(ERROR) << "Get replica failed for key: " << key
                   << " with error: " << toString(result.error());
        return replica_list;
    }
    replica_list = std::move(result.value());
    return replica_list;
}

tl::expected<UUID, ErrorCode> DummyClient::create_copy_task(
    const std::string& key, const std::vector<std::string>& targets) {
    return invoke_rpc<&RealClient::create_copy_task, UUID>(key, targets);
}

tl::expected<UUID, ErrorCode> DummyClient::create_move_task(
    const std::string& key, const std::string& source,
    const std::string& target) {
    return invoke_rpc<&RealClient::create_move_task, UUID>(key, source, target);
}

tl::expected<QueryTaskResponse, ErrorCode> DummyClient::query_task(
    const UUID& task_id) {
    return invoke_rpc<&RealClient::query_task, QueryTaskResponse>(task_id);
}

DummyClient::InstanceIdProbe DummyClient::probe_real_instance_id() {
    auto id = invoke_rpc<&RealClient::get_instance_id_internal, uint64_t>();
    if (id.has_value()) return {InstanceIdProbe::Kind::kId, id.value()};
    if (tls_last_rpc_not_registered) {
        return {InstanceIdProbe::Kind::kUnsupported, 0};
    }
    return {InstanceIdProbe::Kind::kUnavailable, 0};
}

bool DummyClient::owner_accepts_tenant() {
    if (tenant_id_.empty()) return true;
    auto accepted =
        invoke_rpc<&RealClient::validate_dummy_tenant_internal, void>(
            client_id_);
    if (accepted.has_value()) {
        LOG(INFO) << "RealClient runs this dummy's operations as tenant "
                  << tenant_id_;
        return true;
    }
    if (tls_last_rpc_not_registered) {
        LOG(ERROR) << "RealClient predates per-dummy tenants and would run "
                      "this dummy's operations as its own tenant, not "
                   << tenant_id_ << "; refusing it";
    } else {
        LOG(ERROR) << "RealClient refused tenant " << tenant_id_ << ": "
                   << toString(accepted.error())
                   << " (see the RealClient's log)";
    }
    return false;
}

std::optional<uint64_t> DummyClient::fetch_real_instance_id() {
    auto probe = probe_real_instance_id();
    if (probe.kind != InstanceIdProbe::Kind::kId) return std::nullopt;
    return probe.id;
}

void DummyClient::request_reregister(ErrorCode error) {
    // Only an "unknown client" answer from the RealClient asks for this.
    if (error != ErrorCode::CLIENT_NOT_FOUND) return;
    if (!reregister_requested_.exchange(true)) {
        LOG(WARNING) << "RealClient does not know client_id=" << client_id_
                     << "; re-registering shared memory";
    }
}

bool DummyClient::reregister_and_restore() {
    // No registration or unregistration of this dummy's memory runs
    // concurrently with the replay.
    std::lock_guard<std::mutex> registration_lock(registration_mutex_);

    // Which RealClient answers now. Every registration below must be
    // acknowledged by this instance, and it must still answer at the end.
    const auto before = probe_real_instance_id();
    if (before.kind == InstanceIdProbe::Kind::kUnavailable) return false;
    // A replacement RealClient must honor this dummy's tenant too (it may be
    // an older build, or have a hot cache): until one does, stay
    // disconnected rather than write as the owner's tenant.
    if (!owner_accepts_tenant()) return false;
    const bool have_ids = before.kind == InstanceIdProbe::Kind::kId;
    const uint64_t expected = have_ids ? before.id : 0;
    real_instance_id_.store(expected);
    instance_id_supported_.store(have_ids);

    // Whatever the reason for recovery, existing memory is never reinstalled
    // as the RealClient's allocator, and the hot cache mapping is dropped:
    // handles taken before keep their own mappings, but nothing new is read
    // through them.
    set_hot_cache(nullptr);

    // A fresh allocator segment goes first. Registering it starts a new
    // context on the RealClient (an existing one, with its allocator over
    // the old segment and its outstanding handles, is dropped), so the
    // allocator can never hand out an address a handle still uses, whether
    // the RealClient restarted, forgot this dummy, or never lost it.
    std::shared_ptr<LocalSegment> fresh;
    if (auto old = current_local_segment()) {
        // Drop whatever context this RealClient still holds for us first.
        // A current RealClient also does this when the fresh segment arrives;
        // an older one (upstream 0.3.14) would refuse a second allocator
        // segment in a live context. Missing context: nothing to drop.
        // With the teardown the mapping mode needs (Ascend device mappings or
        // POSIX shm). INVALID_PARAMS: no context, nothing to drop. Any other
        // failure leaves the old context in an unknown state: retry later.
        auto dropped =
            globalConfig().ascend_agent_mode
                ? invoke_rpc<&RealClient::ascend_unmap_shm_internal, void>(
                      client_id_)
                : invoke_rpc<&RealClient::unmap_shm_internal, void>(client_id_);
        if (!dropped && dropped.error() != ErrorCode::INVALID_PARAMS) {
            LOG(WARNING) << "Could not drop this dummy's context on the "
                            "RealClient ("
                         << toString(dropped.error()) << "); retrying";
            return false;
        }
        fresh = create_local_segment(old->size);
        if (!fresh) return false;
        auto fresh_shm = shm_helper_->get_shm(fresh->base);
        int rc;
        {
            auto pin = shm_helper_->pin_segments();
            rc = globalConfig().ascend_agent_mode
                     ? register_ascend_shm(fresh_shm.get(), true)
                     : register_shm_via_ipc_checked(fresh_shm.get(), true,
                                                    expected);
        }
        if (rc != 0) {
            LOG(WARNING) << "Failed to register a fresh allocator segment "
                            "during reconnection";
            return false;  // ~LocalSegment frees it
        }
        run_test_hook("after_local_registered");
        if (auto old_shm = shm_helper_->get_shm(old->base)) {
            // Never registered again; freed with its last handle.
            old_shm->registered = false;
            old_shm->registered_by = nullptr;
        }
        {
            std::lock_guard<std::mutex> lock(local_segment_mutex_);
            local_segment_ = fresh;
        }
        LOG(INFO) << "Registered a fresh allocator segment at " << fresh->base
                  << " (retired " << old->base << ")";
    }

    // Then this dummy's other buffers (the caller's memory, at the same
    // addresses), from a snapshot, with frees held off.
    bool all_registered = true;
    {
        auto pin = shm_helper_->pin_segments();
        for (const auto& shm_ptr : shm_helper_->snapshot()) {
            if (!shm_ptr->registered || shm_ptr->registered_by != this ||
                (fresh && shm_ptr->base_addr == fresh->base)) {
                continue;
            }
            const int rc =
                globalConfig().ascend_agent_mode
                    ? register_ascend_shm(shm_ptr.get(), shm_ptr->is_local)
                    : register_shm_via_ipc_checked(
                          shm_ptr.get(), shm_ptr->is_local, expected);
            if (rc != 0) {
                LOG(WARNING) << "Failed to re-register shared memory "
                                "during reconnection";
                all_registered = false;
                break;
            }
        }
    }

#if defined(USE_ASCEND_DIRECT)
    if (all_registered && globalConfig().ascend_agent_mode) {
        if (globalConfig().ascend_use_fabric_mem &&
            reregister_fabric_buffers() != 0) {
            LOG(WARNING) << "Failed to re-register Fabric buffers "
                            "during reconnection";
            all_registered = false;
        }
        if (all_registered && reregister_device_buffers() != 0) {
            LOG(WARNING) << "Failed to re-register device buffers "
                            "during reconnection";
            all_registered = false;
        }
    }
#endif

    if (!all_registered) return false;

    // Even if register_shm_via_ipc succeeded, check that RPC is responsive
    auto check_rpc = invoke_rpc<&RealClient::ping, PingResponse>(client_id_);
    if (!check_rpc.has_value() ||
        check_rpc.value().client_status != ClientStatus::OK) {
        return false;
    }

    // The context the fresh segment started must still be there: had the
    // RealClient dropped it meanwhile (TTL expiry), the buffers registered
    // after it would sit in a context without an allocator. Replay again.
    if (fresh) {
        auto mapped = invoke_rpc<&RealClient::is_shm_mapped_internal, bool>(
            reinterpret_cast<uint64_t>(fresh->base), client_id_);
        if (mapped.has_value() && !mapped.value()) {
            LOG(WARNING) << "RealClient dropped this dummy's context during "
                            "re-registration; re-registering again";
            return false;
        }
        if (!mapped.has_value() && !tls_last_rpc_not_registered) return false;
    }

    // The same RealClient answered before and after (each acknowledgement
    // was checked against it above).
    const auto after = probe_real_instance_id();
    if (after.kind != before.kind || after.id != before.id) {
        LOG(WARNING) << "RealClient changed during re-registration; "
                        "re-registering again";
        return false;
    }
    LOG(INFO) << "Re-registered all shared memorys successfully";

    // The hot cache is used only with an instance id: the fd's own id is
    // checked, and every read is checked against it.
    if (have_ids) set_hot_cache(request_hot_cache_mapping(before.id));

    reregister_requested_.store(false);
    LOG(INFO) << "RPC connection restored";
    connected_.store(true);
    return true;
}

void DummyClient::ping_thread_main() {
    const int max_ping_fail_count = 1;
    const int success_ping_interval_ms = 1000;
    const int fail_ping_interval_ms = 1000;
    const int retry_connect_interval_ms = 2000;
    const int wake_check_ms = 50;

    int ping_fail_count = 0;

    auto reconnect = [&]() {
        while (ping_running_) {
            if (reregister_and_restore()) {
                ping_fail_count = 0;
                return;
            }
            LOG(WARNING) << "Reconnection attempt failed, retrying in "
                         << retry_connect_interval_ms << "ms";
            std::this_thread::sleep_for(
                std::chrono::milliseconds(retry_connect_interval_ms));
        }
    };

    while (ping_running_) {
        auto ping_result =
            invoke_rpc<&RealClient::ping, PingResponse>(client_id_);
        bool healthy = ping_result.has_value() &&
                       ping_result.value().client_status == ClientStatus::OK;

        // A RealClient that restarted within one ping interval answers the
        // ping like the old one did, but has none of our shared memory
        // mapped. Its instance id gives it away. Asked on every ping, so a
        // RealClient replaced by an older build (no id) or a newer one (an
        // id where there was none) is noticed too.
        bool instance_changed = false;
        if (healthy) {
            const auto probe = probe_real_instance_id();
            const bool had_id = instance_id_supported_.load();
            switch (probe.kind) {
                case InstanceIdProbe::Kind::kUnavailable:
                    healthy = false;
                    break;
                case InstanceIdProbe::Kind::kId:
                    if (!had_id || probe.id != real_instance_id_.load()) {
                        instance_changed = true;
                        LOG(ERROR) << "RealClient instance changed ("
                                   << std::hex
                                   << (had_id ? real_instance_id_.load() : 0)
                                   << " -> " << probe.id << std::dec
                                   << "), re-registering shared memory";
                    }
                    break;
                case InstanceIdProbe::Kind::kUnsupported:
                    if (had_id) {
                        instance_changed = true;
                        LOG(ERROR) << "RealClient replaced by a build without "
                                      "instance ids, re-registering shared "
                                      "memory";
                    }
                    break;
            }
        }
        bool unknown_client = healthy && reregister_requested_.load();
        if (unknown_client && !instance_changed) {
            LOG(ERROR) << "RealClient reported client_id=" << client_id_
                       << " as unknown, re-registering shared memory";
        }

        if (instance_changed || unknown_client) {
            connected_.store(false);
            last_ping_healthy_.store(false);
            reconnect();
            continue;
        }

        if (healthy) {
            ping_fail_count = 0;
            last_ping_healthy_.store(true);
            // Sleep in short steps so a CLIENT_NOT_FOUND seen by an RPC
            // triggers re-registration without waiting for the next ping.
            for (int waited = 0; waited < success_ping_interval_ms &&
                                 ping_running_ && !reregister_requested_.load();
                 waited += wake_check_ms) {
                std::this_thread::sleep_for(
                    std::chrono::milliseconds(wake_check_ms));
            }
            continue;
        }

        ping_fail_count++;
        last_ping_healthy_.store(false);
        LOG(WARNING) << "Ping failed " << ping_fail_count << "/"
                     << max_ping_fail_count;

        if (ping_fail_count >= max_ping_fail_count) {
            connected_.store(false);
            LOG(ERROR) << "RealClient lost, entering reconnection loop...";
            reconnect();
        } else {
            std::this_thread::sleep_for(
                std::chrono::milliseconds(fail_ping_interval_ms));
        }
    }
}

int DummyClient::health_check() {
    if (!ping_running_.load()) return HC_NOT_INITIALIZED;
    if (!connected_.load()) return HC_MASTER_UNREACHABLE;
    if (!last_ping_healthy_.load()) return HC_MASTER_UNREACHABLE;
    return HC_HEALTHY;
}

std::shared_ptr<DummyClient::HotCacheMapping>
DummyClient::request_hot_cache_mapping(uint64_t owner_instance_id) {
    auto connection = open_ipc_connection();
    if (!connection) return nullptr;
    auto fail = [&]() -> std::shared_ptr<HotCacheMapping> {
        close_ipc_connection(connection);
        return nullptr;
    };

    // V2: the response names the RealClient instance whose segment the fd
    // is. An older RealClient doesn't know the request and closes.
    IpcRequestType type = IPC_SHM_FD_REQUEST_V2;
    if (connection->sendRaw(&type, sizeof(type)) < 0) {
        LOG(ERROR) << "Failed to send IPC request type";
        return fail();
    }

    ShmFdRequest req;
    req.client_id_first = client_id_.first;
    req.client_id_second = client_id_.second;
    req.segment_type = SHM_SEG_HOT_CACHE;
    if (connection->sendRaw(&req, sizeof(req)) < 0) {
        LOG(ERROR) << "Failed to send ShmFdRequest";
        return fail();
    }

    ShmFdResponseV2 resp{};
    resp.status = -1;
    int fd = connection->recvFd(&resp, sizeof(resp));
    close_ipc_connection(connection);
    if (fd < 0 || resp.status != 0) {
        LOG(INFO) << "Hot cache fd not available, status=" << resp.status;
        if (fd >= 0) close(fd);
        return nullptr;
    }
    auto mapping = std::make_shared<HotCacheMapping>();
    mapping->fd = fd;  // closed by ~HotCacheMapping
    // Offsets the RPC peer hands out index its own segment only: the fd must
    // come from that very instance.
    if (resp.instance_id != owner_instance_id) {
        LOG(WARNING) << "Hot cache fd came from RealClient " << std::hex
                     << resp.instance_id << ", not " << owner_instance_id
                     << std::dec << "; not using it";
        return nullptr;
    }

    void* base = mmap(nullptr, resp.shm_size, PROT_READ, MAP_SHARED, fd, 0);
    if (base == MAP_FAILED) {
        LOG(ERROR) << "Failed to mmap hot cache shm: " << strerror(errno);
        return nullptr;
    }
    mapping->base = base;
    mapping->size = resp.shm_size;
    mapping->owner_instance_id = owner_instance_id;
    LOG(INFO) << "Hot cache shm mapped at " << base
              << ", size=" << resp.shm_size << ", RealClient " << std::hex
              << owner_instance_id << std::dec;
    return mapping;
}

}  // namespace mooncake
