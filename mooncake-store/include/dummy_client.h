#pragma once

#include "common/result.h"

#include <atomic>
#include <chrono>
#include <functional>
#include <optional>
#include <csignal>
#include <mutex>
#include <shared_mutex>
#include <unordered_map>
#include <ylt/coro_rpc/coro_rpc_client.hpp>

#include "client_metric.h"
#include "device/cuda_ipc_buffer_handle.h"
#include "pyclient.h"
#include "store_rpc_client_io_context.h"
#include "shm_helper.h"
#include "uds_transport.h"
#include <memory>

namespace mooncake {

class DummyClient : public PyClient {
   public:
    DummyClient();
    // Drains in-flight RPCs before the pool member is released (#3909).
    ~DummyClient();

    int64_t unregister_shm();

    int setup_real(const std::string &local_hostname,
                   const std::string &metadata_server,
                   size_t global_segment_size, size_t local_buffer_size,
                   const std::string &protocol, const std::string &rdma_devices,
                   const std::string &master_server_addr,
                   const std::shared_ptr<TransferEngine> &transfer_engine,
                   const std::string &ipc_socket_path,
                   bool enable_ssd_offload = false,
                   const std::string &ssd_offload_path = "",
                   const std::string &tenant_id = "default",
                   bool enable_client_http_server = false,
                   int client_http_port = DEFAULT_CLIENT_HTTP_PORT) {
        // Dummy client does not support real setup
        return -1;
    };

    // tenant_id: the tenant this dummy's operations run under on the
    // RealClient (puts, reads, exists, removes, ...: admitted, scoped and
    // charged as that tenant, e.g. one registered with a strict
    // multi-tenant master). Empty or "default" keeps the RealClient's own
    // tenant, as before. A RealClient too old to honor it is refused.
    int setup_dummy(size_t mem_pool_size, size_t local_buffer_size,
                    const std::string &server_address,
                    const std::string &ipc_socket_path,
                    const std::string &tenant_id = "");

    int initAll(const std::string &protocol, const std::string &device_name,
                size_t mount_segment_size) {
        // Dummy client does not support real setup
        return -1;
    }

    uint64_t alloc_from_mem_pool(size_t size);

    int put(const std::string &key, std::span<const char> value,
            const ReplicateConfig &config = ReplicateConfig{});

    int register_buffer(void *buffer, size_t size);

    int unregister_buffer(void *buffer);

    int64_t get_into(const std::string &key, void *buffer, size_t size);

    std::vector<std::vector<std::vector<int64_t>>> get_into_ranges(
        const std::vector<void *> &buffers,
        const std::vector<std::vector<std::string>> &all_keys,
        const std::vector<std::vector<std::vector<size_t>>> &all_dst_offsets,
        const std::vector<std::vector<std::vector<size_t>>> &all_src_offsets,
        const std::vector<std::vector<std::vector<size_t>>> &all_sizes,
        const QueryResultCache *query_result_cache = nullptr) override;

    std::vector<std::vector<std::vector<int64_t>>>
    get_into_ranges_from_snapshot(
        const std::vector<void *> &buffers,
        const std::vector<std::vector<std::string>> &all_keys,
        const std::vector<std::vector<std::vector<size_t>>> &all_dst_offsets,
        const std::vector<std::vector<std::vector<size_t>>> &all_src_offsets,
        const std::vector<std::vector<std::vector<size_t>>> &all_sizes,
        const QueryResultCache &query_result_cache) override;

    std::vector<tl::expected<QueryResult, ErrorCode>> batch_query(
        const std::vector<std::string> &keys) override;

    std::vector<int64_t> batch_get_into(const std::vector<std::string> &keys,
                                        const std::vector<void *> &buffers,
                                        const std::vector<size_t> &sizes);

    std::vector<int64_t> batch_get_into_cuda_ipc(
        const std::vector<CudaIpcReadRequest> &requests);

    std::vector<int> batch_get_into_multi_buffers(
        const std::vector<std::string> &keys,
        const std::vector<std::vector<void *>> &all_buffers,
        const std::vector<std::vector<size_t>> &all_sizes,
        bool prefer_alloc_in_same_node);

    int put_from(const std::string &key, void *buffer, size_t size,
                 const ReplicateConfig &config = ReplicateConfig{});

    int put_from_with_metadata(
        const std::string &key, void *buffer, void *metadata_buffer,
        size_t size, size_t metadata_size,
        const ReplicateConfig &config = ReplicateConfig{});

    std::vector<int> batch_put_from(
        const std::vector<std::string> &keys,
        const std::vector<void *> &buffers, const std::vector<size_t> &sizes,
        const ReplicateConfig &config = ReplicateConfig{});

    std::vector<int> batch_put_from_multi_buffers(
        const std::vector<std::string> &keys,
        const std::vector<std::vector<void *>> &all_buffers,
        const std::vector<std::vector<size_t>> &all_sizes,
        const ReplicateConfig &config = ReplicateConfig{});

    std::vector<int> batch_put_from_cuda_ipc(
        const std::vector<CudaIpcWriteRequest> &requests,
        const ReplicateConfig &config = ReplicateConfig{});

    std::vector<int> batch_upsert_from_cuda_ipc(
        const std::vector<CudaIpcWriteRequest> &requests,
        const ReplicateConfig &config = ReplicateConfig{});

    std::vector<int> batch_upsert_from_multi_buffers(
        const std::vector<std::string> &keys,
        const std::vector<std::vector<void *>> &all_buffers,
        const std::vector<std::vector<size_t>> &all_sizes,
        const ReplicateConfig &config = ReplicateConfig{}) override;
    std::shared_ptr<BufferHandle> get_buffer(const std::string &key);

    std::vector<std::shared_ptr<BufferHandle>> batch_get_buffer(
        const std::vector<std::string> &keys);

    int put_parts(const std::string &key,
                  std::vector<std::span<const char>> values,
                  const ReplicateConfig &config = ReplicateConfig{});

    int put_batch(const std::vector<std::string> &keys,
                  const std::vector<std::span<const char>> &values,
                  const ReplicateConfig &config = ReplicateConfig{});

    int upsert(const std::string &key, std::span<const char> value,
               const ReplicateConfig &config = ReplicateConfig{});

    int upsert_from(const std::string &key, void *buffer, size_t size,
                    const ReplicateConfig &config = ReplicateConfig{});

    std::vector<int> batch_upsert_from(
        const std::vector<std::string> &keys,
        const std::vector<void *> &buffers, const std::vector<size_t> &sizes,
        const ReplicateConfig &config = ReplicateConfig{});

    int upsert_parts(const std::string &key,
                     std::vector<std::span<const char>> values,
                     const ReplicateConfig &config = ReplicateConfig{});

    int upsert_batch(const std::vector<std::string> &keys,
                     const std::vector<std::span<const char>> &values,
                     const ReplicateConfig &config = ReplicateConfig{});

    [[nodiscard]] std::string get_hostname() const;

    // Check if a pointer falls within the current hot cache shm mapping
    bool is_hot_cache_ptr(const void *ptr) const {
        auto mapping = current_hot_cache();
        if (!mapping) return false;
        auto p = reinterpret_cast<uintptr_t>(ptr);
        auto base = reinterpret_cast<uintptr_t>(mapping->base);
        return p >= base && p < base + mapping->size;
    }

    int remove(const std::string &key, bool force = false);

    long removeByRegex(const std::string &str, bool force = false);

    long removeAll(bool force = false);

    std::vector<int> batchRemove(const std::vector<std::string> &keys,
                                 bool force = false);

    int isExist(const std::string &key);

    // ExistOptions variants: prefetch runs on the real client holding the
    // SSD tier; the dummy shim only forwards existence checks, so the
    // options are accepted but ignored (with a log) here.
    int isExist(const std::string &key, const ExistOptions &options) override;
    std::vector<int> batchIsExist(const std::vector<std::string> &keys,
                                  const ExistOptions &options) override;

    std::vector<int> batchIsExist(const std::vector<std::string> &keys);

    int probeKey(const std::string &key);

    std::vector<int> batchProbeKey(const std::vector<std::string> &keys,
                                   const GrantLeasePolicy &policy = {});

    int64_t getSize(const std::string &key);

    std::map<std::string, std::vector<Replica::Descriptor>>
    batch_get_replica_desc(const std::vector<std::string> &keys);
    std::vector<Replica::Descriptor> get_replica_desc(const std::string &key);

    std::vector<std::string> batch_replica_clear(
        const std::vector<std::string> &keys,
        const std::string &segment_name = "") override {
        return {};
    }

    int tearDownAll();

    int health_check() override;

    const UUID &client_id() const { return client_id_; }

    // The tenant set by setup_dummy; empty means the RealClient's own.
    const std::string &tenant_id() const { return tenant_id_; }

    // Test only: called with a step name at fixed points of re-registration
    // ("after_local_registered": the fresh allocator segment is registered,
    // the other buffers not yet), so a test can change the RealClient's state
    // at exactly that point.
    void set_test_hook_for_testing(std::function<void(const char *)> hook) {
        std::lock_guard<std::mutex> lock(test_hook_mutex_);
        test_hook_ = std::move(hook);
    }
    // Test only: re-register as if the RealClient had answered
    // CLIENT_NOT_FOUND, while its context is in fact intact.
    void request_reregister_for_testing() {
        reregister_requested_.store(true);
    }
    // Base of the segment the RealClient's buffer allocator for this dummy
    // uses (nullptr without a local buffer). Changes when re-registration
    // retires it.
    void *local_buffer_base() const {
        auto segment = current_local_segment();
        return segment ? segment->base : nullptr;
    }

    tl::expected<UUID, ErrorCode> create_copy_task(
        const std::string &key, const std::vector<std::string> &targets);

    tl::expected<UUID, ErrorCode> create_move_task(const std::string &key,
                                                   const std::string &source,
                                                   const std::string &target);

    tl::expected<QueryTaskResponse, ErrorCode> query_task(const UUID &task_id);

    std::optional<BufferHandle> allocate_client_buffer(size_t size) override;

   private:
    struct PreparedBuffer {
        void *original = nullptr;
        void *dummy = nullptr;
        size_t size = 0;
        std::unique_ptr<BufferHandle> staging;
        bool copy_back = false;
    };

    bool is_device_buffer(void *buffer) const;
    bool is_dummy_shm_buffer(void *buffer, size_t size) const;
    std::optional<size_t> external_buffer_remaining(void *buffer) const;
    bool is_registered_buffer(void *buffer, size_t size) const;
    int register_external_buffer(void *buffer, size_t size);
    int unregister_external_buffer(void *buffer);
#if defined(USE_ASCEND_DIRECT)
    std::optional<size_t> registered_ascend_buffer_remaining(
        void *buffer) const;
#endif
    std::optional<PreparedBuffer> prepare_buffer(void *buffer, size_t size,
                                                 bool copy_to_staging,
                                                 bool copy_back = false);
    std::optional<PreparedBuffer> prepare_ranged_read_buffer(
        void *buffer, std::vector<std::vector<size_t>> &dst_offsets,
        const std::vector<std::vector<size_t>> &sizes);
    bool copy_from_staging(const PreparedBuffer &buffer, size_t size,
                           size_t offset = 0, size_t staging_offset = 0) const;

    struct PreparedMultiBuffers {
        std::vector<PreparedBuffer> buffers;
        std::vector<std::vector<uint64_t>> dummy_buffers;
    };
    std::optional<PreparedMultiBuffers> prepare_multi_buffers(
        const std::vector<std::vector<void *>> &all_buffers,
        const std::vector<std::vector<size_t>> &all_sizes,
        bool copy_to_staging = true, bool copy_back = false);

    struct ExternalBufferRegistration {
        size_t size = 0;
        size_t references = 0;
    };
    using BufferRegistrationMap =
        std::unordered_map<uintptr_t, ExternalBufferRegistration>;
    enum class BufferRegistrationAction { kReject, kFirst, kRetained };
    enum class BufferReleaseAction { kReject, kFinal, kRetained };
    static BufferRegistrationAction retain_buffer_registration(
        BufferRegistrationMap &registrations, uintptr_t base, size_t size);
    static BufferReleaseAction release_buffer_registration(
        BufferRegistrationMap &registrations, uintptr_t base);
    mutable std::mutex registered_external_buffers_mutex_;
    BufferRegistrationMap registered_external_buffers_;

    ErrorCode connect(const std::string &server_address);

    int register_ascend_shm(const ShmHelper::ShmSegment *shm,
                            bool is_local = false);

    int register_shm_via_ipc(const ShmHelper::ShmSegment *shm,
                             bool is_local = false);

#if defined(USE_ASCEND_DIRECT)
    int register_device_buffer_for_reconnect(void *buffer, size_t size);

    int unregister_device_buffer_for_reconnect(void *buffer);

    int reregister_fabric_buffers();

    int reregister_device_buffers();
#endif

    /**
     * @brief Generic RPC invocation helper for single-result operations
     * @tparam ServiceMethod Pointer to WrappedMasterService member function
     * @tparam ReturnType The expected return type of the RPC call
     * @tparam Args Parameter types for the RPC call
     * @param args Arguments to pass to the RPC call
     * @return The result of the RPC call
     */
    template <auto ServiceMethod, typename ReturnType, typename... Args>
    [[nodiscard]] tl::expected<ReturnType, ErrorCode> invoke_rpc(
        Args &&...args);

    /**
     * @brief Generic RPC invocation helper for batch operations
     * @tparam ServiceMethod Pointer to WrappedMasterService member function
     * @tparam ResultType The expected return type of the RPC call
     * @tparam Args Parameter types for the RPC call
     * @param input_size Size of input batch for error handling
     * @param args Arguments to pass to the RPC call
     * @return Vector of results from the batch RPC call
     */
    template <auto ServiceMethod, typename ResultType, typename... Args>
    [[nodiscard]] std::vector<tl::expected<ResultType, ErrorCode>>
    invoke_batch_rpc(size_t input_size, Args &&...args);

    template <auto ServiceMethod, typename... Args>
    int invoke_observed_void_rpc(TransferOperationKind kind,
                                 const char *op_name, size_t bytes, bool batch,
                                 Args &&...args) {
        auto result = execute_timed_operation<tl::expected<void, ErrorCode>>(
            [&]() {
                return invoke_rpc<ServiceMethod, void>(
                    std::forward<Args>(args)...);
            },
            [](const auto &ret) { return ret.has_value(); },
            [&](uint64_t latency_us, const auto &) {
                ObserveTransferMetric(kind, op_name, bytes, latency_us, batch);
            });
        return to_py_ret(result);
    }

    RpcClientPool client_accessor_;
    RpcDrainGuard rpc_drain_;

    // The client identification.
    const UUID client_id_;

    // Mutex to insure the Connect function is atomic.
    mutable Mutex connect_mutex_;
    // The address which is passed to the coro_rpc_client
    std::string client_addr_param_ GUARDED_BY(connect_mutex_);

    // For shared memory management
    ShmHelper *shm_helper_ = nullptr;
    std::string ipc_socket_path_;

    // Sent as the request attachment of every RPC when non-empty, so the
    // RealClient runs it under this tenant (RealClient::DummyRequestTenant).
    // Set by setup_dummy before the first RPC and not changed while set up.
    std::string tenant_id_;
    // Whether the RealClient accepts tenant_id_ (validate_dummy_tenant_
    // internal). An empty tenant needs no check.
    bool owner_accepts_tenant();

    // The segment the RealClient builds this dummy's buffer allocator over
    // (registered with is_local). Allocator-backed BufferHandles keep the
    // segment they point into alive. When a RealClient has lost this dummy's
    // context (restart, or it dropped the dummy), re-registration retires the
    // segment and registers a fresh one: the new allocator then can never hand
    // out an address an outstanding handle still uses, and a handle's release
    // is sent only while its segment is still the current one.
    struct LocalSegment {
        ShmHelper *helper = nullptr;
        void *base = nullptr;
        size_t size = 0;
        ~LocalSegment();
    };

    // What a BufferHandle's release callback reaches the client through.
    // Handles can outlive the DummyClient (Python keeps them after dropping
    // the store); tearDownAll() clears `client` under the exclusive lock, so a
    // later release does nothing, while the handle still holds its mapping.
    struct ReleaseContext {
        std::shared_mutex mutex;
        DummyClient *client = nullptr;
    };
    std::shared_ptr<ReleaseContext> release_ctx_ =
        std::make_shared<ReleaseContext>();
    template <typename Fn>
    static void with_live_client(const std::shared_ptr<ReleaseContext> &ctx,
                                 Fn &&fn) {
        std::shared_lock<std::shared_mutex> lock(ctx->mutex);
        if (ctx->client) fn(*ctx->client);
    }

    // IPC exchanges with the RealClient have a receive deadline, and
    // tearDownAll() shuts the one in progress down, so a stalled peer can
    // neither block teardown nor hold segment frees indefinitely.
    std::mutex ipc_mutex_;
    int active_ipc_fd_ = -1;      // guarded by ipc_mutex_
    bool ipc_cancelled_ = false;  // guarded by ipc_mutex_
    std::chrono::seconds ipc_timeout_{120};
    std::unique_ptr<UdsConnection> open_ipc_connection();
    void close_ipc_connection(std::unique_ptr<UdsConnection> &connection);
    void cancel_ipc();

    // Set once setup_dummy has connected to a RealClient: tearDownAll asks
    // the RealClient to clean up only then (a refused or never-set-up dummy
    // has no RPC pool and nothing remote to clean up).
    std::atomic<bool> session_established_{false};

    std::mutex test_hook_mutex_;
    std::function<void(const char *)> test_hook_;
    void run_test_hook(const char *point);

    // One DummyClient per process may be set up at a time: re-registration
    // works from the process-wide ShmHelper registry and assumes every
    // registered segment is its own. Our engines run one per process (each
    // SGLang or vLLM rank is its own process).
    bool claim_process_slot();
    void release_process_slot();
    int setup_dummy_impl(size_t mem_pool_size, size_t local_buffer_size,
                         const std::string &server_address,
                         const std::string &ipc_socket_path);
    mutable std::mutex local_segment_mutex_;
    std::shared_ptr<LocalSegment> local_segment_;
    std::shared_ptr<LocalSegment> current_local_segment() const;
    std::shared_ptr<LocalSegment> create_local_segment(size_t size);
    // The release function for an allocator-backed buffer at dummy_addr,
    // given the segment that was current before the request; nullopt (after
    // releasing it on the RealClient) when the address is in neither that nor
    // the current segment.
    std::optional<std::function<void()>> allocator_release(
        uint64_t dummy_addr, size_t size,
        const std::shared_ptr<LocalSegment> &before);

    // Hot cache shm mapping (obtained from real client via IPC), tagged with
    // the instance id of the RealClient whose segment it maps. Hot-cache
    // BufferHandles keep the mapping they point into alive, so a mapping
    // replaced after a RealClient restart is unmapped only when the last such
    // handle is released.
    struct HotCacheMapping {
        void *base = nullptr;
        size_t size = 0;
        int fd = -1;
        uint64_t owner_instance_id = 0;
        ~HotCacheMapping();
    };
    mutable std::mutex hot_cache_mutex_;
    std::shared_ptr<HotCacheMapping> hot_cache_;
    std::shared_ptr<HotCacheMapping> current_hot_cache() const;
    void set_hot_cache(std::shared_ptr<HotCacheMapping> mapping);
    std::shared_ptr<HotCacheMapping> request_hot_cache_mapping(
        uint64_t owner_instance_id);

    // Serializes re-registration with this dummy's own shared-memory
    // registration and unregistration.
    std::mutex registration_mutex_;
    // IPC registration that succeeds only if the acknowledging RealClient is
    // instance `expected_instance_id` (unchecked when 0: a RealClient without
    // instance ids). A mismatch also requests re-registration.
    int register_shm_via_ipc_checked(const ShmHelper::ShmSegment *shm,
                                     bool is_local,
                                     uint64_t expected_instance_id);
    // The instance registrations must be acknowledged by: the current one
    // when it reports ids, else 0.
    uint64_t expected_ipc_instance() const {
        return instance_id_supported_.load() ? real_instance_id_.load() : 0;
    }

    // For high availability
    std::thread ping_thread_;
    std::atomic<bool> ping_running_{false};
    std::atomic<bool> last_ping_healthy_{false};
    void ping_thread_main();
    std::atomic<bool> connected_{false};

    // Fast-restart detection: the RealClient's per-process instance id as
    // last seen (0 = unknown), whether that RealClient reports one at all,
    // and a request (set when an RPC is answered CLIENT_NOT_FOUND) to
    // re-register shared memory without waiting for a failed ping.
    std::atomic<uint64_t> real_instance_id_{0};
    std::atomic<bool> instance_id_supported_{false};
    std::atomic<bool> reregister_requested_{false};
    // Outcome of asking the RealClient for its instance id: an id, "this
    // build has no such RPC" (an older RealClient), or a transport failure.
    // Only the first two say anything about which RealClient answers.
    struct InstanceIdProbe {
        enum class Kind { kId, kUnsupported, kUnavailable } kind;
        uint64_t id = 0;
    };
    InstanceIdProbe probe_real_instance_id();
    std::optional<uint64_t> fetch_real_instance_id();
    void request_reregister(ErrorCode error);
    bool reregister_and_restore();

#if defined(USE_ASCEND_DIRECT)
    mutable std::mutex external_fabric_registration_mutex_;
    mutable std::mutex registered_device_buffers_mutex_;
    // Tracks directly mapped Ascend device and Fabric host buffers.
    BufferRegistrationMap registered_device_buffers_;
#endif

    // Ascend physical device id for dummy-real RPC to real, set in setup_dummy
    int32_t device_id_ = 0;

    std::unique_ptr<ClientMetric> metrics_;

    void ObserveTransferMetric(TransferOperationKind kind, const char *op_name,
                               size_t bytes, uint64_t latency_us, bool batch);
};

}  // namespace mooncake
