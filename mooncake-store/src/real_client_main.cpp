#include <gflags/gflags.h>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <ylt/coro_rpc/coro_rpc_server.hpp>

#include "allocator_status.h"
#include "client_service.h"
#include "common.h"
#include "config.h"
#include "common/byte_size.h"
#include "glog_compat.h"
#include "real_client.h"
#include "uds_transport.h"
#include "version.h"

using namespace mooncake;

DEFINE_string(host, "0.0.0.0", "Local hostname");
DEFINE_string(metadata_server, "http://127.0.0.1:8080/metadata",
              "Metadata server connection string");
DEFINE_string(device_names, "", "Device names");
DEFINE_string(master_server_address, "127.0.0.1:50051",
              "Master server address");
DEFINE_string(protocol, "tcp", "Protocol");
DEFINE_int32(port, 50052, "Real Client service port");
DEFINE_string(global_segment_size, "4 GB", "Size of global segment");
DEFINE_string(local_buffer_size, "0", "Size of local buffer (e.g., 16MB, 1GB)");
DEFINE_int32(threads, 1, "Number of threads for client service");
DEFINE_string(tenant_id, "default", "Tenant identifier");
DEFINE_bool(enable_offload, false, "Enable offload availability");
DEFINE_bool(start_offload_rpc_server, true,
            "Expose TCP RPC for disk-tier reads "
            "(batch_get_offload_object / release_offload_buffer). "
            "Effective only when --enable_offload is true. "
            "Disable for a write-only owner.");
DEFINE_string(ipc_socket_path, "",
              "Unix socket used to receive shared-memory fds from dummy "
              "clients. A path starting with '/' creates a filesystem socket "
              "(e.g. /run/mooncake/client.sock) that other pods on the node "
              "can reach through a shared mount. Empty falls back to env "
              "MOONCAKE_IPC_SOCKET_PATH, then to the abstract socket "
              "@mooncake_client_<port>.sock.");
DEFINE_string(ipc_socket_mode, "0660",
              "Octal permission mode applied to a filesystem "
              "--ipc_socket_path. Ignored for abstract sockets.");
DECLARE_bool(enable_http_server);
DECLARE_int32(http_port);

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
}  // namespace mooncake

int main(int argc, char *argv[]) {
    // Attention !!!
    // Initialization of ResourceTracker must be the most earliest.
    // Otherwise, the main thread will not apply signal mask before other
    // spawning threads, leading to missing signal processing.
    mooncake::ResourceTracker::getInstance();

    gflags::SetVersionString(mooncake::MOONCAKE_DISPLAY_VERSION);
    gflags::ParseCommandLineFlags(&argc, &argv, true);
    if (!FLAGS_log_dir.empty()) {
        // MC_LOG_DIR may have initialized glog (and set FLAGS_log_dir) from
        // a static initializer before main — see glog_compat.h.
        mooncake::InitGoogleLoggingOnce(argv[0]);
    }
    mooncake::LogAllocatorStatus();
    mooncake::InstallAllocatorStatsCollector();

    LOG(INFO) << "Mooncake real client version: "
              << mooncake::MOONCAKE_DISPLAY_VERSION;

    size_t global_segment_size = string_to_byte_size(FLAGS_global_segment_size);
    size_t local_buffer_size = string_to_byte_size(FLAGS_local_buffer_size);
#ifdef USE_ASCEND_DIRECT
    // just set to true, does not affect GPU process.
    globalConfig().ascend_agent_mode = true;
#endif

    std::string ipc_socket_path = FLAGS_ipc_socket_path;
    if (ipc_socket_path.empty()) {
        const char *env_path = std::getenv("MOONCAKE_IPC_SOCKET_PATH");
        if (env_path != nullptr) ipc_socket_path = env_path;
    }
    if (ipc_socket_path.empty()) {
        ipc_socket_path =
            "@mooncake_client_" + std::to_string(FLAGS_port) + ".sock";
    }

    char *mode_end = nullptr;
    unsigned long ipc_socket_mode =
        std::strtoul(FLAGS_ipc_socket_mode.c_str(), &mode_end, 8);
    if (FLAGS_ipc_socket_mode.empty() || *mode_end != '\0' ||
        ipc_socket_mode > 0777) {
        LOG(FATAL) << "Invalid --ipc_socket_mode '" << FLAGS_ipc_socket_mode
                   << "': expected an octal mode such as 0660";
        return -1;
    }

    if (isFilesystemUdsPath(ipc_socket_path)) {
        LOG(INFO) << "IPC socket: filesystem path " << ipc_socket_path
                  << " (mode " << FLAGS_ipc_socket_mode << ")";
    } else {
        LOG(INFO) << "IPC socket: abstract name " << ipc_socket_path;
    }

    auto client_inst = RealClient::create();
    {
        char id_str[17];
        snprintf(id_str, sizeof(id_str), "%016llx",
                 static_cast<unsigned long long>(client_inst->instance_id()));
        LOG(INFO) << "Real client instance id: " << id_str;
    }
    client_inst->set_ipc_socket_mode(
        static_cast<unsigned int>(ipc_socket_mode));
    auto res = client_inst->setup_internal(
        FLAGS_host, FLAGS_metadata_server, global_segment_size,
        local_buffer_size, FLAGS_protocol, FLAGS_device_names,
        FLAGS_master_server_address, nullptr, ipc_socket_path, FLAGS_port,
        FLAGS_enable_offload, FLAGS_start_offload_rpc_server, "",
        FLAGS_tenant_id, FLAGS_enable_http_server, FLAGS_http_port);
    if (!res) {
        LOG(FATAL) << "Failed to setup client: " << toString(res.error());
        return -1;
    }

    if (client_inst->start_dummy_client_monitor()) {
        LOG(FATAL) << "Failed to start dummy client monitor thread";
        return -1;
    }

    auto rpc_bind_host = getHostNameWithoutPort(FLAGS_host);
    coro_rpc::coro_rpc_server server(FLAGS_threads, FLAGS_port, rpc_bind_host);
    RegisterClientRpcService(server, *client_inst);

    LOG(INFO) << "Starting real client service on " << rpc_bind_host << ":"
              << FLAGS_port;

    return server.start();
}
