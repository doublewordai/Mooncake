// Secure-mode authentication of the store's coro_rpc requests.
//
// Each request carries, as its coro_rpc request attachment, a control_auth tag
// bound to the function it calls (its route key), to a digest of its
// arguments (RpcArgsDigest), so a tag lifted from a suppressed request cannot
// carry other arguments to the same function, and to the server it is for
// (RpcServerId), so it cannot be replayed to another master or seat sharing
// the key. control_auth refuses tags made before the server's process
// started, so a request captured before a restart cannot be replayed to the
// restarted server either. Every handler registered
// through RpcWorkerPool::Register or RpcRegistrar is wrapped in AuthedHandler,
// which checks the tag before the handler body runs and answers a request
// without a valid one with kUnauthenticated. Clients add the tag in
// RpcSendRequest. Nothing here is compiled without -DWITH_SECURE_KV=ON, and
// nothing is installed unless secure mode (MC_SECURE_MODE) is on.

#pragma once

#include <async_simple/coro/Lazy.h>

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <utility>
#include <vector>

#include <ylt/coro_io/coro_io.hpp>
#include <ylt/coro_rpc/coro_rpc_client.hpp>
#include <ylt/coro_rpc/coro_rpc_server.hpp>
#include <ylt/struct_pack.hpp>
#include <ylt/util/type_traits.h>

// Hidden: each module that links this (engine.so, _store.so) keeps its own
// copy of the secure code and its state (SECURE_KV.md, "One copy per module").
#pragma GCC visibility push(hidden)

namespace mooncake {
namespace secure {

// The coro_rpc error code of a refused request.
constexpr uint16_t kUnauthenticated = 401;

// Whether requests are tagged and checked (MC_SECURE_MODE on).
bool RpcAuthEnabled();
// For servers: like RpcAuthEnabled, but aborts the process if secure mode is
// on without a usable key, so a misconfigured server never starts serving.
bool RpcAuthEnabledForServer();

// True (and logs why) in secure mode: a listener with no authentication,
// such as the HTTP metadata server, which serves and accepts segment
// descriptors (rkeys included) from anyone, must not start.
bool RefuseUnauthenticatedListener(const char *what);

// The address an unauthenticated HTTP server binds to: the master's
// admin/metrics server (MasterAdminServer: /metrics, key queries,
// remove_all, drain jobs, tenant quotas) and the store client's (health,
// metrics). In secure mode it is loopback-only: 127.0.0.1, or
// MC_SECURE_ADMIN_BIND if set. Off, `requested` is returned unchanged. Read
// once per call, at server construction; `what` names the server in the log.
std::string AdminBindHost(const std::string &requested,
                          const char *what = "admin/metrics HTTP server");

// Prometheus text for control-auth's replay cache (entries, capacity, tags
// refused as replayed or for want of room), empty when secure mode is off.
std::string ControlAuthMetricsText();

// The server a request is for, as the client names it from the host and
// port it dialed: "<ip>:<port>" for an IP literal (normalised: IPv4 in dotted
// form, IPv6 in brackets), "*:<port>" for a host name, which the client cannot
// pin to one address. "*" (any server) when MC_SECURE_RPC_BIND_SERVER=0, for
// clients that reach servers through address translation (a Kubernetes
// Service), where the server sees another address than the client dialed.
std::string RpcServerIdForTarget(std::string_view host, std::string_view port);
// The id a server answers to on a connection whose local end is `address`:
// "<ip>:<port>" (an IPv4-mapped IPv6 address in IPv4 form).
std::string RpcServerIdOfEndpoint(const asio::ip::address &address,
                                  uint32_t port);
// Whether a request naming `id` is for the server whose id is `local_id`:
// the same id, "*:<its port>", or "*".
bool RpcServerIdMatches(std::string_view id, std::string_view local_id);

// The attachment for a call of `func_id` whose arguments have digest
// `args_digest` (RpcArgsDigest), to server `server_id`: a tag, the wire
// version, then the server id. Empty without a usable key.
std::string MakeRpcToken(uint32_t func_id, std::string_view args_digest,
                         std::string_view server_id);
// The checks of CheckRpcTokenOrThrow that need neither the arguments nor the
// MAC (tag size, magic, timestamp, process start; the server id), so a
// hopeless request is refused before its arguments are hashed. Throws
// coro_rpc::rpc_error{kUnauthenticated}.
void PrecheckRpcTokenOrThrow(std::string_view attachment,
                             std::string_view local_id);
// Throws coro_rpc::rpc_error{kUnauthenticated} unless `attachment` is a valid,
// fresh, unreplayed tag for `func_id` and `args_digest`, made for this server
// (`local_id`, RpcServerIdOfEndpoint of the connection's local end).
void CheckRpcTokenOrThrow(std::string_view attachment, uint32_t func_id,
                          std::string_view args_digest,
                          std::string_view local_id);
// The format of a request's attachment: tag | wire version | server id.
// Every Mooncake process of one store cluster must run the same wire version
// (or a build that accepts both, during a rolling update); see SECURE_KV.md.
constexpr uint8_t kRpcWireVersion = 1;

// What a tag covers: the wire version, the route key, the arguments'
// digest, the server id.
std::string RpcBound(uint32_t func_id, std::string_view args_digest,
                     std::string_view server_id,
                     uint8_t wire_version = kRpcWireVersion);

// Incremental SHA-256 (rpc_auth.cpp, so OpenSSL stays out of this header).
class Sha256 {
   public:
    Sha256();
    ~Sha256();
    Sha256(const Sha256 &) = delete;
    Sha256 &operator=(const Sha256 &) = delete;
    void Update(std::string_view data);
    std::string Final();  // 32 bytes

   private:
    void *ctx_;
};

namespace detail {

// ylt reports the parameters of a function that takes none as void.
template <auto Method>
using HandlerParams = std::conditional_t<
    std::is_void_v<::util::function_parameters_t<decltype(Method)>>,
    std::tuple<>, ::util::function_parameters_t<decltype(Method)>>;

template <typename T>
struct LazyValue {
    using type = T;
};
template <typename T>
struct LazyValue<async_simple::coro::Lazy<T>> {
    using type = T;
};
template <auto Method>
using Returned = ::util::function_return_type_t<decltype(Method)>;
template <auto Method>
using HandlerResult = typename LazyValue<Returned<Method>>::type;

// Keeps handlers registered without an owner alive for the process: the
// router holds only raw pointers to them, as it does to the services.
void KeepForever(std::shared_ptr<void> handler);

}  // namespace detail

namespace detail {

// One argument, struct_pack-serialized as the parameter type the server
// deserializes it into (converting first if the caller passed another type),
// length-prefixed.
template <typename Param, typename Arg>
void HashArg(Sha256 &h, const Arg &arg) {
    using T = std::remove_cv_t<std::remove_reference_t<Param>>;
    const T &value = arg;
    const auto bytes = struct_pack::serialize<std::string>(value);
    const uint64_t n = bytes.size();
    h.Update(std::string_view(reinterpret_cast<const char *>(&n), sizeof(n)));
    h.Update(bytes);
}

template <auto Method, typename... Args, size_t... I>
std::string ArgsDigest(std::index_sequence<I...>, const Args &...args) {
    using P = HandlerParams<Method>;
    static_assert(sizeof...(Args) == std::tuple_size_v<P>,
                  "an RPC must pass exactly its method's parameters");
    Sha256 h;
    (HashArg<std::tuple_element_t<I, P>>(h, args), ...);
    return h.Final();
}

}  // namespace detail

// SHA-256 over a call's arguments as Method's parameter types, each
// struct_pack-serialized: what the client sends and the server receives
// serialize the same, so both sides compute the same digest. Every type an
// authenticated RPC takes must serialize deterministically from its value
// (no unordered containers).
template <auto Method, typename... Args>
std::string RpcArgsDigest(const Args &...args) {
    return detail::ArgsDigest<Method>(
        std::index_sequence_for<Args...>{}, args...);
}

// `params` belong to the awaiting AuthedHandler::Handle's frame, which
// outlives this coroutine.
template <auto Method, typename... Params>
async_simple::coro::Lazy<void> CheckCurrentRequest(const Params &...params) {
    auto *ctx = co_await coro_rpc::get_context_in_coro();
    const std::string_view attachment = ctx->get_request_attachment();
    const auto local = ctx->get_local_endpoint();
    const std::string local_id =
        RpcServerIdOfEndpoint(local.address, local.port);
    // Cheap checks first: no hashing for a malformed, stale or misdirected
    // tag.
    PrecheckRpcTokenOrThrow(attachment, local_id);
    const std::string digest = RpcArgsDigest<Method>(params...);
    CheckRpcTokenOrThrow(attachment, coro_rpc::func_id<Method>(), digest,
                         local_id);
}

// Calls Method on a service as the handler coro_rpc would have registered.
template <auto Method, typename Service,
          typename Params = detail::HandlerParams<Method>>
class DirectInvoker;

template <auto Method, typename Service, typename... Params>
class DirectInvoker<Method, Service, std::tuple<Params...>> {
    using Ret = detail::Returned<Method>;
    using Result = detail::HandlerResult<Method>;

   public:
    explicit DirectInvoker(Service *service) : service_(service) {}

    async_simple::coro::Lazy<Result> Handle(Params... params) {
        if constexpr (coro_io::is_lazy_v<Ret>) {
            if constexpr (std::is_void_v<Result>) {
                co_await(service_->*Method)(std::move(params)...);
            } else {
                co_return co_await(service_->*Method)(std::move(params)...);
            }
        } else if constexpr (std::is_void_v<Result>) {
            (service_->*Method)(std::move(params)...);
            co_return;
        } else {
            co_return(service_->*Method)(std::move(params)...);
        }
    }

   private:
    Service *service_;
};

// Checks the request's tag, then runs Inner's handler for Method.
template <auto Method, typename Inner,
          typename Params = detail::HandlerParams<Method>>
class AuthedHandler;

template <auto Method, typename Inner, typename... Params>
class AuthedHandler<Method, Inner, std::tuple<Params...>> {
    using Result = detail::HandlerResult<Method>;

   public:
    explicit AuthedHandler(std::shared_ptr<Inner> inner)
        : inner_(std::move(inner)) {}

    async_simple::coro::Lazy<Result> Handle(Params... params) {
        co_await CheckCurrentRequest<Method>(params...);
        if constexpr (std::is_void_v<Result>) {
            co_await inner_->Handle(std::move(params)...);
        } else {
            co_return co_await inner_->Handle(std::move(params)...);
        }
    }

   private:
    std::shared_ptr<Inner> inner_;
};

// Registers Inner's handler for Method behind AuthedHandler, under Method's
// route key, and returns true; returns false (registering nothing) when
// secure mode is off. `keep` owns the wrapper.
template <auto Method, typename Inner>
bool RegisterAuthed(coro_rpc::coro_rpc_server &server,
                    std::shared_ptr<Inner> inner,
                    std::vector<std::shared_ptr<void>> &keep) {
    if (!RpcAuthEnabledForServer()) return false;
    using Handler = AuthedHandler<Method, Inner>;
    auto handler = std::make_shared<Handler>(std::move(inner));
    server.register_handler<&Handler::Handle>(handler.get(),
                                              coro_rpc::func_id<Method>());
    keep.push_back(std::move(handler));
    return true;
}

// The direct-registration counterpart: what server.register_handler<Methods
// ...>(service) would register, each behind AuthedHandler.
template <auto... Methods, typename Service>
bool RegisterDirectAuthed(coro_rpc::coro_rpc_server &server,
                          Service *service) {
    if (!RpcAuthEnabledForServer()) return false;
    std::vector<std::shared_ptr<void>> keep;
    (RegisterAuthed<Methods>(
         server, std::make_shared<DirectInvoker<Methods, Service>>(service),
         keep),
     ...);
    for (auto &h : keep) detail::KeepForever(std::move(h));
    return true;
}

// client.send_request<Method>(args...) with a tag for Method and these
// arguments attached. The tag lives in this coroutine's frame until the
// request is written.
template <auto Method, typename... Args>
auto SendAuthedRequest(coro_rpc::coro_rpc_client &client, Args &&...args)
    -> decltype(client.template send_request<Method>(
        std::forward<Args>(args)...)) {
    const std::string token = MakeRpcToken(
        coro_rpc::func_id<Method>(), RpcArgsDigest<Method>(args...),
        RpcServerIdForTarget(client.get_host(), client.get_port()));
    co_return co_await client.template send_request_with_attachment<Method>(
        std::string_view(token), std::forward<Args>(args)...);
}

}  // namespace secure
}  // namespace mooncake

#pragma GCC visibility pop
