#include "rpc_auth.h"

#include <glog/logging.h>
#include <openssl/evp.h>

#include <cstdlib>
#include <mutex>
#include <optional>

#include "control_auth.h"

namespace mooncake {
namespace secure {
namespace {

namespace ca = control_auth;

}  // namespace

// A server id is at most "[" + 45-char IPv6 + "]:" + 5-digit port.
constexpr size_t kMaxServerIdSize = 64;

std::string RpcBound(uint32_t func_id, std::string_view args_digest,
                     std::string_view server_id, uint8_t wire_version) {
    std::string b(1, static_cast<char>(wire_version));
    b.append(4, '\0');
    for (int i = 4; i >= 1; --i) {
        b[i] = static_cast<char>(func_id & 0xff);
        func_id >>= 8;
    }
    b.append(args_digest);
    b.push_back(static_cast<char>(server_id.size()));
    b.append(server_id);
    return b;
}

namespace {

bool BindServerEnabled() {
    static const bool enabled = [] {
        const char *v = std::getenv("MC_SECURE_RPC_BIND_SERVER");
        if (!v || !*v) return true;
        const std::string s(v);
        if (s == "0" || s == "false" || s == "off" || s == "no") {
            LOG(WARNING) << "MC_SECURE_RPC_BIND_SERVER=" << s
                         << ": RPC tags are not bound to the server they are "
                            "for and can be replayed to another server "
                            "sharing the key within the skew window";
            return false;
        }
        return true;
    }();
    return enabled;
}

// tag | wire version (1 byte) | server id
std::optional<uint8_t> WireVersionOf(std::string_view attachment) {
    if (attachment.size() <= ca::kTagSize) return std::nullopt;
    return static_cast<uint8_t>(attachment[ca::kTagSize]);
}

std::string_view ServerIdOf(std::string_view attachment) {
    return attachment.size() > ca::kTagSize + 1
               ? attachment.substr(ca::kTagSize + 1)
               : std::string_view();
}

// The wire versions this build accepts. A release that changes the format
// keeps accepting the previous version for one release, so a store whose
// processes roll at different times keeps working (SECURE_KV.md).
bool AcceptedWireVersion(uint8_t v) { return v == kRpcWireVersion; }

[[noreturn]] void Refuse(uint32_t func_id, const char *why) {
    LOG_EVERY_N(WARNING, 100)
        << "Refused unauthenticated RPC (route key " << func_id << "): " << why;
    throw coro_rpc::rpc_error{
        coro_rpc::err_code{static_cast<coro_rpc::errc>(kUnauthenticated)},
        std::string("unauthenticated: ") + why};
}

}  // namespace

std::string RpcServerIdOfEndpoint(const asio::ip::address &address,
                                  uint32_t port) {
    asio::ip::address a = address;
    if (a.is_v6() && a.to_v6().is_v4_mapped()) {
        a = asio::ip::make_address_v4(asio::ip::v4_mapped, a.to_v6());
    }
    if (a.is_v6()) return "[" + a.to_string() + "]:" + std::to_string(port);
    return a.to_string() + ":" + std::to_string(port);
}

std::string RpcServerIdForTarget(std::string_view host, std::string_view port) {
    if (!BindServerEnabled()) return "*";
    std::string h(host);
    if (h.size() > 2 && h.front() == '[' && h.back() == ']') {
        h = h.substr(1, h.size() - 2);
    }
    char *end = nullptr;
    const std::string p(port);
    const unsigned long n = std::strtoul(p.c_str(), &end, 10);
    if (p.empty() || *end != '\0' || n == 0 || n > 65535) return "*";
    asio::error_code ec;
    const auto address = asio::ip::make_address(h, ec);
    if (ec) return "*:" + std::to_string(n);
    return RpcServerIdOfEndpoint(address, static_cast<uint32_t>(n));
}

bool RpcServerIdMatches(std::string_view id, std::string_view local_id) {
    if (id == "*" || id == local_id) return true;
    const size_t colon = local_id.rfind(':');
    return colon != std::string_view::npos && id.size() > 2 &&
           id.substr(0, 2) == "*:" && id.substr(1) == local_id.substr(colon);
}

Sha256::Sha256() : ctx_(EVP_MD_CTX_new()) {
    auto *c = static_cast<EVP_MD_CTX *>(ctx_);
    CHECK(c && EVP_DigestInit_ex(c, EVP_sha256(), nullptr) == 1);
}

Sha256::~Sha256() { EVP_MD_CTX_free(static_cast<EVP_MD_CTX *>(ctx_)); }

void Sha256::Update(std::string_view data) {
    CHECK(EVP_DigestUpdate(static_cast<EVP_MD_CTX *>(ctx_), data.data(),
                           data.size()) == 1);
}

std::string Sha256::Final() {
    std::string out(32, '\0');
    unsigned int n = 0;
    CHECK(EVP_DigestFinal_ex(static_cast<EVP_MD_CTX *>(ctx_),
                             reinterpret_cast<unsigned char *>(out.data()),
                             &n) == 1 &&
          n == 32);
    return out;
}

namespace {

// Secure mode authenticates coro_rpc over TCP only: over RDMA (YLT's ib
// socket) a connection's local endpoint is {address, QP number}, not the
// listening port, so no request could name its server (RpcServerId). Fail
// at start rather than refuse every call.
void RefuseRdmaRpc() {
    // Read on every call (cheap beside the HMAC), as the RPC clients read it.
    const char *v = std::getenv("MC_RPC_PROTOCOL");
    if (v && std::string_view(v) == "rdma") {
        LOG(FATAL) << "Secure mode (MC_SECURE_MODE) does not support "
                      "MC_RPC_PROTOCOL=rdma: store RPCs are authenticated "
                      "over TCP only; unset MC_RPC_PROTOCOL";
    }
}

}  // namespace

bool RpcAuthEnabled() {
    if (!ca::Enabled()) return false;
    RefuseRdmaRpc();
    return true;
}

bool RpcAuthEnabledForServer() {
    if (!ca::Enabled()) return false;
    RefuseRdmaRpc();
    if (!ca::Ready()) {
        LOG(FATAL) << "Secure mode (MC_SECURE_MODE) is on but has no usable "
                      "key ("
                   << ca::ConfigError() << "); refusing to serve RPC";
    }
    return true;
}

bool RefuseUnauthenticatedListener(const char *what) {
    if (!ca::Enabled()) return false;
    LOG(ERROR) << "Secure mode (MC_SECURE_MODE) refuses to start the "
               << what << ": it has no authentication";
    return true;
}

std::string AdminBindHost(const std::string &requested, const char *what) {
    if (!ca::Enabled()) return requested;
    std::string host = "127.0.0.1";
    if (const char *v = std::getenv("MC_SECURE_ADMIN_BIND"); v && *v)
        host = v;
    if (host != requested)
        LOG(WARNING) << "Secure mode: the " << what << " binds to " << host
                     << ", not " << requested
                     << " (it is unauthenticated; set MC_SECURE_ADMIN_BIND to "
                        "choose)";
    return host;
}

std::string ControlAuthMetricsText() {
    if (!ca::Enabled()) return {};
    const auto st = ca::GetReplayCacheStats();
    std::string out;
    out +=
        "# HELP mooncake_control_auth_replay_cache_entries Control-auth "
        "tags held by the replay cache\n"
        "# TYPE mooncake_control_auth_replay_cache_entries gauge\n"
        "mooncake_control_auth_replay_cache_entries " +
        std::to_string(st.entries) + "\n";
    out +=
        "# HELP mooncake_control_auth_replay_cache_capacity Tags the replay "
        "cache can hold (MC_CONTROL_AUTH_REPLAY_CAPACITY)\n"
        "# TYPE mooncake_control_auth_replay_cache_capacity gauge\n"
        "mooncake_control_auth_replay_cache_capacity " +
        std::to_string(st.capacity) + "\n";
    out +=
        "# HELP mooncake_control_auth_refused_total Control-auth tags "
        "refused by the replay cache\n"
        "# TYPE mooncake_control_auth_refused_total counter\n"
        "mooncake_control_auth_refused_total{reason=\"replayed\"} " +
        std::to_string(st.replayed_total) +
        "\n"
        "mooncake_control_auth_refused_total{reason=\"cache_full\"} " +
        std::to_string(st.overloaded_total) + "\n";
    return out;
}

std::string MakeRpcToken(uint32_t func_id, std::string_view args_digest,
                         std::string_view server_id) {
    if (server_id.size() > kMaxServerIdSize) server_id = "*";
    std::string tag = ca::MakeTag(ca::Domain::kRpcRequest,
                                  RpcBound(func_id, args_digest, server_id));
    if (tag.empty()) {
        LOG_EVERY_N(ERROR, 1000)
            << "Secure mode has no usable key (" << ca::ConfigError()
            << "); RPC requests go untagged and will be refused";
        return tag;
    }
    tag.push_back(static_cast<char>(kRpcWireVersion));
    tag.append(server_id);
    return tag;
}

void PrecheckRpcTokenOrThrow(std::string_view attachment,
                             std::string_view local_id) {
    const auto verdict = ca::PrecheckTag(attachment.substr(0, ca::kTagSize));
    if (verdict != ca::Verdict::kOk) Refuse(0, ca::VerdictName(verdict));
    const auto version = WireVersionOf(attachment);
    if (!version || !AcceptedWireVersion(*version)) {
        Refuse(0, "unsupported RPC tag wire version");
    }
    const std::string_view id = ServerIdOf(attachment);
    if (id.empty() || id.size() > kMaxServerIdSize) {
        Refuse(0, "tag names no server");
    }
    if (!RpcServerIdMatches(id, local_id)) {
        Refuse(0, "tag made for another server");
    }
}

void CheckRpcTokenOrThrow(std::string_view attachment, uint32_t func_id,
                          std::string_view args_digest,
                          std::string_view local_id) {
    const auto version = WireVersionOf(attachment);
    if (!version || !AcceptedWireVersion(*version)) {
        Refuse(func_id, "unsupported RPC tag wire version");
    }
    const std::string_view id = ServerIdOf(attachment);
    if (id.empty() || id.size() > kMaxServerIdSize ||
        !RpcServerIdMatches(id, local_id)) {
        Refuse(func_id, "tag made for another server");
    }
    auto verdict = ca::VerifyTag(ca::Domain::kRpcRequest,
                                 attachment.substr(0, ca::kTagSize),
                                 RpcBound(func_id, args_digest, id, *version));
    if (verdict == ca::Verdict::kOk) return;
    Refuse(func_id, ca::VerdictName(verdict));
}

namespace detail {
void KeepForever(std::shared_ptr<void> handler) {
    static std::mutex mu;
    static auto *kept = new std::vector<std::shared_ptr<void>>();
    std::lock_guard<std::mutex> lock(mu);
    kept->push_back(std::move(handler));
}
}  // namespace detail

}  // namespace secure
}  // namespace mooncake
