#pragma once

#include <chrono>
#include <cstdint>
#include <optional>

namespace mooncake {

struct RpcTimeoutConfig {
    // An absent override leaves the caller's connection policy unchanged.
    std::optional<std::chrono::milliseconds> request_timeout;
    std::optional<std::chrono::milliseconds> connect_timeout;
    // The master client's foreground pool only (the HA control pools always
    // make one bounded attempt): connect attempts after the first, and the
    // wait between attempts (MC_RPC_CONNECT_RETRIES,
    // MC_RPC_RECONNECT_WAIT_MS; plain non-negative integers, anything else is
    // ignored with an error). A call to a leader that has gone spends up to
    // (1 + retries) x connect_timeout + retries x wait in that pool before it
    // fails: an address that refuses fails each attempt at once, but one that
    // drops SYNs (a deleted pod IP) holds each attempt for the connect
    // timeout, so retries = 0 bounds the call only together with
    // MC_RPC_CONNECT_TIMEOUT_MS (the pool's default is 30 s).
    std::optional<uint32_t> connect_retries;
    std::optional<std::chrono::milliseconds> reconnect_wait;

    static RpcTimeoutConfig FromEnvironment();
};

}  // namespace mooncake
