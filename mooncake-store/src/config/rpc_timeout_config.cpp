#include "config/rpc_timeout_config.h"

#include <glog/logging.h>

#include <cstdint>
#include <cstdlib>
#include <optional>
#include <string>

#include "environ.h"
#include "environment_variables.h"

namespace mooncake {
namespace {

// Decimal digits only, at most `max`.
std::optional<uint64_t> ParseCount(const std::string& text, uint64_t max) {
    if (text.empty() || text.size() > 19) return std::nullopt;
    uint64_t value = 0;
    for (const char c : text) {
        if (c < '0' || c > '9') return std::nullopt;
        value = value * 10 + static_cast<uint64_t>(c - '0');
    }
    if (value > max) return std::nullopt;
    return value;
}

}  // namespace

RpcTimeoutConfig RpcTimeoutConfig::FromEnvironment() {
    RpcTimeoutConfig config;
    using Variables = RpcTimeoutEnvironmentVariables;
    if (const auto value = Environ::Read(Variables::MC_RPC_TIMEOUT_MS)) {
        config.request_timeout =
            std::chrono::milliseconds{std::atoll(value->c_str())};
    }
    if (const auto value =
            Environ::Read(Variables::MC_RPC_CONNECT_TIMEOUT_MS)) {
        config.connect_timeout =
            std::chrono::milliseconds{std::atoll(value->c_str())};
    }
    // These two are this fork's: unlike the timeouts above they have no
    // legacy parsing to keep, so a value that is not a plain non-negative
    // count is rejected (logged, override left unset) rather than read as 0,
    // which would quietly turn retries off.
    if (const auto value = Environ::Read(Variables::MC_RPC_CONNECT_RETRIES)) {
        if (const auto retries = ParseCount(*value, UINT32_MAX)) {
            config.connect_retries = static_cast<uint32_t>(*retries);
        } else {
            LOG(ERROR) << "MC_RPC_CONNECT_RETRIES='" << *value
                       << "' is not a count of retries; ignored";
        }
    }
    if (const auto value =
            Environ::Read(Variables::MC_RPC_RECONNECT_WAIT_MS)) {
        if (const auto wait = ParseCount(*value, 3600 * 1000)) {
            config.reconnect_wait = std::chrono::milliseconds{*wait};
        } else {
            LOG(ERROR) << "MC_RPC_RECONNECT_WAIT_MS='" << *value
                       << "' is not a number of milliseconds; ignored";
        }
    }
    return config;
}

}  // namespace mooncake
