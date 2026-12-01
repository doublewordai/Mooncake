#include "config/rpc_timeout_config.h"

#include <glog/logging.h>

#include <cerrno>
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

// An optional '-', then decimal digits, within int64.
std::optional<int64_t> ParseMillis(const std::string& text) {
    if (text.empty() || text.size() > 20) return std::nullopt;
    size_t i = text[0] == '-' ? 1 : 0;
    if (i == text.size()) return std::nullopt;
    for (size_t j = i; j < text.size(); ++j)
        if (text[j] < '0' || text[j] > '9') return std::nullopt;
    errno = 0;
    char* end = nullptr;
    const long long v = std::strtoll(text.c_str(), &end, 10);
    if (errno != 0 || *end != '\0') return std::nullopt;
    return static_cast<int64_t>(v);
}

}  // namespace

RpcTimeoutConfig RpcTimeoutConfig::FromEnvironment() {
    RpcTimeoutConfig config;
    using Variables = RpcTimeoutEnvironmentVariables;
    // Whole milliseconds (negative: no per-request timer). Anything else is
    // logged and ignored, leaving the caller's default, rather than read by
    // atoll as 0 or a numeric prefix ("1s" was 1 ms).
    if (const auto value = Environ::Read(Variables::MC_RPC_TIMEOUT_MS)) {
        if (const auto ms = ParseMillis(*value)) {
            config.request_timeout = std::chrono::milliseconds{*ms};
        } else {
            LOG(ERROR) << "MC_RPC_TIMEOUT_MS='" << *value
                       << "' is not a whole number of milliseconds; ignored";
        }
    }
    if (const auto value =
            Environ::Read(Variables::MC_RPC_CONNECT_TIMEOUT_MS)) {
        if (const auto ms = ParseMillis(*value)) {
            config.connect_timeout = std::chrono::milliseconds{*ms};
        } else {
            LOG(ERROR) << "MC_RPC_CONNECT_TIMEOUT_MS='" << *value
                       << "' is not a whole number of milliseconds; ignored";
        }
    }
    // A value that is not a plain non-negative count is rejected (logged,
    // override left unset) rather than read as 0, which would quietly turn
    // retries off.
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
