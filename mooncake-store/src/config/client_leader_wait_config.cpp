#include "config/client_leader_wait_config.h"

#include <glog/logging.h>

#include <cerrno>
#include <cstdlib>
#include <string>

namespace mooncake {

ClientLeaderWaitConfig ClientLeaderWaitConfig::FromEnvironment() {
    ClientLeaderWaitConfig config;
    const char* value = std::getenv("MC_STORE_LEADER_READY_TIMEOUT_S");
    if (value == nullptr || *value == '\0') return config;
    char* end = nullptr;
    errno = 0;
    const long long seconds = std::strtoll(value, &end, 10);
    // At most a day: a larger value is a typo, not a wait.
    if (end == value || *end != '\0' || errno != 0 || seconds <= 0 ||
        seconds > 86400) {
        LOG(WARNING) << "MC_STORE_LEADER_READY_TIMEOUT_S='" << value
                     << "' is not a number of seconds in 1..86400; using "
                     << config.ready_timeout.count() << " s";
        return config;
    }
    config.ready_timeout = std::chrono::seconds(seconds);
    return config;
}

}  // namespace mooncake
