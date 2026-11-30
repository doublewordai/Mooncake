#pragma once

#include <chrono>

namespace mooncake {

// How long a store client waits, while it sets up in HA mode, for the HA
// backend to publish a ready master view before setup fails. A cold master
// (restoring a snapshot and replaying the OpLog) can take well over a minute
// to publish one.
//
//   MC_STORE_LEADER_READY_TIMEOUT_S  seconds, a positive integer (default
//                                    180). Anything else is ignored with a
//                                    warning and the default applies.
struct ClientLeaderWaitConfig {
    static constexpr std::chrono::seconds kDefaultReadyTimeout{180};
    std::chrono::seconds ready_timeout{kDefaultReadyTimeout};

    static ClientLeaderWaitConfig FromEnvironment();
};

}  // namespace mooncake
