#pragma once

#include <optional>

#include "ha/ha_types.h"

namespace mooncake {
namespace ha {

// What a store client does with a master view it read from the HA backend
// (the leader monitor's watch, or the heartbeat after failed pings).
enum class LeaderViewAction {
    // Stay on the current master and keep its view.
    kKeep,
    // Connect to the view's master and record the view.
    kConnect,
};

// `view_version` is the etcd revision at which the master_view key was
// created. It orders views only within one etcd data directory: an etcd
// replaced by an empty one (a stateless member that restarted, a restored
// backup) restarts revisions near 1, so a newer leader can carry a lower
// version than the one a client last saw. The etcd cluster id does not tell
// the two apart either: a member bootstrapped again with the same name, peer
// URLs and initial-cluster-token gets the same member and cluster id.
//
// So a lower version is treated as stale only while the current master is
// answering pings (the race the ordering exists for: a monitor holding an
// older read than the one the heartbeat path installed). Once the current
// master stops answering, the view the backend serves now wins, whatever its
// version. A view naming the current master's address is (re)connected to
// unless it is the current view and the master answers.
inline LeaderViewAction DecideLeaderViewAction(
    const std::optional<MasterView>& current, const MasterView& target,
    bool current_answering) {
    if (!current.has_value()) return LeaderViewAction::kConnect;
    if (target.leader_address == current->leader_address) {
        return target.view_version == current->view_version &&
                       current_answering
                   ? LeaderViewAction::kKeep
                   : LeaderViewAction::kConnect;
    }
    if (target.view_version < current->view_version && current_answering) {
        return LeaderViewAction::kKeep;
    }
    return LeaderViewAction::kConnect;
}

}  // namespace ha
}  // namespace mooncake
