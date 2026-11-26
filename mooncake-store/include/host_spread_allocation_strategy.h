#pragma once

// Host-spread replica placement (DW-1288).
//
// The store's strategies guarantee only that a slice's replicas sit in
// different segments. A host usually serves several segments (one per engine
// process: a 4-GPU worker mounts four), so a second replica often lands on
// the same host as the first and is lost with it. This decorator places each
// further replica on a host that holds none of the slice's replicas yet.
//
// It wraps whichever strategy the master is configured with and is enabled by
// MC_STORE_REPLICA_HOST_SPREAD=1 (CreateAllocationStrategy); unset, the
// master's strategy is used unwrapped. Placement stays best effort, as for the
// wrapped strategy: when fewer hosts than replicas have room, the put gets
// fewer replicas, never two on one host. A segment's host is its name up to
// the last ':' (segments are named "<host>:<port>"); a name without a ':' is
// its own host.

#include <cstdlib>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include <glog/logging.h>

#include "allocation_strategy.h"
#include "segment.h"  // ScopedAllocatorAccess (only declared in allocation_strategy.h)

namespace mooncake {

inline std::string SegmentHost(std::string_view segment_name) {
    const auto colon = segment_name.rfind(':');
    return std::string(colon == std::string_view::npos
                           ? segment_name
                           : segment_name.substr(0, colon));
}

inline bool ReplicaHostSpreadEnabled() {
    const char* v = std::getenv("MC_STORE_REPLICA_HOST_SPREAD");
    if (v == nullptr) return false;
    const std::string s(v);
    return s == "1" || s == "true" || s == "on" || s == "yes";
}

class HostSpreadAllocationStrategy final : public AllocationStrategy {
   public:
    explicit HostSpreadAllocationStrategy(
        std::shared_ptr<AllocationStrategy> inner)
        : inner_(std::move(inner)) {}

    tl::expected<std::vector<Replica>, ErrorCode> Allocate(
        const AllocatorManager& allocator_manager, const size_t slice_length,
        const size_t replica_num = 1,
        const std::vector<std::string>& preferred_segments =
            std::vector<std::string>(),
        const std::set<std::string>& excluded_segments =
            std::set<std::string>(),
        const ReplicaType replica_type = ReplicaType::MEMORY) override {
        return Spread(
            allocator_manager, replica_num, preferred_segments,
            excluded_segments,
            [&](size_t n, const std::vector<std::string>& preferred,
                const std::set<std::string>& excluded) {
                return inner_->Allocate(allocator_manager, slice_length, n,
                                        preferred, excluded, replica_type);
            });
    }

    tl::expected<std::vector<Replica>, ErrorCode> Allocate(
        const ScopedAllocatorAccess& placement, const size_t slice_length,
        const size_t replica_num = 1,
        const std::vector<std::string>& preferred_segments =
            std::vector<std::string>(),
        const std::set<std::string>& excluded_segments =
            std::set<std::string>(),
        const ReplicaType replica_type = ReplicaType::MEMORY) override {
        return Spread(
            placement.getAllocatorManager(), replica_num, preferred_segments,
            excluded_segments,
            [&](size_t n, const std::vector<std::string>& preferred,
                const std::set<std::string>& excluded) {
                return inner_->Allocate(placement, slice_length, n, preferred,
                                        excluded, replica_type);
            });
    }

    tl::expected<Replica, ErrorCode> AllocateFrom(
        const AllocatorManager& allocator_manager, const size_t slice_length,
        const std::string& segment_name) override {
        return inner_->AllocateFrom(allocator_manager, slice_length,
                                    segment_name);
    }

   private:
    // First replica as the wrapped strategy places it (preferred segments
    // honoured); each further one with every segment of an already used host
    // excluded.
    template <typename AllocateFn>
    tl::expected<std::vector<Replica>, ErrorCode> Spread(
        const AllocatorManager& allocator_manager, const size_t replica_num,
        const std::vector<std::string>& preferred_segments,
        const std::set<std::string>& excluded_segments,
        AllocateFn&& allocate) {
        if (replica_num <= 1) {
            return allocate(replica_num, preferred_segments,
                            excluded_segments);
        }
        auto first = allocate(1, preferred_segments, excluded_segments);
        if (!first) return first;

        std::vector<Replica> replicas = std::move(first.value());
        const auto names = allocator_manager.getServingNames();
        std::set<std::string> used_hosts;
        std::set<std::string> excluded = excluded_segments;
        auto exclude_host_of = [&](const Replica& replica) {
            for (const auto& name : replica.get_segment_names()) {
                if (!name) continue;
                const std::string host = SegmentHost(*name);
                if (!used_hosts.insert(host).second) continue;
                for (const auto& candidate : names) {
                    if (SegmentHost(candidate) == host) {
                        excluded.insert(candidate);
                    }
                }
            }
        };
        for (const auto& replica : replicas) exclude_host_of(replica);

        while (replicas.size() < replica_num) {
            auto more = allocate(1, {}, excluded);
            if (!more || more->empty()) break;
            for (auto& replica : more.value()) {
                exclude_host_of(replica);
                replicas.push_back(std::move(replica));
            }
        }
        return replicas;
    }

    std::shared_ptr<AllocationStrategy> inner_;
};

// The master's strategy, wrapped when MC_STORE_REPLICA_HOST_SPREAD asks for it.
inline std::shared_ptr<AllocationStrategy> WithReplicaHostSpread(
    std::shared_ptr<AllocationStrategy> strategy) {
    if (!ReplicaHostSpreadEnabled()) return strategy;
    LOG(INFO) << "replica placement: each replica of a slice on its own host "
                 "(MC_STORE_REPLICA_HOST_SPREAD)";
    return std::make_shared<HostSpreadAllocationStrategy>(std::move(strategy));
}

}  // namespace mooncake
