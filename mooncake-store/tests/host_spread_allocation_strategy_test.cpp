#include "host_spread_allocation_strategy.h"

#include <gtest/gtest.h>

#include <cstdlib>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include "allocator.h"
#include "types.h"

namespace mooncake {
namespace {

constexpr size_t kSegmentSize = 64 * 1024 * 1024;
constexpr size_t kSlice = 4096;

// hosts x per_host segments named "<host>:<port>", as engine processes mount
// them (a 4-GPU worker mounts four).
struct Cluster {
    AllocatorManager manager;
    std::vector<std::string> names;

    Cluster(int hosts, int per_host) {
        size_t base = 0x100000000ULL;
        for (int h = 0; h < hosts; ++h) {
            for (int s = 0; s < per_host; ++s) {
                const std::string name = "10.0.0." + std::to_string(h + 1) +
                                         ":" + std::to_string(12000 + s);
                auto allocator =
                    CreateBufferAllocator(BufferAllocatorType::OFFSET, name,
                                          base, kSegmentSize, name);
                EXPECT_TRUE(allocator.has_value());
                manager.addAllocator(name, std::move(*allocator));
                names.push_back(name);
                base += kSegmentSize;
            }
        }
    }
};

std::vector<std::string> HostsOf(const std::vector<Replica>& replicas) {
    std::vector<std::string> hosts;
    for (const auto& replica : replicas)
        for (const auto& name : replica.get_segment_names())
            if (name) hosts.push_back(SegmentHost(*name));
    return hosts;
}

std::shared_ptr<AllocationStrategy> Spread() {
    return std::make_shared<HostSpreadAllocationStrategy>(
        std::make_shared<RandomAllocationStrategy>());
}

TEST(HostSpreadAllocationStrategyTest, SegmentHostIsTheNameBeforeThePort) {
    EXPECT_EQ(SegmentHost("10.242.17.142:12438"), "10.242.17.142");
    EXPECT_EQ(SegmentHost("[fe80::1]:12000"), "[fe80::1]");
    EXPECT_EQ(SegmentHost("segment1"), "segment1");
}

TEST(HostSpreadAllocationStrategyTest, EnabledOnlyWhenAsked) {
    unsetenv("MC_STORE_REPLICA_HOST_SPREAD");
    EXPECT_FALSE(ReplicaHostSpreadEnabled());
    auto plain = std::make_shared<RandomAllocationStrategy>();
    EXPECT_EQ(WithReplicaHostSpread(plain), plain);
    setenv("MC_STORE_REPLICA_HOST_SPREAD", "0", 1);
    EXPECT_FALSE(ReplicaHostSpreadEnabled());
    setenv("MC_STORE_REPLICA_HOST_SPREAD", "1", 1);
    EXPECT_TRUE(ReplicaHostSpreadEnabled());
    EXPECT_NE(WithReplicaHostSpread(plain), plain);
    unsetenv("MC_STORE_REPLICA_HOST_SPREAD");
}

// The point of the decorator: with four segments per host, the random
// strategy alone often puts a second replica on the first one's host.
TEST(HostSpreadAllocationStrategyTest, EveryReplicaOnItsOwnHost) {
    Cluster cluster(3, 4);
    auto strategy = Spread();
    for (int i = 0; i < 300; ++i) {
        const size_t n = 2 + i % 2;  // 2 and 3 replicas
        auto r = strategy->Allocate(cluster.manager, kSlice, n);
        ASSERT_TRUE(r.has_value());
        ASSERT_EQ(r->size(), n);
        auto hosts = HostsOf(*r);
        EXPECT_EQ(std::set<std::string>(hosts.begin(), hosts.end()).size(), n)
            << "replicas share a host";
    }
}

TEST(HostSpreadAllocationStrategyTest, FirstReplicaKeepsThePreferredSegment) {
    Cluster cluster(3, 4);
    auto strategy = Spread();
    const std::string preferred = "10.0.0.2:12001";
    for (int i = 0; i < 100; ++i) {
        auto r = strategy->Allocate(cluster.manager, kSlice, 2, {preferred});
        ASSERT_TRUE(r.has_value());
        ASSERT_EQ(r->size(), 2u);
        auto first = (*r)[0].get_segment_names();
        ASSERT_EQ(first.size(), 1u);
        EXPECT_EQ(*first[0], preferred);
        EXPECT_NE(SegmentHost(*(*r)[1].get_segment_names()[0]), "10.0.0.2");
    }
}

// Best effort, as the wrapped strategy: more replicas than hosts gets one per
// host, never two on one host.
TEST(HostSpreadAllocationStrategyTest, FewerHostsThanReplicasGivesOnePerHost) {
    Cluster cluster(2, 4);
    auto strategy = Spread();
    auto r = strategy->Allocate(cluster.manager, kSlice, 3);
    ASSERT_TRUE(r.has_value());
    EXPECT_EQ(r->size(), 2u);
    auto hosts = HostsOf(*r);
    EXPECT_NE(hosts[0], hosts[1]);
}

TEST(HostSpreadAllocationStrategyTest, OneHostGivesOneReplica) {
    Cluster cluster(1, 4);
    auto strategy = Spread();
    auto r = strategy->Allocate(cluster.manager, kSlice, 2);
    ASSERT_TRUE(r.has_value());
    EXPECT_EQ(r->size(), 1u);
}

TEST(HostSpreadAllocationStrategyTest, ExcludedSegmentsStayExcluded) {
    Cluster cluster(3, 1);
    auto strategy = Spread();
    for (int i = 0; i < 50; ++i) {
        auto r = strategy->Allocate(cluster.manager, kSlice, 2, {},
                                    {"10.0.0.1:12000"});
        ASSERT_TRUE(r.has_value());
        ASSERT_EQ(r->size(), 2u);
        for (const auto& host : HostsOf(*r)) EXPECT_NE(host, "10.0.0.1");
    }
}

TEST(HostSpreadAllocationStrategyTest, OneReplicaIsTheWrappedStrategys) {
    Cluster cluster(3, 4);
    auto strategy = Spread();
    auto r = strategy->Allocate(cluster.manager, kSlice, 1);
    ASSERT_TRUE(r.has_value());
    EXPECT_EQ(r->size(), 1u);
}

}  // namespace
}  // namespace mooncake
