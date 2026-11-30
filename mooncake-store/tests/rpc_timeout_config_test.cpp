#include <gtest/gtest.h>

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <limits>
#include <optional>
#include <string>

#include "common/network.h"
#include "config/rpc_timeout_config.h"
#include "master_client.h"

namespace mooncake {
namespace {

class RpcTimeoutConfigTest : public ::testing::Test {
   protected:
    void SetUp() override {
        for (int i = 0; i < 2; ++i) {
            if (const char* value = std::getenv(names_[i])) {
                original_[i] = value;
            }
        }
        for (const char* name : names_) {
            ASSERT_EQ(unsetenv(name), 0);
        }
    }

    void TearDown() override {
        for (int i = 0; i < 2; ++i) {
            if (original_[i].has_value()) {
                EXPECT_EQ(setenv(names_[i], original_[i]->c_str(), 1), 0);
            } else {
                EXPECT_EQ(unsetenv(names_[i]), 0);
            }
        }
    }

    static constexpr const char* names_[] = {"MC_RPC_TIMEOUT_MS",
                                             "MC_RPC_CONNECT_TIMEOUT_MS"};
    std::optional<std::string> original_[2];
};

TEST_F(RpcTimeoutConfigTest, UnsetVariablesLeaveOverridesAbsent) {
    const auto config = RpcTimeoutConfig::FromEnvironment();
    EXPECT_FALSE(config.request_timeout.has_value());
    EXPECT_FALSE(config.connect_timeout.has_value());
}

// Whole milliseconds only (negative disables the request timer); anything
// else leaves the override unset instead of atoll's 0 or numeric prefix.
TEST_F(RpcTimeoutConfigTest, StrictConversionForEachVariable) {
    struct Case {
        const char* value;
        std::optional<int64_t> expected;
    };
    const Case cases[] = {
        {"", std::nullopt},
        {"garbage", std::nullopt},
        {"0", 0},
        {"1500", 1500},
        {"-1", -1},
        {" +42 ", std::nullopt},
        {" \t", std::nullopt},
        {"1500ms", std::nullopt},
        {"1s", std::nullopt},
        {"0x10", std::nullopt},
        {"-", std::nullopt},
        {"9223372036854775807", std::numeric_limits<int64_t>::max()},
        {"-9223372036854775808", std::numeric_limits<int64_t>::min()},
        {"99999999999999999999", std::nullopt},
    };
    for (int i = 0; i < 2; ++i) {
        SCOPED_TRACE(names_[i]);
        for (const auto& entry : cases) {
            SCOPED_TRACE(entry.value);
            ASSERT_EQ(setenv(names_[i], entry.value, 1), 0);
            const auto config = RpcTimeoutConfig::FromEnvironment();
            const auto& selected =
                i == 0 ? config.request_timeout : config.connect_timeout;
            const auto& other =
                i == 0 ? config.connect_timeout : config.request_timeout;
            if (entry.expected) {
                ASSERT_TRUE(selected.has_value());
                EXPECT_EQ(*selected, std::chrono::milliseconds(*entry.expected));
            } else {
                EXPECT_FALSE(selected.has_value());
            }
            EXPECT_FALSE(other.has_value());
        }
        ASSERT_EQ(unsetenv(names_[i]), 0);
    }
}

TEST_F(RpcTimeoutConfigTest, EachConstructionReadsCurrentEnvironment) {
    ASSERT_EQ(setenv("MC_RPC_TIMEOUT_MS", "1500", 1), 0);
    ASSERT_EQ(setenv("MC_RPC_CONNECT_TIMEOUT_MS", "1000", 1), 0);
    const auto original = RpcTimeoutConfig::FromEnvironment();

    ASSERT_EQ(setenv("MC_RPC_TIMEOUT_MS", "0", 1), 0);
    ASSERT_EQ(setenv("MC_RPC_CONNECT_TIMEOUT_MS", "-1", 1), 0);
    const auto changed = RpcTimeoutConfig::FromEnvironment();
    EXPECT_EQ(changed.request_timeout, std::chrono::milliseconds(0));
    EXPECT_EQ(changed.connect_timeout, std::chrono::milliseconds(-1));

    ASSERT_EQ(unsetenv("MC_RPC_TIMEOUT_MS"), 0);
    ASSERT_EQ(unsetenv("MC_RPC_CONNECT_TIMEOUT_MS"), 0);
    const auto cleared = RpcTimeoutConfig::FromEnvironment();
    EXPECT_FALSE(cleared.request_timeout.has_value());
    EXPECT_FALSE(cleared.connect_timeout.has_value());
    EXPECT_EQ(original.request_timeout, std::chrono::milliseconds(1500));
    EXPECT_EQ(original.connect_timeout, std::chrono::milliseconds(1000));
}

// The fork's retry overrides take plain counts only: a typo must not read as
// 0 and turn retries off.
TEST(RpcRetryConfigTest, RetryOverridesRejectWhatIsNotACount) {
    for (const char* name :
         {"MC_RPC_CONNECT_RETRIES", "MC_RPC_RECONNECT_WAIT_MS"}) {
        SCOPED_TRACE(name);
        for (const char* bad : {"", "abc", "-1", "3x", " 3", "0x10", "1.5",
                                "99999999999999999999"}) {
            SCOPED_TRACE(bad);
            ASSERT_EQ(setenv(name, bad, 1), 0);
            const auto config = RpcTimeoutConfig::FromEnvironment();
            EXPECT_FALSE(config.connect_retries.has_value());
            EXPECT_FALSE(config.reconnect_wait.has_value());
        }
        ASSERT_EQ(unsetenv(name), 0);
    }
    ASSERT_EQ(setenv("MC_RPC_CONNECT_RETRIES", "0", 1), 0);
    ASSERT_EQ(setenv("MC_RPC_RECONNECT_WAIT_MS", "250", 1), 0);
    const auto config = RpcTimeoutConfig::FromEnvironment();
    EXPECT_EQ(config.connect_retries, 0u);
    EXPECT_EQ(config.reconnect_wait, std::chrono::milliseconds(250));
    ASSERT_EQ(unsetenv("MC_RPC_CONNECT_RETRIES"), 0);
    ASSERT_EQ(unsetenv("MC_RPC_RECONNECT_WAIT_MS"), 0);
}

// A store client whose leader has gone keeps calling the old address until the
// HA monitor moves it. With the pool's default schedule each such call spends
// four connect attempts a second apart before failing; the overrides bound it
// to one attempt, so the call fails, and the next one reaches the new leader,
// within the connect timeout.
TEST(MasterForegroundReconnectTest, RetryOverrideBoundsAFailedConnect) {
    const auto ports = getFreeTcpPorts(1);
    ASSERT_EQ(1u, ports.size());
    const std::string nobody = "127.0.0.1:" + std::to_string(ports[0]);
    const auto connect_ms = [&] {
        MasterClient client(UUID{1, 2});
        const auto start = std::chrono::steady_clock::now();
        EXPECT_NE(ErrorCode::OK, client.Connect(nobody));
        return std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now() - start)
            .count();
    };
    ASSERT_EQ(setenv("MC_RPC_CONNECT_TIMEOUT_MS", "1000", 1), 0);
    ASSERT_EQ(setenv("MC_RPC_CONNECT_RETRIES", "0", 1), 0);
    ASSERT_EQ(setenv("MC_RPC_RECONNECT_WAIT_MS", "0", 1), 0);
    EXPECT_LT(connect_ms(), 1000);
    ASSERT_EQ(unsetenv("MC_RPC_CONNECT_RETRIES"), 0);
    ASSERT_EQ(unsetenv("MC_RPC_RECONNECT_WAIT_MS"), 0);
    EXPECT_GE(connect_ms(), 3000);  // the default schedule it replaces
    ASSERT_EQ(unsetenv("MC_RPC_CONNECT_TIMEOUT_MS"), 0);
}

}  // namespace
}  // namespace mooncake
