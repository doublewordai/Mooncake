#include <gtest/gtest.h>

#include <chrono>
#include <cstdlib>

#include "config/client_leader_wait_config.h"

namespace mooncake {
namespace {

constexpr char kName[] = "MC_STORE_LEADER_READY_TIMEOUT_S";

class ClientLeaderWaitConfigTest : public ::testing::Test {
   protected:
    void TearDown() override { unsetenv(kName); }
};

// The default outlasts a cold master's restore (~90 s observed).
TEST_F(ClientLeaderWaitConfigTest, DefaultOutlastsAColdMaster) {
    unsetenv(kName);
    EXPECT_EQ(std::chrono::seconds(180),
              ClientLeaderWaitConfig::FromEnvironment().ready_timeout);
    setenv(kName, "", 1);
    EXPECT_EQ(std::chrono::seconds(180),
              ClientLeaderWaitConfig::FromEnvironment().ready_timeout);
}

TEST_F(ClientLeaderWaitConfigTest, ReadsWholeSeconds) {
    setenv(kName, "300", 1);
    EXPECT_EQ(std::chrono::seconds(300),
              ClientLeaderWaitConfig::FromEnvironment().ready_timeout);
}

TEST_F(ClientLeaderWaitConfigTest, RejectsWhatIsNotAPositiveCount) {
    for (const char* bad : {"0", "-5", "abc", "30s", "1e3", "99999999"}) {
        SCOPED_TRACE(bad);
        setenv(kName, bad, 1);
        EXPECT_EQ(ClientLeaderWaitConfig::kDefaultReadyTimeout,
                  ClientLeaderWaitConfig::FromEnvironment().ready_timeout);
    }
}

}  // namespace
}  // namespace mooncake
