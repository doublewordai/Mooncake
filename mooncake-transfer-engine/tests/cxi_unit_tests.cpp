#include <gflags/gflags.h>
#include <glog/logging.h>
#include <gtest/gtest.h>
#include <sys/time.h>

#include <chrono>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <memory>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>

#include "transfer_engine.h"
#include "transport/transport.h"
#include "transport/cxi_transport/cxi_transport.h"
#include "common.h"

using namespace mooncake;

namespace mooncake {

class CxiTransportUnitTest : public ::testing::Test {
   protected:
    void SetUp() override {
        metadata_server_ = "P2PHANDSHAKE";
        LOG(INFO) << "metadata_server: " << metadata_server_;

        local_server_name_ = "127.0.0.1:12345";
        LOG(INFO) << "local_server_name: " << local_server_name_;
    }

    void TearDown() override {}

    std::string metadata_server_;
    std::string local_server_name_;
};

TEST_F(CxiTransportUnitTest, TestInit) {
    std::unique_ptr<TransferEngine> engine;
    std::string device_filter = "cxi0";
    engine = std::make_unique<TransferEngine>(
        false, std::vector<std::string>{device_filter});
    EXPECT_NE(engine, nullptr) << "failed to allocate TransferEngine";

    engine->getLocalTopology()->discover({});
    auto hp = parseHostNameWithPort(local_server_name_);
    int rc = engine->init(metadata_server_, local_server_name_,
                          hp.first.c_str(), hp.second);
    EXPECT_EQ(rc, 0) << "engine->init failed";

    Transport* xport = engine->installTransport("cxi", nullptr);
    EXPECT_NE(xport, nullptr) << "installTransport(\"cxi\") failed";
    CxiTransport* cxi_xport = dynamic_cast<CxiTransport*>(xport);
    EXPECT_NE(cxi_xport, nullptr) << "initialization for cxi failed";

    engine.reset();

    LOG(INFO) << "default init ok";

    device_filter = "invalid_device";  // dummy device name
    engine = std::make_unique<TransferEngine>(
        false, std::vector<std::string>{device_filter});
    EXPECT_NE(engine, nullptr) << "failed to allocate TransferEngine";
    engine->getLocalTopology()->discover({device_filter});
    hp = parseHostNameWithPort(local_server_name_);
    rc = engine->init(metadata_server_, local_server_name_, hp.first.c_str(),
                      hp.second);
    EXPECT_EQ(rc, 0) << "engine->init failed";
    xport = engine->installTransport("cxi", nullptr);
    EXPECT_EQ(xport, nullptr)
        << "installTransport(\"cxi\") should fail for invalid_device";
}

// Needs a node with at least two CXI devices. One device is made to fail
// through MC_CXI_TEST_FAIL_DEVICES; the transport must then refuse to start
// unless MC_CXI_ALLOW_PARTIAL_DEVICES=1.
TEST_F(CxiTransportUnitTest, TestPartialDeviceSetRefused) {
    auto make_engine = [&]() {
        auto engine = std::make_unique<TransferEngine>(false);
        engine->getLocalTopology()->discover({});
        auto hp = parseHostNameWithPort(local_server_name_);
        EXPECT_EQ(engine->init(metadata_server_, local_server_name_,
                               hp.first.c_str(), hp.second),
                  0);
        return engine;
    };

    std::vector<std::string> cxi;
    {
        auto engine = make_engine();
        for (auto& name : engine->getLocalTopology()->getHcaList())
            if (name.find("cxi") != std::string::npos) cxi.push_back(name);
    }
    if (cxi.size() < 2) GTEST_SKIP() << "needs at least two CXI devices";

    setenv("MC_CXI_TEST_FAIL_DEVICES", cxi.back().c_str(), 1);
    unsetenv("MC_CXI_ALLOW_PARTIAL_DEVICES");
    {
        auto engine = make_engine();
        EXPECT_EQ(engine->installTransport("cxi", nullptr), nullptr)
            << "a partial CXI device set must not install";
    }

    // With the opt-out, the transport runs on the rest, and a buffer homed on
    // any location (including the one whose NIC failed) must still transfer.
    // Before the index fix, buffers on the NIC after a dropped one in
    // discovery order could not be found.
    setenv("MC_CXI_ALLOW_PARTIAL_DEVICES", "1", 1);
    {
        auto engine = make_engine();
        ASSERT_NE(engine->installTransport("cxi", nullptr), nullptr)
            << "MC_CXI_ALLOW_PARTIAL_DEVICES=1 must allow a partial set";
        for (auto& name : engine->getLocalTopology()->getHcaList())
            EXPECT_NE(name, cxi.back()) << "failed device still in topology";

        std::vector<std::string> locations;
        for (auto& entry : engine->getLocalTopology()->getMatrix())
            if (entry.first.rfind("cpu:", 0) == 0)
                locations.push_back(entry.first);
        ASSERT_FALSE(locations.empty());

        const size_t kLen = 1 << 20;
        std::vector<char*> bufs;
        for (size_t i = 0; i < locations.size(); ++i) {
            char* b = static_cast<char*>(aligned_alloc(4096, kLen));
            ASSERT_NE(b, nullptr);
            memset(b, 0, kLen);
            ASSERT_EQ(engine->registerLocalMemory(b, kLen, locations[i], true),
                      0)
                << "register on " << locations[i];
            bufs.push_back(b);
        }

        auto seg = engine->openSegment(local_server_name_);
        ASSERT_GE(seg, 0);
        for (size_t src = 0; src < bufs.size(); ++src) {
            for (size_t dst = 0; dst < bufs.size(); ++dst) {
                if (src == dst) continue;
                memset(bufs[src], static_cast<int>(1 + src * 16 + dst), kLen);
                auto batch = engine->allocateBatchID(1);
                TransferRequest req;
                req.opcode = TransferRequest::WRITE;
                req.source = bufs[src];
                req.target_id = seg;
                req.target_offset = reinterpret_cast<uint64_t>(bufs[dst]);
                req.length = kLen;
                ASSERT_TRUE(engine->submitTransfer(batch, {req}).ok())
                    << locations[src] << " -> " << locations[dst];
                TransferStatus status;
                auto deadline =
                    std::chrono::steady_clock::now() + std::chrono::seconds(10);
                do {
                    engine->getTransferStatus(batch, 0, status);
                } while (status.s != TransferStatusEnum::COMPLETED &&
                         status.s != TransferStatusEnum::FAILED &&
                         std::chrono::steady_clock::now() < deadline);
                EXPECT_EQ(status.s, TransferStatusEnum::COMPLETED)
                    << locations[src] << " -> " << locations[dst];
                EXPECT_EQ(bufs[dst][kLen - 1], bufs[src][0]);
                engine->freeBatchID(batch);
            }
        }
        for (auto* b : bufs) {
            engine->unregisterLocalMemory(b);
            free(b);
        }
    }

    unsetenv("MC_CXI_TEST_FAIL_DEVICES");
    unsetenv("MC_CXI_ALLOW_PARTIAL_DEVICES");
    {
        auto engine = make_engine();
        EXPECT_NE(engine->installTransport("cxi", nullptr), nullptr)
            << "the full device set must install";
    }
}

TEST_F(CxiTransportUnitTest, TestAllocate) {
    std::unique_ptr<TransferEngine> engine;
    engine = std::make_unique<TransferEngine>(false);
    EXPECT_NE(engine, nullptr) << "failed to allocate TransferEngine";

    engine->getLocalTopology()->discover({});
    auto hp = parseHostNameWithPort(local_server_name_);
    int rc = engine->init(metadata_server_, local_server_name_,
                          hp.first.c_str(), hp.second);
    EXPECT_EQ(rc, 0) << "engine->init failed";

    Transport* xport = engine->installTransport("cxi", nullptr);
    EXPECT_NE(xport, nullptr) << "installTransport(\"cxi\") failed";
    CxiTransport* cxi_xport = dynamic_cast<CxiTransport*>(xport);
    EXPECT_NE(cxi_xport, nullptr) << "initialization for cxi failed";

    size_t buffer_size = 128 * 1024;
    auto buffer = std::vector<uint8_t>(buffer_size);
    size_t dummy_buffer_size = 128;
    auto dummy_buffer = std::vector<uint8_t>(dummy_buffer_size);

    // check invalid device
    int retcode = engine->registerLocalMemory(
        (void*)dummy_buffer.data(), dummy_buffer_size, "invalid_device:0");
    EXPECT_EQ(retcode, ERR_DEVICE_NOT_FOUND)
        << "invalid device memory should not be registered!";

    retcode =
        engine->registerLocalMemory((void*)buffer.data(), buffer_size, "cpu:0");
    EXPECT_EQ(retcode, 0) << "unable to register memory";

    retcode = engine->registerLocalMemory(
        (void*)(buffer.data() + (buffer_size >> 1)), buffer_size >> 1, "cpu:1");
    EXPECT_EQ(retcode, ERR_ADDRESS_OVERLAPPED)
        << "should not be able to register overlapping MRs!";

    engine->unregisterLocalMemory(buffer.data());
}

};  // namespace mooncake

int main(int argc, char** argv) {
    gflags::ParseCommandLineFlags(&argc, &argv, false);
    ::testing::InitGoogleTest(&argc, argv);
    google::InitGoogleLogging("CxiTransportUnitTest");
    FLAGS_logtostderr = 1;
    int rc = RUN_ALL_TESTS();
    google::ShutdownGoogleLogging();
    return rc;
}
