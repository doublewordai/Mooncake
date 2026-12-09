#include <gflags/gflags.h>
#include <glog/logging.h>
#include <gtest/gtest.h>
#include <sys/time.h>

#include <chrono>
#include <cstdlib>
#include <vector>
#include <algorithm>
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

// Needs a node with at least two CXI devices. Each device in turn is made to
// fail through MC_CXI_TEST_FAIL_DEVICES (the first one too: on GH200 nodes
// discovery lists cxi3 first, and the 2026-12-09 bug needed a device after the
// dropped one). The transport must refuse to start unless
// MC_CXI_ALLOW_PARTIAL_DEVICES=1; with it, a buffer on every cpu location must
// transfer both ways with a healthy engine, which reads the partial engine's
// published descriptor the way a remote peer does.
namespace {
struct EnvGuard {
    ~EnvGuard() {
        unsetenv("MC_CXI_TEST_FAIL_DEVICES");
        unsetenv("MC_CXI_ALLOW_PARTIAL_DEVICES");
    }
};

struct Buffers {
    TransferEngine* engine = nullptr;
    std::vector<char*> bufs;
    bool in_flight = false;  // a transfer timed out: never free its memory
    ~Buffers() {
        for (auto* b : bufs) {
            if (engine) engine->unregisterLocalMemory(b);
            if (!in_flight) free(b);
        }
    }
};

constexpr size_t kLen = 1 << 20;

// Registers one buffer per cpu:N location of `engine`'s topology.
void registerPerLocation(TransferEngine& engine, Buffers& out,
                         std::vector<std::string>& locations) {
    out.engine = &engine;
    for (auto& entry : engine.getLocalTopology()->getMatrix())
        if (entry.first.rfind("cpu:", 0) == 0) locations.push_back(entry.first);
    std::sort(locations.begin(), locations.end());
    for (auto& loc : locations) {
        char* b = static_cast<char*>(aligned_alloc(4096, kLen));
        ASSERT_NE(b, nullptr);
        memset(b, 0, kLen);
        out.bufs.push_back(b);
        ASSERT_EQ(engine.registerLocalMemory(b, kLen, loc, true), 0)
            << "register on " << loc;
    }
}

// WRITE src -> (seg, dst) and wait; returns true when it completed.
bool writeAndWait(TransferEngine& engine, char* src,
                  SegmentHandle seg, char* dst,
                  bool& in_flight) {
    auto batch = engine.allocateBatchID(1);
    TransferRequest req;
    req.opcode = TransferRequest::WRITE;
    req.source = src;
    req.target_id = seg;
    req.target_offset = reinterpret_cast<uint64_t>(dst);
    req.length = kLen;
    if (!engine.submitTransfer(batch, {req}).ok()) {
        engine.freeBatchID(batch);
        return false;
    }
    TransferStatus status;
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (true) {
        if (!engine.getTransferStatus(batch, 0, status).ok()) break;
        if (status.s == TransferStatusEnum::COMPLETED ||
            status.s == TransferStatusEnum::FAILED)
            break;
        if (std::chrono::steady_clock::now() > deadline) {
            in_flight = true;  // leave the batch and memory alone
            return false;
        }
    }
    engine.freeBatchID(batch);
    return status.s == TransferStatusEnum::COMPLETED;
}
}  // namespace

TEST_F(CxiTransportUnitTest, TestPartialDeviceSetRefused) {
    EnvGuard env_guard;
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

    // The healthy peer, installed before any failure is injected.
    unsetenv("MC_CXI_TEST_FAIL_DEVICES");
    unsetenv("MC_CXI_ALLOW_PARTIAL_DEVICES");
    auto healthy = make_engine();
    ASSERT_NE(healthy->installTransport("cxi", nullptr), nullptr)
        << "the full device set must install";
    Buffers healthy_bufs;
    std::vector<std::string> healthy_locs;
    registerPerLocation(*healthy, healthy_bufs, healthy_locs);
    ASSERT_FALSE(healthy_locs.empty());

    for (const auto& failed : cxi) {
        SCOPED_TRACE("failed device " + failed);
        setenv("MC_CXI_TEST_FAIL_DEVICES", failed.c_str(), 1);

        unsetenv("MC_CXI_ALLOW_PARTIAL_DEVICES");
        {
            auto engine = make_engine();
            EXPECT_EQ(engine->installTransport("cxi", nullptr), nullptr)
                << "a partial CXI device set must not install";
        }

        setenv("MC_CXI_ALLOW_PARTIAL_DEVICES", "1", 1);
        auto partial = make_engine();
        ASSERT_NE(partial->installTransport("cxi", nullptr), nullptr)
            << "MC_CXI_ALLOW_PARTIAL_DEVICES=1 must allow a partial set";
        for (auto& name : partial->getLocalTopology()->getHcaList())
            EXPECT_NE(name, failed) << "failed device still in topology";

        Buffers partial_bufs;
        std::vector<std::string> partial_locs;
        registerPerLocation(*partial, partial_bufs, partial_locs);

        // Peer path: the healthy engine parses the partial engine's
        // descriptor, and the partial engine parses the healthy one's.
        auto to_partial = healthy->openSegment(partial->getLocalIpAndPort());
        auto to_healthy = partial->openSegment(healthy->getLocalIpAndPort());
        ASSERT_NE(to_partial, (SegmentHandle)-1);
        ASSERT_NE(to_healthy, (SegmentHandle)-1);

        int value = 1;
        for (size_t p = 0; p < partial_bufs.bufs.size(); ++p) {
            for (size_t h = 0; h < healthy_bufs.bufs.size(); ++h) {
                // healthy -> partial (partial's rkeys, read by a peer)
                memset(healthy_bufs.bufs[h], value, kLen);
                EXPECT_TRUE(writeAndWait(*healthy, healthy_bufs.bufs[h],
                                         to_partial, partial_bufs.bufs[p],
                                         healthy_bufs.in_flight))
                    << healthy_locs[h] << " -> partial " << partial_locs[p];
                EXPECT_EQ(partial_bufs.bufs[p][kLen - 1], (char)value);
                value = value % 250 + 1;

                // partial -> healthy (partial's own lkeys and selection)
                memset(partial_bufs.bufs[p], value, kLen);
                EXPECT_TRUE(writeAndWait(*partial, partial_bufs.bufs[p],
                                         to_healthy, healthy_bufs.bufs[h],
                                         partial_bufs.in_flight))
                    << "partial " << partial_locs[p] << " -> "
                    << healthy_locs[h];
                EXPECT_EQ(healthy_bufs.bufs[h][kLen - 1], (char)value);
                value = value % 250 + 1;
                if (healthy_bufs.in_flight || partial_bufs.in_flight) return;
            }
        }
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
