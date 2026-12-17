#include "capture/interfaces.h"
#include "capture/protocol.h"
#include "capture/session.h"
#include "capture/source.h"
#include "capture/worker.h"
#include "protocols/decoder.h"
#include <QTemporaryDir>
#include <fstream>
#include <gtest/gtest.h>
#include <sys/socket.h>
#include <unistd.h>

namespace {
using namespace sonda;
using namespace std::chrono_literals;

TEST(Configuration, RejectsUnsafeNamesAndLimits) {
    for (auto name : {"", "..", "../lo", "name:123", "a/b", "one two", "1234567890123456"}) {
        EXPECT_THROW(CaptureConfiguration{name}.validate(), std::invalid_argument);
    }
    CaptureConfiguration config{"lo"};
    EXPECT_NO_THROW(config.validate());
    for (auto member : {&CaptureConfiguration::snap, &CaptureConfiguration::buffer,
                        &CaptureConfiguration::timeout}) {
        auto bad = config;
        bad.*member = 0;
        EXPECT_THROW(bad.validate(), std::invalid_argument);
        bad.*member = UINT32_MAX;
        EXPECT_THROW(bad.validate(), std::invalid_argument);
    }
    config.records = 100001;
    EXPECT_THROW(config.validate(), std::invalid_argument);
    config.records = 1;
    config.memory = 129 * MiB;
    EXPECT_THROW(config.validate(), std::invalid_argument);
}
TEST(Configuration, RejectsInvalidDeviceBeforeOpening) {
    EXPECT_THROW(PacketSource::live({"../lo"}), std::invalid_argument);
    EXPECT_FALSE(eligibleDevice("dbus-system"));
    EXPECT_FALSE(supportedLink(DLT_RAW));
    EXPECT_TRUE(supportedLink(DLT_LINUX_SLL2));
}
TEST(Protocol, AcceptsMaximumSnapshotAndRejectsLargerCopy) {
    CapturedPacket packet;
    packet.sequence = 1;
    packet.original = maxSnap + 1;
    packet.bytes.resize(maxSnap, 0xa5);
    auto decoded = ipc::decode(ipc::encode(packet));
    EXPECT_EQ(std::get<CapturedPacket>(decoded).bytes, packet.bytes);
    packet.bytes.push_back(0);
    EXPECT_THROW(ipc::encode(packet), std::runtime_error);
}
TEST(Protocol, RejectsStopBeforeOpening) {
    int pair[2];
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_SEQPACKET, 0, pair), 0);
    ASSERT_TRUE(ipc::sendFrame(pair[0], ipc::encode(ipc::Stop{})));
    EXPECT_NE(runWorker(pair[1],
                        [](const CaptureConfiguration&) -> PacketSource {
                            ADD_FAILURE() << "unexpected open";
                            throw std::runtime_error("unexpected");
                        }),
              0);
    EXPECT_TRUE(std::holds_alternative<ipc::Failure>(ipc::receive(pair[0])));
    close(pair[0]);
    close(pair[1]);
}
TEST(Buffer, EnforcesCountAndFifo) {
    PacketBuffer queue(2, 1024);
    CapturedPacket p;
    p.sequence = 1;
    EXPECT_TRUE(queue.push(p));
    p.sequence = 2;
    EXPECT_TRUE(queue.push(p));
    EXPECT_FALSE(queue.push(p));
    EXPECT_EQ(queue.take(1).front().sequence, 1u);
    EXPECT_EQ(queue.take(1).front().sequence, 2u);
    EXPECT_EQ(queue.memory(), 0u);
    EXPECT_EQ(queue.drops(), 1u);
}
TEST(Buffer, StaysBoundedUnderSaturation) {
    PacketBuffer queue(10000, 4096);
    CapturedPacket p;
    p.bytes.resize(1024);
    for (int i = 0; i < 100000; ++i)
        queue.push(p);
    EXPECT_LE(queue.memory(), 4096u);
    EXPECT_EQ(queue.size() + queue.drops(), 100000u);
    EXPECT_GT(queue.drops(), 99000u);
}
TEST(Statistics, ComputesIntervalRatesAndRejectsRegression) {
    Statistics stats;
    EXPECT_FALSE(stats.bytesPerSecond);
    stats.update({8, 120, 240, 0, {}, 2000000});
    EXPECT_EQ(stats.packetsPerSecond, 4.0);
    EXPECT_EQ(stats.bytesPerSecond, 60.0);
    stats.update({10, 170, 310, 1, 3, 2500000});
    EXPECT_EQ(stats.bytesPerSecond, 100.0);
    EXPECT_EQ(stats.totals.kernelDrops, 3u);
    EXPECT_THROW(stats.update({}), std::runtime_error);
}
TEST(Protocol, RejectsEveryTruncatedPrefix) {
    const auto frame = ipc::encode(CaptureConfiguration{"lo"});
    for (std::size_t i = 0; i < frame.size(); ++i)
        EXPECT_THROW(ipc::decode(View(frame).first(i)), std::runtime_error);
}
TEST(Protocol, RejectsWrongVersionTypeLengthAndExcess) {
    for (int i : {0, 1, 2, 3, 4, 7}) {
        auto frame = ipc::encode(ipc::Stop{});
        frame[static_cast<std::size_t>(i)] = 255;
        EXPECT_THROW(ipc::decode(frame), std::runtime_error);
    }
    EXPECT_THROW(ipc::decode(Bytes(70000)), std::runtime_error);
}
TEST(Protocol, RejectsBrokenPayloads) {
    auto config = ipc::encode(CaptureConfiguration{"eth0"});
    config.back() = '/';
    EXPECT_THROW(ipc::decode(config), std::invalid_argument);
    CapturedPacket p;
    p.sequence = 1;
    p.original = 1;
    p.bytes = {0xff};
    auto frame = ipc::encode(p);
    frame[31] = 3;
    EXPECT_THROW(ipc::decode(frame), std::runtime_error);
    EXPECT_THROW(ipc::decode(ipc::encode(ipc::Ready{999, 64})), std::runtime_error);
}
TEST(Protocol, PreservesBytesAndTimestamp) {
    CapturedPacket p;
    p.sequence = UINT64_C(1) << 33;
    p.timestampUs = 987654321012345;
    p.original = 100;
    p.bytes = {0, 255, 13};
    const auto q = std::get<CapturedPacket>(ipc::decode(ipc::encode(p)));
    EXPECT_EQ(q.sequence, p.sequence);
    EXPECT_EQ(q.bytes, p.bytes);
    EXPECT_EQ(q.timestampUs, p.timestampUs);
    EXPECT_TRUE(q.truncated());
}
TEST(Protocol, RejectsOversizedDatagram) {
    int pair[2];
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_SEQPACKET, 0, pair), 0);
    const Bytes bytes(70000);
    EXPECT_EQ(send(pair[0], bytes.data(), bytes.size(), 0), 70000);
    EXPECT_THROW(ipc::receive(pair[1]), std::runtime_error);
    close(pair[0]);
    close(pair[1]);
}

class Offline : public testing::Test {
protected:
    QTemporaryDir directory;
    std::string path = directory.filePath("test.pcap").toStdString();
    void write(int link, int count) {
        std::unique_ptr<pcap_t, decltype(&pcap_close)> dead(pcap_open_dead(link, 65535),
                                                            pcap_close);
        ASSERT_TRUE(dead);
        std::unique_ptr<pcap_dumper_t, decltype(&pcap_dump_close)> file(
            pcap_dump_open(dead.get(), path.c_str()), pcap_dump_close);
        ASSERT_TRUE(file);
        for (int i = 0; i < count; ++i) {
            pcap_pkthdr header{{100 + i, 42}, 4, 12};
            const Bytes bytes{static_cast<std::uint8_t>(i), 1, 2, 3};
            pcap_dump(reinterpret_cast<u_char*>(file.get()), &header, bytes.data());
        }
    }
};
TEST_F(Offline, OwnsDistinctRecordsAndEndsNormally) {
    write(DLT_EN10MB, 2);
    auto source = PacketSource::offline(path);
    CapturedPacket first, second;
    EXPECT_EQ(source.next(first), PacketSource::Result::Packet);
    EXPECT_EQ(source.next(second), PacketSource::Result::Packet);
    EXPECT_EQ(first.bytes, Bytes({0, 1, 2, 3}));
    EXPECT_EQ(second.bytes.front(), 1);
    EXPECT_TRUE(first.truncated());
    EXPECT_EQ(first.timestampUs, 100000042);
    EXPECT_EQ(second.timestampUs - first.timestampUs, 1000000);
    EXPECT_EQ(source.next(second), PacketSource::Result::End);
}
TEST_F(Offline, PreservesDifferentLinks) {
    for (int link : {DLT_EN10MB, DLT_LINUX_SLL, DLT_LINUX_SLL2, DLT_RAW}) {
        write(link, 1);
        auto source = PacketSource::offline(path);
        CapturedPacket p;
        ASSERT_EQ(source.next(p), PacketSource::Result::Packet);
        EXPECT_EQ(p.link, link);
    }
}
TEST_F(Offline, AcceptsEmptyCapture) {
    write(DLT_EN10MB, 0);
    CapturedPacket p;
    EXPECT_EQ(PacketSource::offline(path).next(p), PacketSource::Result::End);
}
TEST_F(Offline, RejectsMissingEmptyAndInvalidFiles) {
    EXPECT_THROW(PacketSource::offline(path), std::runtime_error);
    std::ofstream{path};
    EXPECT_THROW(PacketSource::offline(path), std::runtime_error);
    std::ofstream(path) << "invalid header contents";
    EXPECT_THROW(PacketSource::offline(path), std::runtime_error);
}
TEST_F(Offline, ReportsTruncatedRecord) {
    write(DLT_EN10MB, 1);
    ASSERT_EQ(truncate(path.c_str(), 42), 0);
    CapturedPacket packet;
    EXPECT_THROW(PacketSource::offline(path).next(packet), std::runtime_error);
}
class Session : public testing::Test {
protected:
    CaptureSession session{FIXTURE_PATH};
    bool waitFor(CaptureState state) {
        const auto end = std::chrono::steady_clock::now() + 4s;
        do {
            if (session.snapshot().state == state)
                return true;
            std::this_thread::sleep_for(5ms);
        } while (std::chrono::steady_clock::now() < end);
        return false;
    }
};
TEST_F(Session, RejectsInvalidTransitionsAndRestarts) {
    EXPECT_FALSE(session.stop());
    EXPECT_FALSE(session.start({"../"}));
    EXPECT_EQ(session.snapshot().state, CaptureState::Error);
    ASSERT_TRUE(session.start({"idle"}));
    EXPECT_FALSE(session.start({"idle"}));
    EXPECT_FALSE(session.clear());
    ASSERT_TRUE(waitFor(CaptureState::Running));
    const auto first = session.snapshot().id;
    ASSERT_TRUE(session.stop());
    EXPECT_FALSE(session.stop());
    ASSERT_TRUE(waitFor(CaptureState::Stopped));
    EXPECT_TRUE(session.start({"idle"}));
    EXPECT_GT(session.snapshot().id, first);
    EXPECT_TRUE(session.stop());
    EXPECT_TRUE(waitFor(CaptureState::Stopped));
}
TEST_F(Session, StreamsOfflinePcapThroughWorker) {
    ASSERT_TRUE(session.start({"replay"}));
    ASSERT_TRUE(waitFor(CaptureState::Stopped)) << session.snapshot().error;
    auto batch = session.take();
    ASSERT_EQ(batch.size(), 3u);
    EXPECT_EQ(batch.back().session, session.snapshot().id);
    EXPECT_EQ(batch.back().device, "replay");
    EXPECT_EQ(batch.back().bytes.back(), 255);
    EXPECT_EQ(session.snapshot().stats.totals.original, 180u);
    EXPECT_FALSE(session.start({"idle"}));
    EXPECT_TRUE(session.clear());
    EXPECT_EQ(session.snapshot().state, CaptureState::Idle);
}
TEST_F(Session, KeepsDecodingAfterMalformedRecordAndChargesMetadata) {
    ASSERT_TRUE(session.start({"mixed"}));
    ASSERT_TRUE(waitFor(CaptureState::Stopped));
    const auto size = session.snapshot().stats.queuedBytes;
    auto batch = session.take();
    ASSERT_EQ(batch.size(), 2u);
    EXPECT_EQ(size, batch[0].cost() + batch[1].cost());
    ASSERT_TRUE(batch[0].decoded());
    EXPECT_EQ(batch[0].decoded()->status, protocols::DecodeStatus::Malformed);
    auto& packet = batch[1];
    const auto* first = packet.decoded();
    ASSERT_TRUE(first);
    EXPECT_EQ(first->protocol, "DNS");
    packet.interpret();
    EXPECT_EQ(packet.decoded(), first);
    PacketBuffer small(5, packet.cost() - 1);
    EXPECT_FALSE(small.push(packet));
    EXPECT_GT(packet.cost(), first->memory() + packet.bytes.size());
    EXPECT_EQ(session.snapshot().stats.queuedBytes, 0u);
}
TEST_F(Session, ReconcilesBurstAndOverloadThenRestarts) {
    for (const auto& [name, count] : {std::pair{"burst", 512U}, std::pair{"flood", 8192U}}) {
        ASSERT_TRUE(session.start({name}));
        ASSERT_TRUE(waitFor(CaptureState::Stopped)) << session.snapshot().error;
        const auto stats = session.snapshot().stats;
        const auto& t = stats.totals;
        EXPECT_EQ(t.packets, count);
        EXPECT_EQ(t.original, count * 1500U);
        EXPECT_EQ(t.captured, t.original);
        EXPECT_FALSE(t.kernelDrops.has_value());
        EXPECT_EQ(stats.queuedRecords + stats.queueDrops + t.transportDrops, t.packets);
        EXPECT_LE(stats.queuedBytes, queueBytes);
        EXPECT_LE(stats.queuedRecords, queueRecords);
        auto batch = session.take(queueRecords);
        ASSERT_FALSE(batch.empty());
        std::uint64_t previous = 0;
        std::size_t memory = 0;
        for (const auto& p : batch) {
            ASSERT_GT(p.sequence, previous);
            ASSERT_LE(p.sequence, t.packets);
            EXPECT_EQ(p.timestampUs, 123000000 + static_cast<std::int64_t>(p.sequence) - 1);
            EXPECT_EQ(p.bytes.size(), 1500U);
            ASSERT_TRUE(p.decoded());
            EXPECT_EQ(p.decoded()->protocol, "UDP");
            previous = p.sequence;
            memory += p.cost();
        }
        EXPECT_EQ(memory, stats.queuedBytes);
        EXPECT_EQ(session.snapshot().stats.queuedBytes, 0U);
        ASSERT_TRUE(session.clear());
    }
}
TEST_F(Session, StopsUnderLoadWithBoundedQueue) {
    ASSERT_TRUE(session.start({"traffic"}));
    ASSERT_TRUE(waitFor(CaptureState::Running));
    const auto end = std::chrono::steady_clock::now() + 4s;
    while (!session.snapshot().stats.queueDrops && std::chrono::steady_clock::now() < end)
        std::this_thread::sleep_for(10ms);
    ASSERT_TRUE(session.stop());
    ASSERT_TRUE(waitFor(CaptureState::Stopped)) << session.snapshot().error;
    const auto stats = session.snapshot().stats;
    EXPECT_GT(stats.queueDrops, 0u);
    EXPECT_LE(stats.queuedBytes, queueBytes);
    EXPECT_EQ(stats.queuedRecords + stats.queueDrops + stats.totals.transportDrops,
              stats.totals.packets);
}
TEST_F(Session, DetectsUnexpectedExitAndProtocolViolation) {
    for (auto name : {"crash", "invalid", "denied"}) {
        ASSERT_TRUE(session.start({name}));
        ASSERT_TRUE(waitFor(CaptureState::Error));
        EXPECT_FALSE(session.snapshot().error.empty());
    }
}
TEST_F(Session, ReapsUnresponsiveWorker) {
    ASSERT_TRUE(session.start({"hung"}));
    ASSERT_TRUE(waitFor(CaptureState::Running));
    ASSERT_TRUE(session.stop());
    EXPECT_TRUE(waitFor(CaptureState::Error));
}
TEST_F(Session, ReportsMissingHelper) {
    CaptureSession missing("/nonexistent/sonda-capture");
    ASSERT_TRUE(missing.start({"lo"}));
    for (int i = 0; i < 200 && active(missing.snapshot().state); ++i)
        std::this_thread::sleep_for(5ms);
    EXPECT_EQ(missing.snapshot().state, CaptureState::Error);
}
} // namespace
