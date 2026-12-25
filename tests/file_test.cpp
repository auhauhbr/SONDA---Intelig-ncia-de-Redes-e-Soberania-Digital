#include "capture/export.h"
#include "capture/session.h"
#include "capture/source.h"
#include "frames.h"
#include <QDir>
#include <QTemporaryDir>
#include <fstream>
#include <gtest/gtest.h>
namespace {
using namespace sonda;
using namespace std::chrono_literals;
class FileSession : public testing::Test {
protected:
    QTemporaryDir dir;
    std::string path = dir.filePath("input.pcap").toStdString();
    CaptureSession session{"/does/not/exist"};
    CapturedPacket p;
    void SetUp() override {
        p.bytes = samples::dns(samples::query());
        p.link = DLT_EN10MB;
        p.timestampUs = 1700000000123456;
        p.original = 128;
    }
    void write(unsigned n) {
        std::vector<const CapturedPacket*> rows(n, &p);
        exportPcap(path, rows);
    }
    Snapshot finish() {
        auto end = std::chrono::steady_clock::now() + 5s;
        while (active(session.snapshot().state) && std::chrono::steady_clock::now() < end)
            std::this_thread::sleep_for(2ms);
        return session.snapshot();
    }
};
TEST_F(FileSession, RoundTripAndNoImplicitReplacement) {
    write(2);
    EXPECT_THROW(write(1), std::runtime_error);
    ASSERT_TRUE(session.openFile(path));
    auto snap = finish();
    ASSERT_EQ(snap.state, CaptureState::Stopped) << snap.error;
    EXPECT_TRUE(snap.offline);
    EXPECT_EQ(snap.fileSize, snap.position);
    EXPECT_EQ(snap.stats.totals.packets, 2U);
    EXPECT_EQ(session.flows().stats.grouped.packets, 2U);
    auto batch = session.take();
    ASSERT_EQ(batch.size(), 2U);
    for (auto& item : batch) {
        EXPECT_EQ(item.bytes, p.bytes);
        EXPECT_EQ(item.timestampUs, p.timestampUs);
        EXPECT_EQ(item.original, p.original);
        EXPECT_EQ(item.link, p.link);
        EXPECT_TRUE(item.truncated());
    }
}
TEST_F(FileSession, RejectsTruncationAndPreservesEarlierRecords) {
    write(2);
    ASSERT_EQ(truncate(path.c_str(), static_cast<off_t>(24 + 16 + p.bytes.size() + 4)), 0);
    ASSERT_TRUE(session.openFile(path));
    auto snap = finish();
    EXPECT_EQ(snap.state, CaptureState::Error);
    EXPECT_EQ(snap.stats.totals.packets, 1U);
}
TEST_F(FileSession, CancelsEvenWhenQueueIsFull) {
    write(10000);
    ASSERT_TRUE(session.openFile(path));
    auto end = std::chrono::steady_clock::now() + 4s;
    while (session.snapshot().stats.queuedRecords < 128 && std::chrono::steady_clock::now() < end)
        std::this_thread::sleep_for(1ms);
    ASSERT_FALSE(session.start({"lo"}));
    ASSERT_TRUE(session.stop());
    auto snap = finish();
    EXPECT_TRUE(snap.cancelled);
    EXPECT_EQ(snap.state, CaptureState::Stopped);
    EXPECT_LE(snap.stats.queuedBytes, queueBytes);
    EXPECT_EQ(snap.stats.queueDrops, 0U);
    EXPECT_LT(snap.position, snap.fileSize);
}
TEST_F(FileSession, RejectsMalformedAndSpecialPaths) {
    std::ofstream(path) << "not a packet capture file at all";
    ASSERT_TRUE(session.openFile(path));
    EXPECT_EQ(finish().state, CaptureState::Error);
    EXPECT_THROW(PacketSource::offline("/dev/null"), std::runtime_error);
    EXPECT_THROW(PacketSource::offline("-"), std::runtime_error);
}
TEST_F(FileSession, RejectsMixedLinksWithoutDamagingDestination) {
    write(1);
    auto other = p;
    other.link = DLT_LINUX_SLL;
    const CapturedPacket* rows[] = {&p, &other};
    EXPECT_THROW(exportPcap(path, rows, true), std::runtime_error);
    auto read = PacketSource::offline(path);
    CapturedPacket record;
    ASSERT_EQ(read.next(record), PacketSource::Result::Packet);
    EXPECT_EQ(record.bytes, p.bytes);
}
} // namespace
namespace {
TEST_F(FileSession, ReleasesFileDescriptorOnSuccessAndInvalidHeader) {
    write(1);
    const QDir descriptors("/proc/self/fd");
    auto openCount = [&] {
        return descriptors.entryList(QDir::AllEntries | QDir::NoDotAndDotDot).size();
    };
    auto baseline = openCount();
    {
        auto file = PacketSource::offline(path);
        EXPECT_EQ(openCount(), baseline + 1);
    }
    EXPECT_EQ(openCount(), baseline);
    std::fstream file(path, std::ios::binary | std::ios::in | std::ios::out);
    file.seekp(4);
    file.put(0);
    file.put(0);
    file.close();
    EXPECT_THROW(PacketSource::offline(path), std::runtime_error);
    EXPECT_EQ(openCount(), baseline);
}
} // namespace

namespace {
TEST_F(FileSession, CancelledExportDoesNotPublishOrReplace) {
    std::stop_source stop;
    stop.request_stop();
    const CapturedPacket* rows[] = {&p};
    EXPECT_FALSE(exportPcap(path, rows, false, stop.get_token()));
    EXPECT_TRUE(QDir(dir.path()).isEmpty());
    write(1);
    const auto original = p.bytes;
    p.bytes.clear();
    EXPECT_FALSE(exportPcap(path, rows, true, stop.get_token()));
    auto source = PacketSource::offline(path);
    CapturedPacket saved;
    ASSERT_EQ(source.next(saved), PacketSource::Result::Packet);
    EXPECT_EQ(saved.bytes, original);
    ASSERT_TRUE(exportPcap(path, rows, true));
}
} // namespace
