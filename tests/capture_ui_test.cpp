#include "capture/export.h"
#include "capture/session.h"
#include "capture/source.h"
#include "frames.h"
#include "protocols/decoder.h"
#include "ui/main_window.h"
#include "ui/packet_model.h"
#include <QApplication>
#include <QComboBox>
#include <QElapsedTimer>
#include <QKeyEvent>
#include <QLabel>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTableView>
#include <QTemporaryDir>
#include <QTemporaryFile>
#include <QThread>
#include <QTreeWidget>
#include <gtest/gtest.h>
#include <memory>

namespace {
using namespace sonda;
TEST(PacketTable, LimitsRowsAndMemoryAndClears) {
    PacketModel model;
    CaptureConfiguration c{"lo"};
    c.records = 2;
    std::deque<CapturedPacket> batch;
    for (unsigned i = 1; i <= 5; ++i) {
        CapturedPacket p;
        p.sequence = i;
        p.device = "lo";
        p.link = 1;
        p.bytes = {65, 66, 0, 127};
        p.original = 8;
        batch.push_back(p);
    }
    model.append(batch, c);
    EXPECT_EQ(model.rowCount(), 2);
    EXPECT_EQ(model.evicted(), 3u);
    EXPECT_EQ(model.index(0, 0).data().toString(), "4");
    EXPECT_EQ(model.index(1, 5).data().toString(), "4");
    model.append(batch, c);
    EXPECT_EQ(model.evicted(), 8u);
    c.memory = 1;
    model.append(batch, c);
    EXPECT_EQ(model.rowCount(), 0);
    EXPECT_EQ(model.memory(), 0u);
    model.clear();
    EXPECT_EQ(model.evicted(), 0u);
}
TEST(PacketTable, ReconcilesChannelAndQueueLossesWithRetention) {
    CaptureSession session(FIXTURE_PATH);
    CaptureConfiguration config{"flood"};
    config.records = 128;
    ASSERT_TRUE(session.start(config));
    QElapsedTimer timer;
    timer.start();
    while (active(session.snapshot().state) && timer.elapsed() < 5000)
        QThread::msleep(5);
    const auto snap = session.snapshot();
    ASSERT_EQ(snap.state, CaptureState::Stopped) << snap.error;
    PacketModel model;
    for (;;) {
        auto batch = session.take();
        if (batch.empty())
            break;
        model.append(std::move(batch), config);
        ASSERT_LE(model.memory(), config.memory);
        ASSERT_LE(static_cast<std::size_t>(model.rowCount()), config.records);
    }
    const auto rows = static_cast<std::uint64_t>(model.rowCount());
    const auto flows = session.flows();
    EXPECT_EQ(flows.stats.processed.packets,
              snap.stats.totals.packets - snap.stats.totals.transportDrops);
    EXPECT_EQ(flows.stats.grouped.packets, snap.stats.queueDrops + model.evicted() + rows);
    EXPECT_EQ(flows.stats.processed.bytes, 1500 * flows.stats.processed.packets);
    ASSERT_EQ(flows.rows.size(), 1U);
    EXPECT_EQ(flows.rows.front().forward.bytes, flows.stats.processed.bytes);
    EXPECT_GT(rows, 0U);
    EXPECT_EQ(snap.stats.queuedRecords, model.evicted() + rows);
    EXPECT_EQ(snap.stats.totals.packets,
              snap.stats.totals.transportDrops + snap.stats.queueDrops + model.evicted() + rows);
    for (int i = 1; i < model.rowCount(); ++i)
        EXPECT_LT(model.at(i - 1).sequence, model.at(i).sequence);
}
TEST(PacketTable, ShowsOnlyCapturedBytes) {
    auto text = hexDump(Bytes{0, 32, 65, 255});
    EXPECT_TRUE(text.contains("00000000   00 20 41 FF"));
    EXPECT_TRUE(text.contains(". A."));
    EXPECT_FALSE(text.contains("00000010"));
    EXPECT_TRUE(hexDump({}).isEmpty());
}
class DesktopSession : public testing::Test {
protected:
    WindowServices services{[] {
                                return Interfaces{
                                    {"replay", {}, {}, {}, false, InterfaceKind::Virtual, true},
                                    {"idle", {}, {}, {}, false, InterfaceKind::Virtual, true},
                                    {"denied", {}, {}, {}, false, InterfaceKind::Virtual, true},
                                    {"any", {}, {}, {}, false, InterfaceKind::All, true},
                                    {"special", {}, {}, {}, false, InterfaceKind::Special, false}};
                            },
                            {},
                            "libpcap version 1",
                            "3",
                            {},
                            FIXTURE_PATH};
    MainWindow window{{}, services};
    QComboBox* selector = window.findChild<QComboBox*>("interfaceSelector");
    QPushButton* button(const char* name) {
        return window.findChild<QPushButton*>(name);
    }
    void SetUp() override {
        window.show();
        QApplication::processEvents();
    }
    bool waitFor(const QString& text) {
        QElapsedTimer time;
        time.start();
        while (time.elapsed() < 4000) {
            QApplication::processEvents();
            for (auto* field : window.findChildren<QLabel*>())
                if (field->isVisible() && field->text().contains(text))
                    return true;
            QThread::msleep(5);
        }
        return false;
    }
};
TEST_F(DesktopSession, EnablesCompatibleCaptureAndWarnsOnAny) {
    EXPECT_FALSE(button("start")->isEnabled());
    selector->setCurrentIndex(4);
    EXPECT_FALSE(button("start")->isEnabled());
    selector->setCurrentIndex(3);
    EXPECT_TRUE(waitFor("várias interfaces"));
    EXPECT_TRUE(button("start")->isEnabled());
}
TEST_F(DesktopSession, LocksControlsWhileActiveAndStopsOnClose) {
    selector->setCurrentIndex(1);
    button("start")->click();
    EXPECT_FALSE(selector->isEnabled());
    EXPECT_FALSE(button("refresh")->isEnabled());
    EXPECT_FALSE(button("start")->isEnabled());
    ASSERT_TRUE(waitFor("Captura ativa"));
    EXPECT_TRUE(button("stop")->isEnabled());
    window.close();
    QElapsedTimer t;
    t.start();
    while (window.isVisible() && t.elapsed() < 3000) {
        QApplication::processEvents();
        QThread::msleep(5);
    }
    EXPECT_FALSE(window.isVisible());
}
TEST_F(DesktopSession, InspectsTruncatedRecordThenClears) {
    selector->setCurrentIndex(0);
    button("start")->click();
    ASSERT_TRUE(waitFor("Encerrada"));
    button("packets")->click();
    auto* view = window.findChild<QTableView*>("packetTable");
    ASSERT_EQ(view->model()->rowCount(), 3);
    view->selectRow(0);
    ASSERT_TRUE(waitFor("Truncado"));
    auto* dump = window.findChild<QPlainTextEdit*>("hexDump");
    EXPECT_TRUE(dump->toPlainText().contains("41 42 FF"));
    EXPECT_FALSE(button("start")->isEnabled());
    button("capture")->click();
    button("clearSession")->click();
    EXPECT_TRUE(button("start")->isEnabled());
    EXPECT_EQ(view->model()->rowCount(), 0);
    EXPECT_TRUE(dump->toPlainText().isEmpty());
}
TEST_F(DesktopSession, NavigatesUsingKeyboardAndShowsBothThemes) {
    window.resize(960, 640);
    selector->setFocus();
    QApplication::processEvents();
    EXPECT_TRUE(selector->hasFocus());
    QKeyEvent key(QEvent::KeyPress, Qt::Key_Down, Qt::NoModifier);
    QApplication::sendEvent(selector, &key);
    EXPECT_EQ(selector->currentIndex(), 0);
    button("capture")->click();
    const auto dark = window.styleSheet();
    window.findChild<QComboBox*>("theme")->setCurrentIndex(1);
    EXPECT_NE(window.styleSheet(), dark);
    EXPECT_TRUE(button("start")->isEnabled());
}
TEST_F(DesktopSession, ReportsPermissionFailure) {
    selector->setCurrentIndex(2);
    button("start")->click();
    ASSERT_TRUE(waitFor("Permissão insuficiente"));
    EXPECT_TRUE(selector->isEnabled());
    EXPECT_TRUE(button("start")->isEnabled());
}
TEST(DesktopPermissions, ExplainsExecutionDenialAndAllowsRetry) {
    QTemporaryFile blocked;
    ASSERT_TRUE(blocked.open());
    blocked.close();
    WindowServices services{
        [] { return Interfaces{{"lo", {}, {}, {}, true, InterfaceKind::Loopback, true}}; },
        {},
        "libpcap version 1",
        "3",
        {},
        blocked.fileName().toStdString()};
    MainWindow window{{}, services};
    window.show();
    auto* selector = window.findChild<QComboBox*>("interfaceSelector");
    selector->setCurrentIndex(0);
    auto* start = window.findChild<QPushButton*>("start");
    start->click();
    for (int i = 0; i < 400 && !start->isEnabled(); ++i) {
        QApplication::processEvents();
        QThread::msleep(5);
    }
    EXPECT_TRUE(start->isEnabled());
    EXPECT_TRUE(selector->isEnabled());
    EXPECT_FALSE(window.findChild<QPushButton*>("stop")->isEnabled());
    for (const auto* field : window.findChildren<QLabel*>())
        if (field->isVisible() && field->text().contains("grupo autorizado")) {
            EXPECT_EQ(field->textFormat(), Qt::PlainText);
            EXPECT_FALSE(field->text().contains("root"));
            return;
        }
    FAIL() << "Missing permission diagnostic";
}
TEST(PacketInspector, HighlightsCorrespondingHexAndAsciiAndClearsSelection) {
    PacketModel model;
    std::unique_ptr<QWidget> page(packetPage(&model));
    page->resize(910, 560);
    page->show();
    QApplication::processEvents();
    auto* view = page->findChild<QTableView*>("packetTable");
    auto* tree = page->findChild<QTreeWidget*>("protocolTree");
    auto* dump = page->findChild<QPlainTextEdit*>("hexDump");
    CapturedPacket p;
    p.link = 1;
    p.bytes = samples::dns(samples::response());
    p.original = static_cast<std::uint32_t>(p.bytes.size());
    p.interpret();
    model.append({p, p}, {"lo"});
    EXPECT_EQ(model.columnCount(), 7);
    EXPECT_EQ(model.index(0, 2).data().toString(), "10.0.1.2");
    EXPECT_EQ(model.index(0, 3).data().toString(), "192.0.2.3");
    EXPECT_EQ(model.index(0, 4).data().toString(), "DNS");
    EXPECT_TRUE(model.index(0, 6).data().toString().contains("www.test"));
    view->selectRow(1);
    QApplication::processEvents();
    ASSERT_EQ(tree->topLevelItemCount(), 4);
    auto* group = tree->topLevelItem(3);
    EXPECT_EQ(group->text(0), "DNS");
    tree->setCurrentItem(group->child(0));
    auto marked = dump->extraSelections();
    ASSERT_EQ(marked.size(), 2);
    EXPECT_EQ(marked.at(0).cursor.selectedText(), "AB CD");
    EXPECT_EQ(marked.at(1).cursor.selectedText(), "..");
    tree->setCurrentItem(group->child(group->childCount() - 1));
    ASSERT_EQ(dump->extraSelections().size(), 2);
    EXPECT_EQ(dump->extraSelections().first().cursor.selectedText(), "C0 00 02 21");
    CaptureConfiguration c{"lo"};
    c.records = 2;
    model.append({p}, c);
    QApplication::processEvents();
    ASSERT_EQ(dump->extraSelections().size(), 2);
    ASSERT_TRUE(tree->currentItem());
    EXPECT_EQ(tree->currentItem()->text(0), "A");
    c.memory = p.cost() - 1;
    model.append({p}, c);
    EXPECT_EQ(model.rowCount(), 0);
    EXPECT_EQ(model.memory(), 0u);
    EXPECT_TRUE(dump->extraSelections().isEmpty());
    EXPECT_TRUE(dump->toPlainText().isEmpty());
    EXPECT_EQ(tree->topLevelItemCount(), 0);
}
TEST(PacketInspector, ShowsMalformedRecordWithoutLosingValidRows) {
    PacketModel model;
    CapturedPacket bad;
    bad.link = 1;
    bad.bytes = samples::v4(6, {0});
    bad.original = static_cast<std::uint32_t>(bad.bytes.size());
    bad.interpret();
    CapturedPacket good;
    good.link = 1;
    good.bytes = samples::arp();
    good.original = static_cast<std::uint32_t>(good.bytes.size());
    good.interpret();
    model.append({bad, good}, {"lo"});
    EXPECT_TRUE(model.index(0, 6).data().toString().contains("Malformado"));
    EXPECT_EQ(model.index(1, 4).data().toString(), "ARP");
    EXPECT_EQ(model.memory(), bad.cost() + good.cost());
}
} // namespace
namespace {
using namespace sonda;
TEST(PacketFilter, PreservesGlobalRetentionAndExportsSelectedRows) {
    PacketModel model;
    auto frame = [](Bytes data, unsigned i) {
        CapturedPacket p;
        p.link = 1;
        p.sequence = i;
        p.bytes = std::move(data);
        p.original = static_cast<std::uint32_t>(p.bytes.size());
        p.interpret();
        return p;
    };
    auto a = frame(samples::dns(samples::query()), 1), b = frame(samples::v4(6, samples::tcp()), 2),
         c = frame(samples::dns(samples::response()), 3);
    CaptureConfiguration config{"lo"};
    config.records = 3;
    model.append({a, b}, config);
    auto memory = model.memory();
    model.apply("dns");
    EXPECT_EQ(model.memory(), memory);
    ASSERT_EQ(model.rowCount(), 1);
    model.append({c}, config);
    EXPECT_EQ(model.retained(), 3);
    ASSERT_EQ(model.rowCount(), 2);
    EXPECT_THROW(model.apply("not_valid"), std::invalid_argument);
    EXPECT_EQ(model.subset(ExportScope::All).size(), 3U);
    EXPECT_EQ(model.subset(ExportScope::Visible).size(), 2U);
    auto selected = model.subset(ExportScope::Selected, {model.index(1, 0)});
    ASSERT_EQ(selected.size(), 1U);
    QTemporaryDir dir;
    auto path = dir.filePath("selection.pcap").toStdString();
    exportPcap(path, selected);
    auto source = PacketSource::offline(path);
    CapturedPacket read;
    EXPECT_EQ(source.next(read), PacketSource::Result::Packet);
    EXPECT_EQ(read.bytes, c.bytes);
    EXPECT_EQ(source.next(read), PacketSource::Result::End);
    model.append({b}, config);
    ASSERT_EQ(model.rowCount(), 1);
    EXPECT_EQ(model.at(0).sequence, 3U);
    model.apply("");
    EXPECT_EQ(model.rowCount(), 3);
    EXPECT_EQ(model.evicted(), 1U);
}
TEST_F(DesktopSession, ImportsAndOpensMatchingFlowDespiteEviction) {
    QTemporaryDir dir;
    auto path = dir.filePath("flows.pcap");
    CapturedPacket p;
    p.link = 1;
    p.bytes = samples::dns(samples::query());
    p.original = static_cast<std::uint32_t>(p.bytes.size());
    std::vector<const CapturedPacket*> batch(11000, &p);
    exportPcap(path.toStdString(), batch);
    button("packets")->click();
    ASSERT_TRUE(window.openPcap(path));
    EXPECT_FALSE(button("openPcap")->isEnabled());
    auto* filter = window.findChild<QComboBox*>("displayFilter");
    filter->setEditText("tcp");
    button("applyFilter")->click();
    ASSERT_TRUE(waitFor("PCAP importado"));
    auto* table = window.findChild<QTableView*>("packetTable");
    EXPECT_EQ(table->model()->rowCount(), 0);
    button("connections")->click();
    ASSERT_TRUE(waitFor("11000 pacotes analisados"));
    auto* flows = window.findChild<QTableView*>("flowTable");
    ASSERT_EQ(flows->model()->rowCount(), 1);
    flows->selectRow(0);
    ASSERT_TRUE(waitFor("inspeção parcial"));
    button("flowPackets")->click();
    EXPECT_EQ(filter->currentText(), "flow.id == 1");
    EXPECT_GT(table->model()->rowCount(), 0);
    EXPECT_LT(table->model()->rowCount(), 11000);
}
} // namespace
namespace {
TEST(LiveDisplay, FiltersWhileRecordsArriveAndKeepsLastValidFilter) {
    WindowServices services{
        [] { return Interfaces{{"traffic", {}, {}, {}, false, InterfaceKind::Virtual, true}}; },
        {},
        {},
        {},
        {},
        FIXTURE_PATH};
    MainWindow window({}, services);
    window.show();
    auto button = [&](const char* name) { return window.findChild<QPushButton*>(name); };
    auto* field = window.findChild<QComboBox*>("displayFilter");
    auto* view = window.findChild<QTableView*>("packetTable");
    auto* model = static_cast<PacketModel*>(view->model());
    window.findChild<QComboBox*>("interfaceSelector")->setCurrentIndex(0);
    button("packets")->click();
    button("start")->click();
    field->setEditText("tcp");
    button("applyFilter")->click();
    QElapsedTimer time;
    time.start();
    while (!model->rowCount() && time.elapsed() < 5000) {
        QApplication::processEvents();
        QThread::msleep(5);
    }
    ASSERT_GT(model->rowCount(), 0);
    EXPECT_LT(model->rowCount(), model->retained());
    field->setEditText("udp &&");
    button("applyFilter")->click();
    EXPECT_TRUE(window.findChild<QLabel*>("filterStatus")->text().contains("inválido"));
    for (int row = 0; row < model->rowCount(); ++row)
        EXPECT_EQ(model->index(row, 4).data().toString(), "TCP");
    button("stop")->click();
}
} // namespace

namespace {
TEST(PacketTable, RetainsContiguousSuffixWhenNewBatchExceedsBudget) {
    PacketModel model;
    CaptureConfiguration config{"lo"};
    config.memory = MiB;
    CapturedPacket old;
    old.sequence = 1;
    model.append({old}, config);
    std::deque<CapturedPacket> batch(18);
    unsigned index = 2;
    for (auto& p : batch) {
        p.bytes.resize(60000);
        p.sequence = index++;
    }
    model.append(std::move(batch), config);
    ASSERT_EQ(model.retained(), 17);
    EXPECT_EQ(model.evicted(), 2U);
    EXPECT_EQ(model.at(0).sequence, 3U);
    EXPECT_EQ(model.at(16).sequence, 19U);
    EXPECT_LE(model.memory(), config.memory);
}

} // namespace
namespace {
TEST_F(DesktopSession, RecoversFromInvalidFilterAndClearsBoundedHistory) {
    button("packets")->click();
    auto* field = window.findChild<QComboBox*>("displayFilter");
    auto apply = [&](const QString& expression) {
        field->setEditText(expression);
        button("applyFilter")->click();
    };
    for (int i = 0; i < 16; ++i)
        apply(QString("frame.len > %1").arg(i));
    ASSERT_EQ(field->count(), 12);
    EXPECT_EQ(field->itemText(11), "frame.len > 4");
    apply("ip.src ==");
    EXPECT_EQ(field->count(), 12);
    apply("frame.len > 5");
    EXPECT_EQ(field->currentText(), "frame.len > 5");
    EXPECT_EQ(field->itemText(0), "frame.len > 5");
    EXPECT_EQ(field->count(), 12);
    selector->setCurrentIndex(0);
    button("start")->click();
    ASSERT_TRUE(waitFor("Limpar sessão"));
    apply("udp");
    EXPECT_TRUE(window.findChild<QLabel*>("filterStatus")->text().contains("válido · aplicado"));
    button("clearSession")->click();
    EXPECT_TRUE(field->currentText().isEmpty());
    EXPECT_EQ(field->count(), 0);
    EXPECT_TRUE(button("start")->isEnabled());
}
} // namespace

namespace {
TEST_F(DesktopSession, CancelsImportRestartsAndClosesDuringReading) {
    QTemporaryDir dir;
    const auto path = dir.filePath("queue.pcap");
    CapturedPacket packet;
    packet.link = 1;
    packet.bytes = samples::v4(17, samples::udp());
    packet.original = static_cast<std::uint32_t>(packet.bytes.size());
    const std::vector<const CapturedPacket*> rows(20000, &packet);
    ASSERT_TRUE(exportPcap(path.toStdString(), rows));
    button("packets")->click();
    ASSERT_TRUE(window.openPcap(path));
    auto* table = window.findChild<QTableView*>("packetTable");
    QElapsedTimer timer;
    timer.start();
    while (!table->model()->rowCount() && timer.elapsed() < 4000) {
        QApplication::processEvents();
        QThread::msleep(5);
    }
    ASSERT_GT(table->model()->rowCount(), 0);
    ASSERT_EQ(button("stop")->text(), "Cancelar");
    button("stop")->click();
    ASSERT_TRUE(waitFor("Importação cancelada"));
    button("clearSession")->click();
    EXPECT_EQ(table->model()->rowCount(), 0);
    ASSERT_TRUE(window.openPcap(path));
    window.close();
    timer.restart();
    while (window.isVisible() && timer.elapsed() < 4000) {
        QApplication::processEvents();
        QThread::msleep(5);
    }
    EXPECT_FALSE(window.isVisible());
}
TEST(PacketFilter, ReimportsVisibleAndSelectedPacketsInCaptureOrder) {
    QTemporaryDir dir;
    PacketModel model;
    std::deque<CapturedPacket> rows;
    for (unsigned n = 1; n <= 6; ++n) {
        auto& p = rows.emplace_back();
        p.link = 1;
        p.sequence = n;
        p.timestampUs = 1700000000000000LL + n;
        p.original = 128 + n;
        p.bytes =
            n % 2 ? samples::v4(17, samples::udp({}, 2000 + n)) : samples::v4(6, samples::tcp());
        p.interpret();
    }
    model.append(rows, {"lo"});
    model.apply("udp");
    ASSERT_EQ(model.rowCount(), 3);
    for (auto scope : {ExportScope::Visible, ExportScope::Selected}) {
        auto selection = model.subset(scope, {model.index(2, 0), model.index(0, 0)});
        auto path = dir.filePath(scope == ExportScope::Visible ? "visible.pcap" : "selected.pcap")
                        .toStdString();
        ASSERT_TRUE(exportPcap(path, selection));
        auto src = PacketSource::offline(path);
        CapturedPacket p;
        for (unsigned i : {0u, 2u, 4u}) {
            if (i == 2 && scope == ExportScope::Selected)
                continue;
            ASSERT_EQ(src.next(p), PacketSource::Result::Packet);
            EXPECT_EQ(p.timestampUs, rows[i].timestampUs);
            EXPECT_EQ(p.original, rows[i].original);
            EXPECT_EQ(p.bytes, rows[i].bytes);
        }
        EXPECT_EQ(src.next(p), PacketSource::Result::End);
    }
}
} // namespace
