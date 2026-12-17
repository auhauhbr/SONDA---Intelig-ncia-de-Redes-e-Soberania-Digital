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
#include <QTemporaryFile>
#include <QThread>
#include <gtest/gtest.h>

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
} // namespace
