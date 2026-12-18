#include "ui/main_window.h"
#include <QApplication>
#include <QComboBox>
#include <QLabel>
#include <QPushButton>
#include <QTableWidget>
#include <gtest/gtest.h>

namespace {
using namespace sonda;

class Window : public testing::Test {
protected:
    Interfaces devices{{"eth0", {}, {}, {}, false}, {"lo", "Local", {"127.0.0.1"}, {"::1"}, true}};
    Settings saved;
    int writes = 0;
    WindowServices services{[this] { return devices; },
                            [this](const Settings& settings) {
                                saved = settings;
                                ++writes;
                            },
                            "libpcap version 1.0",
                            "3.0",
                            {}};

    static bool shows(MainWindow& window, const QString& text) {
        for (auto* field : window.findChildren<QLabel*>()) {
            if (field->isVisible() && field->text().contains(text)) {
                return true;
            }
        }
        return false;
    }
};

TEST_F(Window, UsesOfficialIconInWindowAndToolbar) {
    MainWindow window({}, services);
    const QImage logo(":/icons/sonda.png");
    ASSERT_EQ(logo.size(), QSize(512, 512));
    EXPECT_TRUE(logo.hasAlphaChannel());
    const auto icon = QIcon(":/icons/sonda.png").pixmap(34, 34).toImage();
    ASSERT_FALSE(icon.isNull());
    EXPECT_EQ(window.windowIcon().pixmap(34, 34).toImage(), icon);
    auto* toolbar = window.findChild<QWidget*>("toolbar");
    ASSERT_NE(toolbar, nullptr);
    bool found = false;
    for (auto* label : toolbar->findChildren<QLabel*>()) {
        if (label->pixmap().toImage() == icon)
            found = true;
    }
    EXPECT_TRUE(found);
}

TEST_F(Window, DisplaysEmptyListWithoutSelectingAnything) {
    devices.clear();
    MainWindow window({}, services);
    window.show();
    EXPECT_TRUE(shows(window, "Nenhuma interface"));
    EXPECT_FALSE(window.findChild<QComboBox*>("interfaceSelector")->isEnabled());
    EXPECT_EQ(window.findChild<QTableWidget*>()->rowCount(), 0);
    EXPECT_EQ(writes, 0);
}

TEST_F(Window, FocusingTableDoesNotSelectAnInterface) {
    MainWindow window({}, services);
    window.show();
    QApplication::processEvents();
    window.findChild<QTableWidget*>()->setFocus(Qt::TabFocusReason);
    QApplication::processEvents();
    EXPECT_EQ(window.findChild<QComboBox*>("interfaceSelector")->currentIndex(), -1);
    EXPECT_EQ(writes, 0);
}

TEST_F(Window, SynchronizesTableAndSelector) {
    MainWindow window({}, services);
    window.show();
    auto* selector = window.findChild<QComboBox*>("interfaceSelector");
    auto* table = window.findChild<QTableWidget*>();
    EXPECT_EQ(selector->currentIndex(), -1);
    EXPECT_EQ(table->item(0, 1)->text(), "—");
    EXPECT_EQ(table->item(1, 3)->text(), "::1");
    EXPECT_EQ(table->item(1, 4)->text(), "Sim");
    table->setCurrentCell(1, 0);
    EXPECT_EQ(selector->currentText(), "lo");
    EXPECT_EQ(saved.interfaceName, "lo");
    selector->setCurrentIndex(0);
    EXPECT_EQ(table->currentRow(), 0);
    EXPECT_EQ(saved.interfaceName, "eth0");
    EXPECT_EQ(writes, 2);
    table->clearSelection();
    EXPECT_EQ(selector->currentIndex(), -1);
    EXPECT_FALSE(saved.interfaceName);
}

TEST_F(Window, DoesNotReplaceMissingPreferenceOnRefresh) {
    MainWindow window({Theme::Dark, "lo"}, services);
    window.show();
    auto* selector = window.findChild<QComboBox*>("interfaceSelector");
    EXPECT_EQ(selector->currentText(), "lo");
    const auto local = devices.back();
    devices.pop_back();
    window.findChild<QPushButton*>("refresh")->click();
    EXPECT_EQ(selector->currentIndex(), -1);
    EXPECT_TRUE(shows(window, "interface salva"));
    devices.insert(devices.begin(), local);
    window.findChild<QPushButton*>("refresh")->click();
    EXPECT_EQ(selector->currentIndex(), 0);
    EXPECT_FALSE(shows(window, "interface salva"));
    EXPECT_EQ(writes, 0);
}

TEST_F(Window, RecoversFromDiscoveryFailure) {
    bool fail = false;
    services.discover = [&] {
        if (fail) {
            throw std::runtime_error("Falha de teste");
        }
        return devices;
    };
    MainWindow window({}, services);
    window.show();
    auto* refresh = window.findChild<QPushButton*>("refresh");
    fail = true;
    refresh->click();
    EXPECT_TRUE(shows(window, "Falha de teste"));
    EXPECT_EQ(window.findChild<QTableWidget*>()->rowCount(), 0);
    fail = false;
    refresh->click();
    EXPECT_FALSE(shows(window, "Falha de teste"));
    EXPECT_EQ(window.findChild<QTableWidget*>()->rowCount(), 2);
}

TEST_F(Window, NavigatesAndKeepsFutureFeaturesDisabled) {
    MainWindow window({}, services);
    window.show();
    for (const auto* name :
         {"capture", "packets", "connections", "infra", "routes", "reports", "start", "stop"}) {
        EXPECT_FALSE(window.findChild<QPushButton*>(name)->isEnabled());
    }
    window.findChild<QPushButton*>("sovereignty")->click();
    EXPECT_TRUE(shows(window, "Sem dados para análise"));
    window.findChild<QPushButton*>("about")->click();
    EXPECT_TRUE(shows(window, "GPL-3.0"));
    window.findChild<QPushButton*>("overview")->click();
    EXPECT_TRUE(window.findChild<QTableWidget*>()->isVisible());
}

TEST_F(Window, AppliesThemeAndSavesSelectionTogether) {
    MainWindow window({Theme::Light, "eth0"}, services);
    window.show();
    window.findChild<QPushButton*>("settings")->click();
    auto* theme = window.findChild<QComboBox*>("theme");
    EXPECT_EQ(theme->currentText(), "Claro");
    const auto light = window.styleSheet();
    EXPECT_FALSE(light.isEmpty());
    theme->setCurrentIndex(0);
    EXPECT_NE(window.styleSheet(), light);
    EXPECT_EQ(saved.theme, Theme::Dark);
    EXPECT_EQ(saved.interfaceName, "eth0");
}

TEST_F(Window, ReportsFailureToSaveWithoutLosingSelection) {
    services.save = [](const Settings&) { throw std::runtime_error("Disco cheio"); };
    MainWindow window({}, services);
    window.show();
    auto* selector = window.findChild<QComboBox*>("interfaceSelector");
    selector->setCurrentIndex(1);
    EXPECT_TRUE(shows(window, "Disco cheio"));
    EXPECT_EQ(selector->currentText(), "lo");
}

TEST_F(Window, RemainsUsableWithoutStorage) {
    services.save = {};
    services.storageError = "Configurações indisponíveis";
    MainWindow window({}, services);
    window.show();
    window.findChild<QComboBox*>("interfaceSelector")->setCurrentIndex(0);
    EXPECT_TRUE(shows(window, "Configurações indisponíveis"));
    EXPECT_EQ(window.findChild<QTableWidget*>()->currentRow(), 0);
}
} // namespace

int main(int argc, char** argv) {
    testing::InitGoogleTest(&argc, argv);
    qputenv("QT_QPA_PLATFORM", "offscreen");
    QApplication app(argc, argv);
    return RUN_ALL_TESTS();
}
