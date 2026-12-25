#pragma once

#include "capture/session.h"
#include "core/network_interface.h"
#include "core/settings.h"
#include <QMainWindow>
#include <functional>
#include <future>

class QComboBox;
class QLabel;
class QStackedWidget;
class QTableWidget;
class QPushButton;
class QTimer;
class QCloseEvent;

namespace sonda {
class PacketModel;
enum class ExportScope : std::uint8_t;
class CapturePage;
class Monitor;
struct WindowServices {
    std::function<Interfaces()> discover;
    std::function<void(const Settings&)> save;
    QString pcapVersion;
    QString sqliteVersion;
    QString storageError;
    std::string helperPath{};
};

class MainWindow final : public QMainWindow {
public:
    MainWindow(Settings initial, WindowServices services);
    bool openPcap(const QString& path);

private:
    QWidget* toolbar();
    QWidget* sidebar();
    QWidget* overview();
    QWidget* preferences();
    void refresh();
    void selectInterface(int row);
    void persist();
    void updateCapture();
    void startCapture();
    void savePackets(ExportScope scope);
    void closeEvent(QCloseEvent* event) override;

    std::set<std::string> localAddresses;
    Settings settings;
    WindowServices services;
    QStackedWidget* pages;
    QComboBox* selector;
    QTableWidget* table;
    QLabel* count;
    QLabel* discoveryNotice;
    QLabel* storageNotice;
    CaptureSession session;
    PacketModel* packets;
    CapturePage* capturePage;
    Monitor* summary;
    QPushButton *openButton, *saveButton, *startButton, *stopButton, *refreshButton;
    QLabel *stateLabel, *captureNotice;
    QTimer* timer;
    std::stop_source exportStop{std::nostopstate};
    std::future<bool> writer;
    bool closing = false;
};
} // namespace sonda
