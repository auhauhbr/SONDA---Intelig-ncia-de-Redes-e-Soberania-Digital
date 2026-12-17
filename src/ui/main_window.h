#pragma once

#include "core/network_interface.h"
#include "core/settings.h"
#include <QMainWindow>
#include <functional>

class QComboBox;
class QLabel;
class QStackedWidget;
class QTableWidget;

namespace sonda {
struct WindowServices {
    std::function<Interfaces()> discover;
    std::function<void(const Settings&)> save;
    QString pcapVersion;
    QString sqliteVersion;
    QString storageError;
};

class MainWindow final : public QMainWindow {
public:
    MainWindow(Settings initial, WindowServices services);

private:
    QWidget* toolbar();
    QWidget* sidebar();
    QWidget* overview();
    QWidget* preferences();
    void refresh();
    void selectInterface(int row);
    void persist();

    Settings settings;
    WindowServices services;
    QStackedWidget* pages;
    QComboBox* selector;
    QTableWidget* table;
    QLabel* count;
    QLabel* discoveryNotice;
    QLabel* storageNotice;
};
} // namespace sonda
