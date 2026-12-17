#include "capture/discovery.h"
#include "storage/settings_store.h"
#include "ui/main_window.h"

#include <QApplication>
#include <QStandardPaths>
#include <iostream>
#include <unistd.h>

int main(int argc, char* argv[]) {
    if (geteuid() == 0) {
        std::cerr << "Execute o Sonda como usuário comum.\n";
        return 1;
    }
    QApplication app(argc, argv);
    QApplication::setApplicationName("sonda");
    QApplication::setApplicationDisplayName("Sonda");
    QApplication::setApplicationVersion(SONDA_VERSION);
    QApplication::setStyle("Fusion");

    sonda::Settings settings;
    std::unique_ptr<sonda::SettingsStore> store;
    sonda::WindowServices services{sonda::discoverInterfaces,
                                   {},
                                   QString::fromStdString(sonda::captureVersion()),
                                   QString::fromStdString(sonda::storageVersion()),
                                   {}};
    try {
        const auto directory = QStandardPaths::writableLocation(QStandardPaths::AppConfigLocation);
        if (directory.isEmpty()) {
            throw std::runtime_error("Diretório de configurações indisponível.");
        }
        store =
            std::make_unique<sonda::SettingsStore>(directory.toStdString() + "/settings.sqlite3");
        settings = store->load();
        services.save = [&store](const sonda::Settings& value) { store->save(value); };
    } catch (const std::exception& error) {
        services.storageError =
            "Preferências temporárias nesta sessão. " + QString::fromUtf8(error.what());
    }
    sonda::MainWindow window(std::move(settings), std::move(services));
    window.show();
    return QApplication::exec();
}
