#include "app/privileges.h"
#include "capture/discovery.h"
#include "storage/settings_store.h"
#include "ui/main_window.h"

#include <QApplication>
#include <QDir>
#include <QFileInfo>
#include <QIcon>
#include <QStandardPaths>
#include <iostream>
#include <string_view>

namespace {
QString helperPath() {
    const QDir bin(QCoreApplication::applicationDirPath());
    return QDir::cleanPath(bin.absoluteFilePath(SONDA_HELPER_RELATIVE));
}
} // namespace

int main(int argc, char* argv[]) {
    if (!sonda::prepareDesktop()) {
        std::cerr << "Execute o Sonda como usuário comum, sem privilégios adicionais.\n";
        return 1;
    }
    if (argc == 2 && std::string_view(argv[1]) == "--verificar-auxiliar") {
        QCoreApplication check(argc, argv);
        const QFileInfo helper(helperPath());
        std::cout << helper.filePath().toStdString() << '\n';
        if (!helper.isFile() || !helper.isExecutable()) {
            std::cerr << "Auxiliar ausente ou sem permissão de execução para esta conta.\n";
            return 1;
        }
        return 0;
    }
    QApplication app(argc, argv);
    QApplication::setApplicationName("sonda");
    QApplication::setApplicationDisplayName("Sonda");
    QApplication::setDesktopFileName("sonda");
    QApplication::setApplicationVersion(SONDA_VERSION);
    QApplication::setStyle("Fusion");

    sonda::Settings settings;
    std::unique_ptr<sonda::SettingsStore> store;
    sonda::WindowServices services{sonda::discoverInterfaces,
                                   {},
                                   QString::fromStdString(sonda::captureVersion()),
                                   QString::fromStdString(sonda::storageVersion()),
                                   {}};
    services.helperPath = helperPath().toStdString();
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
    QApplication::setWindowIcon(window.windowIcon());
    window.show();
    return QApplication::exec();
}
