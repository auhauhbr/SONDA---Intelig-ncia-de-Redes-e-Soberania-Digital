#include "capture/discovery.h"
#include "storage/settings_store.h"
#include "ui/main_window.h"
#include "ui/packet_model.h"
#include <QApplication>
#include <QComboBox>
#include <QElapsedTimer>
#include <QLabel>
#include <QPushButton>

#include <QTableView>
#include <QThread>
#include <QTimer>
#include <iostream>
#include <sys/resource.h>
#include <unistd.h>

using namespace sonda;
namespace {
long rss() {
    rusage usage{};
    getrusage(RUSAGE_SELF, &usage);
    return usage.ru_maxrss;
}
void saturation() {
    PacketBuffer queue;
    CapturedPacket p;
    p.bytes.resize(256);
    p.original = 256;
    p.device = "synthetic";
    QElapsedTimer timer;
    timer.start();
    constexpr int count = 1000000;
    for (int i = 0; i < count; ++i) {
        ++p.sequence;
        queue.push(p);
        if (queue.size() == 512)
            queue.take(512);
    }
    const auto ns = timer.nsecsElapsed();
    queue.take(queueRecords);
    for (int i = 0; i < count; ++i)
        queue.push(p);
    std::cout << "queue_pps=" << static_cast<double>(count) * 1e9 / static_cast<double>(ns)
              << " saturated_records=" << queue.size() << " queue_bytes=" << queue.memory()
              << " rejected=" << queue.drops() << " peak_rss_kib=" << rss() << "\n";
}
} // namespace
int main(int argc, char** argv) {
    if (geteuid() == 0)
        return 1;
    saturation();
    QApplication app(argc, argv);
    QApplication::setStyle("Fusion");
    const bool screenshots = app.arguments().contains("--screenshots");
    WindowServices services{
        [] {
            return Interfaces{
                {"traffic", "Fluxo sintético", {}, {}, false, InterfaceKind::Virtual, true},
                {"denied", "Teste de permissão", {}, {}, false, InterfaceKind::Virtual, true}};
        },
        {},
        QString::fromStdString(captureVersion()),
        QString::fromStdString(storageVersion()),
        {},
        FIXTURE_PATH};
    MainWindow window({}, services);
    window.resize(1180, 800);
    window.show();
    auto button = [&](const char* name) { return window.findChild<QPushButton*>(name); };
    auto* selector = window.findChild<QComboBox*>("interfaceSelector");
    auto* view = window.findChild<QTableView*>("packetTable");
    auto* status = window.findChild<QLabel*>("status");
    auto* theme = window.findChild<QComboBox*>("theme");
    auto grab = [&](const QString& name) {
        if (!screenshots)
            return;
        for (int i : {0, 1}) {
            theme->setCurrentIndex(i);
            app.processEvents();
            if (!window.grab().save(name + QString::number(i) + ".png"))
                std::exit(2);
        }
        theme->setCurrentIndex(0);
    };
    app.processEvents();
    grab("idle");
    if (screenshots) {
        selector->showPopup();
        app.processEvents();
        selector->view()->grab().save("selector.png");
        selector->hidePopup();
    }
    selector->setCurrentIndex(0);
    button("capture")->click();
    button("start")->click();
    QElapsedTimer run;
    run.start();
    auto waitFor = [&](const QString& text) {
        QElapsedTimer wait;
        wait.start();
        while (!status->text().contains(text) && wait.elapsed() < 5000) {
            app.processEvents();
            QThread::msleep(1);
        }
        if (!status->text().contains(text)) {
            std::cerr << status->text().toStdString() << "\n";
            std::exit(1);
        }
    };
    waitFor("ativa");
    grab("running");
    if (screenshots) {
        button("overview")->click();
        grab("active");
        button("capture")->click();
    }
    button("packets")->click();
    QTimer pulse;
    pulse.setTimerType(Qt::PreciseTimer);
    qint64 worst = 0, last = 0;
    int beats = 0;
    QObject::connect(&pulse, &QTimer::timeout, &window, [&] {
        const auto now = run.elapsed();
        worst = std::max(worst, now - last);
        last = now;
        ++beats;
    });
    run.restart();
    pulse.start(10);
    while (run.elapsed() < 3000) {
        app.processEvents();
        QThread::msleep(1);
    }
    pulse.stop();
    auto* model = static_cast<PacketModel*>(view->model());
    if (!model->rowCount())
        return 1;
    view->selectRow(model->rowCount() - 1);
    grab("packets");
    button("capture")->click();
    grab("saturated");
    run.restart();
    button("stop")->click();
    waitFor("Encerrada");
    const auto stop = run.elapsed();
    for (int i = 0; i < 500; ++i) {
        app.processEvents();
        QThread::msleep(1);
    }
    const auto sessionTime = std::chrono::steady_clock::now();
    CaptureSession idle(FIXTURE_PATH);
    if (!idle.start({"idle"}))
        return 1;
    while (idle.snapshot().state == CaptureState::Starting &&
           std::chrono::steady_clock::now() - sessionTime < std::chrono::seconds(3))
        QThread::msleep(1);
    run.restart();
    if (!idle.stop())
        return 1;
    while (active(idle.snapshot().state) && run.elapsed() < 3000)
        QThread::msleep(1);
    if (idle.snapshot().state != CaptureState::Stopped)
        return 1;
    std::cout << "idle_stop_ms=" << run.elapsed() << " timer_ticks=" << beats
              << " max_gap_ms=" << worst << " stop_ui_ms=" << stop
              << " retained=" << model->rowCount() << " evicted=" << model->evicted()
              << " table_bytes=" << model->memory() << " gui_peak_rss_kib=" << rss() << "\n";
    grab("stopped");
    button("clearSession")->click();
    selector->setCurrentIndex(1);
    button("start")->click();
    waitFor("Erro");
    window.resize(960, 640);
    grab("error");
    window.close();
    return 0;
}
