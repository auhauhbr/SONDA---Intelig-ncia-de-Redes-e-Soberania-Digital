#include "../tests/frames.h"
#include "capture/discovery.h"
#include "protocols/decoder.h"
#include "storage/settings_store.h"
#include "ui/main_window.h"
#include "ui/packet_model.h"
#include <QApplication>
#include <QComboBox>
#include <QElapsedTimer>
#include <QLabel>
#include <QPushButton>
#include <QTreeWidget>

#include <QTableView>
#include <QThread>
#include <QTimer>
#include <iostream>
#include <stdexcept>
#include <sys/resource.h>
#include <unistd.h>

using namespace sonda;
namespace {
long rss() {
    rusage usage{};
    getrusage(RUSAGE_SELF, &usage);
    return usage.ru_maxrss;
}
int bursts() {
    for (const auto& [name, count] : {std::pair{"burst", 512U}, std::pair{"flood", 8192U}}) {
        CaptureSession session(FIXTURE_PATH);
        std::uint64_t observed = 0, ipcLost = 0, queueLost = 0, retained = 0;
        std::size_t peak = 0;
        QElapsedTimer measurement;
        measurement.start();
        for (int iteration = 0; iteration < 10; ++iteration) {
            if (!session.start({name}))
                return 1;
            while (active(session.snapshot().state) && measurement.elapsed() < 30000)
                QThread::usleep(200);
            const auto snap = session.snapshot();
            const auto& stats = snap.stats;
            const auto& t = stats.totals;
            if (snap.state != CaptureState::Stopped || t.packets != count ||
                t.captured != 1500 * t.packets || t.original != t.captured ||
                t.packets != t.transportDrops + stats.queueDrops + stats.queuedRecords ||
                stats.queuedBytes > queueBytes || stats.queuedRecords > queueRecords) {
                std::cerr << "Falha na sessão " << name << " " << snap.error << "\n";
                return 1;
            }
            observed += t.packets;
            ipcLost += t.transportDrops;
            queueLost += stats.queueDrops;
            retained += stats.queuedRecords;
            peak = std::max(peak, stats.queuedBytes);
            if (!session.clear())
                return 1;
        }
        const auto elapsed = measurement.nsecsElapsed();
        auto delivered = observed - ipcLost;
        std::cout << name << " observed=" << observed << " forwarded=" << delivered
                  << " ipc_lost=" << ipcLost << " queue_lost=" << queueLost
                  << " retained=" << retained << " peak_queue_bytes=" << peak << " forwarded_pps="
                  << static_cast<long long>(static_cast<double>(delivered) * 1e9 /
                                            static_cast<double>(elapsed))
                  << " rss_kib=" << rss() << "\n";
    }
    return 0;
}
void decoding() {
    using namespace samples;
    std::vector<std::pair<std::string, Data>> cases{{"ARP", arp()},
                                                    {"IPv4_TCP", v4(6, tcp({2, 4, 5, 180}))},
                                                    {"IPv4_UDP", v4(17, udp({1, 2, 3}))},
                                                    {"IPv6_UDP", v6(17, udp())},
                                                    {"ICMP", v4(1, {8, 0, 0, 0, 0, 1, 0, 1})},
                                                    {"ICMPv6", v6(58, {128, 0, 0, 0, 0, 1, 0, 1})},
                                                    {"DNS", dns(response())},
                                                    {"malformed", dns(response(5, {0xc0, 38}))}};
    auto vlan = cases.front().second;
    vlan.insert(vlan.begin() + 12, {0x81, 0, 0, 1});
    cases.emplace_back("VLAN_ARP", vlan);
    for (std::size_t i = 0; i <= cases.size(); ++i) {
        QElapsedTimer timer;
        constexpr unsigned count = 50000;
        std::size_t bytes = 0, malformed = 0;
        timer.start();
        for (unsigned j = 0; j < count; ++j) {
            const auto& data = cases[i == cases.size() ? j % cases.size() : i].second;
            auto decoded = protocols::decode(1, data, static_cast<std::uint32_t>(data.size()));
            bytes += decoded.memory();
            if (decoded.status == protocols::DecodeStatus::Malformed)
                ++malformed;
        }
        auto ns = timer.nsecsElapsed();
        if (i < cases.size() && malformed != (cases[i].first == "malformed" ? count : 0U))
            throw std::logic_error("Classificação inesperada da amostra sintética.");
        std::cout << (i == cases.size() ? "mixed" : cases[i].first)
                  << " pps=" << static_cast<long long>(count * 1e9 / static_cast<double>(ns))
                  << " metadata_mean=" << bytes / count << " malformed=" << malformed << "\n";
    }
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
    if (argc == 2 && std::string_view(argv[1]) == "--ipc")
        return bursts();
    decoding();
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
    if (screenshots) {
        auto* tree = window.findChild<QTreeWidget*>("protocolTree");
        auto* group = tree->topLevelItem(tree->topLevelItemCount() - 1);
        if (group && group->childCount())
            tree->setCurrentItem(group->child(0));
    }
    grab("packets");
    button("capture")->click();
    grab("saturated");
    if (screenshots) {
        button("connections")->click();
        for (int i = 0; i < 850; ++i) {
            app.processEvents();
            QThread::msleep(1);
        }
        window.findChild<QTableView*>("flowTable")->selectRow(0);
        grab("flows");
        button("capture")->click();
    }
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
