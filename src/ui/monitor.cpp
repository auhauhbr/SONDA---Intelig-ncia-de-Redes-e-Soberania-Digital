#include "ui/monitor.h"
#include "ui/packet_model.h"
#include <QGridLayout>
#include <QLabel>
#include <QPainter>
#include <QPushButton>
#include <QSpinBox>
#include <QVBoxLayout>
#include <algorithm>

namespace sonda {
namespace {
QLabel* field(const QString& text, const QString& role = "muted") {
    auto* label = new QLabel(text);
    label->setTextFormat(Qt::PlainText);
    label->setObjectName(role);
    label->setTextInteractionFlags(Qt::TextSelectableByMouse);
    return label;
}
QString duration(std::uint64_t micros) {
    const auto s = micros / 1000000;
    return QString("%1:%2:%3")
        .arg(s / 3600, 2, 10, QChar('0'))
        .arg(s / 60 % 60, 2, 10, QChar('0'))
        .arg(s % 60, 2, 10, QChar('0'));
}
QString amount(double bytes) {
    static const QStringList units{"B", "KiB", "MiB", "GiB", "TiB"};
    int unit = 0;
    while (bytes >= 1024 && unit < 4) {
        bytes /= 1024;
        ++unit;
    }
    return QLocale(QLocale::Portuguese, QLocale::Brazil).toString(bytes, 'f', unit ? 1 : 0) + " " +
           units.at(unit);
}
} // namespace
QString stateText(CaptureState state) {
    switch (state) {
    case CaptureState::Starting:
        return "Iniciando";
    case CaptureState::Running:
        return "Captura ativa";
    case CaptureState::Stopping:
        return "Interrompendo";
    case CaptureState::Stopped:
        return "Encerrada";
    case CaptureState::Error:
        return "Erro na captura";
    default:
        return "Captura inativa";
    }
}
class ActivityPlot final : public QWidget {
public:
    explicit ActivityPlot(bool small) : compact(small) {
        setAccessibleName("Atividade em bytes capturados por segundo nos últimos 30 segundos");
        setMinimumHeight(small ? 104 : 158);
        setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);
    }
    void sample(const Snapshot& s) {
        if (s.id != id) {
            points.clear();
            id = s.id;
            update();
        }
        if (!s.stats.bytesPerSecond)
            return;
        const double time = static_cast<double>(s.stats.totals.elapsedUs) / 1e6;
        if (!points.empty() && points.back().x() == time)
            return;
        points.emplace_back(time, *s.stats.bytesPerSecond);
        while (points.size() > 300 || points.front().x() < time - 30)
            points.pop_front();
        update();
    }

protected:
    void paintEvent(QPaintEvent*) override {
        QPainter painter(this);
        const QColor muted = palette().color(QPalette::WindowText);
        QColor grid = muted;
        grid.setAlpha(36);
        const auto accent = palette().color(QPalette::HighlightedText);
        const QRectF area(1, 28, width() - 3, height() - 50);
        painter.setPen(grid);
        for (int i = 0; i <= 3; ++i) {
            const auto y = area.top() + area.height() * i / 3;
            painter.drawLine(QPointF(area.left(), y), QPointF(area.right(), y));
        }
        painter.setPen(muted);
        auto font = painter.font();
        font.setPixelSize(12);
        painter.setFont(font);
        painter.drawText(rect(), Qt::AlignLeft | Qt::AlignTop, "Atividade   ·   últimos 30 s");
        if (points.empty()) {
            painter.drawText(area, Qt::AlignCenter, "Sem amostras de captura");
            return;
        }
        const auto peak =
            std::ranges::max_element(points, {}, [](QPointF point) { return point.y(); })->y();
        painter.drawText(rect(), Qt::AlignRight | Qt::AlignTop, "Pico   " + amount(peak) + "/s");
        if (width() > 320) {
            for (int i = 0; i <= 3; ++i) {
                QRectF label(0, area.bottom() + 4, 60, 18);
                label.moveLeft(area.left() + i * (area.width() - 60) / 3);
                painter.drawText(label, Qt::AlignCenter,
                                 i == 3 ? "agora" : QString("−%1 s").arg(30 - i * 10));
            }
        }
        QPolygonF line;
        for (auto point : points) {
            line << QPointF(area.right() - (points.back().x() - point.x()) * area.width() / 30,
                            area.bottom() - area.height() * point.y() / std::max(peak, 1.0));
        }
        painter.setRenderHint(QPainter::Antialiasing);
        painter.setPen(QPen(accent, compact ? 1.6 : 2.0));
        painter.drawPolyline(line);
        painter.setBrush(accent);
        painter.drawEllipse(line.last(), 2, 2);
    }

private:
    bool compact;
    std::uint64_t id = 0;
    std::deque<QPointF> points;
};

Monitor::Monitor(bool compact) {
    setObjectName("panel");
    setAttribute(Qt::WA_StyledBackground);
    auto* grid = new QGridLayout(this);
    grid->setContentsMargins(14, 10, 14, 10);
    grid->setVerticalSpacing(5);
    const QStringList labels{"Pacotes", "Capturado", "Pacotes/s", "Transferência", "Duração"};
    for (int i = 0; i < 5; ++i) {
        auto* value = field("—", i < 2 ? "primaryMetric" : "metric");
        value->setAccessibleName(labels.at(i));
        values.at(static_cast<std::size_t>(i)) = value;
        grid->addWidget(field(labels.at(i), "metricLabel"), 0, i);
        grid->addWidget(value, 1, i);
        grid->setColumnStretch(i, 1);
    }
    plot = new ActivityPlot(compact);
    grid->addWidget(plot, 2, 0, 1, 5);
    grid->setRowStretch(2, 1);
    drops = field({});
    drops->setWordWrap(true);
    grid->addWidget(drops, 3, 0, 1, 5);
}
void Monitor::display(const Snapshot& s, const PacketModel& packets) {
    const auto& stats = s.stats;
    const auto& t = stats.totals;
    const bool measured = t.elapsedUs > 0 || t.packets > 0;
    const bool rates = s.state == CaptureState::Running && stats.packetsPerSecond.has_value();
    values[0]->setText(measured ? QString::number(t.packets) : "—");
    values[1]->setText(measured ? amount(static_cast<double>(t.captured)) : "—");
    values[1]->setToolTip(measured ? QString::number(t.captured) + " B" : "");
    values[2]->setText(rates ? QLocale(QLocale::Portuguese, QLocale::Brazil)
                                   .toString(*stats.packetsPerSecond, 'f', 1)
                             : "—");
    values[3]->setText(rates ? amount(*stats.bytesPerSecond) + "/s" : "—");
    values[4]->setText(t.elapsedUs ? duration(t.elapsedUs) : "—");
    const auto internal = t.transportDrops + stats.queueDrops + packets.evicted();
    drops->setText(QString("%1   ·   Sistema %2   ·   Internos %3   ·   Retidos %4")
                       .arg(s.state == CaptureState::Stopped || s.state == CaptureState::Error
                                ? "Última sessão · descartes"
                                : "Descartes")
                       .arg(t.kernelDrops ? QString::number(*t.kernelDrops) : "—")
                       .arg(measured ? QString::number(internal) : "—")
                       .arg(s.link >= 0 ? QString::number(packets.retained()) : "—"));
    plot->sample(s);
}

CapturePage::CapturePage() {
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(12);
    auto* heading = new QHBoxLayout;
    heading->addWidget(field("Captura", "title"));
    heading->addStretch();
    clearButton = new QPushButton("Limpar sessão");
    clearButton->setObjectName("clearSession");
    heading->addWidget(clearButton);
    layout->addLayout(heading);
    status = field({}, "section");
    layout->addWidget(status);
    source = field({});
    source->setWordWrap(true);
    layout->addWidget(source);
    monitor = new Monitor(false);
    layout->addWidget(monitor, 1);
    details = field({});
    memory = field({});
    for (auto* value : {details, memory}) {
        value->setWordWrap(true);
        layout->addWidget(value);
    }
    layout->addWidget(field("Configuração da próxima captura", "section"));
    options = new QWidget;
    auto* grid = new QGridLayout(options);
    grid->setContentsMargins(0, 0, 0, 0);
    grid->setHorizontalSpacing(10);
    auto add = [grid](int column, const QString& caption, int low, int high, int value) {
        auto* spin = new QSpinBox;
        spin->setRange(low, high);
        spin->setValue(value);
        spin->setAccessibleName(caption);
        spin->setKeyboardTracking(false);
        grid->addWidget(field(caption), 0, column);
        grid->addWidget(spin, 1, column);
        return spin;
    };
    snap = add(0, "Snaplen (B)", 64, maxSnap, 2048);
    buffer = add(1, "Buffer (MiB)", 1, 32, 4);
    timeout = add(2, "Timeout (ms)", 10, 1000, 100);
    records = add(3, "Registros", 1, 100000, 10000);
    budget = add(4, "Retenção (MiB)", 1, 128, 32);
    layout->addWidget(options);
    auto* note = field("Capture somente em redes e interfaces autorizadas. Os registros permanecem "
                       "na memória desta sessão.");
    note->setWordWrap(true);
    layout->addWidget(note);
}
CaptureConfiguration CapturePage::configuration(const std::string& device) const {
    return {device,
            static_cast<std::uint32_t>(snap->value()),
            static_cast<std::uint32_t>(buffer->value()) * 1024U * 1024U,
            static_cast<std::uint32_t>(timeout->value()),
            static_cast<std::size_t>(records->value()),
            static_cast<std::size_t>(budget->value()) * MiB};
}
void CapturePage::display(const Snapshot& s, const PacketModel& packets, const QString& selected) {
    const bool busy = active(s.state);
    options->setEnabled(!busy);
    clearButton->setEnabled(!busy && s.state != CaptureState::Idle);
    status->setText(stateText(s.state) + "   ·   " +
                    (selected.isEmpty() ? "Selecione uma interface" : selected));
    const auto& c = s.config;
    QString worker = "Auxiliar inativo";
    if (s.state == CaptureState::Starting)
        worker = "Iniciando auxiliar";
    if (s.state == CaptureState::Running)
        worker = "Auxiliar em execução";
    if (s.state == CaptureState::Stopping)
        worker = "Encerrando auxiliar";
    if (s.state == CaptureState::Error)
        worker = "Auxiliar indisponível";
    if (s.id)
        worker += QString("   ·   Sessão %1 em %2   ·   %3   ·   Snaplen %4 B   ·   Buffer "
                          "solicitado %5 MiB   ·   %6 ms")
                      .arg(s.id)
                      .arg(QString::fromStdString(c.device))
                      .arg(s.link < 0 ? "—" : QString::fromStdString(linkName(s.link)))
                      .arg(s.effectiveSnap ? QString::number(s.effectiveSnap) : "—")
                      .arg(c.buffer / MiB)
                      .arg(c.timeout);
    if (s.offline) {
        status->setText("Arquivo PCAP · " + QString::fromStdString(linkName(s.link)));
        worker = QString("Leitura local sem auxiliar · %1 de %2 B · Snaplen %3 B")
                     .arg(s.position)
                     .arg(s.fileSize)
                     .arg(s.effectiveSnap);
    }
    source->setText(worker);
    const auto& stats = s.stats;
    const auto& t = stats.totals;
    details->setText((t.elapsedUs || t.packets)
                         ? QString("Originais %1 B   ·   Capturados %2 B   ·   Perdas no "
                                   "canal %3   ·   Fila %4   ·   Removidos da tabela %5")
                               .arg(t.original)
                               .arg(t.captured)
                               .arg(t.transportDrops)
                               .arg(stats.queueDrops)
                               .arg(packets.evicted())
                         : "Volumes e descartes detalhados indisponíveis.");
    memory->setText(s.link < 0 ? "Fila limitada a 4.096 registros e 8 MiB."
                               : QString("Memória estimada   ·   Tabela %1 / %2 MiB (%3 de %4 "
                                         "registros)   ·   Fila %5 / 8 MiB (%6 registros)")
                                     .arg(amount(static_cast<double>(packets.memory())))
                                     .arg(c.memory / MiB)
                                     .arg(packets.retained())
                                     .arg(c.records)
                                     .arg(amount(static_cast<double>(stats.queuedBytes)))
                                     .arg(stats.queuedRecords));
    monitor->display(s, packets);
}
} // namespace sonda
