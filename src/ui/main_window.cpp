#include "ui/main_window.h"
#include "capture/export.h"
#include "capture/interfaces.h"
#include "ui/connections.h"
#include "ui/monitor.h"
#include "ui/packet_model.h"
#include "ui/theme.h"
#include <QCloseEvent>
#include <QFileInfo>
#include <QListView>
#include <QMenu>
#include <QMessageBox>
#include <QPainter>
#include <QScreen>
#include <QScrollArea>
#include <QStyle>
#include <QStyledItemDelegate>
#include <QTimer>

#include <QApplication>
#include <QButtonGroup>
#include <QComboBox>
#include <QFileDialog>
#include <QFontDatabase>
#include <QHeaderView>
#include <QLabel>
#include <QPushButton>
#include <QSignalBlocker>
#include <QStackedWidget>
#include <QSysInfo>
#include <QTableWidget>
#include <QVBoxLayout>

namespace sonda {
namespace {
constexpr int groupRole = Qt::UserRole + 1;
constexpr int supportedRole = Qt::UserRole + 2;
class DeviceDelegate final : public QStyledItemDelegate {
public:
    using QStyledItemDelegate::QStyledItemDelegate;
    QSize sizeHint(const QStyleOptionViewItem& option, const QModelIndex& index) const override {
        auto size = QStyledItemDelegate::sizeHint(option, index);
        size.setHeight(30 + (index.data(groupRole).isValid() ? 24 : 0));
        return size;
    }
    void paint(QPainter* painter, const QStyleOptionViewItem& option,
               const QModelIndex& index) const override {
        auto item = option;
        const auto group = index.data(groupRole);
        if (group.isValid()) {
            painter->save();
            auto font = option.font;
            font.setBold(true);
            font.setPixelSize(12);
            painter->setFont(font);
            painter->setPen(option.palette.color(QPalette::HighlightedText));
            painter->drawText(item.rect.adjusted(6, 3, 0, 0), Qt::AlignTop | Qt::AlignLeft,
                              group.toString());
            painter->restore();
            item.rect.adjust(0, 24, 0, 0);
        }
        QStyledItemDelegate::paint(painter, item, index);
    }
    void initStyleOption(QStyleOptionViewItem* option, const QModelIndex& index) const override {
        QStyledItemDelegate::initStyleOption(option, index);
        if (!index.data(supportedRole).toBool())
            option->text += "  ·  não suportada";
    }
};
QLabel* label(const QString& text, const QString& role = {}) {
    auto* result = new QLabel(text);
    result->setTextFormat(Qt::PlainText);
    result->setObjectName(role);
    return result;
}

QPushButton* button(const QString& text, const QString& symbol) {
    auto* result = new QPushButton(text);
    result->setObjectName(symbol);
    result->setProperty("symbol", symbol);
    result->setIconSize({18, 18});
    result->setCursor(Qt::PointingHandCursor);
    return result;
}

QVBoxLayout* page(const QString& title) {
    auto* layout = new QVBoxLayout(new QWidget);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(14);
    layout->addWidget(label(title, "title"));
    layout->addSpacing(4);
    return layout;
}

QWidget* informationPage(const QString& title, const QString& headline, const QStringList& lines) {
    auto* layout = page(title);
    auto* panel = new QWidget;
    panel->setObjectName("panel");
    auto* content = new QVBoxLayout(panel);
    content->setContentsMargins(22, 22, 22, 22);
    content->setSpacing(14);
    content->addWidget(label(headline, "section"));
    for (const auto& line : lines) {
        auto* paragraph = label(line, "muted");
        paragraph->setWordWrap(true);
        content->addWidget(paragraph);
    }
    layout->addWidget(panel);
    layout->addStretch();
    return layout->parentWidget();
}

QString addresses(const std::vector<std::string>& values) {
    QStringList lines;
    for (const auto& value : values) {
        lines << QString::fromStdString(value);
    }
    return lines.isEmpty() ? "—" : lines.join('\n');
}

QWidget* environment(const WindowServices& services) {
    auto* panel = new QWidget;
    panel->setObjectName("panel");
    auto* grid = new QGridLayout(panel);
    grid->setContentsMargins(16, 14, 16, 14);
    grid->setHorizontalSpacing(24);
    grid->setVerticalSpacing(6);
    const auto add = [grid](int column, const QString& name, const QString& value) {
        grid->addWidget(label(name, "muted"), 0, column);
        auto* field = label(value);
        field->setWordWrap(true);
        field->setTextInteractionFlags(Qt::TextSelectableByMouse);
        grid->addWidget(field, 1, column, Qt::AlignTop);
    };
    add(0, "Sistema", QSysInfo::prettyProductName());
    add(1, "Kernel", QSysInfo::kernelVersion());
    add(2, "Arquitetura", QSysInfo::currentCpuArchitecture());
    add(3, "Qt", qVersion());
    add(4, "SQLite", services.sqliteVersion);
    add(5, "libpcap", services.pcapVersion.section("version ", -1).section(' ', 0, 0));
    panel->setToolTip(services.pcapVersion);
    return panel;
}
} // namespace

MainWindow::MainWindow(Settings initial, WindowServices dependencies)
    : settings(std::move(initial)), services(std::move(dependencies)), pages(new QStackedWidget),
      selector(new QComboBox), table(new QTableWidget), count(label({}, "count")),
      discoveryNotice(label({}, "notice")), storageNotice(label(services.storageError, "notice")),
      session(services.helperPath), packets(new PacketModel(this)), capturePage(new CapturePage),
      summary(new Monitor(true)), captureNotice(label({}, "notice")), timer(new QTimer(this)) {
    setWindowTitle("Sonda");
    setWindowIcon(QIcon(":/icons/sonda.png"));
    resize(QSize(1200, 820).boundedTo(screen()->availableSize()));
    auto* root = new QWidget;
    setCentralWidget(root);
    auto* grid = new QGridLayout(root);
    grid->setContentsMargins(0, 0, 0, 0);
    grid->setSpacing(0);
    grid->addWidget(toolbar(), 0, 0, 1, 2);
    grid->addWidget(sidebar(), 1, 0);
    auto* body = new QVBoxLayout;
    body->setContentsMargins(24, 20, 24, 22);
    storageNotice->setWordWrap(true);
    storageNotice->setVisible(!services.storageError.isEmpty());
    body->addWidget(storageNotice);
    captureNotice->setWordWrap(true);
    body->addWidget(captureNotice);
    auto* scroll = new QScrollArea;
    scroll->setWidgetResizable(true);
    scroll->setWidget(pages);
    body->addWidget(scroll, 1);
    connect(timer, &QTimer::timeout, this, &MainWindow::updateCapture);
    timer->setInterval(100);
    saveButton = pages->findChild<QPushButton*>("savePcap");
    auto* menu = new QMenu(saveButton);
    saveButton->setMenu(menu);
    menu->addAction("Todos os retidos", this, [this] { savePackets(ExportScope::All); });
    menu->addAction("Visíveis pelo filtro", this, [this] { savePackets(ExportScope::Visible); });
    menu->addAction("Linhas selecionadas", this, [this] { savePackets(ExportScope::Selected); });
    openButton = pages->findChild<QPushButton*>("openPcap");
    connect(openButton, &QPushButton::clicked, this, [this] {
        auto path = QFileDialog::getOpenFileName(this, "Abrir PCAP clássico", {},
                                                 "Capturas (*.pcap *.cap);;Todos os arquivos (*)");
        if (!path.isEmpty())
            openPcap(path);
    });
    connect(capturePage->clearButton, &QPushButton::clicked, this, [this] {
        if (!writer.valid() && session.clear()) {
            packets->clear();
            updateCapture();
        }
    });
    grid->addLayout(body, 1, 1);
    grid->setColumnStretch(1, 1);
    grid->setRowStretch(1, 1);
    applyTheme(*this, settings.theme);
    refresh();
}

QWidget* MainWindow::toolbar() {
    auto* bar = new QWidget;
    bar->setObjectName("toolbar");
    auto* row = new QHBoxLayout(bar);
    row->setContentsMargins(20, 14, 22, 14);
    row->setSpacing(10);
    auto* logo = label({});
    logo->setPixmap(windowIcon().pixmap(34, 34));
    row->addWidget(logo);
    auto* brand = label("SONDA", "brand");
    brand->setMinimumWidth(90);
    brand->setMaximumWidth(142);
    brand->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    row->addWidget(brand);
    row->addWidget(label("Interface", "muted"));
    selector->setObjectName("interfaceSelector");
    selector->setAccessibleName("Interface de rede");
    selector->setPlaceholderText("Selecionar interface");
    selector->setMinimumWidth(145);
    auto* list = new QListView;
    list->setMinimumWidth(290);
    list->setItemDelegate(new DeviceDelegate(list));
    selector->setView(list);
    selector->setMaximumWidth(320);
    selector->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    connect(selector, &QComboBox::currentIndexChanged, this, &MainWindow::selectInterface);
    row->addWidget(selector, 1);
    startButton = button("Iniciar captura", "start");
    stopButton = button("Interromper", "stop");
    startButton->setAccessibleDescription("Inicia a captura passiva na interface selecionada");
    stopButton->setAccessibleDescription("Encerra a sessão atual");
    connect(startButton, &QPushButton::clicked, this, &MainWindow::startCapture);
    connect(stopButton, &QPushButton::clicked, this, [this] {
        if (writer.valid())
            exportStop.request_stop();
        else
            session.stop();
        updateCapture();
    });
    row->addWidget(startButton);
    row->addWidget(stopButton);
    row->addStretch();
    stateLabel = label({}, "status");
    row->addWidget(stateLabel);
    return bar;
}

QWidget* MainWindow::sidebar() {
    auto* side = new QWidget;
    side->setObjectName("sidebar");
    side->setFixedWidth(206);
    auto* column = new QVBoxLayout(side);
    column->setContentsMargins(0, 12, 1, 14);
    column->setSpacing(2);
    auto* group = new QButtonGroup(side);
    const auto caption = [column](const QString& text) {
        auto* heading = label(text, "caption");
        heading->setContentsMargins(18, 14, 0, 8);
        column->addWidget(heading);
    };
    const auto add = [this, column, group](const QString& name, const QString& symbol,
                                           QWidget* view = nullptr) {
        auto* item = button("  " + name, symbol);
        item->setProperty("nav", true);
        item->setEnabled(view != nullptr);
        if (view) {
            pages->addWidget(view);
            group->addButton(item);
            item->setCheckable(true);
            item->setChecked(pages->count() == 1);
            connect(item, &QPushButton::clicked, this,
                    [this, view] { pages->setCurrentWidget(view); });
        } else {
            item->setToolTip("Indisponível nesta versão.");
        }
        column->addWidget(item);
    };
    caption("MONITORAMENTO");
    add("Visão geral", "overview", overview());
    add("Captura", "capture", capturePage);
    add("Pacotes", "packets", packetPage(packets));
    if (services.helperPath.empty()) {
        side->findChild<QPushButton*>("capture")->setEnabled(false);
        side->findChild<QPushButton*>("packets")->setEnabled(false);
    }
    add("Conexões", "connections",
        connectionsPage(session, packets, [side, this](const QString& expression) {
            side->findChild<QPushButton*>("packets")->click();
            pages->findChild<QComboBox*>("displayFilter")->setEditText(expression);
            pages->findChild<QPushButton*>("applyFilter")->click();
        }));
    if (services.helperPath.empty())
        side->findChild<QPushButton*>("connections")->setEnabled(false);
    caption("ANÁLISE");
    add("Soberania digital", "sovereignty",
        informationPage(
            "Soberania digital", "Sem dados para análise",
            {"Nenhum recurso de rede foi analisado. Esta versão não consulta fontes externas.",
             "Localização estimada do IP, sistema autônomo, titularidade do recurso, país de "
             "registro e controle empresarial serão apresentados separadamente.",
             "Cada informação terá sua própria fonte, data de atualização e grau de confiança."}));
    add("Infraestrutura", "infra");
    add("Rotas", "routes");
    add("Relatórios", "reports");
    column->addStretch();
    add("Configurações", "settings", preferences());
    add("Sobre", "about",
        informationPage("Sobre o projeto", "Sonda  " + QApplication::applicationVersion(),
                        {"Analisador de tráfego de rede de código aberto para Linux, voltado à "
                         "autonomia tecnológica e à transparência da infraestrutura da Internet.",
                         "Captura passiva e inspeção local de pacotes. Use o Sonda apenas em redes "
                         "e interfaces autorizadas.",
                         "Processamento local, sem telemetria ou cadastro.",
                         "Licença Pública Geral GNU, versão 3 (GPL-3.0-only)."}));
    return side;
}

QWidget* MainWindow::overview() {
    auto* layout = page("Visão geral");
    layout->setSpacing(8);
    layout->addWidget(summary);
    auto* row = new QHBoxLayout;
    row->addWidget(label("Interfaces de rede", "section"));
    row->addWidget(count, 0, Qt::AlignVCenter);
    row->addStretch();
    auto* reload = button("Atualizar", "refresh");
    refreshButton = reload;
    reload->setToolTip("Atualizar a lista de interfaces (F5)");
    reload->setShortcut(Qt::Key_F5);
    connect(reload, &QPushButton::clicked, this, &MainWindow::refresh);
    row->addWidget(reload);
    layout->addLayout(row);
    discoveryNotice->setWordWrap(true);
    layout->addWidget(discoveryNotice);
    table->setAccessibleName("Interfaces de rede");
    table->setColumnCount(6);
    table->setHorizontalHeaderLabels(
        {"Interface", "Descrição", "IPv4", "IPv6", "Loopback", "Categoria"});
    table->verticalHeader()->hide();
    table->horizontalHeader()->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    table->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
    table->setColumnWidth(1, 156);
    table->setColumnWidth(5, 124);
    table->setMinimumHeight(148);
    allowRowCopy(table);
    table->horizontalHeader()->setMinimumSectionSize(100);
    table->setColumnWidth(0, 155);
    table->setColumnWidth(2, 142);
    table->setColumnWidth(3, 218);
    table->setColumnWidth(4, 104);
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->setSelectionMode(QAbstractItemView::SingleSelection);
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->setAlternatingRowColors(true);
    table->setShowGrid(false);
    table->setWordWrap(false);
    connect(table, &QTableWidget::itemSelectionChanged, this, [this] {
        const auto rows = table->selectionModel()->selectedRows();
        selector->setCurrentIndex(rows.isEmpty() ? -1 : rows.first().row());
    });
    layout->addWidget(table, 1);
    layout->addWidget(label(
        "Fonte local · libpcap     /     —  Indisponível     /     Ctrl+C  Copiar linha", "muted"));
    layout->addSpacing(4);
    layout->addWidget(label("Ambiente", "section"));
    layout->addWidget(environment(services));
    return layout->parentWidget();
}

QWidget* MainWindow::preferences() {
    auto* layout = page("Configurações");
    layout->addWidget(label("Tema da interface", "section"));
    auto* theme = new QComboBox;
    theme->setObjectName("theme");
    theme->setAccessibleName("Tema da interface");
    theme->addItems({"Escuro", "Claro"});
    theme->setCurrentIndex(settings.theme == Theme::Dark ? 0 : 1);
    theme->setFixedWidth(210);
    connect(theme, &QComboBox::currentIndexChanged, this, [this](int index) {
        settings.theme = index == 0 ? Theme::Dark : Theme::Light;
        applyTheme(*this, settings.theme);
        persist();
    });
    layout->addWidget(theme);
    layout->addWidget(
        label("O tema e a interface escolhida são preferências locais deste usuário.", "muted"));
    layout->addStretch();
    return layout->parentWidget();
}

void MainWindow::refresh() {
    if (active(session.snapshot().state))
        return;
    const QSignalBlocker blockSelection(selector);
    const QSignalBlocker blockTable(table);
    selector->clear();
    table->setRowCount(0);
    QString notice;
    int selected = -1;
    bool failed = false;
    try {
        const auto devices = services.discover();
        localAddresses.clear();
        for (const auto& d : devices) {
            localAddresses.insert(d.ipv4.begin(), d.ipv4.end());
            localAddresses.insert(d.ipv6.begin(), d.ipv6.end());
        }
        const auto fixed = QFontDatabase::systemFont(QFontDatabase::FixedFont);
        std::optional<InterfaceKind> last;
        for (const auto& device : devices) {
            const int row = table->rowCount();
            const auto name = QString::fromStdString(device.name);
            selector->addItem(name, QByteArray::fromStdString(device.name));
            const auto group = QString::fromStdString(category(device.kind));
            if (last != device.kind)
                selector->setItemData(row, group, groupRole);
            last = device.kind;
            selector->setItemData(row, device.supported, supportedRole);
            auto description = QString::fromStdString(device.description.value_or("—"));
            if (!device.supported && !services.helperPath.empty())
                description = "Não suportada · " + description;
            selector->setItemData(row, (group + " · " + description).toHtmlEscaped(),
                                  Qt::ToolTipRole);
            if (settings.interfaceName == device.name) {
                selected = row;
            }
            table->insertRow(row);
            const QStringList values{name,
                                     description,
                                     addresses(device.ipv4),
                                     addresses(device.ipv6),
                                     device.loopback ? "Sim" : "Não",
                                     group};
            for (int column = 0; column < table->columnCount(); ++column) {
                auto* item = new QTableWidgetItem(values.at(column));
                item->setToolTip(values.at(column).toHtmlEscaped());
                if (column == 0 || column == 2 || column == 3) {
                    item->setFont(fixed);
                }
                table->setItem(row, column, item);
            }
        }
        table->resizeRowsToContents();
        if (devices.empty()) {
            notice = "Nenhuma interface disponível. Use Atualizar para tentar novamente.";
        } else if (selected < 0 && settings.interfaceName) {
            notice = "A interface salva está indisponível. Selecione outra ou atualize a lista.";
        }
    } catch (const std::exception& error) {
        failed = true;
        notice = QString::fromUtf8(error.what());
        table->setRowCount(0);
        selector->clear();
    }
    selector->setEnabled(selector->count() > 0);
    selector->setCurrentIndex(selected);
    if (selected >= 0) {
        table->selectRow(selected);
    }
    count->setVisible(!failed);
    count->setText(QString::number(table->rowCount()));
    discoveryNotice->setText(notice);
    discoveryNotice->setVisible(!notice.isEmpty());
    updateCapture();
}

void MainWindow::selectInterface(int row) {
    const QSignalBlocker block(table);
    if (active(session.snapshot().state)) {
        if (!settings.interfaceName)
            return;
        const QSignalBlocker guard(selector);
        selector->setCurrentIndex(
            selector->findData(QByteArray::fromStdString(*settings.interfaceName)));
        table->selectRow(selector->currentIndex());
        return;
    }
    if (row < 0) {
        table->clearSelection();
        settings.interfaceName.reset();
    } else {
        table->selectRow(row);
        discoveryNotice->hide();
        settings.interfaceName = selector->itemData(row).toByteArray().toStdString();
    }
    persist();
    updateCapture();
}

void MainWindow::savePackets(ExportScope scope) {
    if (!saveButton->isEnabled())
        return;
    auto* tableView = pages->findChild<QTableView*>("packetTable");
    auto rows = packets->subset(scope, tableView->selectionModel()->selectedRows());
    if (rows.empty()) {
        QMessageBox::information(this, "Exportar PCAP", "Nenhum pacote nesse conjunto.");
        return;
    }
    const auto snap = session.snapshot();
    const bool partial = rows.size() < snap.stats.totals.packets || snap.cancelled ||
                         snap.state == CaptureState::Error;
    auto prompt = QString("%1 de %2 pacotes observados. %3O arquivo incluirá os bytes capturados, "
                          "que podem conter informações privadas. Continuar?")
                      .arg(rows.size())
                      .arg(snap.stats.totals.packets)
                      .arg(partial ? "Exportação parcial. " : "");
    if (QMessageBox::question(this, "Exportar PCAP", prompt, QMessageBox::Yes | QMessageBox::No,
                              QMessageBox::No) != QMessageBox::Yes)
        return;
    auto path = QFileDialog::getSaveFileName(this, "Salvar PCAP", {}, "PCAP clássico (*.pcap)",
                                             nullptr, QFileDialog::DontConfirmOverwrite);
    if (path.isEmpty())
        return;
    if (!path.endsWith(".pcap", Qt::CaseInsensitive))
        path += ".pcap";
    bool replace = QFileInfo::exists(path);
    if (replace && QMessageBox::question(
                       this, "Substituir arquivo", "O arquivo já existe. Substituir seu conteúdo?",
                       QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes)
        return;
    // Only a drained terminal session can be exported. Prevent clearing the
    // records while the background writer holds references to them.
    try {
        exportStop = std::stop_source{};
        writer = std::async(std::launch::async, [path = path.toStdString(), rows = std::move(rows),
                                                 replace, stop = exportStop.get_token()] {
            return exportPcap(path, rows, replace, stop);
        });
        timer->start(100);
        updateCapture();
    } catch (const std::exception&) {
        QMessageBox::warning(this, "Exportar PCAP", "Não foi possível iniciar a gravação.");
    }
}
bool MainWindow::openPcap(const QString& path) {
    if (!openButton->isEnabled() ||
        !session.openFile(path.toStdString(), capturePage->configuration("PCAP")))
        return false;
    timer->start(20);
    updateCapture();
    return true;
}
void MainWindow::startCapture() {
    if (!startButton->isEnabled() || !settings.interfaceName)
        return;
    if (session.start(capturePage->configuration(*settings.interfaceName), localAddresses))
        timer->start(100);
    updateCapture();
}

void MainWindow::updateCapture() {
    auto snapshot = session.snapshot();
    if (snapshot.stats.queuedRecords) {
        packets->append(session.take(), snapshot.config);
        snapshot = session.snapshot();
    }
    const auto state = snapshot.state;
    const bool busy = active(state);
    const bool held =
        packets->retained() > 0 || snapshot.stats.queuedRecords || snapshot.stats.totals.packets;
    const bool selected = selector->currentIndex() >= 0;
    const bool supported = selector->currentData(supportedRole).toBool();
    selector->setEnabled(!busy && selector->count() > 0);
    table->setEnabled(!busy);
    refreshButton->setEnabled(!busy);
    startButton->setEnabled(!services.helperPath.empty() && !busy && selected && supported &&
                            !held);
    const bool saving = writer.valid();
    stopButton->setEnabled(saving
                               ? !exportStop.stop_requested()
                               : state == CaptureState::Starting || state == CaptureState::Running);
    stopButton->setAccessibleDescription(saving ? "Cancela a exportação PCAP"
                                                : "Encerra a sessão atual");
    openButton->setEnabled(!busy && !held);
    saveButton->setEnabled(!busy && !snapshot.stats.queuedRecords && packets->retained() &&
                           !writer.valid());
    saveButton->setToolTip(
        "Interrompa a sessão e aguarde a exibição dos últimos registros antes de exportar.");
    stopButton->setText((snapshot.offline && busy) || saving ? "Cancelar" : "Interromper");
    const auto mode = state == CaptureState::Running ? "running"
                      : state == CaptureState::Error ? "error"
                                                     : "idle";
    if (stateLabel->property("mode").toString() != mode) {
        stateLabel->setProperty("mode", mode);
        stateLabel->style()->unpolish(stateLabel);
        stateLabel->style()->polish(stateLabel);
    }
    stateLabel->setText((state == CaptureState::Error ? "⚠  " : "●  ") + stateText(state));
    QStringList notices;
    if (snapshot.offline) {
        QString status = snapshot.cancelled             ? "Importação cancelada"
                         : state == CaptureState::Error ? "Erro de leitura"
                         : busy                         ? "Importando PCAP"
                                                        : "PCAP importado";
        if (busy && snapshot.fileSize)
            status += QString(" · %1%").arg(
                static_cast<int>(100.0 * static_cast<double>(snapshot.position) /
                                 static_cast<double>(snapshot.fileSize)));
        stateLabel->setText(status);
    }
    if (!snapshot.error.empty())
        notices << QString::fromStdString(snapshot.error);
    if (!snapshot.offline && selected && !supported && !services.helperPath.empty())
        notices << "Fonte ou enlace não suportado para captura.";
    if (!snapshot.offline && selector->currentText() == "any")
        notices << "A interface any reúne várias interfaces e pode registrar o mesmo tráfego mais "
                   "de uma vez.";
    if (!busy && held && !saving)
        notices << "Para abrir outro arquivo ou capturar, use Limpar sessão na seção Captura.";
    captureNotice->setText(notices.join("  "));
    captureNotice->setVisible(!notices.isEmpty());
    summary->display(snapshot, *packets);
    capturePage->display(snapshot, *packets, selector->currentText());
    if (writer.valid()) {
        capturePage->clearButton->setEnabled(false);
        stateLabel->setText(exportStop.stop_requested() ? "Cancelando exportação"
                                                        : "Exportando PCAP");
        if (writer.wait_for(std::chrono::seconds(0)) != std::future_status::ready)
            return;
        try {
            const bool saved = writer.get();
            if (!closing)
                QMessageBox::information(this, "Exportar PCAP",
                                         saved ? "Arquivo salvo." : "Exportação cancelada.");
        } catch (const std::exception& error) {
            if (!closing)
                QMessageBox::warning(this, "Falha na exportação", QString::fromUtf8(error.what()));
        }
        updateCapture();
        return;
    }
    if (!busy && !snapshot.stats.queuedRecords) {
        timer->stop();
        if (closing)
            close();
    }
}

void MainWindow::closeEvent(QCloseEvent* event) {
    if (writer.valid() || active(session.snapshot().state)) {
        closing = true;
        exportStop.request_stop();
        session.stop();
        timer->start();
        event->ignore();
        return;
    }
    QMainWindow::closeEvent(event);
}

void MainWindow::persist() {
    if (!services.save) {
        return;
    }
    try {
        services.save(settings);
        storageNotice->hide();
    } catch (const std::exception& error) {
        storageNotice->setText("Não foi possível salvar as preferências. " +
                               QString::fromUtf8(error.what()));
        storageNotice->show();
    }
}
} // namespace sonda
