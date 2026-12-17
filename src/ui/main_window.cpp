#include "ui/main_window.h"
#include "ui/theme.h"

#include <QApplication>
#include <QButtonGroup>
#include <QComboBox>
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
      discoveryNotice(label({}, "notice")), storageNotice(label(services.storageError, "notice")) {
    setWindowTitle("Sonda — Analisador de tráfego de rede");
    setWindowIcon(QIcon(":/icons/sonda.svg"));
    resize(1180, 760);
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
    body->addWidget(pages, 1);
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
    brand->setFixedWidth(142);
    row->addWidget(brand);
    row->addWidget(label("Interface", "muted"));
    selector->setObjectName("interfaceSelector");
    selector->setAccessibleName("Interface de rede");
    selector->setPlaceholderText("Selecionar interface");
    selector->setMinimumWidth(190);
    selector->setMaximumWidth(320);
    selector->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    connect(selector, &QComboBox::currentIndexChanged, this, &MainWindow::selectInterface);
    row->addWidget(selector, 1);
    auto* start = button("Iniciar captura", "start");
    auto* stop = button("Interromper", "stop");
    for (auto* control : {start, stop}) {
        control->setEnabled(false);
        control->setToolTip("Captura indisponível nesta versão.");
        row->addWidget(control);
    }
    row->addStretch();
    row->addWidget(label("●   Captura inativa", "status"));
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
    add("Captura", "capture");
    add("Pacotes", "packets");
    add("Conexões", "connections");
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
                         "Esta versão lista interfaces locais. A captura de pacotes ainda está "
                         "indisponível. Use o Sonda apenas em redes e interfaces autorizadas.",
                         "Processamento local, sem telemetria ou cadastro.",
                         "Licença Pública Geral GNU, versão 3 (GPL-3.0-only)."}));
    return side;
}

QWidget* MainWindow::overview() {
    auto* layout = page("Visão geral");
    auto* row = new QHBoxLayout;
    row->addWidget(label("Interfaces de rede", "section"));
    row->addWidget(count, 0, Qt::AlignVCenter);
    row->addStretch();
    auto* reload = button("Atualizar", "refresh");
    reload->setToolTip("Atualizar a lista de interfaces (F5)");
    reload->setShortcut(Qt::Key_F5);
    connect(reload, &QPushButton::clicked, this, &MainWindow::refresh);
    row->addWidget(reload);
    layout->addLayout(row);
    discoveryNotice->setWordWrap(true);
    layout->addWidget(discoveryNotice);
    table->setAccessibleName("Interfaces de rede");
    table->setColumnCount(5);
    table->setHorizontalHeaderLabels({"Interface", "Descrição", "IPv4", "IPv6", "Loopback"});
    table->verticalHeader()->hide();
    table->horizontalHeader()->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    table->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
    table->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    table->horizontalHeader()->setMinimumSectionSize(100);
    table->setColumnWidth(0, 162);
    table->setColumnWidth(2, 148);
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
    layout->addWidget(label("Fonte local · libpcap     /     —  Informação indisponível", "muted"));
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
    const QSignalBlocker blockSelection(selector);
    const QSignalBlocker blockTable(table);
    selector->clear();
    table->setRowCount(0);
    QString notice;
    int selected = -1;
    bool failed = false;
    try {
        const auto devices = services.discover();
        const auto fixed = QFontDatabase::systemFont(QFontDatabase::FixedFont);
        for (const auto& device : devices) {
            const int row = table->rowCount();
            const auto name = QString::fromStdString(device.name);
            selector->addItem(name, QByteArray::fromStdString(device.name));
            if (settings.interfaceName == device.name) {
                selected = row;
            }
            table->insertRow(row);
            const QStringList values{name, QString::fromStdString(device.description.value_or("—")),
                                     addresses(device.ipv4), addresses(device.ipv6),
                                     device.loopback ? "Sim" : "Não"};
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
}

void MainWindow::selectInterface(int row) {
    const QSignalBlocker block(table);
    if (row < 0) {
        table->clearSelection();
        settings.interfaceName.reset();
    } else {
        table->selectRow(row);
        discoveryNotice->hide();
        settings.interfaceName = selector->itemData(row).toByteArray().toStdString();
    }
    persist();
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
