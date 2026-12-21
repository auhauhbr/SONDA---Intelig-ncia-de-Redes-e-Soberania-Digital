#include "ui/connections.h"
#include "capture/session.h"
#include "ui/packet_model.h"
#include <QComboBox>
#include <QDateTime>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QTableView>
#include <QTimer>
#include <QVBoxLayout>
#include <algorithm>
namespace sonda {
namespace {
QString protocol(unsigned n) {
    switch (n) {
    case 1:
        return "ICMP";
    case 58:
        return "ICMPv6";
    case 6:
        return "TCP";
    case 17:
        return "UDP";
    case 256:
        return "ARP";
    case 257:
        return "Outros";
    default:
        return "IP " + QString::number(n);
    }
}
QString endpoint(const Endpoint& e) {
    auto address = QString::fromStdString(e.address);
    if (!e.port)
        return address;
    if (address.contains(':'))
        address = "[" + address + "]";
    return address + ":" + QString::number(*e.port);
}
QString instant(std::int64_t t) {
    return QDateTime::fromSecsSinceEpoch(t / 1000000).toString("dd/MM/yyyy HH:mm:ss.") +
           QString::number(t % 1000000).rightJustified(6, '0');
}
QString direction(Direction d) {
    static const QStringList names{"Indeterminada", "Entrada", "Saída", "Local", "Interna"};
    return names.at(static_cast<int>(d));
}
QString describe(const Endpoint& e, bool local) {
    static const QStringList zones{"desconhecido", "privado",   "público candidato", "loopback",
                                   "link-local",   "multicast", "especial"};
    return endpoint(e) + " (" + (local ? "local, " : "") + zones.at(static_cast<int>(e.zone)) + ")";
}
class Rows final : public QAbstractTableModel {
public:
    using QAbstractTableModel::QAbstractTableModel;
    std::vector<Flow> items;
    int rowCount(const QModelIndex& parent = {}) const override {
        return parent.isValid() ? 0 : static_cast<int>(items.size());
    }
    int columnCount(const QModelIndex& parent = {}) const override {
        return parent.isValid() ? 0 : 8;
    }
    QVariant headerData(int col, Qt::Orientation o, int role) const override {
        static const QStringList labels{"Protocolo",       "Extremo A",       "Extremo B",
                                        "Sentido inicial", "Pacotes",         "Bytes",
                                        "Duração (s)",     "Última atividade"};
        if (role == Qt::DisplayRole && o == Qt::Horizontal)
            return labels.value(col);
        return {};
    }
    const Flow* at(int row) const {
        return row < 0 || row >= rowCount() ? nullptr : &items[static_cast<std::size_t>(row)];
    }
    QVariant data(const QModelIndex& idx, int role) const override {
        auto* f = at(idx.row());
        if (!f || (role != Qt::DisplayRole && role != Qt::ToolTipRole))
            return {};
        switch (idx.column()) {
        case 0:
            return protocol(f->protocol);
        case 1:
            return endpoint(f->a);
        case 2:
            return endpoint(f->b);
        case 3:
            return direction(f->initial);
        case 4:
            return QString::number(f->forward.packets + f->reverse.packets);
        case 5:
            return QString::number(f->forward.bytes + f->reverse.bytes);
        case 6:
            return QString::number(static_cast<double>(f->last - f->first) / 1e6, 'f', 6);
        default:
            return instant(f->last);
        }
    }
    void replace(std::vector<Flow> list, QHeaderView* header) {
        int col = header->sortIndicatorSection();
        bool desc = header->sortIndicatorOrder() == Qt::DescendingOrder;
        auto less = [col](const Flow& a, const Flow& b) {
            switch (col) {
            case 0:
                return a.protocol < b.protocol;
            case 1:
                return a.a < b.a;
            case 2:
                return a.b < b.b;
            case 3:
                return a.initial < b.initial;
            case 4:
                return a.forward.packets + a.reverse.packets <
                       b.forward.packets + b.reverse.packets;
            case 5:
                return a.forward.bytes + a.reverse.bytes < b.forward.bytes + b.reverse.bytes;
            case 6:
                return a.last - a.first < b.last - b.first;
            default:
                return a.last < b.last;
            }
        };
        std::stable_sort(list.begin(), list.end(),
                         [&](auto& a, auto& b) { return desc ? less(b, a) : less(a, b); });
        beginResetModel();
        items = std::move(list);
        endResetModel();
    }
};
} // namespace
QWidget* connectionsPage(CaptureSession& session, PacketModel* packets,
                         const std::function<void(QString)>& inspect) {
    auto* page = new QWidget;
    auto* layout = new QVBoxLayout(page);
    layout->setContentsMargins(0, 0, 0, 0);
    auto label = [layout](const char* name) {
        auto* l = new QLabel;
        l->setWordWrap(true);
        l->setTextFormat(Qt::PlainText);
        l->setObjectName(name);
        l->setTextInteractionFlags(Qt::TextSelectableByMouse);
        layout->addWidget(l);
        return l;
    };
    label("title")->setText("Conexões");
    auto* totals = label("section");
    auto* volume = label("muted");
    auto* distribution = label("muted");
    totals->setToolTip("Destinos IP presentes nos registros analisados, inclusive respostas. A "
                       "contagem é parcial se houver perdas ou mais de 4.096 destinos.");
    auto* controls = new QHBoxLayout;
    auto* search = new QLineEdit;
    search->setObjectName("flowSearch");
    search->setMinimumHeight(32);
    search->setPlaceholderText("Pesquisar endereço ou porta");
    search->setClearButtonEnabled(true);
    auto* type = new QComboBox;
    type->addItems({"Todos os protocolos", "TCP", "UDP", "ICMP", "ICMPv6", "ARP"});
    auto* sense = new QComboBox;
    sense->setToolTip("Sentido do primeiro pacote. A identificação é limitada em VPNs, bridges, "
                      "contêineres e any.");
    sense->addItems({"Todos os sentidos", "Entrada", "Saída", "Local", "Interna", "Indeterminada"});
    controls->addWidget(search, 1);
    controls->addWidget(type);
    controls->addWidget(sense);
    layout->addLayout(controls);
    auto* view = new QTableView;
    auto* model = new Rows(view);
    view->setModel(model);
    view->setObjectName("flowTable");
    view->setSelectionBehavior(QAbstractItemView::SelectRows);
    view->setSelectionMode(QAbstractItemView::SingleSelection);
    view->verticalHeader()->hide();
    view->setAlternatingRowColors(true);
    view->setShowGrid(false);
    view->setWordWrap(false);
    auto* header = view->horizontalHeader();
    header->setSectionsClickable(true);
    header->setSortIndicatorShown(true);
    header->setSortIndicator(5, Qt::DescendingOrder);
    view->setColumnWidth(1, 170);
    view->setColumnWidth(2, 170);
    view->setColumnWidth(3, 145);
    view->setColumnWidth(6, 125);
    view->setColumnWidth(7, 235);
    allowRowCopy(view);
    layout->addWidget(view, 1);
    auto* detail = label("flowDetails");
    auto* open = new QPushButton("Ver pacotes do fluxo");
    open->setObjectName("flowPackets");
    layout->addWidget(open, 0, Qt::AlignLeft);
    auto selected = [view, model] { return model->at(view->currentIndex().row()); };
    auto show = [=] {
        auto* f = selected();
        open->setEnabled(f != nullptr);
        if (!f) {
            detail->setText("Selecione um fluxo observado. O agrupamento não comprova uma conexão "
                            "estabelecida.");
            return;
        }
        auto retained = std::ranges::count_if(packets->records(),
                                              [f](const auto& p) { return p.flowId == f->id; });
        auto n = f->forward.packets + f->reverse.packets;
        detail->setText(
            QString("Fluxo %1 · %2 · %3 · %4\nA   %5    ↔    B   %6\nA → B   %7 pacotes / %8 B     "
                    "·     B → A   %9 pacotes / %10 B\nNº %11 a %12   ·   %13 até %14\n%15 de %16 "
                    "pacotes retidos%17")
                .arg(f->id)
                .arg(QString::fromStdString(f->device), protocol(f->protocol),
                     f->protocol == 6 ? "Estado TCP indeterminado" : "Tráfego observado")
                .arg(describe(f->a, f->localA), describe(f->b, f->localB))
                .arg(f->forward.packets)
                .arg(f->forward.bytes)
                .arg(f->reverse.packets)
                .arg(f->reverse.bytes)
                .arg(f->firstSequence)
                .arg(f->lastSequence)
                .arg(instant(f->first), instant(f->last))
                .arg(retained)
                .arg(n)
                .arg(static_cast<std::uint64_t>(retained) < n ? " · inspeção parcial" : ""));
    };
    QObject::connect(view->selectionModel(), &QItemSelectionModel::currentChanged, page, show);
    QObject::connect(open, &QPushButton::clicked, page, [=] {
        if (auto* f = selected())
            inspect("flow.id == " + QString::number(f->id));
    });
    auto refresh = [=, &session] {
        auto data = session.flows();
        auto& t = data.stats;
        totals->setText(QString("%1 fluxos observados   ·   %2 acompanhados   ·   %3%4 destinos IP")
                            .arg(t.created)
                            .arg(data.rows.size())
                            .arg(t.limited ? "pelo menos " : "")
                            .arg(t.destinations));
        volume->setText(QString("%1 pacotes analisados · %2 B originais · %3 agrupados · %4 "
                                "expirados · %5 removidos por limite")
                            .arg(t.processed.packets)
                            .arg(t.processed.bytes)
                            .arg(t.grouped.packets)
                            .arg(t.expired)
                            .arg(t.evicted));
        QStringList parts;
        for (unsigned i = 0; i < t.protocols.size(); ++i)
            if (t.protocols[i].packets)
                parts << protocol(i) + " " + QString::number(t.protocols[i].packets);
        distribution->setText(parts.isEmpty()
                                  ? "Aguardando registros."
                                  : "Pacotes por protocolo   ·   " + parts.join("   ·   "));
        auto term = search->text().trimmed();
        std::erase_if(data.rows, [&](const Flow& f) {
            return (type->currentIndex() && protocol(f.protocol) != type->currentText()) ||
                   (sense->currentIndex() && direction(f.initial) != sense->currentText()) ||
                   (!term.isEmpty() && !endpoint(f.a).contains(term, Qt::CaseInsensitive) &&
                    !endpoint(f.b).contains(term, Qt::CaseInsensitive));
        });
        auto id = selected() ? selected()->id : 0;
        model->replace(std::move(data.rows), header);
        if (id)
            for (int i = 0; i < model->rowCount(); ++i)
                if (model->at(i)->id == id) {
                    view->selectRow(i);
                    break;
                }
        show();
    };
    QObject::connect(search, &QLineEdit::textChanged, page, refresh);
    for (auto* field : {type, sense})
        QObject::connect(field, &QComboBox::currentIndexChanged, page, refresh);
    QObject::connect(header, &QHeaderView::sortIndicatorChanged, page, refresh);
    QObject::connect(packets, &PacketModel::cleared, page, [=] {
        search->clear();
        type->setCurrentIndex(0);
        sense->setCurrentIndex(0);
        refresh();
    });
    auto* timer = new QTimer(page);
    QObject::connect(timer, &QTimer::timeout, page,
                     [page, refresh, &session, previous = std::uint64_t{},
                      generation = std::uint64_t{}]() mutable {
                         if (!page->isVisible())
                             return;
                         auto snap = session.snapshot();
                         auto count = snap.stats.totals.packets;
                         if (generation != snap.id || count != previous ||
                             snap.stats.queuedRecords) {
                             generation = snap.id;
                             refresh();
                             previous = snap.stats.queuedRecords ? 0 : count;
                         }
                     });
    timer->start(750);
    refresh();
    return page;
}
} // namespace sonda
