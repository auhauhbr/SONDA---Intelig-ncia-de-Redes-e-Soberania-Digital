#include "ui/packet_model.h"
#include "protocols/decoder.h"
#include <QApplication>
#include <QClipboard>
#include <QComboBox>
#include <QDateTime>
#include <QFontDatabase>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScrollBar>
#include <QShortcut>
#include <QSplitter>
#include <QStyledItemDelegate>
#include <QTableView>
#include <QTextBlock>
#include <QTreeWidget>
#include <QVBoxLayout>

namespace sonda {
int PacketModel::rowCount(const QModelIndex& parent) const {
    return parent.isValid() ? 0 : static_cast<int>(visible.size());
}
int PacketModel::columnCount(const QModelIndex& parent) const {
    return parent.isValid() ? 0 : 7;
}
const CapturedPacket& PacketModel::at(int row) const {
    return entries.at(visible.at(static_cast<std::size_t>(row)) - base);
}
namespace {
QString textOf(std::string_view text) {
    return QString::fromUtf8(text.data(), static_cast<qsizetype>(text.size()));
}
class ProtocolDelegate final : public QStyledItemDelegate {
public:
    using QStyledItemDelegate::QStyledItemDelegate;
    void initStyleOption(QStyleOptionViewItem* option, const QModelIndex& index) const override {
        QStyledItemDelegate::initStyleOption(option, index);
        const bool dark = option->palette.color(QPalette::Text).lightness() > 128;
        const auto& name = option->text;
        QColor color;
        if (name == "DNS")
            color = dark ? "#d0b6ff" : "#64449c";
        else if (name == "TCP")
            color = dark ? "#91ccf6" : "#145f93";
        else if (name == "UDP")
            color = dark ? "#74d9bb" : "#00694e";
        else if (name == "ARP" || name.startsWith("ICMP"))
            color = dark ? "#efc686" : "#844b0e";
        if (color.isValid())
            option->palette.setColor(QPalette::Text, color);
        option->font.setWeight(QFont::DemiBold);
    }
};
} // namespace
QVariant PacketModel::headerData(int section, Qt::Orientation orientation, int role) const {
    static const QStringList titles{"Nº",        "Horário",     "Origem",     "Destino",
                                    "Protocolo", "Comprimento", "Informações"};
    if (orientation == Qt::Horizontal) {
        if (role == Qt::DisplayRole)
            return titles.value(section);
        if (role == Qt::ToolTipRole && section == 5)
            return "Bytes capturados. O inspetor mostra também o comprimento original.";
    }
    return {};
}
QVariant PacketModel::data(const QModelIndex& index, int role) const {
    if (!index.isValid() || index.row() >= rowCount() ||
        (role != Qt::DisplayRole && role != Qt::ToolTipRole))
        return {};
    const auto& p = at(index.row());
    const auto* d = p.decoded();
    const bool tip = role == Qt::ToolTipRole;
    switch (index.column()) {
    case 0:
        return QString::number(p.sequence);
    case 1:
        return QDateTime::fromSecsSinceEpoch(p.timestampUs / 1000000).toString("HH:mm:ss.") +
               QString::number(p.timestampUs % 1000000).rightJustified(6, '0');
    case 2:
    case 3: {
        if (!d)
            return "—";
        const auto& address = index.column() == 2 ? d->traffic.source : d->traffic.destination;
        return address ? textOf(address->text) : QString("—");
    }
    case 4:
        return d && !d->protocol.empty() ? textOf(d->protocol) : QString("—");
    case 5:
        if (tip)
            return QString("%1 de %2 bytes").arg(p.bytes.size()).arg(p.original);
        return QString::number(p.bytes.size());
    case 6: {
        QStringList parts;
        if (d) {
            if (d->status != protocols::DecodeStatus::Decoded)
                parts << textOf(protocols::statusText(d->status));
            if (!d->info.empty())
                parts << textOf(d->info);
            if (!d->reason.empty() && (tip || d->info.empty()))
                parts << textOf(d->reason);
        }
        return parts.empty() ? QString("—") : parts.join(" · ");
    }
    default:
        return {};
    }
}
std::vector<const CapturedPacket*> PacketModel::subset(ExportScope scope,
                                                       const QModelIndexList& selected) const {
    std::vector<const CapturedPacket*> rows;
    if (scope == ExportScope::All) {
        for (const auto& p : entries)
            rows.push_back(&p);
    } else if (scope == ExportScope::Visible) {
        for (int i = 0; i < rowCount(); ++i)
            rows.push_back(&at(i));
    } else {
        for (auto& index : selected)
            if (index.model() == this && index.isValid() && index.row() < rowCount())
                rows.push_back(&at(index.row()));
        std::ranges::sort(rows, {}, &CapturedPacket::sequence);
    }
    return rows;
}
void PacketModel::apply(const QString& expression) {
    auto predicate = compileFilter(expression.toStdString());
    std::deque<std::size_t> selected;
    for (std::size_t i = 0; i < entries.size(); ++i)
        if (!predicate || predicate(entries[i]))
            selected.push_back(base + i);
    beginResetModel();
    filter = std::move(predicate);
    visible.swap(selected);
    endResetModel();
    emit countsChanged();
}
void PacketModel::clear() {
    beginResetModel();
    entries.clear();
    visible.clear();
    base = 0;
    filter = {};
    used = 0;
    removed = 0;
    endResetModel();
    emit cleared();
    emit countsChanged();
}
void PacketModel::append(std::deque<CapturedPacket> batch, const CaptureConfiguration& config) {
    if (batch.empty())
        return;
    std::size_t added = 0;
    for (const auto& packet : batch)
        added += packet.cost();
    // Discard the oldest entries first, even when the new batch alone is too large.
    std::size_t count = 0, freed = 0;
    while (count < entries.size() && (entries.size() - count + batch.size() > config.records ||
                                      used - freed + added > config.memory))
        freed += entries[count++].cost();
    while (!batch.empty() && (batch.size() > config.records || added > config.memory)) {
        added -= batch.front().cost();
        batch.pop_front();
        ++removed;
    }
    if (count) {
        const auto hidden =
            std::lower_bound(visible.begin(), visible.end(), base + count) - visible.begin();
        if (hidden)
            beginRemoveRows({}, 0, static_cast<int>(hidden) - 1);
        visible.erase(visible.begin(), visible.begin() + hidden);
        base += count;
        for (std::size_t i = 0; i < count; ++i)
            entries.pop_front();
        removed += count;
        used -= freed;
        if (hidden)
            endRemoveRows();
    }
    std::vector<std::size_t> accepted;
    accepted.reserve(batch.size());
    for (auto& packet : batch) {
        if (!filter || filter(packet))
            accepted.push_back(base + entries.size());
        entries.push_back(std::move(packet));
    }
    used += added;
    if (!accepted.empty()) {
        beginInsertRows({}, rowCount(), rowCount() + static_cast<int>(accepted.size()) - 1);
        visible.insert(visible.end(), accepted.begin(), accepted.end());
        endInsertRows();
    }
    emit countsChanged();
}

QString hexDump(View bytes) {
    QString text;
    constexpr auto digits = "0123456789ABCDEF";
    for (std::size_t offset = 0; offset < bytes.size(); offset += 16) {
        text += QString::number(offset, 16).toUpper().rightJustified(8, '0') + "   ";
        QString ascii;
        for (std::size_t column = 0; column < 16; ++column) {
            if (column == 8)
                text += ' ';
            if (offset + column < bytes.size()) {
                const auto byte = bytes[offset + column];
                text += QLatin1Char(digits[byte >> 4]);
                text += QLatin1Char(digits[byte & 15]);
                text += ' ';
                ascii += QLatin1Char(byte >= 32 && byte < 127 ? static_cast<char>(byte) : '.');
            } else
                text += "   ";
        }
        text += "  " + ascii + '\n';
    }
    return text;
}
void allowRowCopy(QTableView* view) {
    auto* shortcut = new QShortcut(QKeySequence::Copy, view);
    shortcut->setContext(Qt::WidgetWithChildrenShortcut);
    QObject::connect(shortcut, &QShortcut::activated, view, [view] {
        const auto rows = view->selectionModel()->selectedRows();
        if (rows.isEmpty())
            return;
        QStringList values;
        for (int i = 0; i < view->model()->columnCount(); ++i)
            values << rows.first().siblingAtColumn(i).data().toString();
        QApplication::clipboard()->setText(values.join('\t'));
    });
}
namespace {
class HexView final : public QPlainTextEdit {
public:
    QPersistentModelIndex displayed;
    HexView() {
        setObjectName("hexDump");
        setAccessibleName("Offset, hexadecimal e ASCII");
        setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
        setLineWrapMode(QPlainTextEdit::NoWrap);
        setReadOnly(true);
        setUndoRedoEnabled(false);
        connect(verticalScrollBar(), &QScrollBar::valueChanged, this, [this] { highlight(); });
    }
    void mark(int pos, int size) {
        start = pos;
        end = pos + size;
        if (size) {
            auto cursor = QTextCursor(document()->findBlockByNumber(pos / 16));
            if (!cursor.isNull()) {
                cursor.setPosition(cursor.position() + column(pos % 16));
                setTextCursor(cursor);
                ensureCursorVisible();
            }
        }
        highlight();
    }

private:
    int start = 0, end = 0;
    static int column(int n) {
        return 11 + 3 * n + (n >= 8 ? 1 : 0);
    }
    void resizeEvent(QResizeEvent* event) override {
        QPlainTextEdit::resizeEvent(event);
        highlight();
    }
    void highlight() {
        QList<QTextEdit::ExtraSelection> selections;
        if (start < end) {
            const auto top = firstVisibleBlock().blockNumber();
            const auto bottom =
                top + viewport()->height() / std::max(fontMetrics().height(), 1) + 3;
            for (int row = std::max(top, start / 16); row <= bottom && row * 16 < end; ++row) {
                const auto block = document()->findBlockByNumber(row);
                if (!block.isValid())
                    break;
                const int a = std::max(start - row * 16, 0), b = std::min(end - row * 16, 16);
                auto add = [&](int left, int right) {
                    if (right >= block.length())
                        return;
                    QTextEdit::ExtraSelection selection;
                    selection.format.setBackground(palette().highlightedText());
                    selection.format.setForeground(palette().base());
                    selection.cursor = QTextCursor(block);
                    selection.cursor.setPosition(block.position() + left);
                    selection.cursor.setPosition(block.position() + right, QTextCursor::KeepAnchor);
                    selections.append(selection);
                };
                add(column(a), column(b - 1) + 2);
                add(62 + a, 62 + b);
            }
        }
        setExtraSelections(selections);
    }
};
QTreeWidget* fieldTree(HexView* hex) {
    auto* tree = new QTreeWidget;
    tree->setObjectName("protocolTree");
    tree->setAccessibleName("Camadas e campos do pacote");
    tree->setHeaderLabels({"Campo", "Valor"});
    tree->setColumnWidth(0, 156);
    tree->setUniformRowHeights(true);
    tree->setIndentation(14);
    tree->setAlternatingRowColors(true);
    tree->setHorizontalScrollMode(QAbstractItemView::ScrollPerPixel);
    tree->setContextMenuPolicy(Qt::ActionsContextMenu);
    auto* copy = tree->addAction("Copiar valor");
    copy->setShortcut(QKeySequence::Copy);
    copy->setShortcutContext(Qt::WidgetWithChildrenShortcut);
    QObject::connect(copy, &QAction::triggered, tree, [tree] {
        if (auto* item = tree->currentItem())
            QApplication::clipboard()->setText(item->text(item->parent() ? 1 : 0));
    });
    QObject::connect(tree, &QTreeWidget::currentItemChanged, hex, [hex](QTreeWidgetItem* item) {
        if (!item)
            return hex->mark(0, 0);
        hex->mark(item->data(0, Qt::UserRole).toInt(), item->data(1, Qt::UserRole).toInt());
    });
    return tree;
}
void showLayers(QTreeWidget* tree, const protocols::DecodedPacket& d) {
    for (const auto& layer : d.layers) {
        auto* group = new QTreeWidgetItem(tree, {textOf(layer.name)});
        group->setFirstColumnSpanned(true);
        QFont font = group->font(0);
        font.setBold(true);
        group->setFont(0, font);
        for (const auto& f : layer.fields) {
            auto* item = new QTreeWidgetItem(group, {textOf(f.name), textOf(f.value)});
            item->setData(0, Qt::UserRole, static_cast<int>(f.offset));
            item->setData(1, Qt::UserRole, static_cast<int>(f.length));
            item->setToolTip(0, item->text(0));
            item->setToolTip(1, item->text(1));
        }
        group->setExpanded(&layer == &d.layers.back());
    }
}
} // namespace
QWidget* packetPage(PacketModel* model) {
    auto* page = new QWidget;
    auto* layout = new QVBoxLayout(page);
    layout->setContentsMargins(0, 0, 0, 0);
    auto* heading = new QHBoxLayout;
    auto* title = new QLabel("Pacotes");
    title->setObjectName("title");
    heading->addWidget(title);
    heading->addStretch();
    auto* counts = new QLabel;
    counts->setObjectName("packetCount");
    heading->addWidget(counts);
    auto* openFile = new QPushButton("Abrir PCAP…");
    openFile->setObjectName("openPcap");
    openFile->setShortcut(QKeySequence::Open);
    heading->addWidget(openFile);
    auto* save = new QPushButton("Exportar PCAP");
    save->setObjectName("savePcap");
    heading->addWidget(save);
    layout->addLayout(heading);
    auto* tools = new QHBoxLayout;
    tools->setObjectName("packetTools");
    auto* edit = new QComboBox;
    edit->setObjectName("displayFilter");
    edit->setAccessibleName("Filtro de exibição");
    edit->setEditable(true);
    edit->setCompleter(nullptr);
    edit->setInsertPolicy(QComboBox::NoInsert);
    edit->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    edit->lineEdit()->setPlaceholderText("tcp && ip.addr == 192.0.2.0/24");
    auto* apply = new QPushButton("Aplicar");
    apply->setObjectName("applyFilter");
    auto* clear = new QPushButton("Limpar");
    auto* help = new QPushButton("?");
    help->setAccessibleName("Ajuda dos filtros");
    help->setToolTip("Sintaxe e exemplos");
    auto* feedback = new QLabel("Sem filtro");
    feedback->setTextFormat(Qt::PlainText);
    feedback->setObjectName("filterStatus");
    feedback->setWordWrap(true);
    tools->addWidget(edit, 1);
    tools->addWidget(apply);
    tools->addWidget(clear);
    tools->addWidget(help);
    layout->addLayout(tools);
    layout->addWidget(feedback);
    auto count = [model, counts] {
        counts->setText(
            QString("%1 exibidos de %2 retidos").arg(model->rowCount()).arg(model->retained()));
    };
    count();
    QObject::connect(model, &PacketModel::countsChanged, counts, count);
    QObject::connect(model, &PacketModel::cleared, edit, [edit, feedback] {
        edit->clear();
        edit->clearEditText();
        feedback->setText("Sem filtro");
    });
    auto submit = [edit, model, feedback] {
        auto text = edit->currentText().trimmed();
        try {
            model->apply(text);
            if (!text.isEmpty()) {
                int previous = edit->findText(text);
                if (previous >= 0)
                    edit->removeItem(previous);
                edit->insertItem(0, text);
                if (edit->count() > 12)
                    edit->removeItem(12);
                edit->setCurrentIndex(0);
            }
            feedback->setText(text.isEmpty() ? "Sem filtro" : "Filtro válido · aplicado");
        } catch (const std::invalid_argument& error) {
            feedback->setText(QString("Filtro inválido · %1 O filtro anterior continua em vigor.")
                                  .arg(QString::fromUtf8(error.what())));
        }
    };
    QObject::connect(apply, &QPushButton::clicked, page, submit);
    QObject::connect(edit->lineEdit(), &QLineEdit::returnPressed, page, submit);
    QObject::connect(edit, &QComboBox::activated, page, submit);
    QObject::connect(edit->lineEdit(), &QLineEdit::textEdited, feedback, [feedback] {
        feedback->setText("Alteração pendente · pressione Enter para aplicar");
    });
    QObject::connect(clear, &QPushButton::clicked, page, [edit, submit] {
        edit->setCurrentIndex(-1);
        edit->clearEditText();
        submit();
    });
    QObject::connect(help, &QPushButton::clicked, page, [page] {
        QMessageBox::information(
            page, "Filtros de exibição",
            R"(Combine com !, &&, || e parênteses. Compare com ==, !=, <, <=, > e >=.
tcp && ip.src == 192.0.2.1
ip.addr == 2001:db8::/32 || icmp
udp.dstport == 53 && frame.len > 100
dns.qname contains "example.org"
decode.status == truncated

Use ip.src, ip.dst ou ip.addr. Portas TCP e UDP aceitam srcport, dstport e port. frame.len é o tamanho original e frame.caplen é o capturado. Campos ausentes não satisfazem comparações. O filtro afeta apenas a exibição.)");
    });
    auto* split = new QSplitter(Qt::Vertical);
    split->setChildrenCollapsible(false);
    layout->addWidget(split, 1);
    auto* view = new QTableView;
    view->setObjectName("packetTable");
    view->setAccessibleName("Pacotes retidos");
    view->setModel(model);
    view->setSelectionMode(QAbstractItemView::ExtendedSelection);
    view->setSelectionBehavior(QAbstractItemView::SelectRows);
    view->verticalHeader()->hide();
    view->verticalHeader()->setDefaultSectionSize(29);
    view->horizontalHeader()->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    view->setAlternatingRowColors(true);
    view->setShowGrid(false);
    view->setItemDelegateForColumn(4, new ProtocolDelegate(view));
    view->setWordWrap(false);
    view->setHorizontalScrollMode(QAbstractItemView::ScrollPerPixel);
    view->setContextMenuPolicy(Qt::CustomContextMenu);
    QObject::connect(
        view, &QWidget::customContextMenuRequested, view, [view, model, edit, submit](QPoint pos) {
            auto index = view->indexAt(pos);
            if (!index.isValid())
                return;
            const auto text = index.data().toString();
            QMenu menu(view);
            auto* copy = menu.addAction("Copiar valor");
            auto offer = [&](const QString& expression) {
                auto* action = menu.addAction("Filtrar por " + expression);
                QObject::connect(action, &QAction::triggered, edit, [edit, submit, expression] {
                    edit->setEditText(expression);
                    submit();
                });
            };
            if (auto* d = model->at(index.row()).decoded()) {
                const auto& t = d->traffic;
                for (auto& layer : d->layers) {
                    auto name = textOf(layer.name).toLower();
                    if (name.startsWith("ethernet"))
                        name = "eth";
                    if (name.startsWith("linux "))
                        name.remove(0, 6);
                    if (QStringList{"tcp", "udp", "icmp", "icmpv6", "ipv4", "ipv6", "dns", "eth",
                                    "arp", "vlan", "sll", "sll2", "loopback"}
                            .contains(name))
                        offer(name);
                }
                if (t.ipProtocol || d->protocol == "ARP") {
                    for (auto* a : {&t.source, &t.destination})
                        if (*a && (*a)->kind != protocols::AddressKind::Hardware)
                            offer("ip.addr == " + textOf((*a)->text));
                    if (t.ipProtocol == 6 || t.ipProtocol == 17)
                        for (auto port : {t.sourcePort, t.destinationPort})
                            if (port)
                                offer(QString(*t.ipProtocol == 6 ? "tcp.port == %1"
                                                                 : "udp.port == %1")
                                          .arg(*port));
                }
            }
            if (menu.exec(view->viewport()->mapToGlobal(pos)) == copy)
                QApplication::clipboard()->setText(text);
        });
    const int widths[] = {92, 150, 130, 130, 94, 116, 185};
    for (int i = 0; i < 7; ++i)
        view->setColumnWidth(i, widths[i]);
    view->horizontalHeader()->setStretchLastSection(true);
    allowRowCopy(view);
    split->addWidget(view);
    auto* lower = new QWidget;
    auto* details = new QVBoxLayout(lower);
    details->setContentsMargins(0, 8, 0, 0);
    auto* info = new QLabel;
    info->setObjectName("muted");
    info->setTextFormat(Qt::PlainText);
    details->addWidget(info);
    info->setWordWrap(true);
    info->setTextInteractionFlags(Qt::TextSelectableByMouse);
    auto* bottom = new QSplitter(Qt::Horizontal);
    auto* hex = new HexView;
    auto* tree = fieldTree(hex);
    bottom->setChildrenCollapsible(false);
    bottom->addWidget(tree);
    bottom->addWidget(hex);
    bottom->setSizes({340, 640});
    details->addWidget(bottom, 1);
    split->addWidget(lower);
    split->setSizes({310, 300});
    const auto inspect = [model, view, info, hex, tree] {
        const auto rows = view->selectionModel()->selectedRows();
        // Evicting earlier rows may signal a selection change for the same packet.
        if (!rows.isEmpty() && hex->displayed == rows.first())
            return;
        hex->displayed = rows.value(0);
        tree->clear();
        hex->mark(0, 0);
        if (rows.isEmpty()) {
            info->setText("Selecione um pacote para inspecionar os campos e os bytes capturados.");
            hex->clear();
            return;
        }
        const auto& p = model->at(rows.first().row());
        const auto* d = p.decoded();
        auto state = d ? textOf(protocols::statusText(d->status))
                       : QString(p.truncated() ? "Truncado" : "Completo");
        if (d && !d->reason.empty())
            state += " · " + textOf(d->reason);
        if (p.truncated() && d && d->status != protocols::DecodeStatus::Truncated)
            state += " · Truncado";
        info->setText(QString("Pacote %1   ·   %2   ·   %3   ·   %4 de %5 B   ·   %6")
                          .arg(p.sequence)
                          .arg(textOf(p.device), textOf(linkName(p.link)))
                          .arg(p.bytes.size())
                          .arg(p.original)
                          .arg(state));
        hex->setPlainText(hexDump(p.bytes));
        if (d)
            showLayers(tree, *d);
    };
    QObject::connect(view->selectionModel(), &QItemSelectionModel::selectionChanged, view, inspect);
    QObject::connect(model, &QAbstractItemModel::modelReset, view, inspect);
    QObject::connect(model, &QAbstractItemModel::rowsAboutToBeRemoved, view,
                     [view](const QModelIndex&, int first, int last) {
                         const int row = view->currentIndex().row();
                         if (row >= first && row <= last)
                             view->selectionModel()->clear();
                     });
    inspect();
    return page;
}
} // namespace sonda
