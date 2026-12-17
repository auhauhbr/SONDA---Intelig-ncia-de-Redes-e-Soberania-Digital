#include "ui/packet_model.h"
#include "protocols/decoder.h"
#include <QApplication>
#include <QClipboard>
#include <QDateTime>
#include <QFontDatabase>
#include <QHeaderView>
#include <QLabel>
#include <QMenu>
#include <QPlainTextEdit>
#include <QShortcut>
#include <QSplitter>
#include <QStyledItemDelegate>
#include <QTableView>
#include <QVBoxLayout>

namespace sonda {
int PacketModel::rowCount(const QModelIndex& parent) const {
    return parent.isValid() ? 0 : static_cast<int>(entries.size());
}
int PacketModel::columnCount(const QModelIndex& parent) const {
    return parent.isValid() ? 0 : 7;
}
const CapturedPacket& PacketModel::at(int row) const {
    return entries.at(static_cast<std::size_t>(row));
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
void PacketModel::clear() {
    beginResetModel();
    entries.clear();
    used = 0;
    removed = 0;
    endResetModel();
}
void PacketModel::append(std::deque<CapturedPacket> batch, const CaptureConfiguration& config) {
    if (batch.empty())
        return;
    std::size_t added = 0;
    for (const auto& packet : batch)
        added += packet.cost();
    while (!batch.empty() && (batch.size() > config.records || added > config.memory)) {
        added -= batch.front().cost();
        batch.pop_front();
        ++removed;
    }
    std::size_t count = 0, freed = 0;
    while (count < entries.size() && (entries.size() - count + batch.size() > config.records ||
                                      used - freed + added > config.memory))
        freed += entries[count++].cost();
    if (count) {
        beginRemoveRows({}, 0, static_cast<int>(count) - 1);
        for (std::size_t i = 0; i < count; ++i)
            entries.pop_front();
        removed += count;
        used -= freed;
        endRemoveRows();
    }
    if (batch.empty())
        return;
    beginInsertRows({}, rowCount(), rowCount() + static_cast<int>(batch.size()) - 1);
    for (auto& packet : batch)
        entries.push_back(std::move(packet));
    used += added;
    endInsertRows();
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
QWidget* packetPage(PacketModel* model) {
    auto* page = new QWidget;
    auto* layout = new QVBoxLayout(page);
    layout->setContentsMargins(0, 0, 0, 0);
    auto* title = new QLabel("Pacotes");
    title->setObjectName("title");
    layout->addWidget(title);
    auto* split = new QSplitter(Qt::Vertical);
    split->setChildrenCollapsible(false);
    layout->addWidget(split, 1);
    auto* view = new QTableView;
    view->setObjectName("packetTable");
    view->setAccessibleName("Pacotes retidos");
    view->setModel(model);
    view->setSelectionMode(QAbstractItemView::SingleSelection);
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
    QObject::connect(view, &QWidget::customContextMenuRequested, view, [view](QPoint pos) {
        auto index = view->indexAt(pos);
        if (!index.isValid())
            return;
        const auto text = index.data().toString();
        QMenu menu(view);
        auto* copy = menu.addAction("Copiar valor");
        if (menu.exec(view->viewport()->mapToGlobal(pos)) == copy)
            QApplication::clipboard()->setText(text);
    });
    const int widths[] = {62, 151, 140, 140, 98, 122, 270};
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
    auto* hex = new QPlainTextEdit;
    hex->setObjectName("hexDump");
    hex->setAccessibleName("Offset, hexadecimal e ASCII");
    hex->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    hex->setLineWrapMode(QPlainTextEdit::NoWrap);
    hex->setReadOnly(true);
    hex->setUndoRedoEnabled(false);
    details->addWidget(hex, 1);
    split->addWidget(lower);
    split->setSizes({380, 230});
    const auto inspect = [model, view, info, hex] {
        const auto rows = view->selectionModel()->selectedRows();
        if (rows.isEmpty()) {
            info->setText("Selecione um pacote para inspecionar os bytes capturados.");
            hex->clear();
            return;
        }
        const auto& p = model->at(rows.first().row());
        info->setText(QString("Pacote %1   ·   %2 de %3 bytes   ·   %4")
                          .arg(p.sequence)
                          .arg(p.bytes.size())
                          .arg(p.original)
                          .arg(p.truncated() ? "Truncado" : "Completo"));
        hex->setPlainText(hexDump(p.bytes));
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
