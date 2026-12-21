#pragma once
#include "analysis/filter.h"
#include <QAbstractTableModel>

class QTableView;
namespace sonda {
enum class ExportScope : std::uint8_t { All, Visible, Selected };
class PacketModel final : public QAbstractTableModel {
    Q_OBJECT
public:
    using QAbstractTableModel::QAbstractTableModel;
    int rowCount(const QModelIndex& parent = {}) const override;
    int columnCount(const QModelIndex& parent = {}) const override;
    QVariant headerData(int section, Qt::Orientation orientation, int role) const override;
    QVariant data(const QModelIndex& index, int role) const override;
    void append(std::deque<CapturedPacket> batch, const CaptureConfiguration& config);
    void clear();
    std::uint64_t evicted() const {
        return removed;
    }
    std::size_t memory() const {
        return used;
    }
    const CapturedPacket& at(int row) const;

    int retained() const {
        return static_cast<int>(entries.size());
    }
    const auto& records() const {
        return entries;
    }
    std::vector<const CapturedPacket*> subset(ExportScope scope,
                                              const QModelIndexList& selected = {}) const;
    void apply(const QString& expression);
signals:
    void countsChanged();
    void cleared();

private:
    PacketFilter filter;
    std::deque<std::size_t> visible;
    std::size_t base{};
    std::deque<CapturedPacket> entries;
    std::size_t used = 0;
    std::uint64_t removed = 0;
};
QString hexDump(View bytes);
QWidget* packetPage(PacketModel* model);
void allowRowCopy(QTableView* view);
} // namespace sonda
