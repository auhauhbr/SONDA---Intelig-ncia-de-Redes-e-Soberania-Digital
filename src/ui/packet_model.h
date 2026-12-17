#pragma once
#include "capture/types.h"
#include <QAbstractTableModel>

class QTableView;
namespace sonda {
class PacketModel final : public QAbstractTableModel {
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

private:
    std::deque<CapturedPacket> entries;
    std::size_t used = 0;
    std::uint64_t removed = 0;
};
QString hexDump(View bytes);
QWidget* packetPage(PacketModel* model);
void allowRowCopy(QTableView* view);
} // namespace sonda
