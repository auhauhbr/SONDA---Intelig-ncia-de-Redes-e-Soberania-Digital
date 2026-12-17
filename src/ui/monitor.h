#pragma once
#include "capture/session.h"
#include <QWidget>
#include <array>
class QLabel;
class QSpinBox;
class QPushButton;
namespace sonda {
class PacketModel;
class ActivityPlot;
QString stateText(CaptureState state);
class Monitor final : public QWidget {
public:
    explicit Monitor(bool compact);
    void display(const Snapshot& snapshot, const PacketModel& packets);

private:
    std::array<QLabel*, 5> values;
    QLabel* drops;
    ActivityPlot* plot;
};
class CapturePage final : public QWidget {
public:
    CapturePage();
    CaptureConfiguration configuration(const std::string& device) const;
    void display(const Snapshot& snapshot, const PacketModel& packets, const QString& selected);
    QPushButton* clearButton;

private:
    Monitor* monitor;
    QLabel *status, *details, *memory, *source;
    QWidget* options;
    QSpinBox *snap, *buffer, *timeout, *records, *budget;
};
} // namespace sonda
