#pragma once
#include <QWidget>
#include <functional>
namespace sonda {
class CaptureSession;
class PacketModel;
QWidget* connectionsPage(CaptureSession& session, PacketModel* packets,
                         const std::function<void(QString)>& inspect);
} // namespace sonda
