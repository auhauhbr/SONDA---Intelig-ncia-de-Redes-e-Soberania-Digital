#pragma once
#include "capture/types.h"
#include <variant>

namespace sonda::ipc {
struct Stop {};
struct Ready {
    int link;
    std::uint32_t snap;
};
struct Report {
    Totals totals;
    bool final;
};
struct Failure {
    std::string text;
};
using Message = std::variant<CaptureConfiguration, Stop, Ready, CapturedPacket, Report, Failure>;
Bytes encode(const Message& message);
Bytes encode(const CapturedPacket& packet);
Message decode(View frame);
Message receive(int fd);
std::optional<Message> tryReceive(int fd);
Message receiveCommand(int fd);
bool sendFrame(int fd, View frame, int timeoutMs = 500);
} // namespace sonda::ipc
