#include "capture/types.h"
#include <algorithm>
#include <net/if.h>
#include <pcap/pcap.h>
#include <stdexcept>

namespace sonda {
bool active(CaptureState state) {
    return state == CaptureState::Starting || state == CaptureState::Running ||
           state == CaptureState::Stopping;
}
bool validName(std::string_view name) {
    return !name.empty() && name.size() < IF_NAMESIZE && name != "." && name != ".." &&
           name.find_first_not_of(
               "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") ==
               std::string_view::npos;
}
bool supportedLink(int link) {
    return link == DLT_EN10MB || link == DLT_LINUX_SLL || link == DLT_LINUX_SLL2;
}
std::string linkName(int link) {
    switch (link) {
    case DLT_EN10MB:
        return "Ethernet";
    case DLT_LINUX_SLL:
        return "Linux SLL";
    case DLT_LINUX_SLL2:
        return "Linux SLL2";
    default:
        return "DLT " + std::to_string(link);
    }
}
void CaptureConfiguration::validate() const {
    if (!validName(device) || snap < 64 || snap > maxSnap || buffer < MiB || buffer > 32 * MiB ||
        timeout < 10 || timeout > 1000 || !records || records > 100000 || memory < MiB ||
        memory > 128 * MiB) {
        throw std::invalid_argument("Configuração de captura inválida.");
    }
}
std::size_t CapturedPacket::cost() const {
    return sizeof(*this) + bytes.capacity() + device.capacity() + 1 + metadataBytes;
}
void Statistics::update(const Totals& next) {
    if (next.elapsedUs < totals.elapsedUs || next.packets < totals.packets ||
        next.original < totals.original || next.captured < totals.captured ||
        next.transportDrops < totals.transportDrops || next.captured > next.original ||
        next.transportDrops > next.packets) {
        throw std::runtime_error("Estatísticas de captura inconsistentes.");
    }
    if (next.elapsedUs > totals.elapsedUs) {
        const double seconds = static_cast<double>(next.elapsedUs - totals.elapsedUs) / 1e6;
        packetsPerSecond = static_cast<double>(next.packets - totals.packets) / seconds;
        bytesPerSecond = static_cast<double>(next.captured - totals.captured) / seconds;
    }
    totals = next;
}
PacketBuffer::PacketBuffer(std::size_t count, std::size_t budget)
    : limit(count), budgetBytes(budget) {}
bool PacketBuffer::push(CapturedPacket packet) {
    const auto cost = packet.cost();
    if (packets.size() >= limit || cost > budgetBytes - used) {
        ++discarded;
        return false;
    }
    packets.push_back(std::move(packet));
    used += cost;
    return true;
}
std::deque<CapturedPacket> PacketBuffer::take(std::size_t count) {
    std::deque<CapturedPacket> batch;
    while (count-- && !packets.empty()) {
        used -= packets.front().cost();
        batch.push_back(std::move(packets.front()));
        packets.pop_front();
    }
    return batch;
}
} // namespace sonda
