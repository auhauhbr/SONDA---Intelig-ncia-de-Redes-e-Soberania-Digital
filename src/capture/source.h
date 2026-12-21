#pragma once
#include "capture/types.h"
#include <memory>
#include <pcap/pcap.h>

namespace sonda {
class PacketSource {
public:
    static PacketSource live(const CaptureConfiguration& config);
    static PacketSource offline(const std::string& path);
    enum class Result : std::uint8_t { Packet, Pending, End };
    Result next(CapturedPacket& packet);
    std::uint64_t fileSize() const {
        return size;
    }
    std::uint64_t position() const {
        return offset;
    }
    int descriptor() const;
    int link() const;
    std::uint32_t snap() const;
    std::optional<std::uint32_t> drops() const;

private:
    explicit PacketSource(pcap_t* handle);
    std::unique_ptr<pcap_t, decltype(&pcap_close)> handle;
    std::uint64_t sequence = 0, size = 0, offset = 0;
};
} // namespace sonda
