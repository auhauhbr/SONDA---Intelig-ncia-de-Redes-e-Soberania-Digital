#pragma once

#include <cstdint>
#include <deque>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace sonda {
namespace protocols {
struct DecodedPacket;
}
using Bytes = std::vector<std::uint8_t>;
using View = std::span<const std::uint8_t>;
constexpr std::size_t MiB = 1024 * 1024;
constexpr std::uint32_t maxSnap = 65535;
constexpr std::size_t queueBytes = 8 * MiB;
constexpr std::size_t queueRecords = 4096;

enum class CaptureState : std::uint8_t { Idle, Starting, Running, Stopping, Stopped, Error };
bool active(CaptureState state);
bool validName(std::string_view name);
bool supportedLink(int link);
std::string linkName(int link);

struct CaptureConfiguration {
    std::string device;
    std::uint32_t snap = 2048;
    std::uint32_t buffer = 4 * MiB;
    std::uint32_t timeout = 100;
    std::size_t records = 10000;
    std::size_t memory = 32 * MiB;
    void validate() const;
};

struct CapturedPacket {
    std::uint64_t sequence = 0;
    std::uint64_t session = 0;
    std::uint64_t flowId = 0;
    std::string device;
    std::int64_t timestampUs = 0;
    std::uint32_t original = 0;
    int link = -1;
    Bytes bytes;
    std::size_t cost() const;
    void interpret();
    const protocols::DecodedPacket* decoded() const {
        return interpretation.get();
    }
    bool truncated() const {
        return bytes.size() < original;
    }

private:
    std::shared_ptr<const protocols::DecodedPacket> interpretation;
    std::size_t metadataBytes = 0;
};

struct Totals {
    std::uint64_t packets = 0, captured = 0, original = 0, transportDrops = 0;
    std::optional<std::uint32_t> kernelDrops;
    std::uint64_t elapsedUs = 0;
};

struct Statistics {
    Totals totals;
    std::optional<double> packetsPerSecond, bytesPerSecond;
    std::uint64_t queueDrops = 0;
    std::size_t queuedBytes = 0, queuedRecords = 0;
    void update(const Totals& next);
};

class PacketBuffer {
public:
    explicit PacketBuffer(std::size_t count = queueRecords, std::size_t budget = queueBytes);
    bool push(CapturedPacket packet);
    std::deque<CapturedPacket> take(std::size_t count);
    std::size_t size() const {
        return packets.size();
    }
    std::size_t memory() const {
        return used;
    }
    std::uint64_t drops() const {
        return discarded;
    }

private:
    std::size_t limit, budgetBytes, used = 0;
    std::uint64_t discarded = 0;
    std::deque<CapturedPacket> packets;
};
} // namespace sonda
