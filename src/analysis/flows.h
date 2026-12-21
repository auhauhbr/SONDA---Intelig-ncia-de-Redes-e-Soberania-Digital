#pragma once
#include "capture/types.h"
#include "protocols/decoder.h"
#include <array>
#include <list>
#include <map>
#include <set>
namespace sonda {
enum class Zone : std::uint8_t {
    Unknown,
    Private,
    PublicCandidate,
    Loopback,
    LinkLocal,
    Multicast,
    Special
};
Zone classify(const protocols::Address& address);
enum class Direction : std::uint8_t { Unknown, Incoming, Outgoing, Local, Internal };
struct Volume {
    std::uint64_t packets{}, bytes{};
    void add(std::uint32_t size) {
        ++packets;
        bytes += size;
    }
};
struct Endpoint {
    std::string address;
    std::optional<std::uint16_t> port;
    Zone zone = Zone::Unknown;
    auto operator<=>(const Endpoint&) const = default;
};
struct Flow {
    std::uint64_t id{}, session{};
    std::string device;
    unsigned protocol{};
    Endpoint a, b;
    bool localA{}, localB{};
    Direction initial{};
    std::int64_t first{}, last{}, touched{};
    std::uint64_t firstSequence{}, lastSequence{};
    Volume forward, reverse;
};
struct FlowStats {
    Volume processed, grouped;
    std::array<Volume, 258> protocols{};
    std::uint64_t created{}, expired{}, evicted{};
    std::size_t destinations{}, estimatedBytes{};
    bool limited{};
};
struct FlowSnapshot {
    FlowStats stats;
    std::vector<Flow> rows;
};
class FlowTable {
public:
    // Conservative admission charge for one list entry, index key and destination.
    static constexpr std::size_t slotBytes = 1280;
    explicit FlowTable(std::size_t capacity = 4096, std::int64_t timeoutUs = 300000000,
                       std::size_t budget = 5 * MiB);
    FlowTable(const FlowTable&) = delete;
    FlowTable& operator=(const FlowTable&) = delete;
    void reset(std::set<std::string> addresses = {});
    void observe(CapturedPacket& packet);
    FlowSnapshot snapshot() const;
    const auto& destinations() const {
        return targets;
    }

private:
    using Key = std::tuple<std::uint64_t, std::string, unsigned, Endpoint, Endpoint>;
    static Key key(const Flow& flow);
    void removeOldest();
    std::size_t limit;
    std::int64_t timeout;
    std::int64_t watermark{};
    std::set<std::string> local;
    std::list<Flow> rows;
    std::map<Key, std::list<Flow>::iterator> index;
    std::map<std::string, Volume> targets;
    FlowStats stats;
};
} // namespace sonda
