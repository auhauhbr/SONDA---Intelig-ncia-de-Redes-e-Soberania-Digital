#pragma once
#include "analysis/flows.h"
#include <mutex>
#include <thread>

namespace sonda {
struct Snapshot {
    CaptureState state = CaptureState::Idle;
    std::uint64_t id = 0;
    CaptureConfiguration config;
    int link = -1;
    std::uint32_t effectiveSnap = 0;
    Statistics stats;
    std::string error;
};

// Control methods belong to one owner. The reader only publishes bounded batches and snapshots.
class CaptureSession {
public:
    explicit CaptureSession(std::string helperPath);
    ~CaptureSession();
    bool start(const CaptureConfiguration& config, std::set<std::string> addresses = {});
    FlowSnapshot flows() const;
    bool stop();
    bool clear();
    Snapshot snapshot() const;
    std::deque<CapturedPacket> take(std::size_t limit = 1024);

private:
    void readSession(const std::stop_token& stopToken, CaptureConfiguration config);
    const std::string helper;
    mutable std::mutex mutex;
    Snapshot current;
    PacketBuffer queue;
    FlowTable analysis;
    // Counts observed since the last authoritative report, including sequence gaps.
    Totals observed;
    std::uint64_t generation = 0;
    std::jthread reader;
};
} // namespace sonda
