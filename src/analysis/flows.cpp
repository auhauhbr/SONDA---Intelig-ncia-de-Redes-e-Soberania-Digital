#include "analysis/flows.h"
#include <algorithm>

namespace sonda {
using namespace protocols;
Zone classify(const Address& a) {
    if (a.kind == AddressKind::Hardware)
        return Zone::Unknown;
    if (a.scope == Scope::GlobalCandidate)
        return Zone::PublicCandidate;
    if (a.kind == AddressKind::IPv4) {
        if (a.text.starts_with("127."))
            return Zone::Loopback;
        if (a.text.starts_with("169.254."))
            return Zone::LinkLocal;
        if (a.text.size() >= 4 && a.text[3] == '.' && a.text.substr(0, 3) >= "224" &&
            a.text.substr(0, 3) <= "239")
            return Zone::Multicast;
    } else {
        if (a.text == "::1")
            return Zone::Loopback;
        if (a.text.starts_with("ff"))
            return Zone::Multicast;
        if (a.text.starts_with("fe") && a.text.size() > 2 && a.text[2] >= '8' && a.text[2] <= 'b' &&
            a.scope == Scope::Local)
            return Zone::LinkLocal;
    }
    return a.scope == Scope::Local ? Zone::Private : Zone::Special;
}
FlowTable::FlowTable(std::size_t capacity, std::int64_t timeoutUs, std::size_t budget)
    : limit(std::min({capacity, budget / slotBytes, std::size_t{4096}})),
      timeout(std::max<std::int64_t>(timeoutUs, 1)) {}
void FlowTable::reset(std::set<std::string> addresses) {
    local = std::move(addresses);
    rows.clear();
    index.clear();
    targets.clear();
    stats = {};
    watermark = 0;
}
FlowTable::Key FlowTable::key(const Flow& f) {
    return {f.session, f.device, f.protocol, std::min(f.a, f.b), std::max(f.a, f.b)};
}
void FlowTable::removeOldest() {
    index.erase(key(rows.front()));
    rows.pop_front();
}
void FlowTable::observe(CapturedPacket& p) {
    p.flowId = 0;
    auto* d = p.decoded();
    if (!d)
        return;
    const auto& t = d->traffic;
    stats.processed.add(p.original);
    unsigned protocol = t.ipProtocol           ? static_cast<unsigned>(*t.ipProtocol)
                        : d->protocol == "ARP" ? 256u
                                               : 257u;
    stats.protocols[protocol].add(p.original);
    // Keep the expiry clock monotonic even when PCAP timestamps go backwards.
    watermark = std::max(watermark, p.timestampUs);
    while (!rows.empty() && watermark - rows.front().touched >= timeout) {
        removeOldest();
        ++stats.expired;
    }
    if (t.destination && t.destination->kind != AddressKind::Hardware) {
        auto it = targets.find(t.destination->text);
        if (it != targets.end())
            it->second.add(p.original);
        else if (targets.size() < limit) {
            targets[t.destination->text].add(p.original);
            stats.destinations = targets.size();
        } else
            stats.limited = true;
    }
    stats.estimatedBytes = slotBytes * std::max(rows.size(), targets.size());
    if (!limit || !t.source || !t.destination || t.source->kind == AddressKind::Hardware ||
        t.destination->kind == AddressKind::Hardware || protocol == 257)
        return;
    if ((protocol == 6 || protocol == 17) && (!t.sourcePort || !t.destinationPort))
        return;
    Flow f;
    f.device = p.device;
    if (t.interfaceIndex)
        f.device += "#" + std::to_string(*t.interfaceIndex);
    f.session = p.session;
    f.protocol = protocol;
    f.a = {t.source->text, t.sourcePort, classify(*t.source)};
    f.b = {t.destination->text, t.destinationPort, classify(*t.destination)};
    auto k = key(f);
    auto it = index.find(k);
    if (it == index.end()) {
        if (rows.size() >= limit) {
            removeOldest();
            ++stats.evicted;
        }
        f.id = ++stats.created;
        f.first = f.last = p.timestampUs;
        f.firstSequence = p.sequence;
        auto host = [this](const Endpoint& e) {
            return e.zone == Zone::Loopback || local.contains(e.address);
        };
        f.localA = host(f.a);
        f.localB = host(f.b);
        auto inside = [](Zone z) { return z == Zone::Private || z == Zone::LinkLocal; };
        if (f.localA && f.localB)
            f.initial = Direction::Local;
        else if (f.localA)
            f.initial = Direction::Outgoing;
        else if (f.localB)
            f.initial = Direction::Incoming;
        else if (inside(f.a.zone) && inside(f.b.zone))
            f.initial = Direction::Internal;
        rows.push_back(f);
        stats.estimatedBytes = slotBytes * std::max(rows.size(), targets.size());
        it = index.emplace(std::move(k), std::prev(rows.end())).first;
    }
    auto& row = *it->second;
    rows.splice(rows.end(), rows, it->second);
    p.flowId = row.id;
    row.touched = watermark;
    row.lastSequence = p.sequence;
    row.first = std::min(row.first, p.timestampUs);
    row.last = std::max(row.last, p.timestampUs);
    (f.a == row.a ? row.forward : row.reverse).add(p.original);
    stats.grouped.add(p.original);
}
FlowSnapshot FlowTable::snapshot() const {
    return {stats, {rows.begin(), rows.end()}};
}
} // namespace sonda
