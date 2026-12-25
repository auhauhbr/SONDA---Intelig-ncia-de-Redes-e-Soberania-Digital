#include "analysis/filter.h"
#include "analysis/flows.h"
#include "frames.h"
#include <gtest/gtest.h>
#include <pcap/pcap.h>
namespace {
using namespace sonda;
CapturedPacket sample(Bytes data) {
    CapturedPacket p;
    p.link = DLT_EN10MB;
    p.original = static_cast<std::uint32_t>(data.size());
    p.bytes = std::move(data);
    p.interpret();
    return p;
}
TEST(DisplayFilter, PrecedenceAndMissingFields) {
    auto p = sample(samples::v4(6, samples::tcp()));
    EXPECT_TRUE(compileFilter("tcp || udp && dns")(p));
    EXPECT_FALSE(compileFilter("(tcp || udp) && dns")(p));
    EXPECT_TRUE(
        compileFilter("!udp && tcp.port == 443 && tcp.srcport >= 4660 && tcp.dstport < 444")(p));
    EXPECT_FALSE(compileFilter("udp.port != 53")(p));
    EXPECT_FALSE(compileFilter("tcp.port != 443")(p));
    EXPECT_TRUE(compileFilter("frame.len > 50 && decode.status == decoded")(p));
}
TEST(DisplayFilter, IpNetworks) {
    auto p = sample(samples::v4(17, samples::udp()));
    EXPECT_TRUE(compileFilter("ip.src == 10.0.1.0/24 && ip.dst == 192.0.2.3")(p));
    EXPECT_FALSE(compileFilter("ip.addr == 10.0.1.128/25")(p));
    auto q = sample(samples::v6(17, samples::udp()));
    EXPECT_TRUE(compileFilter("ipv6 && ip.addr == fe80::/10 && ip.dst == 2001:db8::2")(q));
    EXPECT_FALSE(compileFilter("ip.addr == 0.0.0.0/0")(q));
}
TEST(DisplayFilter, DnsQuestionOnly) {
    auto p = sample(samples::dns(samples::query()));
    EXPECT_TRUE(compileFilter("dns && udp.port == 53 && dns.qname contains \"TEST\"")(p));
    EXPECT_FALSE(compileFilter("dns.qname == \"test\"")(p));
    EXPECT_FALSE(compileFilter("dns.qname != \"example.org\"")(sample(samples::arp())));
}
TEST(DisplayFilter, RejectsInvalidOrExcessiveExpressions) {
    for (auto s :
         {"(tcp", "tcp &&", "ip.addr == ::1/129", "ip.addr == 10.0.0.0/-1", "udp.port == 65536",
          "tcp; ls", "xyz", "dns.qname contains \"a", "tcp udp", "frame.len == -1"})
        EXPECT_THROW(compileFilter(s), std::invalid_argument) << s;
    EXPECT_THROW(compileFilter(std::string(17, '!') + "udp"), std::invalid_argument);
    EXPECT_THROW(compileFilter(std::string(1025, ' ')), std::invalid_argument);
}
} // namespace
namespace {
using namespace sonda;
TEST(Flows, ReverseDirectionAndSessionIsolation) {
    FlowTable flows;
    flows.reset({"10.0.1.2"});
    auto frame = samples::v4(6, samples::tcp());
    auto a = sample(frame);
    std::swap_ranges(frame.begin() + 26, frame.begin() + 30, frame.begin() + 30);
    std::swap_ranges(frame.begin() + 34, frame.begin() + 36, frame.begin() + 36);
    auto b = sample(frame);
    flows.observe(a);
    flows.observe(b);
    auto data = flows.snapshot();
    ASSERT_EQ(data.rows.size(), 1U);
    EXPECT_EQ(data.rows.front().forward.bytes, a.original);
    EXPECT_EQ(data.rows.front().reverse.bytes, b.original);
    EXPECT_EQ(data.rows.front().initial, Direction::Outgoing);
    EXPECT_EQ(a.flowId, b.flowId);
    EXPECT_EQ(flows.destinations().at("192.0.2.3").packets, 1U);
    b.session = 1;
    flows.observe(b);
    EXPECT_NE(a.flowId, b.flowId);
    b.device = "lo";
    flows.observe(b);
    EXPECT_EQ(flows.snapshot().stats.created, 3U);
}
TEST(Flows, BoundsAndExpirationPreserveTotals) {
    FlowTable flows(1, 100);
    auto a = sample(samples::v4(17, samples::udp()));
    auto b = sample(samples::v6(58, {128, 0, 0, 0, 0, 1, 0, 1}));
    flows.observe(a);
    flows.observe(b);
    b.timestampUs = 100;
    flows.observe(b);
    auto data = flows.snapshot();
    ASSERT_EQ(data.rows.size(), 1U);
    EXPECT_EQ(data.stats.created, 3U);
    EXPECT_EQ(data.stats.evicted, 1U);
    EXPECT_EQ(data.stats.expired, 1U);
    EXPECT_EQ(data.stats.grouped.packets, 3U);
    EXPECT_EQ(data.stats.processed.bytes, a.original + 2 * b.original);
    EXPECT_EQ(data.stats.protocols[58].packets, 2U);
    EXPECT_TRUE(data.stats.limited);
    EXPECT_EQ(data.rows.front().a.zone, Zone::LinkLocal);
    EXPECT_EQ(data.rows.front().b.zone, Zone::Special);
}
TEST(Flows, CountsUnassignedAndQueueLossSeparately) {
    FlowTable table;
    PacketBuffer queue(1);
    auto p = sample(samples::v4(17, samples::udp()));
    for (unsigned i = 0; i < 10000; ++i) {
        table.observe(p);
        queue.push(p);
    }
    auto unknown = sample({1, 2});
    table.observe(unknown);
    EXPECT_EQ(table.snapshot().stats.processed.packets, 10001U);
    EXPECT_EQ(table.snapshot().stats.grouped.packets, 10000U);
    EXPECT_EQ(queue.drops(), 9999U);
    EXPECT_EQ(table.snapshot().rows.front().forward.packets, 10000U);
}
} // namespace
namespace {
using namespace sonda;
TEST(Flows, SeparatesInterfacesInCookedCapture) {
    auto frame = samples::v4(17, samples::udp());
    Bytes cooked(20);
    cooked[0] = 8;
    cooked.insert(cooked.end(), frame.begin() + 14, frame.end());
    FlowTable table;
    for (unsigned i : {1U, 2U, 1U}) {
        CapturedPacket p;
        p.device = "any";
        p.link = DLT_LINUX_SLL2;
        p.bytes = cooked;
        p.bytes[7] = static_cast<std::uint8_t>(i);
        p.original = static_cast<std::uint32_t>(p.bytes.size());
        p.interpret();
        table.observe(p);
    }
    const auto data = table.snapshot();
    ASSERT_EQ(data.rows.size(), 2U);
    EXPECT_EQ(data.rows.back().device, "any#1");
    EXPECT_EQ(data.rows.back().forward.packets, 2U);
}
} // namespace
namespace {
using namespace sonda;
TEST(Flows, HonorsSeparateMemoryBudget) {
    FlowTable table(4096, 1000, FlowTable::slotBytes);
    for (unsigned i = 1; i < 100; ++i) {
        auto p = sample(samples::v4(17, samples::udp({}, i)));
        table.observe(p);
    }
    const auto data = table.snapshot();
    EXPECT_EQ(data.rows.size(), 1U);
    EXPECT_LE(data.stats.estimatedBytes, FlowTable::slotBytes);
    EXPECT_EQ(data.stats.evicted, 98U);
    EXPECT_EQ(data.stats.grouped.packets, 99U);
}
TEST(DisplayFilter, DistinguishesArpAddressesFromAbsentIpFields) {
    EXPECT_TRUE(compileFilter("arp && ip.addr == 192.0.2.1")(sample(samples::arp())));
    EXPECT_FALSE(compileFilter("ip.addr != 10.0.0.1")(sample(samples::ethernet(0x800, {}))));
}
} // namespace
namespace {
TEST(DisplayFilter, KeepsAddressConversionsSeparateAcrossSidesAndPackets) {
    const auto filter =
        compileFilter("(ip.addr == 10.0.0.0/8 && ip.dst == 192.0.2.0/24 && ip.src != 192.0.2.3) || "
                      "(ip.dst == 2001:db8::/32 && ip.addr == fe80::/10)");
    auto frame = samples::v4(17, samples::udp());
    EXPECT_TRUE(filter(sample(frame)));
    frame[33] = 9;
    frame[32] = 3;
    EXPECT_FALSE(filter(sample(frame)));
    EXPECT_TRUE(filter(sample(samples::v6(17, samples::udp()))));
    EXPECT_FALSE(filter(sample({})));
}
} // namespace
namespace {
TEST(Flows, PreservesBidirectionalAndDestinationVolumesAtCapacity) {
    FlowTable table;
    table.reset({"10.0.1.2"});
    constexpr unsigned peers = 4095;
    constexpr unsigned rounds = 16;
    for (unsigned i = 1; i <= peers; ++i) {
        auto frame = samples::v4(17, samples::udp());
        samples::set16(frame, 32, i);
        auto out = sample(frame);
        std::swap_ranges(frame.begin() + 26, frame.begin() + 30, frame.begin() + 30);
        std::swap_ranges(frame.begin() + 34, frame.begin() + 36, frame.begin() + 36);
        auto in = sample(frame);
        in.original = 100;
        for (unsigned n = 0; n < rounds; ++n) {
            table.observe(i % 2 ? in : out);
            table.observe(i % 2 ? out : in);
        }
    }
    auto data = table.snapshot();
    ASSERT_EQ(data.rows.size(), peers);
    for (const auto& row : data.rows) {
        bool incoming = row.id % 2;
        EXPECT_EQ(row.initial, incoming ? Direction::Incoming : Direction::Outgoing);
        EXPECT_EQ(row.forward.packets, rounds);
        EXPECT_EQ(row.reverse.packets, rounds);
        EXPECT_EQ(row.forward.bytes, rounds * (incoming ? 100u : 42u));
        EXPECT_EQ(row.reverse.bytes, rounds * (incoming ? 42u : 100u));
    }
    EXPECT_EQ(table.destinations().size(), 4096U);
    EXPECT_EQ(table.destinations().at("10.0.1.2").bytes, 100U * peers * rounds);
    EXPECT_EQ(table.destinations().at("192.0.0.1").bytes, 42U * rounds);
    EXPECT_FALSE(data.stats.limited);
    for (unsigned i = peers + 1; i <= peers + 2; ++i) {
        auto frame = samples::v4(17, samples::udp());
        samples::set16(frame, 32, i);
        auto packet = sample(frame);
        table.observe(packet);
    }
    data = table.snapshot();
    EXPECT_EQ(data.stats.evicted, 1U);
    EXPECT_TRUE(data.stats.limited);
    EXPECT_EQ(data.stats.processed.packets, 2U * peers * rounds + 2);
    EXPECT_EQ(data.stats.grouped.bytes, 142U * peers * rounds + 84);
    EXPECT_EQ(table.destinations().at("192.0.0.1").packets, rounds);
    EXPECT_LE(data.stats.estimatedBytes, 5 * MiB);
}
} // namespace
