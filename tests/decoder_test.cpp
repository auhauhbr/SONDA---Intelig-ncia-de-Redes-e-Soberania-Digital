#include "frames.h"
#include "protocols/decoder.h"
#include <bit>
#include <gtest/gtest.h>
#include <pcap/dlt.h>
#include <ranges>

namespace {
using namespace samples;
using namespace sonda::protocols;
using enum DecodeStatus;
DecodedPacket parse(const Data& data, int link = DLT_EN10MB) {
    return decode(link, data, static_cast<std::uint32_t>(data.size()));
}
std::string value(const DecodedPacket& p, std::string_view name) {
    for (const auto& layer : p.layers | std::views::reverse)
        for (const auto& f : layer.fields)
            if (f.name == name)
                return f.value;
    return {};
}
void prefixes(const Data& data, int link = DLT_EN10MB) {
    ASSERT_EQ(parse(data, link).status, Decoded) << parse(data, link).reason;
    for (std::size_t n = 0; n < data.size(); ++n) {
        auto p = decode(link, BytesView(data).first(n), static_cast<std::uint32_t>(data.size()));
        ASSERT_EQ(p.status, Truncated) << n << " " << p.reason;
        for (auto& l : p.layers)
            for (auto& f : l.fields)
                ASSERT_LE(f.offset + f.length, n);
    }
}
TEST(Link, ValidatesEveryArpPrefixAndAddress) {
    auto a = arp();
    prefixes(a);
    auto p = parse(a);
    EXPECT_EQ(value(p, "MAC de origem"), "06:07:08:09:0A:0B");
    ASSERT_TRUE(p.traffic.destination);
    EXPECT_EQ(p.traffic.destination->text, "192.0.2.2");
    a[18] = 255;
    EXPECT_EQ(parse(a).status, Malformed);
}
TEST(Link, BoundsStackedVlans) {
    auto a = arp();
    for (unsigned i = 0; i < 4; ++i)
        a.insert(a.begin() + 12, {0x88, 0xa8, 0xa0, 42});
    prefixes(a);
    EXPECT_EQ(value(parse(a), "VLAN ID"), "42");
    EXPECT_EQ(value(parse(a), "Prioridade"), "5");
    a.insert(a.begin() + 12, {0x81, 0, 0, 1});
    EXPECT_EQ(parse(a).status, Partial);
}
TEST(Link, ReadsCookedAndLoopbackHeaders) {
    auto a = v4(17, udp());
    a.erase(a.begin(), a.begin() + 14);
    Data sll{0, 0, 0, 1, 0, 6, 1, 2, 3, 4, 5, 6, 0, 0, 8, 0};
    prefixes(join(sll, a), DLT_LINUX_SLL);
    Data sll2{8, 0, 0, 0, 0, 0, 0, 5, 0, 1, 0, 6, 1, 2, 3, 4, 5, 6, 0, 0};
    prefixes(join(sll2, a), DLT_LINUX_SLL2);
    EXPECT_EQ(value(parse(join(sll2, a), DLT_LINUX_SLL2), "Índice da interface"), "5");
    sll2[2] = 1;
    EXPECT_EQ(parse(join(sll2, a), DLT_LINUX_SLL2).status, Malformed);
    prefixes(join({0, 0, 0, 2}, a), DLT_LOOP);
    prefixes(
        join(std::endian::native == std::endian::little ? Data{2, 0, 0, 0} : Data{0, 0, 0, 2}, a),
        DLT_NULL);
}
TEST(Link, RejectsUnknownAndOversizedInputs) {
    EXPECT_EQ(parse(arp(), 45678).status, Unsupported);
    EXPECT_EQ(parse(ethernet(0xffff, {})).status, Unsupported);
    EXPECT_EQ(parse(Data(65536)).status, Malformed);
    EXPECT_EQ(decode(1, arp(), 1).status, Malformed);
}
TEST(Internet, IPv4OptionsAndAddressScope) {
    auto p = v4(17, udp(), {148, 4, 0, 0});
    prefixes(p);
    auto d = parse(p);
    EXPECT_EQ(value(d, "Opção"), "Router Alert 0");
    EXPECT_EQ(value(d, "DSCP"), "46");
    EXPECT_EQ(value(d, "ECN"), "2");
    EXPECT_EQ(d.traffic.source->scope, Scope::Local);
    EXPECT_EQ(d.traffic.destination->scope, Scope::Special);
    p[30] = 8;
    EXPECT_EQ(parse(p).traffic.destination->scope, Scope::GlobalCandidate);
    p[35] = 1;
    EXPECT_EQ(parse(p).status, Malformed);
}
TEST(Internet, RejectsBadLengthsAndIgnoresEthernetPadding) {
    auto a = v4(17, udp());
    EXPECT_EQ(parse(join(a, {0, 0, 0})).status, Decoded);
    for (auto first : {0x44, 0x65, 0x4f}) {
        a[14] = static_cast<std::uint8_t>(first);
        EXPECT_EQ(parse(a).status, Malformed);
    }
    a[14] = 0x45;
    set16(a, 16, 29);
    EXPECT_EQ(parse(a).status, Malformed);
    set16(a, 16, 19);
    EXPECT_EQ(parse(a).status, Malformed);
}
TEST(Internet, DoesNotDecodeFragmentsAsTransport) {
    for (unsigned frag : {1U, 8192U}) {
        auto a = v4(17, udp());
        set16(a, 20, frag);
        EXPECT_EQ(parse(a).status, Partial);
        EXPECT_FALSE(parse(a).traffic.sourcePort);
    }
    auto v = v6(44, join({17, 0, 0, 8, 0, 0, 0, 1}, udp()));
    EXPECT_EQ(parse(v).status, Partial);
    EXPECT_FALSE(parse(v).traffic.destinationPort);
    v[57] = 0;
    prefixes(v);
}
TEST(Internet, ReadsIPv6ExtensionsAndStopsAtLimits) {
    auto v = v6(0, join({43, 0, 0, 0, 0, 0, 0, 0, 60, 0, 0, 0, 0, 0, 0, 0, 17, 0, 0, 0, 0, 0, 0, 0},
                        udp()));
    prefixes(v);
    EXPECT_EQ(parse(v).traffic.destination->text, "2001:db8::2");
    EXPECT_EQ(parse(v).traffic.source->scope, Scope::Local);
    EXPECT_EQ(parse(v).traffic.destination->scope, Scope::Special);
    v[55] = 99;
    EXPECT_EQ(parse(v).status, Malformed);
    Data chain;
    for (int i = 0; i < 9; ++i)
        chain = join(chain, {60, 0, 0, 0, 0, 0, 0, 0});
    EXPECT_EQ(parse(v6(60, chain)).status, Partial);
    EXPECT_EQ(parse(v6(50, {1, 2})).status, Unsupported);
    EXPECT_EQ(parse(v6(59, {})).status, Decoded);
    EXPECT_EQ(parse(v4(253, {})).status, Unsupported);
}
TEST(Transport, TcpFlagsAndOptionsWithoutInferringTls) {
    auto a =
        v4(6, join(tcp({2, 4, 5, 180, 3, 3, 8, 1, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2}), {1, 2}));
    prefixes(a);
    auto p = parse(a);
    EXPECT_EQ(p.protocol, "TCP");
    EXPECT_EQ(value(p, "Flags"), "SYN, ACK");
    EXPECT_EQ(value(p, "Opção"), "MSS 1460");
    EXPECT_EQ(p.traffic.destinationPort, 443);
    EXPECT_EQ(value(p, "Payload disponível"), "2 B");
    EXPECT_EQ(parse(v4(6, tcp({2, 0, 0, 0}))).status, Malformed);
    EXPECT_EQ(parse(v4(6, tcp({8, 4, 0, 0}))).status, Malformed);
    a[46] = 0x40;
    EXPECT_EQ(parse(a).status, Malformed);
}
TEST(Transport, UdpDistinguishesMissingDataAndZero) {
    auto a = v4(17, udp({4, 5, 6}, 0));
    prefixes(a);
    auto p = decode(1, BytesView(a).first(43), 45);
    EXPECT_EQ(value(p, "Payload disponível"), "1 B");
    EXPECT_EQ(p.traffic.destinationPort, 0);
    EXPECT_FALSE(decode(1, BytesView(a).first(37), 45).traffic.destinationPort);
    for (auto n : {7U, 9U, 13U}) {
        set16(a, 38, n);
        EXPECT_EQ(parse(a).status, Malformed);
    }
}
TEST(Control, EchoAndErrorMessages) {
    for (auto type : {0, 8, 128, 129}) {
        Data echo{static_cast<std::uint8_t>(type), 0, 1, 2, 0, 4, 0, 9};
        auto frame = type < 128 ? v4(1, echo) : v6(58, echo);
        prefixes(frame);
        EXPECT_EQ(value(parse(frame), "Identificador"), "4");
        EXPECT_EQ(value(parse(frame), "Sequência"), "9");
    }
    EXPECT_EQ(value(parse(v4(1, {3, 4, 0, 0, 0, 0, 5, 220})), "MTU"), "1500");
    EXPECT_EQ(value(parse(v6(58, {2, 0, 0, 0, 0, 0, 5, 0})), "MTU"), "1280");
}
TEST(Control, ValidatesNeighborOptions) {
    Data nd(24);
    nd[0] = 135;
    nd[23] = 1;
    auto a = v6(58, join(nd, {1, 1, 1, 2, 3, 4, 5, 6}));
    prefixes(a);
    EXPECT_EQ(value(parse(a), "Alvo"), "::1");
    EXPECT_EQ(parse(v6(58, join(nd, {1, 0}))).status, Malformed);
}
TEST(Dns, ReadsQuestionsAndCompressedResponses) {
    prefixes(dns(query()));
    prefixes(dns(response()));
    auto p = parse(dns(response()));
    EXPECT_EQ(p.protocol, "DNS");
    EXPECT_EQ(value(p, "Pergunta"), "www.test");
    EXPECT_EQ(value(p, "Resposta"), "www.test");
    EXPECT_EQ(value(p, "A"), "192.0.2.33");
    EXPECT_EQ(value(p, "TTL"), "300");
    EXPECT_EQ(value(p, "Transação"), "0xABCD");
    EXPECT_EQ(value(p, "Classe"), "IN");
    auto trunc = dns(query());
    EXPECT_EQ(decode(1, BytesView(trunc).first(trunc.size() - 1),
                     static_cast<std::uint32_t>(trunc.size()))
                  .protocol,
              "UDP");
}
TEST(Dns, ValidatesResourceData) {
    Data ip6(16);
    ip6.back() = 1;
    EXPECT_EQ(value(parse(dns(response(28, ip6))), "AAAA"), "::1");
    for (auto [type, name] : {std::pair{2U, "NS"}, {5U, "CNAME"}, {12U, "PTR"}}) {
        auto f = dns(response(type, {1, 'a', 0xc0, 16}));
        prefixes(f);
        EXPECT_EQ(value(parse(f), name), "a.test");
    }
    EXPECT_EQ(value(parse(dns(response(15, {0, 10, 0xc0, 12}))), "MX"), "www.test");
    EXPECT_EQ(value(parse(dns(response(16, {3, 'a', 0, 'c'}))), "TXT"), "a\\000c");
    EXPECT_EQ(parse(dns(response(16, {4, 'a'}))).status, Malformed);
    EXPECT_EQ(parse(dns(response(1, {1}))).status, Malformed);
    EXPECT_EQ(parse(dns(response(2, {0xc0, 12, 1}))).status, Malformed);
    EXPECT_EQ(parse(dns(response(99, {}))).status, Partial);
}
TEST(Dns, RejectsLoopsForwardAndNonLabelTargets) {
    EXPECT_EQ(parse(dns(response(5, {0xc0, 26}))).status, Decoded);
    EXPECT_EQ(parse(dns(response(5, {0xc0, 38}))).status, Malformed);
    for (auto target : {0, 13, 26, 28, 255}) {
        auto r = response();
        r[27] = static_cast<std::uint8_t>(target);
        EXPECT_EQ(parse(dns(r)).status, Malformed) << target;
    }
    auto q = query();
    q[12] = 0xc0;
    q[13] = 12;
    EXPECT_EQ(parse(dns(q)).status, Malformed);
    q[12] = 64;
    EXPECT_EQ(parse(dns(q)).status, Malformed);
    q[5] = 65;
    EXPECT_EQ(parse(dns(q)).status, Partial);
    q = query();
    q.resize(12);
    for (int i = 0; i < 4; ++i) {
        q.push_back(63);
        q.insert(q.end(), 63, 'x');
    }
    EXPECT_EQ(parse(dns(join(q, {0, 0, 1, 0, 1}))).status, Malformed);
}
TEST(Dns, LimitsPointerChainAndFieldStorage) {
    auto q = query();
    q[5] = 19;
    std::uint8_t prev = 12;
    for (int i = 0; i < 18; ++i) {
        auto pos = static_cast<std::uint8_t>(q.size());
        q = join(q, {0xc0, prev, 0, 1, 0, 1});
        prev = pos;
    }
    EXPECT_EQ(parse(dns(q)).status, Partial);
    auto p = parse(dns(response(16, Data(40000))));
    EXPECT_EQ(p.status, Partial);
    EXPECT_LE(p.memory(), 128U * 1024);
}
TEST(Dns, HandlesCompleteTcpMessagesWithoutReassembly) {
    auto h = tcp();
    h[2] = 0;
    h[3] = 53;
    auto f = v4(6, join(h, join({0, 26}, query())));
    prefixes(f);
    EXPECT_EQ(parse(f).protocol, "DNS");
    EXPECT_EQ(parse(v4(6, join(h, {0, 50, 1}))).status, Partial);
    EXPECT_EQ(parse(v4(6, h)).protocol, "TCP");
}
} // namespace
