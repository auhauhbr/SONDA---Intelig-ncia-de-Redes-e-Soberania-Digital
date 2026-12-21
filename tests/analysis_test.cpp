#include "analysis/filter.h"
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
