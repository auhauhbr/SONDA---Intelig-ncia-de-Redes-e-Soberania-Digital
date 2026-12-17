#include "capture/discovery.h"

#include <arpa/inet.h>
#include <gtest/gtest.h>
#include <pcap/pcap.h>

TEST(Discovery, PreservesAbsentInformation) {
    char name[] = "eth0";
    pcap_if_t device{};
    device.name = name;
    const auto result = sonda::describeInterface(device);
    EXPECT_EQ(result.name, "eth0");
    EXPECT_FALSE(result.description);
    EXPECT_FALSE(result.loopback);
    EXPECT_TRUE(result.ipv4.empty());
    EXPECT_TRUE(result.ipv6.empty());
}

TEST(Discovery, RejectsMissingName) {
    EXPECT_THROW(sonda::describeInterface({}), std::runtime_error);
}

TEST(Discovery, CopiesLoopbackAndDistinctAddresses) {
    char name[] = "lo";
    char description[] = "Local";
    sockaddr_in v4{};
    v4.sin_family = AF_INET;
    v4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sockaddr_in6 v6{};
    v6.sin6_family = AF_INET6;
    v6.sin6_addr = in6addr_loopback;
    sockaddr other{};
    other.sa_family = AF_UNIX;
    pcap_addr_t entries[5]{};
    for (int i = 0; i < 4; ++i) {
        entries[i].next = &entries[i + 1];
    }
    entries[0].addr = &other;
    entries[1].addr = reinterpret_cast<sockaddr*>(&v4);
    entries[2].addr = entries[1].addr;
    entries[3].addr = reinterpret_cast<sockaddr*>(&v6);
    const pcap_if_t device{nullptr, name, description, entries, PCAP_IF_LOOPBACK};
    const auto result = sonda::describeInterface(device);
    description[0] = 'x';
    EXPECT_EQ(result.description, "Local");
    EXPECT_TRUE(result.loopback);
    EXPECT_EQ(result.ipv4, std::vector<std::string>{"127.0.0.1"});
    EXPECT_EQ(result.ipv6, std::vector<std::string>{"::1"});
}
