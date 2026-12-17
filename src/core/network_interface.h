#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace sonda {
enum class InterfaceKind : std::uint8_t {
    Physical,
    All,
    Loopback,
    Virtual,
    Bridge,
    Container,
    Special,
    Unknown
};
struct NetworkInterface {
    std::string name;
    std::optional<std::string> description;
    std::vector<std::string> ipv4;
    std::vector<std::string> ipv6;
    bool loopback = false;
    InterfaceKind kind = InterfaceKind::Unknown;
    bool supported = false;
};
using Interfaces = std::vector<NetworkInterface>;
} // namespace sonda
