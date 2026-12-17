#pragma once

#include <optional>
#include <string>
#include <vector>

namespace sonda {
struct NetworkInterface {
    std::string name;
    std::optional<std::string> description;
    std::vector<std::string> ipv4;
    std::vector<std::string> ipv6;
    bool loopback = false;
};
using Interfaces = std::vector<NetworkInterface>;
} // namespace sonda
