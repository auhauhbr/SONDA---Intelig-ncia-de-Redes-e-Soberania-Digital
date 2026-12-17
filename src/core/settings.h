#pragma once

#include <cstdint>
#include <optional>
#include <string>

namespace sonda {
enum class Theme : std::uint8_t { Dark, Light };

struct Settings {
    Theme theme = Theme::Dark;
    std::optional<std::string> interfaceName;
    bool operator==(const Settings&) const = default;
};
} // namespace sonda
