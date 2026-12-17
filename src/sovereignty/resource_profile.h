#pragma once

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <variant>

namespace sonda::sovereignty {
enum class Confidence : std::uint8_t { Low, Medium, High };
struct Unknown {};
struct Indeterminate {};

template <typename T> struct Finding {
    std::variant<Unknown, Indeterminate, T> value;
    std::optional<std::string> source;
    std::optional<std::chrono::sys_days> updated;
    std::optional<Confidence> confidence;
};

struct ResourceProfile {
    Finding<std::string> estimatedIpCountry;
    Finding<std::uint32_t> asn;
    Finding<std::string> resourceHolder;
    Finding<std::string> registrationCountry;
    Finding<std::string> corporateController;
};
} // namespace sonda::sovereignty
