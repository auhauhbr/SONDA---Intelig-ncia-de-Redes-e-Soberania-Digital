#pragma once
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace sonda::protocols {
using BytesView = std::span<const std::uint8_t>;
enum class DecodeStatus : std::uint8_t { Decoded, Partial, Truncated, Malformed, Unsupported };
enum class AddressKind : std::uint8_t { Hardware, IPv4, IPv6 };
enum class Scope : std::uint8_t { Local, Special, GlobalCandidate };
struct Address {
    std::string text;
    AddressKind kind;
    Scope scope;
};
struct Traffic {
    std::optional<Address> source, destination;
    std::optional<std::uint16_t> sourcePort, destinationPort;
    std::optional<std::uint8_t> ipProtocol;
    std::optional<std::uint32_t> interfaceIndex;
    std::uint32_t originalBytes{}, capturedBytes{};
    std::uint64_t packets = 1;
};
struct Field {
    std::string_view name;
    std::string value;
    std::size_t offset, length;
};
struct Layer {
    std::string_view name;
    std::vector<Field> fields;
};
struct DecodedPacket {
    DecodeStatus status = DecodeStatus::Decoded;
    Traffic traffic;
    std::string_view protocol;
    std::string info;
    std::string_view reason;
    std::vector<Layer> layers;
    std::size_t memory() const;
};
std::string_view statusText(DecodeStatus status);
DecodedPacket decode(int link, BytesView bytes, std::uint32_t original);
} // namespace sonda::protocols
