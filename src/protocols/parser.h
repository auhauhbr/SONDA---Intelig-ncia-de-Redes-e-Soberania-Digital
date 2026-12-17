#pragma once
#include "protocols/decoder.h"
#include <algorithm>
#include <utility>

namespace sonda::protocols::detail {
using enum DecodeStatus;
using std::to_string;
struct Issue {
    DecodeStatus status;
    std::string_view reason;
};
inline void require(bool ok, std::string_view reason) {
    if (!ok)
        throw Issue{Malformed, reason};
}

// Offsets are absolute. The enclosing protocol limits wire, even when the
// captured frame contains padding beyond the enclosing protocol.
struct Region {
    BytesView data;
    std::size_t offset, wire;
    BytesView get(std::size_t pos, std::size_t size) const {
        require(pos <= wire && size <= wire - pos, "Campo fora do comprimento declarado");
        if (pos > data.size() || size > data.size() - pos)
            throw Issue{Truncated, "Campo incompleto na captura"};
        return data.subspan(pos, size);
    }
    std::uint8_t u8(std::size_t p) const {
        return get(p, 1)[0];
    }
    std::uint16_t u16(std::size_t p) const {
        auto b = get(p, 2);
        return static_cast<std::uint16_t>((b[0] << 8) | b[1]);
    }
    std::uint32_t u32(std::size_t p) const {
        auto b = get(p, 4);
        return (std::uint32_t{b[0]} << 24) | (std::uint32_t{b[1]} << 16) |
               (std::uint32_t{b[2]} << 8) | b[3];
    }
    Region tail(std::size_t pos) const {
        get(0, pos);
        return {data.subspan(pos), offset + pos, wire - pos};
    }
    Region limit(std::size_t size) const {
        require(size <= wire, "Comprimento excede a camada anterior");
        return {data.first(std::min(size, data.size())), offset, size};
    }
};
std::string hex(std::uint16_t number);
std::string hardware(BytesView bytes);
Address ip(BytesView data);

class Parser {
public:
    DecodedPacket run(int link, Region r);

private:
    DecodedPacket result;
    std::size_t fieldCount = 0, textSize = 0;
    void layer(std::string_view name);
    void field(Region r, std::string_view name, std::string value, std::size_t pos,
               std::size_t length);
    void number(Region r, std::string_view name, std::size_t pos, std::size_t length);
    void linkLayer(int link, Region r);
    void arp(Region r);
    void ipv4(Region r);
    void ipv6(Region r);
    void options(Region r, bool tcp);
    void transport(Region r, std::uint8_t protocol, bool ipv6);
    void icmp(Region r, bool v6);
    void dns(Region r);
};
} // namespace sonda::protocols::detail
