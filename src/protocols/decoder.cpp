#include "protocols/parser.h"
#include <bit>
#include <pcap/dlt.h>

namespace sonda::protocols {
std::string_view statusText(DecodeStatus status) {
    using enum DecodeStatus;
    switch (status) {
    case Decoded:
        return "Decodificado";
    case Partial:
        return "Parcial";
    case Truncated:
        return "Truncado";
    case Malformed:
        return "Malformado";
    case Unsupported:
        return "Não suportado";
    }
    return {};
}
std::size_t DecodedPacket::memory() const {
    std::size_t total = sizeof(*this) + layers.capacity() * sizeof(Layer) + info.capacity() + 1;
    for (const auto* endpoint : {&traffic.source, &traffic.destination})
        if (*endpoint)
            total += (*endpoint)->text.capacity() + 1;
    for (const auto& layer : layers) {
        total += layer.fields.capacity() * sizeof(Field);
        for (const auto& f : layer.fields)
            total += f.value.capacity() + 1;
    }
    return total;
}
DecodedPacket decode(int link, BytesView bytes, std::uint32_t original) {
    return detail::Parser{}.run(link, {bytes, 0, original});
}

namespace detail {
constexpr std::string_view digits = "0123456789ABCDEF";
std::string hex(std::uint16_t n) {
    std::string s = "0x0000";
    for (std::size_t i = 0; i < 4; ++i) {
        s[5 - i] = digits[n & 15];
        n >>= 4;
    }
    return s;
}
std::string hardware(BytesView data) {
    std::string s;
    for (auto b : data) {
        if (!s.empty())
            s += ':';
        s += digits[b >> 4];
        s += digits[b & 15];
    }
    return s;
}
void Parser::layer(std::string_view name) {
    if (result.layers.size() >= 32)
        throw Issue{Partial, "Limite de camadas"};
    result.protocol = name;
    result.info.clear();
    result.layers.push_back({name, {}});
}
void Parser::field(Region r, std::string_view name, std::string value, std::size_t pos,
                   std::size_t length) {
    r.get(pos, length);
    if (++fieldCount > 384 || value.size() > 32768 - textSize)
        throw Issue{Partial, "Limite de detalhes"};
    textSize += value.size();
    result.layers.back().fields.push_back({name, std::move(value), r.offset + pos, length});
}
void Parser::number(Region r, std::string_view name, std::size_t pos, std::size_t length) {
    const auto n = length == 1 ? r.u8(pos) : length == 2 ? r.u16(pos) : r.u32(pos);
    field(r, name, to_string(n), pos, length);
}
DecodedPacket Parser::run(int link, Region r) {
    try {
        require(r.data.size() <= 65535 && r.data.size() <= r.wire,
                "Comprimento capturado inválido");
        result.traffic.originalBytes = static_cast<std::uint32_t>(r.wire);
        result.traffic.capturedBytes = static_cast<std::uint32_t>(r.data.size());
        linkLayer(link, r);
    } catch (const Issue& issue) {
        result.status = issue.status;
        result.reason = issue.reason;
    }
    if (r.data.size() < r.wire && result.status != Malformed) {
        result.status = Truncated;
        if (result.reason.empty())
            result.reason = "Captura menor que o quadro original";
    }
    return std::move(result);
}
void Parser::linkLayer(int link, Region r) {
    std::uint16_t type = 0;
    if (link == DLT_EN10MB) {
        layer("Ethernet II");
        auto mac = [&](std::string_view name, std::size_t pos) {
            auto text = hardware(r.get(pos, 6));
            field(r, name, text, pos, 6);
            return Address{std::move(text), AddressKind::Hardware, Scope::Special};
        };
        result.traffic.destination = mac("MAC de destino", 0);
        result.traffic.source = mac("MAC de origem", 6);
        type = r.u16(12);
        if (type < 1536) {
            result.protocol = "IEEE 802.3";
            result.layers.back().name = result.protocol;
            number(r, "Comprimento", 12, 2);
            throw Issue{Unsupported, "Quadro sem EtherType"};
        }
        field(r, "EtherType", hex(type), 12, 2);
        r = r.tail(14);
    } else if (link == DLT_LINUX_SLL || link == DLT_LINUX_SLL2) {
        const bool v2 = link == DLT_LINUX_SLL2;
        layer(v2 ? "Linux SLL2" : "Linux SLL");
        if (v2) {
            require(!r.u16(2), "Campo reservado SLL2 inválido");
            result.traffic.interfaceIndex = r.u32(4);
            number(r, "Índice da interface", 4, 4);
        }
        number(r, "Tipo de pacote", v2 ? 10 : 0, v2 ? 1 : 2);
        number(r, "Tipo de hardware", v2 ? 8 : 2, 2);
        const std::size_t length = v2 ? r.u8(11) : r.u16(4);
        number(r, "Comprimento de endereço", v2 ? 11 : 4, v2 ? 1 : 2);
        if (length > 0 && length <= 8) {
            auto address = hardware(r.get(v2 ? 12 : 6, length));
            field(r, "Endereço de enlace", address, v2 ? 12 : 6, length);
            result.traffic.source = Address{address, AddressKind::Hardware, Scope::Special};
        }
        type = r.u16(v2 ? 0 : 14);
        field(r, "Protocolo", hex(type), v2 ? 0 : 14, 2);
        r = r.tail(v2 ? 20 : 16);
    } else if (link == DLT_NULL || link == DLT_LOOP) {
        layer("Loopback");
        auto family = r.u32(0);
        if (link == DLT_NULL && std::endian::native == std::endian::little)
            family = std::byteswap(family);
        field(r, "Família", to_string(family), 0, 4);
        if (family == 2)
            type = 0x0800;
        else if (family == 10 || family == 24 || family == 28 || family == 30)
            type = 0x86dd;
        else
            throw Issue{Unsupported, "Família de loopback desconhecida"};
        r = r.tail(4);
    } else
        throw Issue{Unsupported, "Enlace desconhecido"};
    for (unsigned depth = 0; type == 0x8100 || type == 0x88a8; ++depth) {
        if (depth == 4)
            throw Issue{Partial, "Limite de quatro VLANs"};
        layer("VLAN");
        const auto tag = r.u16(0);
        field(r, "Prioridade", to_string(tag >> 13), 0, 1);
        field(r, "DEI", to_string((tag >> 12) & 1), 0, 1);
        field(r, "VLAN ID", to_string(tag & 4095), 0, 2);
        require((tag & 4095) != 4095, "Identificador VLAN reservado");
        type = r.u16(2);
        field(r, "EtherType", hex(type), 2, 2);
        r = r.tail(4);
    }
    if (type == 0x0806)
        return arp(r);
    if (type == 0x86dd)
        return ipv6(r);
    if (type == 0x0800)
        return ipv4(r);
    result.info = "EtherType " + hex(type);
    throw Issue{Unsupported, "Protocolo de enlace não suportado"};
}
} // namespace detail
} // namespace sonda::protocols
