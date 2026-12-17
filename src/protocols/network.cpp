#include "protocols/parser.h"
#include <arpa/inet.h>
namespace sonda::protocols::detail {
namespace {
Scope scope(BytesView b) {
    using enum Scope;
    if (b.size() == 4) {
        auto a = b[0], n = b[1], c = b[2];
        if (a == 10 || a == 127 || (a == 169 && n == 254) || (a == 172 && n >= 16 && n <= 31) ||
            (a == 192 && n == 168))
            return Local;
        if (a == 0 || a >= 224 || (a == 100 && n >= 64 && n <= 127) ||
            (a == 192 &&
             ((n == 0 && (c == 0 || c == 2)) || (n == 88 && c == 99) || (n == 31 && c == 196) ||
              (n == 52 && c == 193) || (n == 175 && c == 48))) ||
            (a == 198 && (n == 18 || n == 19 || (n == 51 && c == 100))) ||
            (a == 203 && n == 0 && c == 113))
            return Special;
        return GlobalCandidate;
    }
    if ((b[0] & 0xfe) == 0xfc || (b[0] == 0xfe && (b[1] & 0xc0) == 0x80) ||
        (std::ranges::all_of(b.first(15), [](auto n) { return n == 0; }) && b[15] == 1))
        return Local;
    if ((b[0] & 0xe0) != 0x20 ||
        (b[0] == 0x20 &&
         (b[1] == 2 || (b[1] == 1 && (b[2] <= 1 || (b[2] == 13 && b[3] == 184))))) ||
        (b[0] == 0x3f && (b[1] & 0xf0) == 0xf0) ||
        (b[0] == 0x26 && b[1] == 0x20 && b[2] == 0 && b[3] == 0x4f && b[4] == 0x80 && b[5] == 0))
        return Special;
    return GlobalCandidate;
}
} // namespace
Address ip(BytesView data) {
    require(data.size() == 4 || data.size() == 16, "Comprimento de endereço IP inválido");
    char buf[INET6_ADDRSTRLEN]{};
    const bool v4 = data.size() == 4;
    require(inet_ntop(v4 ? AF_INET : AF_INET6, data.data(), buf, sizeof(buf)) != nullptr,
            "Endereço inválido");
    return {buf, v4 ? AddressKind::IPv4 : AddressKind::IPv6, scope(data)};
}
void Parser::arp(Region r) {
    layer("ARP");
    number(r, "Hardware", 0, 2);
    const auto proto = r.u16(2);
    field(r, "Protocolo", hex(proto), 2, 2);
    auto h = r.u8(4), p = r.u8(5);
    number(r, "Tamanho de hardware", 4, 1);
    number(r, "Tamanho de protocolo", 5, 1);
    require(h && p && (r.u16(0) != 1 || h == 6) && (proto != 0x0800 || p == 4) &&
                (proto != 0x86dd || p == 16),
            "Tamanhos ARP inválidos");
    const auto op = r.u16(6);
    result.info = op == 1 ? "Solicitação" : op == 2 ? "Resposta" : "Operação " + to_string(op);
    field(r, "Operação", to_string(op) + " · " + result.info, 6, 2);
    std::size_t pos = 8;
    for (bool source : {true, false}) {
        field(r, source ? "Hardware de origem" : "Hardware de destino", hardware(r.get(pos, h)),
              pos, h);
        pos += h;
        const auto bytes = r.get(pos, p);
        const bool known = proto == 0x0800 || proto == 0x86dd;
        if (known)
            (source ? result.traffic.source : result.traffic.destination) = ip(bytes);
        field(r, source ? "Protocolo de origem" : "Protocolo de destino",
              known ? ip(bytes).text : hardware(bytes), pos, p);
        pos += p;
    }
}
void Parser::options(Region r, bool tcp) {
    while (r.wire) {
        auto kind = r.u8(0);
        if (kind == 0) {
            field(r, "Fim das opções", "EOL", 0, 1);
            require(std::ranges::all_of(r.get(1, r.wire - 1), [](auto b) { return b == 0; }),
                    "Preenchimento inválido");
            break;
        }
        if (kind == 1) {
            field(r, "Opção", "NOP", 0, 1);
            r = r.tail(1);
            continue;
        }
        const auto size = r.u8(1);
        require(size >= 2, "Opção sem avanço");
        auto body = r.get(2, static_cast<std::size_t>(size - 2));
        std::string value = to_string(kind) + " · " + hardware(body);
        if (!tcp) {
            if (kind == 7 || kind == 131 || kind == 137) {
                require(size >= 3 && (size - 3) % 4 == 0 && r.u8(2) >= 4 && (r.u8(2) - 4) % 4 == 0,
                        "Rota IPv4 inválida");
                value = (kind == 7 ? "RR " : kind == 131 ? "LSRR " : "SSRR ") + hardware(body);
            } else if (kind == 68) {
                require(size >= 4 && r.u8(2) >= 5, "Timestamp IPv4 inválido");
                const int flag = r.u8(3) & 15;
                require((flag == 0 || flag == 1 || flag == 3) && (size - 4) % (flag ? 8 : 4) == 0,
                        "Formato de timestamp inválido");
                value = "Timestamp " + hardware(body);
            } else if (kind == 148) {
                require(size == 4, "Router Alert inválido");
                value = "Router Alert " + to_string(r.u16(2));
            }
        } else {
            switch (kind) {
            case 2:
                require(size == 4, "MSS inválido");
                value = "MSS " + to_string(r.u16(2));
                break;
            case 3:
                require(size == 3, "Escala de janela inválida");
                value = "Escala de janela " + to_string(r.u8(2));
                break;
            case 4:
                require(size == 2, "SACK permitido inválido");
                value = "SACK permitido";
                break;
            case 5:
                require(size >= 10 && (size - 2) % 8 == 0, "Blocos SACK inválidos");
                value = "SACK";
                for (std::size_t pos = 2; pos < size; pos += 8)
                    value += " " + to_string(r.u32(pos)) + "–" + to_string(r.u32(pos + 4));
                break;
            case 8:
                require(size == 10, "Timestamp TCP inválido");
                value = "TSval " + to_string(r.u32(2)) + " · TSecr " + to_string(r.u32(6));
                break;
            default:
                break;
            }
        }
        field(r, "Opção", std::move(value), 0, size);
        r = r.tail(size);
    }
}
void Parser::ipv4(Region r) {
    layer("IPv4");
    const auto first = r.u8(0);
    const auto ihl = static_cast<std::size_t>(first & 15) * 4;
    require((first >> 4) == 4 && ihl >= 20, "Versão ou IHL inválido");
    field(r, "Versão", "4", 0, 1);
    field(r, "IHL", to_string(ihl) + " B", 0, 1);
    field(r, "DSCP", to_string(r.u8(1) >> 2), 1, 1);
    field(r, "ECN", to_string(r.u8(1) & 3), 1, 1);
    const auto size = r.u16(2);
    require(size >= ihl, "Comprimento menor que IHL");
    r = r.limit(size);
    number(r, "Comprimento total", 2, 2);
    number(r, "Identificação", 4, 2);
    const auto frag = r.u16(6);
    const unsigned offset = (frag & 8191U) * 8;
    const bool more = frag & 8192;
    field(r, "Flags",
          std::string(frag & 16384 ? "DF " : "") + (more ? "MF" : (frag & 16384 ? "" : "0")), 6, 1);
    field(r, "Deslocamento", to_string(offset) + " B", 6, 2);
    require(!(frag & 32768) && (!(frag & 16384) || (!more && !offset)) &&
                (!more || (size - ihl) % 8 == 0) && (!(more || offset) || size > ihl) &&
                size - ihl + offset <= 65515,
            "Fragmentação IPv4 inválida");
    number(r, "TTL", 8, 1);
    number(r, "Protocolo", 9, 1);
    result.traffic.ipProtocol = r.u8(9);
    field(r, "Checksum", hex(r.u16(10)), 10, 2);
    auto& t = result.traffic;
    t.source = ip(r.get(12, 4));
    field(r, "Origem", t.source->text, 12, 4);
    t.destination = ip(r.get(16, 4));
    field(r, "Destino", t.destination->text, 16, 4);
    options(r.limit(ihl).tail(20), false);
    if (more || offset)
        throw Issue{Partial, "Fragmento IPv4 sem remontagem"};
    transport(r.tail(ihl), r.u8(9), false);
}
} // namespace sonda::protocols::detail
