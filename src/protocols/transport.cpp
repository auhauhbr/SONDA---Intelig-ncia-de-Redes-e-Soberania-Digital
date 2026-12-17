#include "protocols/parser.h"
#include <array>
namespace sonda::protocols::detail {
void Parser::transport(Region r, std::uint8_t protocol, bool v6) {
    if (protocol == (v6 ? 58 : 1))
        return icmp(r, v6);
    if (protocol != 6 && protocol != 17) {
        result.info = "Protocolo IP " + to_string(protocol);
        throw Issue{Unsupported, "Protocolo IP não suportado"};
    }
    const bool tcp = protocol == 6;
    layer(tcp ? "TCP" : "UDP");
    auto& t = result.traffic;
    t.sourcePort = r.u16(0);
    number(r, "Porta de origem", 0, 2);
    t.destinationPort = r.u16(2);
    number(r, "Porta de destino", 2, 2);
    result.info = to_string(*t.sourcePort) + " → " + to_string(*t.destinationPort);
    if (tcp) {
        number(r, "Sequência", 4, 4);
        number(r, "Reconhecimento", 8, 4);
        const std::size_t size = (r.u8(12) >> 4) * 4U;
        require(size >= 20 && size <= r.wire, "Comprimento TCP inválido");
        field(r, "Cabeçalho", to_string(size) + " B", 12, 1);
        const auto flags = r.u16(12);
        std::string text;
        constexpr std::array names{"FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR", "AE"};
        for (unsigned i = 0; i < names.size(); ++i)
            if (flags & (1U << i)) {
                if (!text.empty())
                    text += ", ";
                text += names[i];
            }
        if (text.empty())
            text = "0";
        field(r, "Flags", text, 12, 2);
        result.info += "  [" + text + "]";
        number(r, "Janela", 14, 2);
        field(r, "Checksum", hex(r.u16(16)), 16, 2);
        number(r, "Ponteiro urgente", 18, 2);
        options(r.limit(size).tail(20), true);
        r = r.tail(size);
    } else {
        const auto size = r.u16(4);
        number(r, "Comprimento", 4, 2);
        require(size >= 8 && size == r.wire, "Comprimento UDP incompatível com o IP");
        field(r, "Checksum", hex(r.u16(6)), 6, 2);
        r = r.tail(8);
    }
    field(r, "Payload disponível", to_string(r.data.size()) + " B", 0, r.data.size());
    result.info += "  ·  " + to_string(r.data.size()) + " B disponíveis";
    if ((*t.sourcePort != 53 && *t.destinationPort != 53) || r.data.size() != r.wire)
        return;
    if (!tcp)
        return dns(r);
    for (unsigned messages = 0; r.wire; ++messages) {
        if (messages == 4)
            throw Issue{Partial, "Limite de mensagens DNS por segmento"};
        if (r.wire < 2 || r.u16(0) > r.wire - 2)
            throw Issue{Partial, "DNS/TCP requer mais bytes"};
        auto length = r.u16(0);
        dns(r.tail(2).limit(length));
        r = r.tail(2U + length);
    }
}
} // namespace sonda::protocols::detail
