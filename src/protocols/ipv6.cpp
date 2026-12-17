#include "protocols/parser.h"

namespace sonda::protocols::detail {
void Parser::ipv6(Region r) {
    layer("IPv6");
    auto head = r.u32(0);
    require(head >> 28 == 6, "Versão IPv6 inválida");
    field(r, "Versão", "6", 0, 1);
    field(r, "Classe de tráfego", to_string((head >> 20) & 255), 0, 2);
    field(r, "Flow label", to_string(head & 0xfffff), 1, 3);
    auto payload = r.u16(4);
    number(r, "Comprimento do payload", 4, 2);
    auto next = r.u8(6);
    number(r, "Próximo cabeçalho", 6, 1);
    number(r, "Limite de saltos", 7, 1);
    auto& t = result.traffic;
    t.source = ip(r.get(8, 16));
    field(r, "Origem", t.source->text, 8, 16);
    t.destination = ip(r.get(24, 16));
    field(r, "Destino", t.destination->text, 24, 16);
    r = r.tail(40);
    if (!payload && next == 0)
        throw Issue{Unsupported, "Possível jumbograma IPv6"};
    r = r.limit(payload);
    bool fragment = false;
    for (unsigned count = 0;; ++count) {
        t.ipProtocol = next;
        if (next == 59) {
            result.info = "Sem próximo cabeçalho";
            return;
        }
        if (next == 50)
            throw Issue{Unsupported, "ESP · conteúdo protegido"};
        if (next != 0 && next != 43 && next != 60 && next != 44 && next != 51)
            return transport(r, next, true);
        if (count >= 8)
            throw Issue{Partial, "Limite de oito extensões IPv6"};
        const auto kind = next;
        require(kind != 0 || count == 0, "Hop-by-Hop fora da primeira posição");
        layer(kind == 0    ? "Hop-by-Hop"
              : kind == 43 ? "Roteamento"
              : kind == 60 ? "Opções de destino"
              : kind == 44 ? "Fragmentação IPv6"
                           : "AH");
        next = r.u8(0);
        number(r, "Próximo cabeçalho", 0, 1);
        if (kind == 44) {
            require(!fragment, "Fragmentação IPv6 repetida");
            fragment = true;
            const auto frag = r.u16(2);
            const unsigned offset = frag & 0xfff8U;
            field(r, "Deslocamento", to_string(offset) + " B", 2, 2);
            field(r, "Mais fragmentos", to_string(frag & 1), 3, 1);
            number(r, "Identificação", 4, 4);
            r = r.tail(8);
            require((!(frag & 1) || r.wire % 8 == 0) && r.wire + offset <= 65535,
                    "Fragmentação IPv6 inválida");
            t.ipProtocol = next;
            if (offset || (frag & 1))
                throw Issue{Partial, "Fragmento IPv6 sem remontagem"};
            continue;
        }
        std::size_t size = r.u8(1);
        size = kind == 51 ? (size + 2) * 4 : (size + 1) * 8;
        const auto ext = r.limit(size);
        ext.get(0, size);
        field(r, "Comprimento", to_string(size) + " B", 1, 1);
        if (kind == 43) {
            number(ext, "Tipo", 2, 1);
            number(ext, "Segmentos restantes", 3, 1);
        } else if (kind == 51) {
            require(size >= 12 && size % 8 == 0, "Comprimento AH inválido");
            number(ext, "SPI", 4, 4);
            number(ext, "Sequência", 8, 4);
        } else {
            auto opt = ext.tail(2);
            while (opt.wire) {
                auto type = opt.u8(0);
                std::size_t n = type == 0 ? 1U : 2U + opt.u8(1);
                require(type != 194, "Opção Jumbo com comprimento comum");
                if (type > 1)
                    field(opt, "Opção", to_string(type) + " · " + hardware(opt.get(2, n - 2)), 0,
                          n);
                opt = opt.tail(n);
            }
        }
        r = r.tail(size);
    }
}
} // namespace sonda::protocols::detail
