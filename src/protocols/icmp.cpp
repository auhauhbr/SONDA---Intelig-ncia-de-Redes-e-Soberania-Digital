#include "protocols/parser.h"
namespace sonda::protocols::detail {
void Parser::icmp(Region r, bool v6) {
    layer(v6 ? "ICMPv6" : "ICMP");
    const int type = r.u8(0), code = r.u8(1);
    number(r, "Tipo", 0, 1);
    number(r, "Código", 1, 1);
    field(r, "Checksum", hex(r.u16(2)), 2, 2);
    if (type == (v6 ? 128 : 8) || type == (v6 ? 129 : 0)) {
        require(!code, "Código de eco inválido");
        result.info = type == (v6 ? 128 : 8) ? "Solicitação de eco" : "Resposta de eco";
        number(r, "Identificador", 4, 2);
        number(r, "Sequência", 6, 2);
        result.info += " · ID " + to_string(r.u16(4)) + " · Seq " + to_string(r.u16(6));
    } else if (v6 && type >= 133 && type <= 136) {
        require(!code, "Código de descoberta inválido");
        r.get(0, 8);
        std::size_t size = 8;
        if (type == 133)
            result.info = "Solicitação de roteador";
        if (type == 134) {
            result.info = "Anúncio de roteador";
            number(r, "Limite de saltos", 4, 1);
            number(r, "Flags", 5, 1);
            number(r, "Tempo de vida", 6, 2);
            number(r, "Alcançabilidade", 8, 4);
            number(r, "Retransmissão", 12, 4);
            size = 16;
        }
        if (type == 135 || type == 136) {
            result.info = type == 135 ? "Solicitação de vizinho" : "Anúncio de vizinho";
            if (type == 136)
                number(r, "Flags", 4, 1);
            auto target = ip(r.get(8, 16));
            require(r.u8(8) != 255, "Alvo multicast inválido");
            field(r, "Alvo", target.text, 8, 16);
            result.info += " · " + target.text;
            size = 24;
        }
        r = r.tail(size);
        while (r.wire) {
            auto opt = r.u8(0);
            std::size_t n = r.u8(1) * 8U;
            require(n > 0, "Opção de vizinhança vazia");
            if (opt == 1 || opt == 2)
                field(r, opt == 1 ? "Enlace de origem" : "Enlace do alvo",
                      hardware(r.get(2, n - 2)), 2, n - 2);
            else
                field(r, "Opção de vizinhança", to_string(opt), 0, n);
            r = r.tail(n);
        }
    } else {
        result.info = "Tipo " + to_string(type) + " · código " + to_string(code);
        if (type == (v6 ? 1 : 3)) {
            result.info = "Destino inacessível";
            if (!v6 && code == 4)
                number(r, "MTU", 6, 2);
        } else if (v6 && type == 2) {
            result.info = "Pacote grande demais";
            number(r, "MTU", 4, 4);
        } else if (type == (v6 ? 3 : 11))
            result.info = "Tempo excedido";
        else if (type == (v6 ? 4 : 12)) {
            result.info = "Problema de parâmetro";
            number(r, "Ponteiro", 4, v6 ? 4 : 1);
        } else if (!v6 && type == 5) {
            result.info = "Redirecionamento";
            field(r, "Gateway", ip(r.get(4, 4)).text, 4, 4);
        } else
            throw Issue{Partial, "Mensagem ICMP sem interpretação específica"};
        result.info += " · código " + to_string(code);
        r = r.tail(8);
        field(r, "Dados citados", to_string(r.data.size()) + " B", 0, r.data.size());
    }
}
} // namespace sonda::protocols::detail
