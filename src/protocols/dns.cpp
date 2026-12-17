#include "protocols/parser.h"
#include <array>
#include <bitset>

namespace sonda::protocols::detail {
namespace {
std::string escaped(BytesView data) {
    std::string text;
    for (auto b : data) {
        if (b > 32 && b < 127 && b != '.' && b != '\\' && b != '"' && b != '<' && b != '>')
            text += static_cast<char>(b);
        else
            text += "\\" + to_string(1000 + b).substr(1);
    }
    return text;
}
std::string typeName(unsigned type) {
    switch (type) {
    case 1:
        return "A";
    case 2:
        return "NS";
    case 5:
        return "CNAME";
    case 12:
        return "PTR";
    case 15:
        return "MX";
    case 16:
        return "TXT";
    case 28:
        return "AAAA";
    case 41:
        return "OPT";
    default:
        return "Tipo " + to_string(type);
    }
}

// Only accept compression to previously parsed label boundaries. Each jump
// also reduces the readable interval, preventing cycles through a suffix.
struct Names {
    Region message;
    std::bitset<16384> labels{};
    std::string read(std::size_t& cursor, std::size_t end) {
        auto pos = cursor;
        auto start = cursor;
        unsigned jumps = 0;
        std::size_t expanded = 1;
        std::string text;
        for (;;) {
            require(pos < end, "Nome DNS sem terminador");
            auto size = message.u8(pos);
            if (pos < labels.size())
                labels.set(pos);
            if ((size & 0xc0) == 0xc0) {
                require(end - pos >= 2, "Ponteiro DNS incompleto");
                auto target = message.u16(pos) & 0x3fffU;
                require(target >= 12 && target < start && labels.test(target),
                        "Ponteiro DNS inválido ou circular");
                if (!jumps)
                    cursor = pos + 2;
                if (++jumps > 16)
                    throw Issue{Partial, "Limite de compressão DNS"};
                end = start;
                pos = start = target;
                continue;
            }
            require(size <= 63, "Rótulo DNS inválido");
            ++pos;
            if (!size) {
                if (!jumps)
                    cursor = pos;
                return text.empty() ? "." : text;
            }
            expanded += 1U + size;
            require(expanded <= 255 && size <= end - pos, "Nome DNS excessivo ou incompleto");
            if (!text.empty())
                text += '.';
            text += escaped(message.get(pos, size));
            pos += size;
        }
    }
};
} // namespace
void Parser::dns(Region r) {
    require(r.wire >= 12, "Cabeçalho DNS incompleto");
    layer("DNS");
    const auto flags = r.u16(2);
    require(!(flags & 0x40), "Bit reservado DNS inválido");
    result.info = std::string(flags & 0x8000 ? "Resposta " : "Consulta ") + hex(r.u16(0));
    field(r, "Transação", hex(r.u16(0)), 0, 2);
    field(r, "Mensagem", flags & 0x8000 ? "Resposta" : "Consulta", 2, 1);
    field(r, "Opcode", to_string((flags >> 11) & 15), 2, 1);
    std::string bits = hex(flags);
    for (auto [mask, name] : {std::pair{1024, " AA"},
                              {512, " TC"},
                              {256, " RD"},
                              {128, " RA"},
                              {32, " AD"},
                              {16, " CD"}})
        if (flags & mask)
            bits += name;
    field(r, "Flags", bits, 2, 2);
    field(r, "RCODE", to_string(flags & 15), 3, 1);
    constexpr std::array counts{"Perguntas", "Respostas", "Autoridade", "Adicionais"};
    constexpr std::array sections{"Pergunta", "Resposta", "Autoridade", "Adicional"};
    unsigned total = 0;
    for (std::size_t i = 0; i < 4; ++i) {
        number(r, counts[i], 4 + 2 * i, 2);
        total += r.u16(4 + 2 * i);
    }
    if (total > 64)
        throw Issue{Partial, "Limite de registros DNS"};
    Names names{r};
    std::size_t cursor = 12;
    bool unknown = false;
    auto nameAt = [&](std::string_view label, std::size_t end) {
        const auto start = cursor;
        auto text = names.read(cursor, end);
        field(r, label, text, start, cursor - start);
        return text;
    };
    for (std::size_t section = 0; section < 4; ++section) {
        for (unsigned j = 0; j < r.u16(4 + section * 2); ++j) {
            const auto name = nameAt(sections[section], r.wire);
            const auto type = r.u16(cursor);
            const auto cls = r.u16(cursor + 2);
            const auto label = typeName(type);
            field(r, "Tipo", label, cursor, 2);
            const bool opt = type == 41 && section > 0;
            field(r, opt ? "Tamanho UDP" : "Classe", cls == 1 && !opt ? "IN" : to_string(cls),
                  cursor + 2, 2);
            cursor += 4;
            if (j == 0 && (section == 0 || (section == 1 && !r.u16(4))))
                result.info.append(" · ").append(label).append(" ").append(name);
            if (!section)
                continue;
            if (opt) {
                require(section == 3 && name == ".", "OPT inválido");
                number(r, "RCODE estendido", cursor, 1);
                number(r, "Versão EDNS", cursor + 1, 1);
                field(r, "Flags EDNS", hex(r.u16(cursor + 2)), cursor + 2, 2);
            } else
                number(r, "TTL", cursor, 4);
            auto length = r.u16(cursor + 4);
            number(r, "Comprimento de dados", cursor + 4, 2);
            cursor += 6;
            const auto data = r.get(cursor, length);
            const auto end = cursor + length;
            if ((type == 1 || type == 28) && cls == 1) {
                require(length == (type == 1 ? 4 : 16), "Comprimento de endereço DNS inválido");
                const auto addr = ip(data);
                field(r, type == 1 ? "A" : "AAAA", addr.text, cursor, length);
                if (section == 1 && j == 0)
                    result.info += " → " + addr.text;
                cursor = end;
            } else if (type == 2 || type == 5 || type == 12 || type == 15) {
                if (type == 15) {
                    require(length >= 3, "MX incompleto");
                    number(r, "Preferência", cursor, 2);
                    cursor += 2;
                }
                nameAt(type == 2 ? "NS" : type == 5 ? "CNAME" : type == 12 ? "PTR" : "MX", end);
            } else if (type == 16) {
                require(length != 0, "TXT vazio sem comprimento");
                while (cursor < end) {
                    auto n = r.u8(cursor++);
                    require(n <= end - cursor, "TXT incompleto");
                    field(r, "TXT", escaped(r.get(cursor, n)), cursor, n);
                    cursor += n;
                }
            } else if (opt) {
                while (cursor < end) {
                    require(end - cursor >= 4, "Opção EDNS incompleta");
                    auto n = r.u16(cursor + 2);
                    require(n <= end - cursor - 4, "Comprimento EDNS inválido");
                    number(r, "Opção EDNS", cursor, 2);
                    cursor += 4U + n;
                }
            } else {
                unknown = true;
                cursor = end;
            }
            require(cursor == end, "Comprimento RDATA inconsistente");
        }
    }
    require(cursor == r.wire, "Dados excedentes na mensagem DNS");
    if (unknown)
        throw Issue{Partial, "Tipo de registro DNS não interpretado"};
}
} // namespace sonda::protocols::detail
