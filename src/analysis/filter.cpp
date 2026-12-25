#include "analysis/filter.h"
#include "protocols/decoder.h"
#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <charconv>
#include <stdexcept>
namespace sonda {
namespace {
using namespace protocols;
using Text = std::string_view;
using BinaryAddress = std::array<unsigned char, 16>;
struct Evaluation {
    const CapturedPacket& packet;
    std::optional<BinaryAddress> source, destination;
};
using Packet = Evaluation&;
using Predicate = std::function<bool(Packet)>;
char lower(char c) {
    return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
}
bool equal(Text a, Text b) {
    return std::ranges::equal(a, b, {}, lower, lower);
}
bool has(Packet p, Text name) {
    return p.packet.decoded() &&
           std::ranges::any_of(p.packet.decoded()->layers,
                               [name](const Layer& l) { return equal(l.name, name); });
}
template <class T> bool compare(T a, Text op, T b) {
    if (op == "==")
        return a == b;
    if (op == "!=")
        return a != b;
    if (op == ">")
        return a > b;
    if (op == "<")
        return a < b;
    return op == "<=" ? a <= b : a >= b;
}
enum class Side : std::uint8_t { Either, Source, Destination };
template <class T, class Match>
bool sides(Side side, const std::optional<T>& a, const std::optional<T>& b, bool negative,
           Match match) {
    bool left = side != Side::Destination && a.has_value();
    bool right = side != Side::Source && b.has_value();
    return (left || right) && (((left && match(*a, Side::Source)) ||
                                (right && match(*b, Side::Destination))) != negative);
}
struct Network {
    int family;
    BinaryAddress bytes{};
    unsigned bits;
    bool matches(const Address& a, std::optional<BinaryAddress>& cache) const {
        if (a.kind != (family == AF_INET ? AddressKind::IPv4 : AddressKind::IPv6))
            return false;
        if (!cache) {
            BinaryAddress binary{};
            if (inet_pton(family, a.text.c_str(), binary.data()) != 1)
                return false;
            cache = binary;
        }
        const auto& value = *cache;
        auto n = bits / 8, r = bits % 8;
        return std::equal(bytes.begin(), bytes.begin() + n, value.begin()) &&
               (!r || ((bytes[n] ^ value[n]) >> (8 - r)) == 0);
    }
};
class Compiler {
    Text input;
    std::size_t pos = 0;
    unsigned nodes = 0;
    [[noreturn]] void fail(Text message) const {
        throw std::invalid_argument(std::string(message) + " (posição " + std::to_string(pos + 1) +
                                    ").");
    }
    void space() {
        while (pos < input.size() && Text(" \r\n\t").contains(input[pos]))
            ++pos;
    }
    bool take(Text token) {
        space();
        if (!input.substr(pos).starts_with(token))
            return false;
        pos += token.size();
        return true;
    }
    Text word() {
        space();
        auto start = pos;
        while (pos < input.size() && !Text(" \r\n\t()&|!<>=\"").contains(input[pos]))
            ++pos;
        if (start == pos)
            fail("Esperava um campo ou valor");
        return input.substr(start, pos - start);
    }
    std::uint64_t number(Text token, std::uint64_t limit) const {
        std::uint64_t value = 0;
        auto end = token.data() + token.size();
        auto result = std::from_chars(token.data(), end, value);
        if (result.ec != std::errc{} || result.ptr != end || value > limit)
            fail("Número inválido ou fora do intervalo");
        return value;
    }
    Predicate atom() {
        std::string field(word());
        std::ranges::transform(field, field.begin(), lower);
        if (field == "ip")
            return [](Packet p) { return has(p, "IPv4") || has(p, "IPv6"); };
        if (field == "eth")
            field = "ethernet ii";
        for (Text name : {"ethernet ii", "vlan", "ipv4", "ipv6", "arp", "tcp", "udp", "dns", "icmp",
                          "icmpv6", "loopback", "sll", "sll2"}) {
            if (name == field) {
                if (field.starts_with("sll"))
                    field.insert(0, "linux ");
                return [field](Packet p) { return has(p, field); };
            }
        }
        Text op;
        for (Text candidate : {"==", "!=", ">=", "<=", ">", "<", "contains"})
            if (take(candidate)) {
                op = candidate;
                break;
            }
        if (op.empty())
            fail("Esperava um operador de comparação");
        bool neg = op == "!=";
        bool equality = neg || op == "==";
        if (field == "dns.qname") {
            if (!equality && op != "contains")
                fail("Use contains, == ou != para DNS");
            if (!take("\""))
                fail("Use aspas duplas no nome DNS");
            auto end = input.find('"', pos);
            if (end == Text::npos || end == pos || end - pos > 255)
                fail("Nome DNS inválido");
            std::string name(input.substr(pos, end - pos));
            pos = end + 1;
            return [name, op, neg](Packet p) {
                if (!p.packet.decoded())
                    return false;
                bool found = false;
                for (auto& l : p.packet.decoded()->layers)
                    if (l.name == "DNS")
                        for (auto& f : l.fields)
                            if (f.name == "Pergunta") {
                                found = true;
                                if (op == "contains"
                                        ? !std::ranges::search(f.value, name, {}, lower, lower)
                                               .empty()
                                        : equal(f.value, name))
                                    return !neg;
                            }
                return found && neg;
            };
        }
        if (op == "contains")
            fail("contains exige dns.qname");
        auto value = word();
        if (field == "decode.status" && equality) {
            constexpr std::array values{"decoded", "partial", "truncated", "malformed",
                                        "unsupported"};
            for (unsigned i = 0; i < values.size(); ++i)
                if (equal(value, values[i]))
                    return [i, neg](Packet p) {
                        return p.packet.decoded() &&
                               ((static_cast<unsigned>(p.packet.decoded()->status) == i) != neg);
                    };
            fail("Estado de decodificação desconhecido");
        }
        if (field == "frame.len" || field == "frame.caplen" || field == "flow.id") {
            auto n = number(value, field == "flow.id" ? UINT64_MAX : UINT32_MAX);
            return [field, n, op](Packet p) {
                if (field == "flow.id" && !p.packet.flowId)
                    return false;
                return compare<std::uint64_t>(field == "flow.id"     ? p.packet.flowId
                                              : field == "frame.len" ? p.packet.original
                                                                     : p.packet.bytes.size(),
                                              op, n);
            };
        }
        if (field == "ip.addr" || field == "ip.src" || field == "ip.dst") {
            if (!equality)
                fail("Use == ou != com IP");
            auto slash = value.find('/');
            std::string addr(value.substr(0, slash));
            Network net{
                addr.contains(':') ? AF_INET6 : AF_INET, {}, addr.contains(':') ? 128u : 32u};
            if (inet_pton(net.family, addr.c_str(), net.bytes.data()) != 1)
                fail("Endereço IP inválido");
            if (slash != Text::npos)
                net.bits = static_cast<unsigned>(number(value.substr(slash + 1), net.bits));
            auto side = field == "ip.addr"  ? Side::Either
                        : field == "ip.src" ? Side::Source
                                            : Side::Destination;
            return [net, side, neg](Packet p) {
                if (!p.packet.decoded())
                    return false;
                auto& t = p.packet.decoded()->traffic;
                if ((side != Side::Destination && t.source &&
                     t.source->kind == AddressKind::Hardware) ||
                    (side != Side::Source && t.destination &&
                     t.destination->kind == AddressKind::Hardware))
                    return false;
                return sides(
                    side, t.source, t.destination, neg, [&](const Address& a, Side endpoint) {
                        return net.matches(a, endpoint == Side::Source ? p.source : p.destination);
                    });
            };
        }
        if (field.starts_with("tcp.") || field.starts_with("udp.")) {
            auto suffix = field.substr(4);
            if (suffix != "port" && suffix != "srcport" && suffix != "dstport")
                fail("Campo de porta desconhecido");
            auto side = suffix == "port"      ? Side::Either
                        : suffix == "srcport" ? Side::Source
                                              : Side::Destination;
            auto n = number(value, 65535);
            return [side, n, op, neg, proto = field.substr(0, 3)](Packet p) {
                if (!has(p, proto))
                    return false;
                auto& t = p.packet.decoded()->traffic;
                return sides(side, t.sourcePort, t.destinationPort, neg, [&](auto v, Side) {
                    return compare<std::uint64_t>(v, neg ? "==" : op, n);
                });
            };
        }
        fail("Campo ou operador desconhecido");
    }
    Predicate unary(unsigned depth) {
        if (depth > 16 || ++nodes > 64)
            fail("Filtro complexo demais");
        if (take("!"))
            return [f = unary(depth + 1)](Packet p) { return !f(p); };
        if (!take("("))
            return atom();
        auto f = expression(depth + 1);
        if (!take(")"))
            fail("Falta fechar parênteses");
        return f;
    }
    Predicate conjunction(unsigned depth) {
        auto f = unary(depth);
        while (take("&&"))
            f = [a = std::move(f), b = unary(depth)](Packet p) { return a(p) && b(p); };
        return f;
    }
    Predicate expression(unsigned depth) {
        auto f = conjunction(depth);
        while (take("||"))
            f = [a = std::move(f), b = conjunction(depth)](Packet p) { return a(p) || b(p); };
        return f;
    }

public:
    explicit Compiler(Text text) : input(text) {}
    PacketFilter compile() {
        if (input.size() > 1024 || input.contains('\0'))
            fail("Expressão inválida ou longa demais");
        space();
        if (pos == input.size())
            return {};
        auto f = expression(0);
        space();
        if (pos != input.size())
            fail("Texto inesperado");
        // Cache conversions only for this evaluation, never across packets or threads.
        return [predicate = std::move(f)](const CapturedPacket& packet) {
            Evaluation context{packet, {}, {}};
            return predicate(context);
        };
    }
};
} // namespace
PacketFilter compileFilter(Text expression) {
    return Compiler(expression).compile();
}
} // namespace sonda
