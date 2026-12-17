#pragma once
#include <cstdint>
#include <vector>
namespace samples {
using Data = std::vector<std::uint8_t>;
inline void set16(Data& data, std::size_t pos, std::size_t n) {
    data.at(pos) = static_cast<std::uint8_t>(n >> 8);
    data.at(pos + 1) = static_cast<std::uint8_t>(n);
}
inline Data join(Data a, const Data& b) {
    a.insert(a.end(), b.begin(), b.end());
    return a;
}
inline Data ethernet(std::uint16_t type, const Data& body) {
    Data h{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0, 0};
    set16(h, 12, type);
    return join(h, body);
}
inline Data arp() {
    return ethernet(0x806, {0,   1, 8, 0, 6, 4, 0, 1, 6, 7, 8,   9, 10, 11,
                            192, 0, 2, 1, 0, 0, 0, 0, 0, 0, 192, 0, 2,  2});
}
inline Data v4(std::uint8_t protocol, const Data& body, Data options = {}) {
    Data h{0x45, 0xba, 0, 0, 0xab, 0xcd, 0, 0, 64, protocol, 0, 0, 10, 0, 1, 2, 192, 0, 2, 3};
    h[0] += static_cast<std::uint8_t>(options.size() / 4);
    set16(h, 2, 20 + options.size() + body.size());
    return ethernet(0x800, join(join(h, options), body));
}
inline Data v6(std::uint8_t protocol, const Data& body) {
    Data h(40);
    h[0] = 0x61;
    h[1] = 0x23;
    h[6] = protocol;
    h[7] = 255;
    h[8] = 0xfe;
    h[9] = 0x80;
    h[23] = 1;
    h[24] = 0x20;
    h[25] = 1;
    h[26] = 0x0d;
    h[27] = 0xb8;
    h[39] = 2;
    set16(h, 4, body.size());
    return ethernet(0x86dd, join(h, body));
}
inline Data tcp(Data options = {}) {
    Data h{0x12, 0x34, 1, 187, 0, 0, 0, 19, 0, 0, 0, 2, 0x50, 0x12, 4, 0, 0, 0, 0, 0};
    h[12] += static_cast<std::uint8_t>(options.size() * 4);
    return join(h, options);
}
inline Data udp(const Data& body = {}, unsigned port = 1234) {
    Data h{0x12, 0x34, 0, 0, 0, 0, 0, 0};
    set16(h, 2, port);
    set16(h, 4, 8 + body.size());
    return join(h, body);
}
inline Data query() {
    return {0xab, 0xcd, 1,   0, 0,   1,   0,   0,   0, 0, 0, 0, 3,
            'w',  'w',  'w', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1};
}
inline Data response(unsigned type = 1, Data value = {192, 0, 2, 33}) {
    auto q = query();
    q[2] = 0x81;
    q[3] = 0x80;
    q[7] = 1;
    Data rr{0xc0, 12, 0, 0, 0, 1, 0, 0, 1, 44, 0, 0};
    set16(rr, 2, type);
    set16(rr, 10, value.size());
    return join(join(q, rr), value);
}
inline Data dns(const Data& data) {
    return v4(17, udp(data, 53));
}
} // namespace samples
