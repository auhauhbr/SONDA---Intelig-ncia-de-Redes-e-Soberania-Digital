#include "frames.h"
#include "protocols/decoder.h"
#include <array>
#include <cstdlib>
#include <pcap/dlt.h>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    using namespace samples;
    using namespace sonda::protocols;
    if (!size || size > 65536)
        return 0;
    const auto mode = data[0] % 12;
    constexpr std::array links{DLT_EN10MB, DLT_LINUX_SLL, DLT_LINUX_SLL2, DLT_NULL, DLT_LOOP};
    const auto link = mode < 5 ? links[static_cast<std::size_t>(mode)] : DLT_EN10MB;
    Data bytes(data + 1, data + size);
    // Synthesize enclosing lengths so mutations reach the inner parsers.
    if (size <= 65000) {
        switch (mode) {
        case 5:
            bytes = dns(bytes);
            break;
        case 6:
            bytes = v4(6, bytes);
            break;
        case 7:
            bytes = v6(0, bytes);
            break;
        case 8:
            bytes = v6(58, bytes);
            break;
        case 9:
            bytes = ethernet(0x800, bytes);
            break;
        case 10:
            bytes = ethernet(0x806, bytes);
            break;
        case 11:
            bytes = dns(response(5, bytes));
            break;
        default:
            break;
        }
    }
    auto original = static_cast<std::uint32_t>(bytes.size());
    if (data[0] & 128)
        original += 2000;
    auto p = decode(link, bytes, original);
    if (p.memory() > 256 * 1024 || p.layers.size() > 32)
        std::abort();
    for (const auto& l : p.layers)
        for (const auto& f : l.fields)
            if (f.offset > bytes.size() || f.length > bytes.size() - f.offset)
                std::abort();
    return 0;
}
