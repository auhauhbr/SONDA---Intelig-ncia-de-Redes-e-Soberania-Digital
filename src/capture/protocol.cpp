#include "capture/protocol.h"
#include <array>
#include <cerrno>
#include <chrono>
#include <limits>
#include <poll.h>
#include <stdexcept>
#include <sys/socket.h>

namespace sonda::ipc {
namespace {
enum Kind : std::uint8_t { Start = 1, Halt, Activated, Packet, Sample, Finished, Error };
constexpr std::size_t headerSize = 8;
constexpr std::size_t maxFrame = headerSize + 24 + maxSnap;
void require(bool ok) {
    if (!ok)
        throw std::runtime_error("Mensagem de captura inválida ou truncada.");
}
void put(Bytes& out, std::uint64_t value, int length = 4) {
    for (int offset = (length - 1) * 8; offset >= 0; offset -= 8)
        out.push_back(static_cast<std::uint8_t>(value >> offset));
}
struct Reader {
    View remaining;
    std::uint64_t get(std::size_t n = 8) {
        require(remaining.size() >= n);
        std::uint64_t value = 0;
        for (auto byte : remaining.first(n))
            value = (value << 8) | byte;
        remaining = remaining.subspan(n);
        return value;
    }
    std::uint32_t word() {
        return static_cast<std::uint32_t>(get(4));
    }
    std::string text(std::size_t limit) {
        require(!remaining.empty() && remaining.size() <= limit);
        for (auto c : remaining)
            require(c >= 32 && c != 127);
        return {remaining.begin(), remaining.end()};
    }
};
} // namespace

Bytes encode(const CapturedPacket& packet) {
    require(packet.bytes.size() <= maxSnap && packet.bytes.size() <= packet.original);
    Bytes out;
    out.reserve(32 + packet.bytes.size());
    put(out, 0x534401, 3);
    out.push_back(Packet);
    put(out, 24 + packet.bytes.size());
    put(out, packet.sequence, 8);
    put(out, static_cast<std::uint64_t>(packet.timestampUs), 8);
    put(out, packet.original);
    put(out, packet.bytes.size());
    out.insert(out.end(), packet.bytes.begin(), packet.bytes.end());
    return out;
}

Bytes encode(const Message& message) {
    Bytes out{'S', 'D', 1, 0};
    put(out, 0);
    if (const auto* config = std::get_if<CaptureConfiguration>(&message)) {
        config->validate();
        out[3] = Start;
        put(out, config->snap);
        put(out, config->buffer);
        put(out, config->timeout);
        out.insert(out.end(), config->device.begin(), config->device.end());
    } else if (std::holds_alternative<Stop>(message)) {
        out[3] = Halt;
    } else if (const auto* ready = std::get_if<Ready>(&message)) {
        out[3] = Activated;
        put(out, static_cast<std::uint32_t>(ready->link));
        put(out, ready->snap);
    } else if (const auto* packet = std::get_if<CapturedPacket>(&message)) {
        return encode(*packet);
    } else if (const auto* report = std::get_if<Report>(&message)) {
        out[3] = report->final ? Finished : Sample;
        const auto& t = report->totals;
        for (auto value : {t.packets, t.captured, t.original, t.transportDrops, t.elapsedUs})
            put(out, value, 8);
        if (t.kernelDrops)
            put(out, *t.kernelDrops);
    } else {
        const auto& text = std::get<Failure>(message).text;
        require(!text.empty() && text.size() <= 512);
        out[3] = Error;
        out.insert(out.end(), text.begin(), text.end());
    }
    const auto size = out.size() - headerSize;
    for (std::size_t i = 0; i < 4; ++i)
        out[7 - i] = static_cast<std::uint8_t>(size >> (8 * i));
    return out;
}
Message decode(View frame) {
    require(frame.size() >= headerSize && frame.size() <= maxFrame);
    Reader r{frame};
    require(r.get(3) == 0x534401);
    const auto kind = r.get(1);
    const auto size = r.word();
    require(size == r.remaining.size());
    switch (kind) {
    case Start: {
        CaptureConfiguration c;
        c.snap = r.word();
        c.buffer = r.word();
        c.timeout = r.word();
        c.device = r.text(15);
        c.validate();
        return c;
    }
    case Halt:
        require(size == 0);
        return Stop{};
    case Activated: {
        require(size == 8);
        Ready ready{static_cast<int>(r.word()), r.word()};
        require(supportedLink(ready.link) && ready.snap >= 64 && ready.snap <= maxSnap);
        return ready;
    }
    case Packet: {
        CapturedPacket packet;
        packet.sequence = r.get();
        const auto time = r.get();
        require(packet.sequence > 0 && time <= std::numeric_limits<std::int64_t>::max());
        packet.timestampUs = static_cast<std::int64_t>(time);
        packet.original = r.word();
        const auto caplen = r.word();
        require(caplen == r.remaining.size() && caplen <= packet.original);
        packet.bytes.assign(r.remaining.begin(), r.remaining.end());
        return packet;
    }
    case Sample:
    case Finished: {
        require(size == 40 || size == 44);
        Totals t;
        t.packets = r.get();
        t.captured = r.get();
        t.original = r.get();
        t.transportDrops = r.get();
        t.elapsedUs = r.get();
        if (size == 44)
            t.kernelDrops = r.word();
        require(t.transportDrops <= t.packets && t.captured <= t.original);
        return Report{t, kind == Finished};
    }
    case Error:
        return Failure{r.text(512)};
    default:
        throw std::runtime_error("Tipo de mensagem desconhecido.");
    }
}
namespace {
View readFrame(int fd, std::span<std::uint8_t> data) {
    iovec buffer{data.data(), data.size()};
    msghdr message{};
    message.msg_iov = &buffer;
    message.msg_iovlen = 1;
    ssize_t length;
    do {
        length = recvmsg(fd, &message, MSG_TRUNC | MSG_DONTWAIT);
    } while (length < 0 && errno == EINTR);
    if (length < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
        return {};
    if (length <= 0)
        throw std::runtime_error("Canal fechado inesperadamente pelo auxiliar de captura.");
    require(!(message.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) &&
            static_cast<std::size_t>(length) <= data.size());
    return data.first(static_cast<std::size_t>(length));
}
} // namespace
std::optional<Message> tryReceive(int fd) {
    std::array<std::uint8_t, maxFrame> data;
    auto frame = readFrame(fd, data);
    if (frame.empty())
        return std::nullopt;
    return decode(frame);
}
Message receive(int fd) {
    auto message = tryReceive(fd);
    if (!message)
        throw std::runtime_error("Nenhuma mensagem disponível no canal de captura.");
    return std::move(*message);
}
Message receiveCommand(int fd) {
    std::array<std::uint8_t, headerSize + 12 + 15> data;
    auto frame = readFrame(fd, data);
    require(frame.size() >= 4 && (frame[3] == Start || frame[3] == Halt));
    return decode(frame);
}
bool sendFrame(int fd, View frame, int timeoutMs) {
    require(frame.size() <= maxFrame);
    using Clock = std::chrono::steady_clock;
    const auto end =
        timeoutMs ? Clock::now() + std::chrono::milliseconds(timeoutMs) : Clock::time_point{};
    for (;;) {
        const auto sent = send(fd, frame.data(), frame.size(), MSG_DONTWAIT | MSG_NOSIGNAL);
        if (sent == static_cast<ssize_t>(frame.size()))
            return true;
        if (sent < 0 && errno == EINTR) {
            // Interrupted before transmission. Only backpressure counts as a lost packet.
            if (timeoutMs && Clock::now() >= end)
                throw std::runtime_error("O auxiliar não respondeu no prazo.");
            continue;
        }
        if (sent >= 0 || (errno != EAGAIN && errno != EWOULDBLOCK))
            throw std::runtime_error("Falha no canal do auxiliar.");
        if (!timeoutMs)
            return false;
        pollfd p{fd, POLLOUT, 0};
        if (Clock::now() >= end || (poll(&p, 1, 20) < 0 && errno != EINTR))
            throw std::runtime_error("O auxiliar não respondeu no prazo.");
    }
}
} // namespace sonda::ipc
