#include "capture/protocol.h"
#include "capture/worker.h"
#include "frames.h"
#include <QTemporaryDir>
#include <poll.h>
#include <sys/socket.h>
#include <thread>

using namespace sonda;
using namespace std::chrono_literals;
namespace {
PacketSource replay(const CaptureConfiguration& config) {
    QTemporaryDir directory;
    const auto path = directory.filePath("synthetic.pcap").toStdString();
    std::unique_ptr<pcap_t, decltype(&pcap_close)> dead(
        pcap_open_dead(DLT_EN10MB, static_cast<int>(config.snap)), pcap_close);
    if (!dead)
        throw std::runtime_error("pcap_open_dead");
    std::unique_ptr<pcap_dumper_t, decltype(&pcap_dump_close)> file(
        pcap_dump_open(dead.get(), path.c_str()), pcap_dump_close);
    if (!file)
        throw std::runtime_error("pcap_dump_open");
    const bool tiny = config.device == "replay";
    const auto bytes = tiny ? Bytes{0, 1, 2, 3, 0x41, 0x42, 0xff}
                            : samples::v4(17, samples::udp(Bytes(1458, 0x42)));
    const int count = tiny ? 3 : config.device == "burst" ? 512 : 8192;
    for (int i = 0; i < count; ++i) {
        pcap_pkthdr header{{123, i}, static_cast<std::uint32_t>(bytes.size()), tiny ? 60U : 1500U};
        pcap_dump(reinterpret_cast<u_char*>(file.get()), &header, bytes.data());
    }
    file.reset();
    return PacketSource::offline(path);
}
} // namespace
int main() {
    std::uint8_t buffer[64];
    const auto length = recv(0, buffer, sizeof(buffer), MSG_PEEK);
    if (length <= 0)
        return 1;
    const auto config =
        std::get<CaptureConfiguration>(ipc::decode({buffer, static_cast<std::size_t>(length)}));
    if (config.device == "replay" || config.device == "burst" || config.device == "flood")
        return runWorker(0, replay);
    ipc::receive(0);
    if (config.device == "denied") {
        ipc::sendFrame(0, ipc::encode(ipc::Failure{"Permissão insuficiente."}));
        return 1;
    }
    if (config.device == "invalid") {
        ipc::sendFrame(0, ipc::encode(ipc::Stop{}));
        return 0;
    }
    ipc::sendFrame(0, ipc::encode(ipc::Ready{DLT_EN10MB, config.snap}));
    if (config.device == "badcounts") {
        Totals bad;
        bad.original = bad.captured = 1;
        ipc::sendFrame(0, ipc::encode(ipc::Report{bad, true}));
        return 0;
    }
    if (config.device == "crash")
        return 2;
    if (config.device == "hung") {
        std::this_thread::sleep_for(5s);
        return 1;
    }
    CapturedPacket packet;
    if (config.device == "mixed") {
        Totals counts;
        for (const auto& frame : {samples::v4(17, {0}), samples::dns(samples::response())}) {
            packet.sequence = ++counts.packets;
            packet.bytes = frame;
            packet.original = static_cast<std::uint32_t>(frame.size());
            counts.captured += packet.original;
            counts.original += packet.original;
            ipc::sendFrame(0, ipc::encode(packet));
        }
        ipc::sendFrame(0, ipc::encode(ipc::Report{counts, true}));
        return 0;
    }
    const std::array frames{samples::v4(6, samples::tcp()), samples::v6(17, samples::udp()),
                            samples::v4(1, {8, 0, 0, 0, 0, 1, 0, 1}),
                            samples::dns(samples::query())};
    Totals totals;
    const auto start = std::chrono::steady_clock::now();
    auto last = start;
    pollfd input{0, POLLIN, 0};
    const bool traffic = config.device == "traffic";
    for (;;) {
        const bool done = poll(&input, 1, traffic ? 0 : 20) > 0;
        if (done && !std::holds_alternative<ipc::Stop>(ipc::receive(0)))
            return 1;
        if (!done && traffic) {
            for (int i = 0; i < 64; ++i) {
                packet.sequence = ++totals.packets;
                packet.bytes = frames[packet.sequence % frames.size()];
                packet.original = static_cast<std::uint32_t>(packet.bytes.size());
                packet.bytes.resize(std::min<std::size_t>(packet.original, config.snap));
                packet.timestampUs =
                    1700000000000000LL + static_cast<std::int64_t>(packet.sequence);
                totals.original += packet.original;
                totals.captured += packet.bytes.size();
                if (!ipc::sendFrame(0, ipc::encode(packet), 0))
                    ++totals.transportDrops;
            }
        }
        const auto now = std::chrono::steady_clock::now();
        if (done || now - last >= 100ms) {
            totals.elapsedUs = static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::microseconds>(now - start).count());
            ipc::sendFrame(0, ipc::encode(ipc::Report{totals, done}));
            if (done)
                return 0;
            last = now;
        }
    }
}
