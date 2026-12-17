#include "capture/worker.h"
#include "capture/protocol.h"
#include <cerrno>
#include <chrono>
#include <net/if.h>
#include <poll.h>
#include <stdexcept>

namespace sonda {
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

int runWorker(int fd, OpenSource openSource) {
    try {
        pollfd input{fd, POLLIN, 0};
        if (poll(&input, 1, 3000) <= 0)
            return 1;
        auto request = ipc::receiveCommand(fd);
        auto* config = std::get_if<CaptureConfiguration>(&request);
        if (!config)
            throw std::runtime_error("Esperava a configuração inicial.");
        auto source = openSource(*config);
        const int device = source.descriptor();
        const bool live = device >= 0;
        const unsigned index =
            live && config->device != "any" ? if_nametoindex(config->device.c_str()) : 0;
        if (live && config->device != "any" && !index)
            throw std::runtime_error("Interface removida.");
        ipc::sendFrame(fd, ipc::encode(ipc::Ready{source.link(), source.snap()}));
        Totals totals;
        const auto start = Clock::now();
        auto last = start;
        bool done = false;
        bool busy = false;
        CapturedPacket packet;
        while (!done) {
            pollfd events[] = {{fd, POLLIN, 0}, {device, POLLIN, 0}};
            if (poll(events, 2, busy || !live ? 0 : 50) < 0) {
                if (errno == EINTR)
                    continue;
                throw std::runtime_error("Falha ao aguardar a captura.");
            }
            if (events[0].revents) {
                if (!std::holds_alternative<ipc::Stop>(ipc::receiveCommand(fd)))
                    throw std::runtime_error("Comando inválido durante a captura.");
                done = true;
            } else if (events[1].revents & (POLLERR | POLLHUP | POLLNVAL)) {
                throw std::runtime_error("Interface removida ou indisponível.");
            } else if (busy || !live || events[1].revents & POLLIN) {
                busy = true;
                for (int i = 0; i < 64; ++i) {
                    const auto result = source.next(packet);
                    if (result != PacketSource::Result::Packet) {
                        busy = false;
                        done = result == PacketSource::Result::End;
                        break;
                    }
                    ++totals.packets;
                    totals.captured += packet.bytes.size();
                    totals.original += packet.original;
                    if (!ipc::sendFrame(fd, ipc::encode(packet), 0))
                        ++totals.transportDrops;
                }
            }
            const auto now = Clock::now();
            if (done || now - last >= 250ms) {
                if (index && !done && index != if_nametoindex(config->device.c_str()))
                    throw std::runtime_error("Interface removida ou substituída.");
                totals.elapsedUs = static_cast<std::uint64_t>(
                    std::chrono::duration_cast<std::chrono::microseconds>(now - start).count());
                if (live)
                    totals.kernelDrops = source.drops();
                ipc::sendFrame(fd, ipc::encode(ipc::Report{totals, done}));
                last = now;
            }
        }
        return 0;
    } catch (const std::exception& error) {
        try {
            ipc::sendFrame(fd, ipc::encode(ipc::Failure{error.what()}));
        } catch (const std::exception&) {
            return 1;
        }
        return 1;
    }
}
} // namespace sonda
