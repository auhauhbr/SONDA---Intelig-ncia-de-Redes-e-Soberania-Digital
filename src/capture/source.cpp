#include "capture/source.h"
#include "capture/interfaces.h"
#include <fcntl.h>
#include <net/if.h>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>

namespace sonda {
PacketSource::PacketSource(pcap_t* raw) : handle(raw, pcap_close) {}
PacketSource PacketSource::live(const CaptureConfiguration& config) {
    config.validate();
    const unsigned index = if_nametoindex(config.device.c_str());
    if (config.device != "any" && !index)
        throw std::runtime_error("Interface indisponível. Atualize a lista.");
    if (!eligibleDevice(config.device))
        throw std::runtime_error("Fonte ou enlace não suportado.");
    char err[PCAP_ERRBUF_SIZE]{};
    PacketSource source(pcap_create(config.device.c_str(), err));
    auto* p = source.handle.get();
    if (!p)
        throw std::runtime_error("Não foi possível criar a captura.");
    if (pcap_set_snaplen(p, static_cast<int>(config.snap)) ||
        pcap_set_buffer_size(p, static_cast<int>(config.buffer)) ||
        pcap_set_timeout(p, static_cast<int>(config.timeout)) || pcap_set_promisc(p, 0))
        throw std::runtime_error("A libpcap rejeitou a configuração.");
    const int result = pcap_activate(p);
    if (result == PCAP_ERROR_PERM_DENIED || result == PCAP_ERROR_PROMISC_PERM_DENIED)
        throw std::runtime_error(
            "Permissão insuficiente para capturar. Use o Sonda instalado como usuário comum. Peça "
            "ao administrador que verifique CAP_NET_RAW no auxiliar.");
    if (result == PCAP_ERROR_NO_SUCH_DEVICE || result == PCAP_ERROR_IFACE_NOT_UP)
        throw std::runtime_error("Interface removida ou inativa. Atualize a lista.");
    if (result != 0)
        throw std::runtime_error(std::string("Falha na ativação. ") + pcap_statustostr(result));
    if (index != if_nametoindex(config.device.c_str()))
        throw std::runtime_error("Interface removida ou substituída durante a abertura.");
    if (!supportedLink(source.link()))
        throw std::runtime_error("Tipo de enlace não suportado.");
    if (pcap_setnonblock(p, 1, err) != 0 || source.descriptor() < 0)
        throw std::runtime_error("A interface não oferece leitura não bloqueante com poll.");
    if (source.snap() > config.snap || source.snap() < 64)
        throw std::runtime_error("Snaplen incompatível.");
    return source;
}
PacketSource PacketSource::offline(const std::string& path) {
    const int fd = open(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOCTTY);
    if (fd < 0)
        throw std::runtime_error("Não foi possível abrir o arquivo PCAP.");
    auto closeFile = [](FILE* f) { fclose(f); };
    std::unique_ptr<FILE, decltype(closeFile)> file(fdopen(fd, "rb"));
    if (!file) {
        close(fd);
        throw std::runtime_error("Falha ao abrir o arquivo.");
    }
    struct stat st{};
    std::uint32_t magic{};
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size < 24 || pread(fd, &magic, 4, 0) != 4)
        throw std::runtime_error("Selecione um arquivo PCAP regular com cabeçalho completo.");
    if (magic != 0xa1b2c3d4 && magic != 0xd4c3b2a1)
        throw std::runtime_error(
            "Formato inválido. Use PCAP clássico em microssegundos, sem PCAPNG.");
    char err[PCAP_ERRBUF_SIZE]{};
    // Ownership passes to pcap_close on success only.
    auto* stream = file.release();
    PacketSource source(pcap_fopen_offline(stream, err));
    if (!source.handle) {
        fclose(stream);
        throw std::runtime_error("Cabeçalho PCAP inválido.");
    }
    // libpcap retains stream until the handle deleter invokes pcap_close.
    // NOLINTNEXTLINE(clang-analyzer-unix.Stream)
    if (source.link() < 0 || (pcap_is_swapped(source.handle.get()) && source.link() == DLT_NULL))
        throw std::runtime_error("Enlace incompatível com a ordem dos bytes.");
    source.size = static_cast<std::uint64_t>(st.st_size);
    source.offset = 24;
    return source;
}
int PacketSource::descriptor() const {
    return pcap_file(handle.get()) ? -1 : pcap_get_selectable_fd(handle.get());
}
int PacketSource::link() const {
    return pcap_datalink(handle.get());
}
std::uint32_t PacketSource::snap() const {
    return static_cast<std::uint32_t>(pcap_snapshot(handle.get()));
}
std::optional<std::uint32_t> PacketSource::drops() const {
    pcap_stat stats{};
    if (pcap_stats(handle.get(), &stats) != 0)
        return {};
    return stats.ps_drop;
}
PacketSource::Result PacketSource::next(CapturedPacket& packet) {
    pcap_pkthdr* header = nullptr;
    const u_char* data = nullptr;
    const int result = pcap_next_ex(handle.get(), &header, &data);
    if (result == 0)
        return Result::Pending;
    if (result == PCAP_ERROR_BREAK && size && offset != size)
        throw std::runtime_error("Arquivo PCAP alterado ou truncado.");
    if (result == PCAP_ERROR_BREAK)
        return Result::End;
    if (result != 1)
        throw std::runtime_error("Falha na leitura. Verifique a interface ou o arquivo PCAP.");
    if (!header || !data || header->caplen > maxSnap || header->caplen > snap() ||
        header->caplen > header->len || header->ts.tv_usec < 0 || header->ts.tv_usec >= 1000000 ||
        header->ts.tv_sec < 0 || header->ts.tv_sec > (INT64_MAX - header->ts.tv_usec) / 1000000)
        throw std::runtime_error("Registro de captura inválido ou excessivo.");
    if (size) {
        offset += 16 + header->caplen;
        if (offset > size || ftello(pcap_file(handle.get())) != static_cast<off_t>(offset))
            throw std::runtime_error("Comprimento inválido ou arquivo PCAP alterado.");
    }
    packet.sequence = ++sequence;
    packet.timestampUs = header->ts.tv_sec * 1000000LL + header->ts.tv_usec;
    packet.original = header->len;
    packet.link = link();
    packet.bytes.assign(data, data + header->caplen);
    return Result::Packet;
}
} // namespace sonda
