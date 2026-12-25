#include "capture/export.h"
#include <cstdio>
#include <fcntl.h>
#include <pcap/pcap.h>
#include <stdexcept>
#include <unistd.h>
namespace sonda {
namespace {
struct Temporary {
    std::string path;
    ~Temporary() {
        if (!path.empty())
            unlink(path.c_str());
    }
};
} // namespace
bool exportPcap(const std::string& path, std::span<const CapturedPacket* const> records,
                bool replace, const std::stop_token& stop) {
    if (stop.stop_requested())
        return false;
    if (records.empty() || !records.front())
        throw std::runtime_error("Nenhum registro para exportar.");
    int link = records.front()->link;
    if (!supportedLink(link) && link != DLT_NULL && link != DLT_LOOP && link != DLT_RAW)
        throw std::runtime_error("Enlace não suportado para exportação.");
    std::unique_ptr<pcap_t, decltype(&pcap_close)> dead(pcap_open_dead(link, maxSnap), pcap_close);
    if (!dead)
        throw std::runtime_error("Falha ao preparar o formato PCAP.");
    std::string name = path + ".XXXXXX";
    int fd = mkostemp(name.data(), O_CLOEXEC);
    if (fd < 0)
        throw std::runtime_error("Não foi possível criar um arquivo temporário no destino.");
    Temporary temp{std::move(name)};
    FILE* file = fdopen(fd, "wb");
    if (!file) {
        close(fd);
        throw std::runtime_error("Falha ao abrir o destino.");
    }
    std::unique_ptr<pcap_dumper_t, decltype(&pcap_dump_close)> out(
        pcap_dump_fopen(dead.get(), file), pcap_dump_close);
    if (!out)
        throw std::runtime_error("Falha ao gravar o cabeçalho PCAP.");
    for (auto* p : records) {
        if (stop.stop_requested())
            return false;
        if (!p || p->link != link || p->bytes.size() > maxSnap || p->original < p->bytes.size() ||
            p->timestampUs < 0 || p->timestampUs / 1000000 > INT32_MAX)
            throw std::runtime_error("Registro incompatível com PCAP clássico.");
        pcap_pkthdr h{{p->timestampUs / 1000000, p->timestampUs % 1000000},
                      static_cast<std::uint32_t>(p->bytes.size()),
                      p->original};
        pcap_dump(reinterpret_cast<u_char*>(out.get()), &h, p->bytes.data());
        if (ferror(file))
            throw std::runtime_error("Falha ao gravar os registros.");
    }
    if (stop.stop_requested())
        return false;
    if (pcap_dump_flush(out.get()) || fsync(fd))
        throw std::runtime_error("Gravação incompleta. Verifique o espaço disponível.");
    out.reset();
    if (stop.stop_requested())
        return false;
    if (renameat2(AT_FDCWD, temp.path.c_str(), AT_FDCWD, path.c_str(),
                  replace ? 0 : RENAME_NOREPLACE))
        throw std::runtime_error("Não foi possível concluir a exportação. Verifique o destino.");
    temp.path.clear();
    return true;
}
} // namespace sonda
