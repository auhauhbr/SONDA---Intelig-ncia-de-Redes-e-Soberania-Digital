#include "helper/security.h"
#include "core/privileges.h"
#include <csignal>
#include <cstdlib>
#include <fcntl.h>
#include <filesystem>
#include <stdexcept>
#include <sys/auxv.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>

namespace sonda {
namespace {
void bindLifetime() {
    ucred peer{};
    socklen_t length = sizeof(peer);
    if (getsockopt(0, SOL_SOCKET, SO_PEERCRED, &peer, &length) || length != sizeof(peer) ||
        peer.uid != getuid() || peer.pid <= 0 || prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) ||
        peer.pid != getppid())
        throw std::runtime_error("Canal sem vínculo com o processo principal.");
}

bool rawOnly() {
    const Capabilities actual(cap_get_proc(), cap_free);
    const Capabilities expected(cap_init(), cap_free);
    const cap_value_t raw = CAP_NET_RAW;
    return actual && expected && !cap_set_flag(expected.get(), CAP_PERMITTED, 1, &raw, CAP_SET) &&
           !cap_set_flag(expected.get(), CAP_EFFECTIVE, 1, &raw, CAP_SET) &&
           cap_compare(actual.get(), expected.get()) == 0;
}

bool protectedHelper(const std::filesystem::path& path) {
    if (!path.is_absolute() || path != path.lexically_normal())
        return false;
    struct stat info{};
    for (auto dir = path.parent_path();; dir = dir.parent_path()) {
        if (lstat(dir.c_str(), &info) || !S_ISDIR(info.st_mode) || info.st_uid != 0 ||
            (info.st_mode & (S_IWGRP | S_IWOTH)))
            return false;
        if (dir == dir.root_path())
            break;
    }
    struct stat running{};
    return !lstat(path.c_str(), &info) && S_ISREG(info.st_mode) && info.st_uid == 0 &&
           info.st_gid != 0 && info.st_nlink == 1 && (info.st_mode & 07777) == 0750 &&
           !stat("/proc/self/exe", &running) && info.st_dev == running.st_dev &&
           info.st_ino == running.st_ino;
}

} // namespace

void prepareHelper() {
    int type = 0;
    socklen_t length = sizeof(type);
    sockaddr_un address{};
    socklen_t addressLength = sizeof(address);
    if (!regularIdentity() || getsockopt(0, SOL_SOCKET, SO_TYPE, &type, &length) ||
        type != SOCK_SEQPACKET ||
        getpeername(0, reinterpret_cast<sockaddr*>(&address), &addressLength) ||
        address.sun_family != AF_UNIX || addressLength != offsetof(sockaddr_un, sun_path))
        throw std::runtime_error("Canal local inválido.");
    bindLifetime();
    const int sink = open("/dev/null", O_WRONLY | O_CLOEXEC);
    if (sink < 0 || dup2(sink, STDOUT_FILENO) < 0 || dup2(sink, STDERR_FILENO) < 0 ||
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) ||
        clearenv() || chdir("/") || close_range(3, ~0U, 0))
        throw std::runtime_error("Falha ao isolar o auxiliar.");
}

void verifyInstallation() {
    if (!noCapabilities() &&
        (!rawOnly() || !getauxval(AT_SECURE) || !protectedHelper(SONDA_TRUSTED_HELPER)))
        throw std::runtime_error(
            "Instalação insegura do auxiliar. Solicite a revisão do caminho, grupo e privilégios.");
}

void dropPrivileges() {
    const Capabilities empty(cap_init(), cap_free);
    if (!empty || cap_set_proc(empty.get()) || !noCapabilities() ||
        prctl(PR_SET_DUMPABLE, 0, 0, 0, 0))
        throw std::runtime_error(
            "Não foi possível confirmar a remoção dos privilégios do auxiliar.");
    bindLifetime();
}
} // namespace sonda
