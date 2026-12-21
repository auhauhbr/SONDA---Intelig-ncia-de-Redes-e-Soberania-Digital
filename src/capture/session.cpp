#include "capture/session.h"
#include "capture/protocol.h"
#include "capture/source.h"
#include "protocols/decoder.h"
#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <limits>
#include <poll.h>
#include <spawn.h>
#include <stdexcept>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

namespace sonda {
namespace {
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;
struct Descriptor {
    int fd = -1;
    ~Descriptor() {
        if (fd >= 0)
            close(fd);
    }
    Descriptor() = default;
    Descriptor(const Descriptor&) = delete;
    Descriptor& operator=(const Descriptor&) = delete;
};

// AF_UNIX charges queued records to the sending endpoint. Allow room for
// eight 64-packet bursts at the default snaplen, including kernel overhead.
// Linux doubles the requested value and may clamp it to the system limit.
void reserveBurstSpace(int fd) {
    constexpr int requested = 1152 * 1024;
    int current = 0;
    socklen_t length = sizeof(current);
    if (getsockopt(fd, SOL_SOCKET, SO_SNDBUF, &current, &length) == 0 && current < 2 * requested) {
        // An optional increase only. A rejected request leaves the default in effect.
        (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &requested, sizeof(requested));
    }
}

class Child {
public:
    explicit Child(const std::string& path) {
        int pair[2];
        if (path.empty() || path.front() != '/' ||
            socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair))
            throw std::runtime_error("Não foi possível criar o canal local de captura.");
        channel.fd = pair[0];
        Descriptor peer;
        peer.fd = pair[1];
        reserveBurstSpace(peer.fd);
        posix_spawn_file_actions_t actions;
        if (posix_spawn_file_actions_init(&actions))
            throw std::runtime_error("Falha ao preparar o auxiliar.");
        char* args[] = {const_cast<char*>(path.c_str()), nullptr};
        char* env[] = {nullptr};
        const bool failed =
            posix_spawn_file_actions_adddup2(&actions, peer.fd, STDIN_FILENO) ||
            posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0) ||
            posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0) ||
            posix_spawn_file_actions_addclosefrom_np(&actions, 3);
        const int result =
            failed ? EINVAL : posix_spawn(&pid, path.c_str(), &actions, nullptr, args, env);
        posix_spawn_file_actions_destroy(&actions);
        if (result == EACCES || result == EPERM)
            throw std::runtime_error(
                "Permissão insuficiente para executar sonda-capture. Peça ao administrador que "
                "confira o grupo autorizado e as permissões de instalação.");
        if (result == ENOENT)
            throw std::runtime_error("Auxiliar sonda-capture ausente. Confira a instalação no "
                                     "mesmo prefixo da aplicação.");
        if (result)
            throw std::runtime_error("Falha ao iniciar sonda-capture. Confira a instalação.");
    }
    ~Child() {
        if (pid > 0) {
            pid_t result;
            do {
                result = waitpid(pid, nullptr, WNOHANG);
            } while (result < 0 && errno == EINTR);
            if (result == 0) {
                kill(pid, SIGKILL);
                while (waitpid(pid, nullptr, 0) < 0 && errno == EINTR) {
                }
            }
        }
    }
    void finish() {
        const auto until = Clock::now() + 750ms;
        while (Clock::now() < until) {
            int status = 0;
            const auto result = waitpid(pid, &status, WNOHANG);
            if (result == pid) {
                pid = -1;
                if (WIFEXITED(status) && WEXITSTATUS(status) == 0)
                    return;
                break;
            }
            if (result < 0 && errno != EINTR) {
                if (errno == ECHILD)
                    pid = -1;
                break;
            }
            std::this_thread::sleep_for(2ms);
        }
        throw std::runtime_error("O auxiliar não encerrou corretamente.");
    }
    int fd() const {
        return channel.fd;
    }

private:
    Descriptor channel;
    pid_t pid = -1;
};
void check(bool condition) {
    if (!condition)
        throw std::runtime_error("Resposta inesperada do auxiliar de captura.");
}
// Bound the bytes attributed to missing frames without overflowing count * limit.
bool fits(std::uint64_t bytes, std::uint64_t count, std::uint32_t limit) {
    return bytes / limit < count || (bytes / limit == count && bytes % limit == 0);
}
} // namespace

void CapturedPacket::interpret() {
    if (interpretation)
        return;
    interpretation =
        std::make_shared<const protocols::DecodedPacket>(protocols::decode(link, bytes, original));
    metadataBytes = interpretation->memory() + 2 * sizeof(void*);
}

CaptureSession::CaptureSession(std::string helperPath) : helper(std::move(helperPath)) {}
CaptureSession::~CaptureSession() {
    stop();
    if (reader.joinable())
        reader.join();
}
FlowSnapshot CaptureSession::flows() const {
    std::lock_guard lock(mutex);
    return analysis.snapshot();
}
bool CaptureSession::start(const CaptureConfiguration& config, std::set<std::string> addresses) {
    return begin(config, std::move(addresses), {});
}
bool CaptureSession::openFile(const std::string& path, CaptureConfiguration config) {
    config.device = "PCAP";
    return !path.empty() && begin(config, {}, path);
}
bool CaptureSession::begin(const CaptureConfiguration& config, std::set<std::string> addresses,
                           const std::string& path) {
    std::lock_guard lock(mutex);
    if (active(current.state) || queue.size() || observed.packets)
        return false;
    current = {};
    observed = {};
    analysis.reset(std::move(addresses));
    current.config = config;
    current.offline = !path.empty();
    current.id = ++generation;
    current.state = CaptureState::Starting;
    queue = PacketBuffer{};
    try {
        config.validate();
        reader = std::jthread([this, config, path](const std::stop_token& token) {
            if (path.empty())
                readSession(token, config);
            else
                readFile(token, path);
        });
        return true;
    } catch (const std::exception& e) {
        current.error = e.what();
        current.state = CaptureState::Error;
        return false;
    }
}
bool CaptureSession::stop() {
    std::lock_guard lock(mutex);
    if (current.state != CaptureState::Starting && current.state != CaptureState::Running)
        return false;
    current.state = CaptureState::Stopping;
    reader.request_stop();
    return true;
}
bool CaptureSession::clear() {
    std::lock_guard lock(mutex);
    if (active(current.state))
        return false;
    current = {};
    observed = {};
    queue = PacketBuffer{};
    analysis.reset();
    return true;
}
Snapshot CaptureSession::snapshot() const {
    std::lock_guard lock(mutex);
    auto snap = current;
    snap.stats.totals = observed;
    snap.stats.queuedBytes = queue.memory();
    snap.stats.queuedRecords = queue.size();
    snap.stats.queueDrops = queue.drops();
    return snap;
}
std::deque<CapturedPacket> CaptureSession::take(std::size_t limit) {
    std::lock_guard lock(mutex);
    auto result = queue.take(limit);
    if (current.offline)
        space.notify_one();
    return result;
}
void CaptureSession::readFile(const std::stop_token& token, const std::string& path) {
    try {
        auto source = PacketSource::offline(path);
        {
            std::lock_guard lock(mutex);
            current.fileSize = source.fileSize();
            current.position = source.position();
            current.link = source.link();
            current.effectiveSnap = source.snap();
            if (current.state == CaptureState::Starting)
                current.state = CaptureState::Running;
        }
        std::int64_t first = INT64_MAX, last = 0;
        while (!token.stop_requested()) {
            CapturedPacket p;
            if (source.next(p) == PacketSource::Result::End)
                break;
            p.device = "PCAP";
            p.interpret();
            auto cost = p.cost();
            if (cost > queueBytes)
                throw std::runtime_error("Registro excede a fila de leitura.");
            std::unique_lock lock(mutex);
            // Unlike a live interface, a file can wait without losing records.
            if (!space.wait(lock, token, [&] {
                    return queue.size() < queueRecords && queue.memory() <= queueBytes - cost;
                }))
                break;
            if (observed.original > UINT64_MAX - p.original)
                throw std::runtime_error("Volume PCAP excessivo.");
            p.session = current.id;
            first = std::min(first, p.timestampUs);
            last = std::max(last, p.timestampUs);
            observed.elapsedUs = static_cast<std::uint64_t>(last - first);
            observed.packets = p.sequence;
            observed.original += p.original;
            observed.captured += p.bytes.size();
            current.position = source.position();
            analysis.observe(p);
            queue.push(std::move(p));
        }
        std::lock_guard lock(mutex);
        current.cancelled = token.stop_requested();
        current.state = CaptureState::Stopped;
    } catch (const std::exception& e) {
        std::lock_guard lock(mutex);
        current.error = e.what();
        current.state = CaptureState::Error;
    }
}
void CaptureSession::readSession(const std::stop_token& token, CaptureConfiguration config) {
    try {
        Child child(helper);
        const int fd = child.fd();
        ipc::sendFrame(fd, ipc::encode(config));
        bool stopping = false;
        unsigned remaining = 0;
        int link = -1;
        std::uint64_t sequence = 0, delivered = 0;
        auto deadline = Clock::now() + 5s;
        for (;;) {
            if (token.stop_requested() && !stopping) {
                ipc::sendFrame(fd, ipc::encode(ipc::Stop{}));
                stopping = true;
                deadline = Clock::now() + 1500ms;
            }
            if (Clock::now() >= deadline)
                throw std::runtime_error("Tempo de resposta do auxiliar esgotado.");
            // Drain a bounded burst without polling for each record. Stop and
            // deadline checks still run before every nonblocking read.
            if (!remaining) {
                pollfd input{fd, POLLIN, 0};
                const int result = poll(&input, 1, 20);
                if (result < 0 && errno == EINTR)
                    continue;
                if (result < 0)
                    throw std::runtime_error("Falha ao monitorar o auxiliar.");
                if (!result)
                    continue;
                remaining = 64;
            }
            auto pending = ipc::tryReceive(fd);
            if (!pending) {
                remaining = 0;
                continue;
            }
            --remaining;
            auto& message = *pending;
            if (auto* failure = std::get_if<ipc::Failure>(&message))
                throw std::runtime_error(failure->text);
            if (auto* ready = std::get_if<ipc::Ready>(&message)) {
                check(link < 0 && ready->snap <= config.snap);
                link = ready->link;
                config.snap = ready->snap;
                std::lock_guard lock(mutex);
                current.link = link;
                current.effectiveSnap = config.snap;
                if (current.state == CaptureState::Starting)
                    current.state = CaptureState::Running;
            } else if (auto* packet = std::get_if<CapturedPacket>(&message)) {
                check(link >= 0 && packet->sequence > sequence &&
                      packet->bytes.size() <= config.snap);
                sequence = packet->sequence;
                ++delivered;
                packet->device = config.device;
                packet->link = link;
                packet->interpret();
                std::lock_guard lock(mutex);
                packet->session = current.id;
                check(observed.original <=
                      std::numeric_limits<std::uint64_t>::max() - packet->original);
                observed.packets = sequence;
                observed.transportDrops = sequence - delivered;
                observed.original += packet->original;
                observed.captured += packet->bytes.size();
                analysis.observe(*packet);
                queue.push(std::move(*packet));
            } else if (auto* report = std::get_if<ipc::Report>(&message)) {
                const auto& totals = report->totals;
                check(link >= 0 && totals.packets >= sequence &&
                      totals.packets - totals.transportDrops == delivered);
                sequence = totals.packets;
                if (!stopping)
                    deadline = Clock::now() + 5s;
                if (report->final)
                    child.finish();
                std::lock_guard lock(mutex);
                check(totals.original >= observed.original && totals.captured >= observed.captured);
                const auto missing = totals.transportDrops - current.stats.totals.transportDrops;
                const auto captured = totals.captured - observed.captured;
                const auto original = totals.original - observed.original;
                check(captured <= original && fits(captured, missing, config.snap) &&
                      fits(original, missing, std::numeric_limits<std::uint32_t>::max()));
                current.stats.update(totals);
                observed = totals;
                if (report->final) {
                    current.state = CaptureState::Stopped;
                    return;
                }
            } else
                check(false);
        }
    } catch (const std::exception& error) {
        std::lock_guard lock(mutex);
        current.state = CaptureState::Error;
        current.error = error.what();
    }
}
} // namespace sonda
