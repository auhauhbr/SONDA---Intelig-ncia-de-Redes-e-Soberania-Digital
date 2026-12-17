#include "capture/protocol.h"
#include "capture/session.h"
#include <cstring>
#include <gtest/gtest.h>
#include <poll.h>
#include <spawn.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

namespace {
using namespace sonda;
using namespace std::chrono_literals;
class LocalChannel : public testing::Test {
protected:
    int pair[2]{-1, -1};
    void SetUp() override {
        ASSERT_EQ(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair), 0);
    }
    void TearDown() override {
        for (int fd : pair)
            if (fd >= 0)
                close(fd);
    }
};

TEST_F(LocalChannel, RejectsAncillaryFileDescriptors) {
    auto frame = ipc::encode(ipc::Stop{});
    iovec buffer{frame.data(), frame.size()};
    alignas(cmsghdr) unsigned char control[CMSG_SPACE(sizeof(int))]{};
    msghdr msg{};
    msg.msg_iov = &buffer;
    msg.msg_iovlen = 1;
    msg.msg_control = control;
    msg.msg_controllen = sizeof(control);
    auto* header = CMSG_FIRSTHDR(&msg);
    header->cmsg_level = SOL_SOCKET;
    header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = CMSG_LEN(sizeof(int));
    std::memcpy(CMSG_DATA(header), &pair[0], sizeof(int));
    ASSERT_EQ(sendmsg(pair[0], &msg, MSG_NOSIGNAL), static_cast<ssize_t>(frame.size()));
    EXPECT_THROW(ipc::receiveCommand(pair[1]), std::runtime_error);
}
TEST_F(LocalChannel, RejectsReverseDirectionAndOversizedCommands) {
    ASSERT_TRUE(ipc::sendFrame(pair[0], ipc::encode(ipc::Ready{1, 64})));
    EXPECT_THROW(ipc::receiveCommand(pair[1]), std::runtime_error);
    auto frame = ipc::encode(CaptureConfiguration{"abcdefghijklmno"});
    ASSERT_EQ(frame.size(), 35u);
    ASSERT_TRUE(ipc::sendFrame(pair[0], frame));
    EXPECT_NO_THROW(ipc::receiveCommand(pair[1]));
    frame.push_back(0);
    ASSERT_TRUE(ipc::sendFrame(pair[0], frame));
    EXPECT_THROW(ipc::receiveCommand(pair[1]), std::runtime_error);
}
TEST_F(LocalChannel, RecoversFromBackpressureWithoutReorderingOrDuplicatingFrames) {
    const int small = 4096;
    ASSERT_EQ(setsockopt(pair[0], SOL_SOCKET, SO_SNDBUF, &small, sizeof(small)), 0);
    CapturedPacket packet;
    packet.bytes.resize(1500, 0x42);
    packet.original = 1500;
    std::uint64_t count = 0;
    while (count < 1024) {
        packet.sequence = count + 1;
        if (!ipc::sendFrame(pair[0], ipc::encode(packet), 0))
            break;
        ++count;
    }
    ASSERT_GT(count, 0U);
    ASSERT_LT(count, 1024U);
    for (std::uint64_t i = 1; i <= count; ++i) {
        const auto frame = std::get<CapturedPacket>(ipc::receive(pair[1]));
        EXPECT_EQ(frame.sequence, i);
        EXPECT_EQ(frame.bytes, packet.bytes);
    }
    packet.sequence = count + 2;
    ASSERT_TRUE(ipc::sendFrame(pair[0], ipc::encode(packet), 0));
    EXPECT_EQ(std::get<CapturedPacket>(ipc::receive(pair[1])).sequence, count + 2);
}
TEST_F(LocalChannel, DistinguishesEmptyQueueFromClosedChannel) {
    EXPECT_FALSE(ipc::tryReceive(pair[1]));
    ASSERT_TRUE(ipc::sendFrame(pair[0], ipc::encode(ipc::Ready{1, 2048})));
    auto pending = ipc::tryReceive(pair[1]);
    ASSERT_TRUE(pending);
    EXPECT_TRUE(std::holds_alternative<ipc::Ready>(*pending));
    EXPECT_FALSE(ipc::tryReceive(pair[1]));
    close(pair[0]);
    pair[0] = -1;
    EXPECT_THROW(ipc::tryReceive(pair[1]), std::runtime_error);
}
TEST_F(LocalChannel, RealHelperRejectsStopBeforeOpen) {
    posix_spawn_file_actions_t actions;
    ASSERT_EQ(posix_spawn_file_actions_init(&actions), 0);
    ASSERT_EQ(posix_spawn_file_actions_adddup2(&actions, pair[1], 0), 0);
    char path[] = HELPER_PATH;
    char* args[] = {path, nullptr};
    char* env[] = {nullptr};
    pid_t pid = -1;
    const auto result = posix_spawn(&pid, path, &actions, nullptr, args, env);
    posix_spawn_file_actions_destroy(&actions);
    ASSERT_EQ(result, 0);
    close(pair[1]);
    pair[1] = -1;
    EXPECT_TRUE(ipc::sendFrame(pair[0], ipc::encode(ipc::Stop{})));
    pollfd event{pair[0], POLLIN, 0};
    const int ready = poll(&event, 1, 4000);
    if (ready <= 0)
        kill(pid, SIGKILL);
    int status = 0;
    ASSERT_EQ(waitpid(pid, &status, 0), pid);
    ASSERT_TRUE(WIFEXITED(status));
    EXPECT_EQ(WEXITSTATUS(status), 1);
    EXPECT_TRUE(std::holds_alternative<ipc::Failure>(ipc::receive(pair[0])));
}
TEST(SessionSecurity, RejectsImpossibleTotalsWithoutAnyFrames) {
    CaptureSession session(FIXTURE_PATH);
    ASSERT_TRUE(session.start({"badcounts"}));
    for (int i = 0; i < 400 && active(session.snapshot().state); ++i)
        std::this_thread::sleep_for(5ms);
    EXPECT_EQ(session.snapshot().state, CaptureState::Error);
    EXPECT_EQ(session.snapshot().stats.totals.original, 0u);
}
} // namespace
