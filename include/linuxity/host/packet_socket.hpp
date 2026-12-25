// A packet socket for a guest whose root isn't the host's.
//
// AF_PACKET takes CAP_NET_RAW over the network the socket is on, and the
// guest's root has none over the host's. What any host process may have is a
// network of its own, inside a user namespace of its own, where it holds
// every capability: so a short-lived helper goes there, makes the socket, and
// the guest's task takes it over with pidfd_getfd. The socket is a real one,
// rings, fanout and all; the network it is on has a loopback device and
// nothing else, so it sees no packet of the host's.
#pragma once

#if defined(__linux__)
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>

#include "linuxity/host/real_netns.hpp"

namespace lx::host {

// Does the host give us one outright (the tracer is root, or has the
// capability)? Asked once.
[[nodiscard]] inline bool host_gives_packet_sockets() {
    static const bool yes = [] {
        const int s = ::socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, 0);
        if (s >= 0) ::close(s);
        return s >= 0;
    }();
    return yes;
}

// The helper: process `pid` holds the socket as its fd `fd`, until ended.
// pid < 0: there is none, and `err` says why (an errno).
struct PacketLender {
    ::pid_t pid{-1};
    int fd{-1};
    int err{EPERM};
};

inline void end_packet_lender(::pid_t pid) {
    if (pid <= 0) return;
    ::kill(pid, SIGKILL);
    int st = 0;
    while (::waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
}

// socket(AF_PACKET, type, proto) in a network of its own, to be taken by the
// host process `taker` (a thread group id) and by nobody else: Yama, where
// it is on, only lets a process reach into one that named it.
[[nodiscard]] inline PacketLender lend_packet_socket(int type, int proto, ::pid_t taker) {
    int back[2];
    if (::pipe2(back, O_CLOEXEC) != 0) return {};
    struct Said { int err, fd; } said{EPERM, -1};
    const ::pid_t pid = ::fork();
    if (pid < 0) {
        ::close(back[0]);
        ::close(back[1]);
        return {};
    }
    if (pid == 0) {   // async-signal-safe calls only: the tracer has threads
        ::prctl(PR_SET_PDEATHSIG, SIGKILL);
        said.err = 0;
        if (::unshare(static_cast<int>(real_netns_flags())) != 0) said.err = errno;
        if (!said.err && (said.fd = ::socket(AF_PACKET, type, proto)) < 0) said.err = errno;
        ::prctl(PR_SET_DUMPABLE, 1);
        ::prctl(PR_SET_PTRACER, static_cast<unsigned long>(taker));
        (void)!::write(back[1], &said, sizeof said);
        ::alarm(30);   // a taker killed before it took: don't stay for ever
        for (;;) ::pause();
    }
    ::close(back[1]);
    ssize_t n;
    while ((n = ::read(back[0], &said, sizeof said)) < 0 && errno == EINTR) {}
    ::close(back[0]);
    if (n != static_cast<ssize_t>(sizeof said) || said.err) {
        end_packet_lender(pid);
        return {-1, -1, n == static_cast<ssize_t>(sizeof said) ? said.err : EPERM};
    }
    return {pid, said.fd, 0};
}

}  // namespace lx::host
#endif
