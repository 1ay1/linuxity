// What the host says of a unix socket, asked by its inode number: is it
// there, of what type, and who is at the other end. The sock_diag netlink
// family answers this for any socket in our network namespace, with no
// privilege; `ss -x` asks the same.
#pragma once

#if defined(__linux__)
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/sock_diag.h>
#include <linux/unix_diag.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstdint>
#include <cstring>

namespace lx::host {

struct UnixSock {
    bool found{false};
    std::uint8_t type{0};    // SOCK_STREAM, SOCK_DGRAM, SOCK_SEQPACKET
    std::uint32_t peer{0};   // the inode of the socket it is connected to, 0 if none
};

[[nodiscard]] inline UnixSock unix_sock_by_ino(std::uint32_t ino) {
    static const int nl = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_SOCK_DIAG);
    if (nl < 0 || !ino) return {};
    struct {
        nlmsghdr h;
        unix_diag_req r;
    } req{};
    req.h.nlmsg_len = sizeof req;
    req.h.nlmsg_type = SOCK_DIAG_BY_FAMILY;
    req.h.nlmsg_flags = NLM_F_REQUEST;
    req.r.sdiag_family = AF_UNIX;
    req.r.udiag_states = ~0u;
    req.r.udiag_ino = ino;
    req.r.udiag_show = UDIAG_SHOW_PEER;
    req.r.udiag_cookie[0] = req.r.udiag_cookie[1] = ~0u;   // any
    if (::send(nl, &req, sizeof req, 0) != static_cast<ssize_t>(sizeof req)) return {};
    alignas(nlmsghdr) char buf[512];
    const ssize_t n = ::recv(nl, buf, sizeof buf, 0);
    constexpr std::size_t kHead = (sizeof(nlmsghdr) + 3u) & ~std::size_t{3};
    if (n < static_cast<ssize_t>(kHead + sizeof(unix_diag_msg))) return {};
    nlmsghdr h{};
    std::memcpy(&h, buf, sizeof h);
    if (h.nlmsg_type != SOCK_DIAG_BY_FAMILY || h.nlmsg_len > static_cast<std::size_t>(n)) return {};
    unix_diag_msg m{};
    std::memcpy(&m, buf + kHead, sizeof m);
    UnixSock out{true, m.udiag_type, 0};
    // the attributes after it: {len, type} and a payload, each padded to 4
    for (std::size_t at = kHead + ((sizeof m + 3u) & ~std::size_t{3}); at + sizeof(rtattr) <= h.nlmsg_len;) {
        rtattr a{};
        std::memcpy(&a, buf + at, sizeof a);
        if (a.rta_len < sizeof a || at + a.rta_len > h.nlmsg_len) break;
        if (a.rta_type == UNIX_DIAG_PEER && a.rta_len - sizeof a >= sizeof out.peer)
            std::memcpy(&out.peer, buf + at + sizeof a, sizeof out.peer);
        at += (a.rta_len + 3u) & ~3u;
    }
    return out;
}

}  // namespace lx::host
#endif
