// linuxity/host/socket_kind.hpp
//
// What kind of socket a HOST fd is -- the one question the portable layer
// asks of a host socket (Landlock's TCP bind/connect rules apply to TCP
// stream sockets only).
//
// The dispatcher used to ask it inline with getsockopt(SO_TYPE/SO_PROTOCOL)
// and an #ifdef for Darwin, which has no SO_PROTOCOL. On Win32 the same lines
// did not compile at all: Winsock's getsockopt takes a SOCKET and a char*,
// not an fd and a void*. One host question, one place to answer it.
#pragma once

#if !defined(_WIN32)
#include <sys/socket.h>
#include <netinet/in.h>
#endif

namespace lx::host {

// True if host fd `fd` is a stream socket speaking TCP.
[[nodiscard]] inline bool is_tcp_stream(int fd) noexcept {
#if defined(_WIN32)
    // A CRT fd is never a socket (Winsock SOCKETs are not CRT fds), so the
    // honest answer for any fd the core can hold is no.
    (void)fd;
    return false;
#else
    int type = 0;
    ::socklen_t tl = sizeof type;
    if (::getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &tl) != 0 || type != SOCK_STREAM)
        return false;
#if defined(SO_PROTOCOL)
    int proto = 0;
    ::socklen_t pl = sizeof proto;
    (void)::getsockopt(fd, SOL_SOCKET, SO_PROTOCOL, &proto, &pl);
    return proto == 0 || proto == IPPROTO_TCP;
#else
    return true;   // no SO_PROTOCOL (Darwin): an inet stream socket is TCP
#endif
#endif
}

} // namespace lx::host
