// linuxity/runtime/windows/net.hpp
//
// Linux sockets on Winsock.
//
// The guest speaks the Linux socket ABI (abi/wire/socket.hpp); Winsock is
// BSD-shaped, so most calls map one to one, and what follows is the list of
// places where "the names match" is a trap:
//
//   * AF_INET6 is 10 in the guest and 23 on Windows; the sockaddr_in6 LAYOUT
//     after the family agrees, the family number does not.
//   * SOL_SOCKET is 1 in the guest and 0xffff on Windows, and most SO_*
//     numbers differ; every option is translated from Linux's numbering.
//   * Errors come from WSAGetLastError, not errno, in their own number space
//     (WSAEWOULDBLOCK is 10035), and are translated to Linux errnos.
//   * A Winsock call blocks in the kernel where no guest signal can reach it.
//     So every host socket is NON-BLOCKING, and a guest call that should
//     block waits here in slices that also watch the task's interrupt event:
//     kill() and ^C end the wait as EINTR, as on Linux.
//   * AF_UNIX is real on Windows 10+ (stream sockets on a filesystem path),
//     but has no socketpair, no datagrams and a 108-byte path limit that a
//     rootfs path easily exceeds; each gap is handled below.
//
// Everything runs in linuxity's own process, so a socket is shared by fork
// and dup exactly like any other open file description (fd.hpp).
#pragma once

#if defined(_WIN32) && (defined(_M_X64) || defined(__x86_64__))

#include "linuxity/runtime/windows/win32.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <afunix.h>

#include "linuxity/abi/result.hpp"
#include "linuxity/abi/wire/fd_flags.hpp"
#include "linuxity/abi/wire/socket.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace lx::runtime::wnet {

namespace w = ::lx::abi::wire;

// Winsock is per process and needs starting once.
[[nodiscard]] inline bool startup() noexcept {
    static const bool ok = [] {
        WSADATA d{};
        return ::WSAStartup(MAKEWORD(2, 2), &d) == 0;
    }();
    return ok;
}

// -- errors ---------------------------------------------------------------------
[[nodiscard]] inline Errno from_wsa(int e) noexcept {
    switch (e) {
        case WSAEWOULDBLOCK:     return Errno::eagain;
        case WSAEINPROGRESS:     return Errno::einprogress;
        case WSAEALREADY:        return Errno::ealready;
        case WSAENOTSOCK:        return Errno::enotsock;
        case WSAEDESTADDRREQ:    return Errno::edestaddrreq;
        case WSAEMSGSIZE:        return Errno::emsgsize;
        case WSAEPROTOTYPE:      return Errno::eprototype;
        case WSAENOPROTOOPT:     return Errno::enoprotoopt;
        case WSAEPROTONOSUPPORT: return Errno::eprotonosupport;
        case WSAESOCKTNOSUPPORT: return Errno::esocktnosupport;
        case WSAEOPNOTSUPP:      return Errno::enotsup;
        case WSAEPFNOSUPPORT:    return Errno::epfnosupport;
        case WSAEAFNOSUPPORT:    return Errno::eafnosupport;
        case WSAEADDRINUSE:      return Errno::eaddrinuse;
        case WSAEADDRNOTAVAIL:   return Errno::eaddrnotavail;
        case WSAENETDOWN:        return Errno::enetdown;
        case WSAENETUNREACH:     return Errno::enetunreach;
        case WSAENETRESET:       return Errno::enetreset;
        case WSAECONNABORTED:    return Errno::econnaborted;
        case WSAECONNRESET:      return Errno::econnreset;
        case WSAENOBUFS:         return Errno::enobufs;
        case WSAEISCONN:         return Errno::eisconn;
        case WSAENOTCONN:        return Errno::enotconn;
        case WSAESHUTDOWN:       return Errno::epipe;
        case WSAETIMEDOUT:       return Errno::etimedout;
        case WSAECONNREFUSED:    return Errno::econnrefused;
        case WSAEHOSTDOWN:       return Errno::ehostdown;
        case WSAEHOSTUNREACH:    return Errno::ehostunreach;
        case WSAEACCES:          return Errno::eacces;
        case WSAEFAULT:          return Errno::efault;
        case WSAEINVAL:          return Errno::einval;
        case WSAEMFILE:          return Errno::emfile;
        case WSAEINTR:           return Errno::eintr;
        case WSAEBADF:           return Errno::ebadf;
        case WSAENAMETOOLONG:    return Errno::enametoolong;
        default:                 return Errno::eio;
    }
}
[[nodiscard]] inline std::int64_t fail() noexcept { return -std::int64_t(from_wsa(::WSAGetLastError())); }
[[nodiscard]] inline std::int64_t neg(Errno e) noexcept { return -std::int64_t(e); }

// -- families -------------------------------------------------------------------
[[nodiscard]] inline std::optional<int> af_to_host(std::uint16_t af) noexcept {
    switch (af) {
        case w::kAfUnspec: return AF_UNSPEC;
        case w::kAfUnix:   return AF_UNIX;
        case w::kAfInet:   return AF_INET;
        case w::kAfInet6:  return AF_INET6;
        default:           return std::nullopt;   // netlink, packet: EAFNOSUPPORT
    }
}
[[nodiscard]] inline std::uint16_t af_to_guest(int af) noexcept {
    switch (af) {
        case AF_UNIX:  return w::kAfUnix;
        case AF_INET:  return w::kAfInet;
        case AF_INET6: return w::kAfInet6;
        default:       return w::kAfUnspec;
    }
}

// -- AF_UNIX names ----------------------------------------------------------------
// Where a guest's unix socket lives on the host. Its rootfs path when that
// fits Windows' 108-byte sun_path; otherwise (and for Linux's abstract
// namespace, which a leading NUL marks) a short name in the temp directory
// derived from the guest name. Deterministic, so a bind and a later connect
// -- from any process of the guest -- arrive at the same place.
[[nodiscard]] inline std::string short_unix_path(std::string_view guest_key) {
    std::uint64_t h = 1469598103934665603ull;   // FNV-1a
    for (unsigned char c : guest_key) { h ^= c; h *= 1099511628211ull; }
    char tmp[MAX_PATH + 1]{};
    const DWORD n = ::GetTempPathA(MAX_PATH, tmp);
    std::string dir = n ? std::string{tmp, n} : std::string{"C:\\Windows\\Temp\\"};
    char name[40];
    std::snprintf(name, sizeof name, "lxs-%016llx", static_cast<unsigned long long>(h));
    return dir + name;
}

// A host sockaddr, as built from a guest one.
struct HostAddr {
    sockaddr_storage ss{};
    int len{0};
    std::string unix_guest;   // AF_UNIX: the guest's name for it (for getsockname)
};

// guest sockaddr bytes -> host. `unix_host` maps a guest unix path (or an
// abstract name, starting with '\0') to its host path.
template <class UnixHost>
[[nodiscard]] Result<HostAddr> addr_to_host(std::span<const std::byte> g, UnixHost&& unix_host) {
    HostAddr out;
    if (g.size() < 2) return err<HostAddr>(Errno::einval);
    std::uint16_t fam = 0;
    std::memcpy(&fam, g.data(), 2);
    switch (fam) {
        case w::kAfInet: {
            if (g.size() < sizeof(sockaddr_in)) return err<HostAddr>(Errno::einval);
            sockaddr_in s{};
            std::memcpy(&s, g.data(), sizeof s);
            s.sin_family = AF_INET;
            std::memcpy(&out.ss, &s, sizeof s);
            out.len = sizeof s;
            return ok(std::move(out));
        }
        case w::kAfInet6: {
            if (g.size() < 24) return err<HostAddr>(Errno::einval);   // SIN6_LEN_RFC2133
            sockaddr_in6 s{};
            std::memcpy(&s, g.data(), std::min(g.size(), sizeof s));
            s.sin6_family = AF_INET6;
            std::memcpy(&out.ss, &s, sizeof s);
            out.len = sizeof s;
            return ok(std::move(out));
        }
        case w::kAfUnix: {
            std::string name{reinterpret_cast<const char*>(g.data()) + 2, g.size() - 2};
            const bool abstract = !name.empty() && name.front() == '\0';
            if (!abstract) name = name.substr(0, name.find('\0'));
            if (name.empty()) return err<HostAddr>(Errno::einval);   // autobind: unsupported
            const std::string host = unix_host(name);
            sockaddr_un s{};
            s.sun_family = AF_UNIX;
            if (host.size() >= sizeof s.sun_path) return err<HostAddr>(Errno::enametoolong);
            std::memcpy(s.sun_path, host.data(), host.size());
            std::memcpy(&out.ss, &s, sizeof s);
            out.len = int(offsetof(sockaddr_un, sun_path) + host.size() + 1);
            out.unix_guest = std::move(name);
            return ok(std::move(out));
        }
        default:
            return err<HostAddr>(Errno::eafnosupport);
    }
}

// host sockaddr -> guest bytes. A unix socket's address is reported as the
// guest name it was bound with (`unix_guest`), never as a host path.
[[nodiscard]] inline std::vector<std::byte> addr_to_guest(const sockaddr* sa, int len,
                                                          std::string_view unix_guest = {}) {
    std::vector<std::byte> out;
    if (!sa || len < 2) return out;
    auto put = [&](const void* p, std::size_t n) {
        out.resize(n);
        std::memcpy(out.data(), p, n);
    };
    switch (sa->sa_family) {
        case AF_INET: {
            sockaddr_in s{};
            std::memcpy(&s, sa, sizeof s);
            put(&s, sizeof s);
            break;
        }
        case AF_INET6: {
            sockaddr_in6 s{};
            std::memcpy(&s, sa, std::min<std::size_t>(std::size_t(len), sizeof s));
            put(&s, 28);
            break;
        }
        case AF_UNIX: {
            // sa_family_t, then the name; an unnamed socket is just the family.
            out.resize(2 + unix_guest.size() + (unix_guest.empty() || unix_guest.front() == '\0' ? 0 : 1));
            std::memcpy(out.data() + 2, unix_guest.data(), unix_guest.size());
            break;
        }
        default:
            return out;
    }
    const std::uint16_t fam = af_to_guest(sa->sa_family);
    std::memcpy(out.data(), &fam, 2);
    return out;
}

// -- socket options -----------------------------------------------------------------
// How a Linux option is expressed on Winsock: level, name, and the shape of
// its value when the two disagree.
struct HostOpt {
    enum class Shape { integer, linger, timeval_ms, keepalive_secs };
    int level, name;
    Shape shape{Shape::integer};
};
// Linux TCP_KEEPIDLE/INTVL/CNT and IPV6_V6ONLY, by their Windows numbers
// (ws2ipdef.h; MinGW's headers lack some).
inline constexpr int kWinTcpKeepalive = 3, kWinTcpKeepcnt = 16, kWinTcpKeepintvl = 17, kWinIpv6V6only = 27;

[[nodiscard]] inline std::optional<HostOpt> opt_to_host(int level, int name) noexcept {
    using S = HostOpt::Shape;
    if (level == w::kSolSocket) {
        switch (static_cast<w::SockOpt>(name)) {
            case w::SockOpt::reuseaddr: return HostOpt{SOL_SOCKET, SO_REUSEADDR};
            case w::SockOpt::type:      return HostOpt{SOL_SOCKET, SO_TYPE};
            case w::SockOpt::error:     return HostOpt{SOL_SOCKET, SO_ERROR};
            case w::SockOpt::dontroute: return HostOpt{SOL_SOCKET, SO_DONTROUTE};
            case w::SockOpt::broadcast: return HostOpt{SOL_SOCKET, SO_BROADCAST};
            case w::SockOpt::sndbuf: case w::SockOpt::sndbufforce:
                return HostOpt{SOL_SOCKET, SO_SNDBUF};
            case w::SockOpt::rcvbuf: case w::SockOpt::rcvbufforce:
                return HostOpt{SOL_SOCKET, SO_RCVBUF};
            case w::SockOpt::keepalive: return HostOpt{SOL_SOCKET, SO_KEEPALIVE};
            case w::SockOpt::oobinline: return HostOpt{SOL_SOCKET, SO_OOBINLINE};
            case w::SockOpt::linger:    return HostOpt{SOL_SOCKET, SO_LINGER, S::linger};
            case w::SockOpt::rcvtimeo:  return HostOpt{SOL_SOCKET, SO_RCVTIMEO, S::timeval_ms};
            case w::SockOpt::sndtimeo:  return HostOpt{SOL_SOCKET, SO_SNDTIMEO, S::timeval_ms};
            case w::SockOpt::acceptconn:return HostOpt{SOL_SOCKET, SO_ACCEPTCONN};
            default: return std::nullopt;
        }
    }
    if (level == int(w::kIpprotoTcp)) {
        switch (static_cast<w::TcpOpt>(name)) {
            case w::TcpOpt::nodelay:   return HostOpt{IPPROTO_TCP, TCP_NODELAY};
            case w::TcpOpt::keepidle:  return HostOpt{IPPROTO_TCP, kWinTcpKeepalive};
            case w::TcpOpt::keepintvl: return HostOpt{IPPROTO_TCP, kWinTcpKeepintvl};
            case w::TcpOpt::keepcnt:   return HostOpt{IPPROTO_TCP, kWinTcpKeepcnt};
            default: return std::nullopt;
        }
    }
    if (level == int(w::kIpprotoIp)) {
        switch (static_cast<w::IpOpt>(name)) {
            case w::IpOpt::tos: return HostOpt{IPPROTO_IP, IP_TOS};
            case w::IpOpt::ttl: return HostOpt{IPPROTO_IP, IP_TTL};
            default: return std::nullopt;
        }
    }
    if (level == int(w::kIpprotoIpv6)) {
        switch (static_cast<w::Ipv6Opt>(name)) {
            case w::Ipv6Opt::v6only:       return HostOpt{IPPROTO_IPV6, kWinIpv6V6only};
            case w::Ipv6Opt::unicast_hops: return HostOpt{IPPROTO_IPV6, IPV6_UNICAST_HOPS};
            default: return std::nullopt;
        }
    }
    return std::nullopt;
}

// -- readiness ------------------------------------------------------------------
// Linux poll(2) bits for one socket, now (no waiting).
inline constexpr std::int16_t kPollIn = 0x1, kPollOut = 0x4, kPollErr = 0x8, kPollHup = 0x10,
                              kPollRdNorm = 0x40, kPollWrNorm = 0x100, kPollRdHup = 0x2000;

[[nodiscard]] inline std::int16_t ready(SOCKET s, std::int16_t want) noexcept {
    WSAPOLLFD p{};
    p.fd = s;
    // WSAPoll rejects POLLPRI and anything but these in `events`.
    if (want & (kPollIn | kPollRdNorm | kPollRdHup)) p.events |= POLLRDNORM;
    if (want & (kPollOut | kPollWrNorm)) p.events |= POLLWRNORM;
    if (::WSAPoll(&p, 1, 0) <= 0) return 0;
    std::int16_t r = 0;
    if (p.revents & (POLLRDNORM | POLLRDBAND)) r |= std::int16_t(want & (kPollIn | kPollRdNorm));
    if (p.revents & POLLWRNORM) r |= std::int16_t(want & (kPollOut | kPollWrNorm));
    if (p.revents & POLLERR) r |= kPollErr;
    if (p.revents & POLLHUP) r |= std::int16_t(kPollHup | (want & (kPollIn | kPollRdNorm | kPollRdHup)));
    if (p.revents & POLLNVAL) r |= 0x20;
    return r;
}

// Wait until `s` can read (or write), honouring a guest that must not block
// and the task's interrupt event. Slices of 20 ms: select() returns at once
// when the socket is ready, so the slice only bounds how late a signal is
// noticed, never how late data is.
enum class Wait { ready, again, intr, timeout };
[[nodiscard]] inline Wait wait(SOCKET s, bool write, bool nonblock, HANDLE interrupt,
                               std::int64_t timeout_ms = -1) noexcept {
    if (nonblock) return Wait::again;
    const ULONGLONG start = ::GetTickCount64();
    for (;;) {
        fd_set rs, ws, es;
        FD_ZERO(&rs);
        FD_ZERO(&ws);
        FD_ZERO(&es);
        FD_SET(s, write ? &ws : &rs);
        FD_SET(s, &es);
        timeval tv{0, 20'000};
        if (::select(0, &rs, &ws, &es, &tv) != 0) return Wait::ready;   // ready, or an error to report
        if (interrupt && ::WaitForSingleObject(interrupt, 0) == WAIT_OBJECT_0) return Wait::intr;
        if (timeout_ms >= 0 && std::int64_t(::GetTickCount64() - start) >= timeout_ms) return Wait::timeout;
    }
}

}  // namespace lx::runtime::wnet

#endif  // _WIN32 && x86-64
