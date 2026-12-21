// linuxity/abi/wire/socket.hpp
//
// The guest's socket families, types and protocols, as Linux numbers them.
//
// WHY THIS FILE EXISTS. The dispatcher read guest sockaddrs against the
// HOST's AF_INET and asked the host socket's SO_TYPE against the host's
// SOCK_STREAM, while do_socket spelled the same families as local literals
// (kAfInet = 2, kAfInet6 = 10). The host macros only matched by luck:
// AF_INET6 is 10 on Linux, 30 on Darwin and 23 on Windows. A sockaddr the
// guest wrote is guest ABI, and is read with these.
#pragma once

#include <cstddef>
#include <cstdint>

namespace lx::abi::wire {

// sa_family_t values (the first two bytes of every sockaddr, little-endian
// on every guest arch linuxity runs).
inline constexpr std::uint16_t kAfUnspec  = 0;
inline constexpr std::uint16_t kAfUnix    = 1;
inline constexpr std::uint16_t kAfInet    = 2;
inline constexpr std::uint16_t kAfInet6   = 10;
inline constexpr std::uint16_t kAfNetlink = 16;
inline constexpr std::uint16_t kAfPacket  = 17;

// socket(2) types (low bits of the type argument; CLOEXEC/NONBLOCK ride in
// the high bits -- abi/wire/fd_flags.hpp).
inline constexpr std::uint32_t kSockStream    = 1;
inline constexpr std::uint32_t kSockDgram     = 2;
inline constexpr std::uint32_t kSockRaw       = 3;
inline constexpr std::uint32_t kSockSeqpacket = 5;
inline constexpr std::uint32_t kSockTypeMask  = 0xf;
// SOCK_NONBLOCK / SOCK_CLOEXEC are abi/wire/fd_flags.hpp's (they ARE the
// O_ flags), so they are not repeated here.

// IPPROTO_* (protocol numbers are IANA's, so these agree on every host).
inline constexpr std::uint32_t kIpprotoIp   = 0;
inline constexpr std::uint32_t kIpprotoTcp  = 6;
inline constexpr std::uint32_t kIpprotoUdp  = 17;
inline constexpr std::uint32_t kIpprotoIpv6 = 41;

// setsockopt/getsockopt levels and names, Linux's numbering. Every host's
// own numbering differs (SOL_SOCKET is 0xffff on Darwin and Windows), so a
// backend translates FROM these, never passes them through.
inline constexpr std::int32_t kSolSocket = 1;
enum class SockOpt : std::int32_t {
    debug = 1, reuseaddr = 2, type = 3, error = 4, dontroute = 5, broadcast = 6, sndbuf = 7,
    rcvbuf = 8, keepalive = 9, oobinline = 10, linger = 13, reuseport = 15, passcred = 16,
    peercred = 17, rcvlowat = 18, sndlowat = 19, rcvtimeo = 20, sndtimeo = 21, acceptconn = 30,
    sndbufforce = 32, rcvbufforce = 33, protocol = 38, domain = 39,
};
enum class TcpOpt : std::int32_t {
    nodelay = 1, maxseg = 2, cork = 3, keepidle = 4, keepintvl = 5, keepcnt = 6, syncnt = 7,
    defer_accept = 9, info = 11, quickack = 12, congestion = 13, user_timeout = 18, fastopen = 23,
    fastopen_connect = 30,
};
enum class IpOpt : std::int32_t { tos = 1, ttl = 2, recverr = 11, mtu_discover = 10 };
enum class Ipv6Opt : std::int32_t { unicast_hops = 16, recverr = 25, v6only = 26, tclass = 67 };

// send/recv flags.
inline constexpr std::uint32_t kMsgOob      = 0x1;
inline constexpr std::uint32_t kMsgPeek     = 0x2;
inline constexpr std::uint32_t kMsgTrunc    = 0x20;
inline constexpr std::uint32_t kMsgDontwait = 0x40;
inline constexpr std::uint32_t kMsgWaitall  = 0x100;
inline constexpr std::uint32_t kMsgNosignal = 0x4000;

// struct sockaddr_un's path capacity.
inline constexpr std::size_t kSunPathMax = 108;

// struct msghdr (LP64): name, namelen, iov, iovlen, control, controllen, flags.
struct MsgHdr {
    std::uint64_t name{};
    std::uint32_t namelen{};
    std::uint32_t pad0{};
    std::uint64_t iov{};
    std::uint64_t iovlen{};
    std::uint64_t control{};
    std::uint64_t controllen{};
    std::int32_t  flags{};
    std::int32_t  pad1{};
};
static_assert(sizeof(MsgHdr) == 56, "struct msghdr is 56 bytes on LP64");
// struct mmsghdr: a msghdr and the byte count of its transfer.
struct MmsgHdr {
    MsgHdr hdr;
    std::uint32_t len{};
    std::uint32_t pad{};
};
static_assert(sizeof(MmsgHdr) == 64);

struct Linger { std::int32_t onoff{}, linger{}; };
struct SockTimeval { std::int64_t sec{}, usec{}; };
struct Ucred { std::int32_t pid{}; std::uint32_t uid{}, gid{}; };

static_assert(kAfInet6 == 10, "Linux's AF_INET6; Darwin's is 30 and Windows' 23");

} // namespace lx::abi::wire
