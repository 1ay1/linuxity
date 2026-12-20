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

#include <cstdint>

namespace lx::abi::wire {

// sa_family_t values (the first two bytes of every sockaddr, little-endian
// on every guest arch linuxity runs).
inline constexpr std::uint16_t kAfUnix    = 1;
inline constexpr std::uint16_t kAfInet    = 2;
inline constexpr std::uint16_t kAfInet6   = 10;
inline constexpr std::uint16_t kAfNetlink = 16;
inline constexpr std::uint16_t kAfPacket  = 17;

// socket(2) types (low bits of the type argument; CLOEXEC/NONBLOCK ride in
// the high bits -- abi/wire/fd_flags.hpp).
inline constexpr std::uint32_t kSockStream = 1;
inline constexpr std::uint32_t kSockDgram  = 2;

// IPPROTO_* (protocol numbers are IANA's, so these agree on every host).
inline constexpr std::uint32_t kIpprotoTcp = 6;
inline constexpr std::uint32_t kIpprotoUdp = 17;

static_assert(kAfInet6 == 10, "Linux's AF_INET6; Darwin's is 30 and Windows' 23");

} // namespace lx::abi::wire
