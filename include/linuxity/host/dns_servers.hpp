// linuxity/host/dns_servers.hpp
//
// The host's DNS servers, from its network configuration, for hosts whose
// resolver is not a file.
//
// WHY. kernel/resolver.hpp's policy reads the host's /etc/resolv.conf, and
// Windows has none: its resolvers live per network adapter. Every guest
// lookup then went to the public fallback -- wrong behind a corporate or VPN
// resolver, and silent about it. This is the Windows answer to "what does
// the host use", fed into the SAME policy (choose_nameservers) every host
// runs, as one more source.
#pragma once

#include <string>
#include <vector>

namespace lx::host {

#if defined(_WIN32)
// The DNS servers of the host's adapters that are up, in order, without
// duplicates (src/host/win_dns.cpp). Empty if none can be enumerated.
[[nodiscard]] std::vector<std::string> dns_servers();
#else
// POSIX hosts publish theirs in /etc/resolv.conf, which the policy reads.
[[nodiscard]] inline std::vector<std::string> dns_servers() { return {}; }
#endif

}  // namespace lx::host
