// src/host/win_dns.cpp -- host::dns_servers() on Windows (host/dns_servers.hpp).
//
// GetAdaptersAddresses, not GetNetworkParams: the latter reports IPv4 only
// and one adapter's list, so a machine whose resolver is an IPv6 router or a
// VPN adapter came back with the wrong servers or none.
#include "linuxity/host/dns_servers.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN 1
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>

#include <algorithm>
#include <vector>

namespace lx::host {

std::vector<std::string> dns_servers() {
    std::vector<std::string> out;
    ULONG len = 16 * 1024;
    std::vector<unsigned char> buf;
    ULONG r = ERROR_BUFFER_OVERFLOW;
    for (int tries = 0; tries < 3 && r == ERROR_BUFFER_OVERFLOW; ++tries) {
        buf.resize(len);
        r = ::GetAdaptersAddresses(AF_UNSPEC,
                                   GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_FRIENDLY_NAME,
                                   nullptr, reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data()), &len);
    }
    if (r != NO_ERROR) return out;
    for (auto* a = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data()); a; a = a->Next) {
        if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        for (auto* d = a->FirstDnsServerAddress; d; d = d->Next) {
            const sockaddr* sa = d->Address.lpSockaddr;
            char text[INET6_ADDRSTRLEN]{};
            if (sa->sa_family == AF_INET) {
                ::inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in*>(sa)->sin_addr, text, sizeof text);
            } else if (sa->sa_family == AF_INET6) {
                const auto* s6 = reinterpret_cast<const sockaddr_in6*>(sa);
                // fec0::/10 site-local defaults are what an adapter with no
                // configured v6 resolver reports: never a real server.
                if (s6->sin6_addr.s6_addr[0] == 0xfe && (s6->sin6_addr.s6_addr[1] & 0xc0) == 0xc0) continue;
                // A link-local address needs its zone, which resolv.conf
                // cannot carry for glibc: skip it rather than serve a dud.
                if (s6->sin6_addr.s6_addr[0] == 0xfe && (s6->sin6_addr.s6_addr[1] & 0xc0) == 0x80) continue;
                ::inet_ntop(AF_INET6, &s6->sin6_addr, text, sizeof text);
            } else {
                continue;
            }
            if (*text && std::find(out.begin(), out.end(), text) == out.end()) out.emplace_back(text);
        }
    }
    // glibc reads at most three (MAXNS).
    if (out.size() > 3) out.resize(3);
    return out;
}

}  // namespace lx::host
