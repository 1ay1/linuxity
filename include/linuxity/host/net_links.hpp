// The host's network links, where it won't say what they are.
//
// Android's SELinux refuses an app RTM_GETLINK, /proc/net, /sys/class/net and
// the hardware address ioctl, and with them every way a Linux program has to
// learn what interfaces there are. It does answer the older ioctls about one
// interface at a time (name, flags, MTU, queue length), and rtnetlink about
// addresses, routes and queueing. That is enough to describe the links as the
// kernel would; what is missing is noted where it is made up.
#pragma once

#if defined(__linux__)

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <arpa/inet.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include "linuxity/kernel/rtnl.hpp"

namespace lx::host::net {

using kernel::rtnl::Bytes;
using kernel::rtnl::Link;
using kernel::rtnl::View;

struct Fd {
    int fd;
    explicit Fd(int f) noexcept : fd{f} {}
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    ~Fd() { if (fd >= 0) ::close(fd); }
};

// One rtnetlink request, and the messages that answer it. Nothing if the host
// refuses it, or says it is an error.
[[nodiscard]] inline std::optional<Bytes> ask(const std::uint8_t* req, std::size_t len) {
    struct Head { std::uint32_t len; std::uint16_t type, flags; std::uint32_t seq, pid; };
    static_assert(sizeof(Head) == 16);
    const Fd s{::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0 /*NETLINK_ROUTE*/)};
    if (s.fd < 0 || len < sizeof(Head)) return std::nullopt;
    const timeval patience{0, 500'000};
    (void)::setsockopt(s.fd, SOL_SOCKET, SO_RCVTIMEO, &patience, sizeof patience);
    std::vector<std::uint8_t> q(req, req + len);
    Head h;
    std::memcpy(&h, q.data(), sizeof h);
    h.flags = static_cast<std::uint16_t>(h.flags & ~4u);   // (acknowledging it is not the host's to do)
    h.pid = 0;
    std::memcpy(q.data(), &h, sizeof h);
    if (::send(s.fd, q.data(), q.size(), 0) != static_cast<ssize_t>(q.size())) return std::nullopt;
    const bool dump = (h.flags & 0x300) != 0;
    Bytes out;
    std::vector<std::uint8_t> b(65536);
    for (;;) {
        const ssize_t n = ::recv(s.fd, b.data(), b.size(), 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return std::nullopt;
        for (std::size_t at = 0; at + sizeof(Head) <= static_cast<std::size_t>(n);) {
            Head m;
            std::memcpy(&m, &b[at], sizeof m);
            if (m.len < sizeof m || m.len > static_cast<std::size_t>(n) - at) break;
            if (m.type == 3 /*DONE*/) return out;
            if (m.type == 2 /*ERROR*/) return std::nullopt;
            out.insert(out.end(), b.begin() + static_cast<std::ptrdiff_t>(at), b.begin() + static_cast<std::ptrdiff_t>(at + m.len));
            out.resize((out.size() + 3) & ~std::size_t{3});
            at += (m.len + std::size_t{3}) & ~std::size_t{3};
        }
        if (!dump) return out;
    }
}

[[nodiscard]] inline Bytes dump(std::uint16_t type, std::uint8_t family) {
    std::array<std::uint8_t, 28> q{};
    const std::uint32_t len = q.size(), seq = 1;
    const std::uint16_t flags = 0x301;   // REQUEST | DUMP
    std::memcpy(q.data(), &len, 4);
    std::memcpy(q.data() + 4, &type, 2);
    std::memcpy(q.data() + 6, &flags, 2);
    std::memcpy(q.data() + 8, &seq, 4);
    q[16] = family;
    return ask(q.data(), q.size()).value_or(Bytes{});
}

// f(message, its length) for each message in `b`.
template <class F>
inline void each(const Bytes& b, F&& f) {
    for (std::size_t at = 0; at + 16 <= b.size();) {
        std::uint32_t n = 0;
        std::memcpy(&n, &b[at], 4);
        if (n < 16 || n > b.size() - at) return;
        f(&b[at], static_cast<std::size_t>(n));
        at += (n + std::size_t{3}) & ~std::size_t{3};
    }
}

struct Addr { std::uint32_t index; std::uint8_t family, plen, scope; std::uint32_t flags; std::array<std::uint8_t, 16> ip; };
[[nodiscard]] inline std::vector<Addr> addresses() {
    std::vector<Addr> out;
    each(dump(22 /*GETADDR*/, 0), [&](const std::uint8_t* m, std::size_t n) {
        if (n < 24) return;
        Addr a{0, m[16], m[17], m[19], m[18], {}};
        std::memcpy(&a.index, m + 20, 4);
        kernel::rtnl::detail::attrs(m, 24, n, [&](std::uint16_t type, std::size_t at, std::size_t len) {
            // LOCAL where there is one: ADDRESS is a point-to-point link's far end
            if (((type == 1 && a.family == AF_INET6) || type == 2) && len <= 16) std::memcpy(a.ip.data(), m + at, len);
            if (type == 8 /*FLAGS*/ && len >= 4) std::memcpy(&a.flags, m + at, 4);
        });
        out.push_back(a);
    });
    return out;
}

struct Route { std::uint8_t family, dst_len, type; std::uint32_t table, oif, metric; std::array<std::uint8_t, 16> dst, via; bool has_via; };
[[nodiscard]] inline std::vector<Route> routes(std::uint8_t family) {
    std::vector<Route> out;
    each(dump(26 /*GETROUTE*/, family), [&](const std::uint8_t* m, std::size_t n) {
        if (n < 28) return;
        Route r{m[16], m[17], m[16 + 7], kernel::rtnl::detail::table_of(m, n), 0, 0, {}, {}, false};
        kernel::rtnl::detail::attrs(m, 28, n, [&](std::uint16_t type, std::size_t at, std::size_t len) {
            if (type == 1 && len <= 16) std::memcpy(r.dst.data(), m + at, len);
            if (type == 5 && len <= 16) { std::memcpy(r.via.data(), m + at, len); r.has_via = true; }
            if (type == 4 && len >= 4) std::memcpy(&r.oif, m + at, 4);
            if (type == 6 && len >= 4) std::memcpy(&r.metric, m + at, 4);
        });
        out.push_back(r);
    });
    return out;
}

// The address a packet to the internet would leave from.
[[nodiscard]] inline std::optional<Addr> way_out(const std::vector<Addr>& all, std::uint8_t family) {
    const Fd s{::socket(family, SOCK_DGRAM | SOCK_CLOEXEC, 0)};
    if (s.fd < 0) return std::nullopt;
    sockaddr_storage to{}, from{};
    socklen_t n = 0;
    if (family == AF_INET) {
        auto* in = reinterpret_cast<sockaddr_in*>(&to);
        in->sin_family = AF_INET;
        in->sin_port = htons(53);
        (void)::inet_pton(AF_INET, "8.8.8.8", &in->sin_addr);
        n = sizeof *in;
    } else {
        auto* in = reinterpret_cast<sockaddr_in6*>(&to);
        in->sin6_family = AF_INET6;
        in->sin6_port = htons(53);
        (void)::inet_pton(AF_INET6, "2001:4860:4860::8888", &in->sin6_addr);
        n = sizeof *in;
    }
    socklen_t got = sizeof from;
    // (nothing is sent: connecting a datagram socket only looks up the route)
    if (::connect(s.fd, reinterpret_cast<const sockaddr*>(&to), n) != 0 ||
        ::getsockname(s.fd, reinterpret_cast<sockaddr*>(&from), &got) != 0)
        return std::nullopt;
    const void* const ip = family == AF_INET ? static_cast<const void*>(&reinterpret_cast<const sockaddr_in*>(&from)->sin_addr)
                                             : static_cast<const void*>(&reinterpret_cast<const sockaddr_in6*>(&from)->sin6_addr);
    for (const Addr& a : all)
        if (a.family == family && std::memcmp(a.ip.data(), ip, family == AF_INET ? 4 : 16) == 0) return a;
    return std::nullopt;
}

// The table the host's routes for that network are in: the main one, or the
// one Android keeps for each of its networks.
[[nodiscard]] inline std::uint32_t main_table(const std::vector<Addr>& all) {
    for (const std::uint8_t family : {std::uint8_t{AF_INET}, std::uint8_t{AF_INET6}})
        if (const auto a = way_out(all, family)) {
            std::uint32_t t = 0;
            for (const Route& r : routes(family))
                if (r.dst_len == 0 && r.type == 1 /*UNICAST*/ && r.oif == a->index && (t == 0 || r.table == 254)) t = r.table;
            if (t) return t;
        }
    return 254;
}

[[nodiscard]] inline std::vector<Link> links(const std::vector<Addr>& addrs) {
    std::vector<Link> out;
    const Fd s{::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0)};
    if (s.fd < 0) return {kernel::rtnl::loopback()};
    // Interfaces are numbered as they come, and a number isn't used again. So
    // look past the last one that has an address for as many as a phone's
    // modem brings in one go.
    std::uint32_t last = 32;
    for (const Addr& a : addrs) last = std::max(last, a.index);
    for (std::uint32_t i = 1; i <= last + 32 && i < 65536; ++i) {
        ::ifreq q{};
        q.ifr_ifindex = static_cast<int>(i);
        if (::ioctl(s.fd, SIOCGIFNAME, &q) != 0) continue;
        last = std::max(last, i);
        Link l;
        l.index = i;
        l.name.assign(q.ifr_name, ::strnlen(q.ifr_name, IFNAMSIZ));
        const auto get = [&](auto request) {
            ::ifreq r{};
            std::memcpy(r.ifr_name, l.name.data(), std::min<std::size_t>(l.name.size(), IFNAMSIZ - 1));
            if (::ioctl(s.fd, request, &r) != 0) r = {};
            return r;
        };
        l.flags = static_cast<std::uint16_t>(get(SIOCGIFFLAGS).ifr_flags);
        if (l.flags & kernel::rtnl::kRunning) l.flags |= kernel::rtnl::kLowerUp;
        l.mtu = static_cast<std::uint32_t>(std::max(0, get(SIOCGIFMTU).ifr_mtu));
        l.qlen = static_cast<std::uint32_t>(std::max(0, get(0x8942 /*SIOCGIFTXQLEN*/).ifr_qlen));
        if (const ::ifreq hw = get(SIOCGIFHWADDR); hw.ifr_hwaddr.sa_family || (l.flags & kernel::rtnl::kLoopback)) {
            l.type = hw.ifr_hwaddr.sa_family ? hw.ifr_hwaddr.sa_family : 772;
            std::memcpy(l.mac.data(), hw.ifr_hwaddr.sa_data, 6);
        } else if (l.flags & kernel::rtnl::kBroadcast) {
            // Ethernet, whose address the host won't tell. An address made
            // from it says what it is; else it is what Android tells apps.
            l.mac = {0x02, 0, 0, 0, 0, 0};
            for (const Addr& a : addrs)
                if (a.index == i && a.family == AF_INET6 && a.ip[0] == 0xfe && a.ip[1] == 0x80 && a.ip[11] == 0xff && a.ip[12] == 0xfe)
                    l.mac = {static_cast<std::uint8_t>(a.ip[8] ^ 2), a.ip[9], a.ip[10], a.ip[13], a.ip[14], a.ip[15]};
        } else {
            l.type = 65534;   // ARPHRD_NONE: a modem's or a tunnel's
        }
        out.push_back(std::move(l));
    }
    // What each has sent, from the queue it goes through. What it received the
    // host tells nobody.
    each(dump(38 /*GETQDISC*/, 0), [&](const std::uint8_t* m, std::size_t n) {
        if (n < 36) return;
        std::uint32_t t[4];   // tcmsg: family, index, handle, parent
        std::memcpy(t, m + 16, sizeof t);
        if (t[3] != 0xffffffffu /*TC_H_ROOT*/) return;
        for (Link& l : out)
            if (l.index == t[1])
                kernel::rtnl::detail::attrs(m, 36, n, [&](std::uint16_t type, std::size_t at, std::size_t len) {
                    if (type != 3 /*TCA_STATS*/ || len < 16) return;
                    std::uint32_t p[2];
                    std::memcpy(&l.tx_bytes, m + at, 8);
                    std::memcpy(p, m + at + 8, 8);
                    l.tx_packets = p[0];
                    l.tx_dropped = p[1];
                });
    });
    return out;
}

// Does the host keep its links to itself? (LINUXITY_EMULATE_RTNL says it does.)
[[nodiscard]] inline bool hidden() {
    static const bool yes = [] {
        if (std::getenv("LINUXITY_EMULATE_RTNL")) return true;
        const Fd s{::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0)};
        if (s.fd < 0) return errno == EACCES || errno == EPERM;
        struct { std::uint32_t len; std::uint16_t type, flags; std::uint32_t seq, pid, info[4]; } q{32, 18 /*GETLINK*/, 1, 1, 0, {0, 1, 0, 0}};
        return ::send(s.fd, &q, sizeof q, MSG_DONTWAIT) < 0 && (errno == EACCES || errno == EPERM);
    }();
    return yes;
}

// Is a file's ioctl refused by the kind of request it is, before its file
// system hears of it? (FICLONE of nothing is EBADF.)
[[nodiscard]] inline bool clone_refused() {
    static const bool yes = [] {
        const Fd exe{::open("/proc/self/exe", O_RDONLY | O_CLOEXEC)};
        return exe.fd >= 0 && ::ioctl(exe.fd, 0x40049409 /*FICLONE*/, -1) != 0 && errno == EACCES;
    }();
    return yes;
}

// The links and routes as they are now. One question tends to come as several
// (`ip addr` asks for the links, then the addresses), so an answer holds for a
// moment.
[[nodiscard]] inline const View& view() {
    static std::mutex mu;
    static View v;
    static std::chrono::steady_clock::time_point at{};
    const std::lock_guard lk{mu};
    const auto now = std::chrono::steady_clock::now();
    if (v.links.empty() || now - at > std::chrono::milliseconds{500}) {
        const auto addrs = addresses();
        v.links = links(addrs);
        v.main_table = main_table(addrs);
        v.host = ask;
        at = now;
    }
    return v;
}
[[nodiscard]] inline const Link* link_named(const View& v, std::string_view name) {
    for (const Link& l : v.links)
        if (l.name == name) return &l;
    return nullptr;
}

// -- /proc/net, of the same --------------------------------------------------

inline constexpr std::string_view kFiles[] = {
    "arp", "dev", "if_inet6", "ipv6_route", "raw", "raw6", "route", "tcp", "tcp6", "udp", "udp6", "unix"};

[[nodiscard]] inline std::string hex(const std::array<std::uint8_t, 16>& a) {
    char b[33];
    for (std::size_t i = 0; i < 16; ++i) std::snprintf(b + i * 2, 3, "%02x", a[i]);
    return b;
}

[[nodiscard]] inline std::string dev_text(const View& v) {
    std::string out = "Inter-|   Receive                                                |  Transmit\n"
                      " face |bytes    packets errs drop fifo frame compressed multicast|"
                      "bytes    packets errs drop fifo colls carrier compressed\n";
    char b[320];
    for (const Link& l : v.links) {
        std::snprintf(b, sizeof b, "%6s: %7llu %7llu %4u %4u %4u %5u %10u %9u %8llu %7llu %4u %4llu %4u %5u %7u %10u\n", l.name.c_str(),
                      static_cast<unsigned long long>(l.rx_bytes), static_cast<unsigned long long>(l.rx_packets), 0u, 0u, 0u, 0u, 0u, 0u,
                      static_cast<unsigned long long>(l.tx_bytes), static_cast<unsigned long long>(l.tx_packets), 0u,
                      static_cast<unsigned long long>(l.tx_dropped), 0u, 0u, 0u, 0u);
        out += b;
    }
    return out;
}

[[nodiscard]] inline std::string name_of(const View& v, std::uint32_t index) {
    for (const Link& l : v.links)
        if (l.index == index) return l.name;
    return "*";
}

[[nodiscard]] inline std::string addr6_text(const View& v) {
    std::string out;
    char b[128];
    for (const Addr& a : addresses())
        if (a.family == AF_INET6) {
            // the file has the address's kind (IPV6_ADDR_*), not its scope number
            const unsigned scope = a.scope == 254 ? 0x10 : a.scope == 253 ? 0x20 : a.scope == 200 ? 0x40 : 0;
            std::snprintf(b, sizeof b, "%s %02x %02x %02x %02x %8s\n", hex(a.ip).c_str(), a.index, a.plen, scope, a.flags & 0xff, name_of(v, a.index).c_str());
            out += b;
        }
    return out;
}

[[nodiscard]] inline std::string route_text(const View& v) {
    // (each line is padded to 127 columns, as the kernel's are)
    const auto line = [](std::string s) { s.resize(std::max<std::size_t>(s.size(), 127), ' '); return s + "\n"; };
    std::string out = line("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT");
    char b[192];
    for (const Route& r : routes(AF_INET)) {
        if (r.table != v.main_table || r.type != 1) continue;
        std::uint32_t dst = 0, via = 0;
        std::memcpy(&dst, r.dst.data(), 4);
        std::memcpy(&via, r.via.data(), 4);
        const std::uint32_t mask = r.dst_len ? htonl(~std::uint32_t{0} << (32 - r.dst_len)) : 0;
        const unsigned flags = 1u /*UP*/ | (r.has_via ? 2u /*GATEWAY*/ : 0u) | (r.dst_len == 32 ? 4u /*HOST*/ : 0u);
        std::snprintf(b, sizeof b, "%s\t%08X\t%08X\t%04X\t%d\t%u\t%u\t%08X\t%d\t%u\t%u", name_of(v, r.oif).c_str(), dst, via, flags, 0, 0u,
                      r.metric, mask, 0, 0u, 0u);
        out += line(b);
    }
    return out;
}

[[nodiscard]] inline std::string route6_text(const View& v) {
    std::string out;
    char b[256];
    for (const Route& r : routes(AF_INET6)) {
        if (r.table != v.main_table && r.table != 255) continue;
        const unsigned flags = 1u | (r.has_via ? 2u : 0u) | (r.dst_len == 128 ? 4u : 0u) | (r.type == 2 /*LOCAL*/ ? 0x80000000u : 0u);
        std::snprintf(b, sizeof b, "%s %02x %032x %02x %s %08x %08x %08x %08x %8s\n", hex(r.dst).c_str(), r.dst_len, 0, 0,
                      hex(r.via).c_str(), r.metric, 1u, 0u, flags, name_of(v, r.oif).c_str());
        out += b;
    }
    return out;
}

// A socket a guest process has open, as the tables list it.
struct Sock {
    int family{0}, type{0}, state{7}, protocol{0};
    std::uint64_t inode{0};
    std::uint32_t uid{0}, rx{0}, tx{0};
    sockaddr_storage local{}, peer{};
    socklen_t local_len{0};
};

[[nodiscard]] inline std::optional<Sock> describe(int fd) {
    Sock s;
    const auto opt = [&](int name, int& v) { socklen_t n = sizeof v; return ::getsockopt(fd, SOL_SOCKET, name, &v, &n) == 0; };
    if (!opt(SO_DOMAIN, s.family) || !opt(SO_TYPE, s.type)) return std::nullopt;
    if (s.family != AF_INET && s.family != AF_INET6 && s.family != AF_UNIX) return std::nullopt;
    (void)opt(SO_PROTOCOL, s.protocol);
    s.local_len = sizeof s.local;
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&s.local), &s.local_len) != 0) s.local_len = 0;
    socklen_t n = sizeof s.peer;
    const bool connected = ::getpeername(fd, reinterpret_cast<sockaddr*>(&s.peer), &n) == 0;
    int listening = 0;
    (void)opt(SO_ACCEPTCONN, listening);
    int v = 0;
    if (!listening && ::ioctl(fd, FIONREAD, &v) == 0 && v > 0) s.rx = static_cast<std::uint32_t>(v);
    if (!listening && ::ioctl(fd, TIOCOUTQ, &v) == 0 && v > 0) s.tx = static_cast<std::uint32_t>(v);
    if (s.family == AF_UNIX) {
        s.state = connected ? 3 /*SS_CONNECTED*/ : 1;
        if (listening) s.protocol = 0x10000;   // __SO_ACCEPTCON, in the Flags column
    } else if (s.type == SOCK_STREAM) {
        std::array<std::uint8_t, 256> info{};  // tcp_info: the state is its first byte
        n = info.size();
        s.state = ::getsockopt(fd, IPPROTO_TCP, 11 /*TCP_INFO*/, info.data(), &n) == 0 ? info[0] : listening ? 10 : connected ? 1 : 7;
    } else {
        s.state = connected ? 1 : 7;
    }
    return s;
}

[[nodiscard]] inline std::string sock_text(std::string_view which, const std::vector<Sock>& all) {
    const bool six = which.ends_with('6');
    const std::string_view kind = six ? which.substr(0, which.size() - 1) : which;
    const int type = kind == "tcp" ? SOCK_STREAM : kind == "udp" ? SOCK_DGRAM : SOCK_RAW;
    std::string out;
    char b[512];
    if (which == "unix") {
        out = "Num       RefCount Protocol Flags    Type St Inode Path\n";
        for (const Sock& s : all) {
            if (s.family != AF_UNIX) continue;
            std::snprintf(b, sizeof b, "%016llx: %08X %08X %08X %04X %02X %5llu", 0ull, 2u, 0u, static_cast<unsigned>(s.protocol),
                          static_cast<unsigned>(s.type), static_cast<unsigned>(s.state), static_cast<unsigned long long>(s.inode));
            out += b;
            const auto* un = reinterpret_cast<const char*>(&s.local) + 2;
            if (s.local_len > 3) {
                const std::size_t n = s.local_len - 2u;
                out += ' ';
                if (un[0]) out.append(un, ::strnlen(un, n));
                else for (std::size_t i = 0; i < n; ++i) out += un[i] ? un[i] : '@';
            }
            out += '\n';
        }
        return out;
    }
    const auto line = [&](std::string s) { if (!six) s.resize(std::max<std::size_t>(s.size(), 149), ' '); return s + "\n"; };
    out = six ? "  sl  local_address                         remote_address                        "
                "st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
              : line("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode");
    const auto end = [&](const sockaddr_storage& a) {
        char t[48];
        if (six) {
            std::array<std::uint32_t, 4> w{};
            const auto* in = reinterpret_cast<const sockaddr_in6*>(&a);
            std::memcpy(w.data(), &in->sin6_addr, 16);
            std::snprintf(t, sizeof t, "%08X%08X%08X%08X:%04X", w[0], w[1], w[2], w[3], ntohs(in->sin6_port));
        } else {
            std::uint32_t w = 0;
            const auto* in = reinterpret_cast<const sockaddr_in*>(&a);
            std::memcpy(&w, &in->sin_addr, 4);
            std::snprintf(t, sizeof t, "%08X:%04X", w, ntohs(in->sin_port));
        }
        return std::string{t};
    };
    int sl = 0;
    for (const Sock& s : all) {
        if (s.family != (six ? AF_INET6 : AF_INET) || s.type != type) continue;
        // (a socket that is neither bound nor connected is in no table)
        const std::uint16_t port = six ? reinterpret_cast<const sockaddr_in6*>(&s.local)->sin6_port : reinterpret_cast<const sockaddr_in*>(&s.local)->sin_port;
        if (!port && type != SOCK_RAW) continue;
        std::snprintf(b, sizeof b, "%4d: %s %s %02X %08X:%08X %02X:%08X %08X %5u %8d %llu 1 0000000000000000 100 0 0 10 0", sl++,
                      end(s.local).c_str(), end(s.peer).c_str(), static_cast<unsigned>(s.state), s.tx, s.rx, 0u, 0u, 0u, s.uid, 0,
                      static_cast<unsigned long long>(s.inode));
        out += line(b);
    }
    return out;
}

} // namespace lx::host::net

#endif
