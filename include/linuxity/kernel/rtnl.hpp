// linuxity/kernel/rtnl.hpp -- rtnetlink, as linuxity answers it.
//
// Two guests need it answered here:
//
//   * one on a host that keeps its links to itself. Android refuses an app
//     RTM_GETLINK and bind() on a netlink socket, so there is no getifaddrs()
//     in glibc or musl, no `ip`, no if_nameindex(). What the links are is
//     known by other means (host/net_links.hpp), and what the host does answer
//     (addresses, routes) is asked of it and passed on.
//   * one in a network namespace that is one on paper, where the host lets
//     nobody make them. linuxity cuts it off by refusing it sockets, and what
//     is left is a loopback interface nobody can use. Sandboxes still set it
//     up: bubblewrap gives `lo` its address and brings it up, and gives up if
//     it can't. So that holds still while `lo` is configured.
//
// Pure: bytes in, bytes out, as nl80211.hpp.
#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <initializer_list>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace lx::kernel::rtnl {

inline constexpr std::uint32_t kUp = 0x1, kBroadcast = 0x2, kLoopback = 0x8, kPointToPoint = 0x10, kRunning = 0x40, kLowerUp = 0x10000;

struct Link {
    std::uint32_t index{0}, flags{0}, mtu{0}, qlen{0};
    std::uint16_t type{1};                       // ARPHRD_*
    std::array<std::uint8_t, 6> mac{};
    std::string name;
    std::uint64_t rx_bytes{0}, rx_packets{0}, tx_bytes{0}, tx_packets{0}, tx_dropped{0};

    [[nodiscard]] bool has_mac() const noexcept { return type == 1 || type == 772; }
    [[nodiscard]] std::string_view operstate() const noexcept {
        return flags & kLoopback || !has_mac() ? "unknown" : flags & kRunning ? "up" : "down";
    }
};

[[nodiscard]] inline Link loopback() {
    Link l;
    l.index = 1;
    l.flags = kUp | kLoopback | kRunning | kLowerUp;
    l.mtu = 65536;
    l.qlen = 1000;
    l.type = 772;
    l.name = "lo";
    return l;
}

using Bytes = std::vector<std::uint8_t>;

// Whose links these are.
struct View {
    std::vector<Link> links;
    // Sends one request to the host and gives back what it says, the messages
    // alone; nothing if it refuses. None: a namespace on paper.
    std::function<std::optional<Bytes>(const std::uint8_t*, std::size_t)> host;
    // The host keeps the routes it uses in a table of their own (Android has
    // one for each network). This one reads as the main table.
    std::uint32_t main_table{254};
};

namespace detail {
inline constexpr std::uint16_t kError = 2, kDone = 3, kMulti = 2;
inline constexpr std::uint16_t kNewLink = 16, kGetLink = 18, kSetLink = 19, kNewAddr = 20, kGetAddr = 22, kNewRoute = 24, kGetRoute = 26,
                               kGetNeigh = 30, kNewRule = 32, kGetRule = 34;
struct Head { std::uint32_t len; std::uint16_t type, flags; std::uint32_t seq, pid; };

struct Out {
    Bytes b;
    void put(const void* p, std::size_t n) {
        const auto* c = static_cast<const std::uint8_t*>(p);
        b.insert(b.end(), c, c + n);
        b.resize((b.size() + 3) & ~std::size_t{3});
    }
    std::size_t open(std::uint16_t type, std::uint16_t flags, const Head& to, std::uint32_t pid) {
        const Head h{0, type, flags, to.seq, pid};
        const std::size_t at = b.size();
        put(&h, sizeof h);
        return at;
    }
    void close(std::size_t at) {
        const auto n = static_cast<std::uint32_t>(b.size() - at);
        std::memcpy(&b[at], &n, sizeof n);
    }
    void attr(std::uint16_t type, const void* p, std::size_t n) {
        const std::uint16_t h[2] = {static_cast<std::uint16_t>(4 + n), type};
        put(h, sizeof h);
        put(p, n);
    }
    void u32(std::uint16_t type, std::uint32_t v) { attr(type, &v, sizeof v); }
    void u8(std::uint16_t type, std::uint8_t v) { attr(type, &v, sizeof v); }
};

// Each attribute from `at` to `end`: f(type, where its value is, how long).
template <class F>
inline void attrs(const std::uint8_t* b, std::size_t at, std::size_t end, F&& f) {
    while (at + 4 <= end) {
        std::uint16_t h[2];
        std::memcpy(h, b + at, 4);
        if (h[0] < 4 || at + h[0] > end) return;
        f(static_cast<std::uint16_t>(h[1] & 0x3fff), at + 4, static_cast<std::size_t>(h[0] - 4));
        at += (h[0] + std::size_t{3}) & ~std::size_t{3};
    }
}

inline void link(Out& out, const Link& l, const Head& to, std::uint16_t part, std::uint32_t pid) {
    const std::size_t m = out.open(kNewLink, part, to, pid);
    // ifinfomsg: family, pad, type, index, flags, change
    std::uint8_t info[16]{};
    std::memcpy(info + 2, &l.type, 2);
    std::memcpy(info + 4, &l.index, 4);
    std::memcpy(info + 8, &l.flags, 4);
    out.put(info, sizeof info);
    out.attr(3 /*IFNAME*/, l.name.c_str(), l.name.size() + 1);
    out.u32(13 /*TXQLEN*/, l.qlen);
    out.u8(16 /*OPERSTATE*/, l.operstate() == "up" ? 6 : l.operstate() == "down" ? 2 : 0);
    out.u8(17 /*LINKMODE*/, 0);
    out.u32(4 /*MTU*/, l.mtu);
    out.u32(27 /*GROUP*/, 0);
    out.u32(30 /*PROMISCUITY*/, 0);
    out.u32(31 /*NUM_TX_QUEUES*/, 1);
    out.u32(32 /*NUM_RX_QUEUES*/, 1);
    out.u8(33 /*CARRIER*/, l.flags & kRunning ? 1 : 0);
    const std::string_view q = l.flags & kUp && !(l.flags & kLoopback) ? "pfifo_fast" : "noqueue";
    out.attr(6 /*QDISC*/, q.data(), q.size() + 1);
    if (l.has_mac()) {
        std::array<std::uint8_t, 6> all{};
        if (l.type == 1) all.fill(0xff);
        out.attr(1 /*ADDRESS*/, l.mac.data(), 6);
        out.attr(2 /*BROADCAST*/, all.data(), 6);
    }
    // rtnl_link_stats64: packets, bytes, errors, dropped, each received then sent
    std::uint64_t s64[23]{l.rx_packets, l.tx_packets, l.rx_bytes, l.tx_bytes, 0, 0, 0, l.tx_dropped};
    std::uint32_t s32[23]{};
    for (std::size_t i = 0; i < 23; ++i) s32[i] = static_cast<std::uint32_t>(s64[i]);
    out.attr(23 /*STATS64*/, s64, sizeof s64);
    out.attr(7 /*STATS*/, s32, sizeof s32);
    out.close(m);
}

inline void own_addrs(Out& out, const Head& to, std::uint16_t part, std::uint32_t pid) {
    for (const bool six : {false, true}) {
        const std::uint8_t v4[4] = {127, 0, 0, 1}, v6[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
        const std::size_t m = out.open(kNewAddr, part, to, pid);
        // ifaddrmsg: family, prefix length, flags PERMANENT, scope HOST, index 1
        const std::uint8_t info[8] = {static_cast<std::uint8_t>(six ? 10 : 2), static_cast<std::uint8_t>(six ? 128 : 8), 0x80, 254, 1, 0, 0, 0};
        out.put(info, sizeof info);
        out.attr(1 /*ADDRESS*/, six ? v6 : v4, six ? 16 : 4);
        if (!six) { out.attr(2 /*LOCAL*/, v4, 4); out.attr(3 /*LABEL*/, "lo", 3); }
        out.close(m);
    }
}

// The rules every kernel begins with: local, main, default.
inline void rules(Out& out, const Head& to, std::uint32_t pid, std::uint8_t family) {
    for (const std::uint8_t fam : {std::uint8_t{2}, std::uint8_t{10}}) {
        if (family && family != fam) continue;
        for (const std::uint32_t table : {255u, 254u, 253u}) {
            if (fam == 10 && table == 253) continue;
            const std::size_t m = out.open(kNewRule, kMulti, to, pid);
            const std::uint8_t h[12] = {fam, 0, 0, 0, static_cast<std::uint8_t>(table), 0, 0, 1 /*FR_ACT_TO_TBL*/};
            out.put(h, sizeof h);
            out.u32(15 /*FRA_TABLE*/, table);
            if (table != 255) out.u32(6 /*FRA_PRIORITY*/, table == 254 ? 32766 : 32767);
            out.u8(21 /*FRA_PROTOCOL*/, 2);
            out.close(m);
        }
    }
}

// The table a route message is about.
inline std::uint32_t table_of(const std::uint8_t* msg, std::size_t len) {
    std::uint32_t t = len >= 28 ? msg[16 + 4] : 0;
    attrs(msg, 28, len, [&](std::uint16_t type, std::size_t at, std::size_t n) {
        if (type == 15 /*RTA_TABLE*/ && n >= 4) std::memcpy(&t, msg + at, 4);
    });
    return t;
}

// What the host said, for the guest's port, with its routes in their place.
inline void pass_on(Out& out, Bytes&& b, const View& v, std::uint32_t pid) {
    for (std::size_t at = 0; at + sizeof(Head) <= b.size();) {
        Head h;
        std::memcpy(&h, &b[at], sizeof h);
        if (h.len < sizeof h || h.len > b.size() - at) break;
        std::memcpy(&b[at] + 12, &pid, 4);
        bool drop = false;
        if (h.type == kNewRoute && h.len >= 28 && v.main_table != 254) {
            const std::uint32_t was = table_of(&b[at], h.len), main = 254;
            // (the main table's own are among the network's)
            drop = was == main;
            if (was == v.main_table) {
                b[at + 16 + 4] = 254;
                attrs(&b[at], 28, h.len, [&](std::uint16_t type, std::size_t a, std::size_t n) {
                    if (type == 15 && n >= 4) std::memcpy(&b[at] + a, &main, 4);
                });
            }
        }
        if (!drop) out.put(&b[at], h.len);
        at += (h.len + std::size_t{3}) & ~std::size_t{3};
    }
}

inline const Link* find(const View& v, const std::uint8_t* req, std::size_t len) {
    std::uint32_t index = 0;
    std::string name;
    if (len >= 32) std::memcpy(&index, req + 16 + 4, 4);
    attrs(req, 32, len, [&](std::uint16_t type, std::size_t at, std::size_t n) {
        if ((type == 3 /*IFNAME*/ || type == 53 /*ALT_IFNAME*/) && n)
            name.assign(reinterpret_cast<const char*>(req + at), strnlen(reinterpret_cast<const char*>(req + at), n));
    });
    for (const Link& l : v.links)
        if (index ? l.index == index : l.name == name) return &l;
    return nullptr;
}
}  // namespace detail

// What the kernel would say to `len` bytes of requests; `pid` is the port the
// reply is for.
[[nodiscard]] inline Bytes answer(const View& v, const std::uint8_t* req, std::size_t len, std::uint32_t pid) {
    using namespace detail;
    constexpr std::int32_t kEperm = -1, kEnodev = -19, kEopnotsupp = -95;
    Out out;
    for (std::size_t at = 0; at + sizeof(Head) <= len;) {
        Head h;
        std::memcpy(&h, req + at, sizeof h);
        if (h.len < sizeof h || h.len > len - at) break;
        const std::uint8_t* const msg = req + at;
        const bool get = h.type >= kNewLink && (h.type & 3) == 2;
        const bool dump = get && (h.flags & 0x300) != 0;
        const std::uint16_t part = dump ? kMulti : std::uint16_t{0};
        const std::uint8_t family = h.len > sizeof h ? msg[sizeof h] : 0;
        std::int32_t error = 0;
        if (h.type < kNewLink) {
            // a control message: nothing to do but acknowledge it
        } else if (h.type == kGetLink && dump) {
            if (family != 7 /*AF_BRIDGE*/)
                for (const Link& l : v.links) link(out, l, h, part, pid);
        } else if (h.type == kGetLink) {
            if (const Link* l = find(v, msg, h.len)) link(out, *l, h, part, pid);
            else error = kEnodev;
        } else if (!v.host) {
            if (h.type == kGetAddr) own_addrs(out, h, part, pid);
            else if (h.type != kGetRoute && h.type != kNewLink && h.type != kSetLink && h.type != kNewAddr) error = kEopnotsupp;
        } else if (h.type == kGetRule && dump) {
            rules(out, h, pid, family);
        } else if (get) {
            if (auto said = v.host(msg, h.len)) pass_on(out, std::move(*said), v, pid);
            else if (!dump) error = kEperm;      // a table the host keeps to itself reads as an empty one
        } else {
            error = kEperm;
            // setting the flags a link has (`ip link set lo up`) is no change
            if ((h.type == kNewLink || h.type == kSetLink) && h.len == 32)
                if (const Link* l = find(v, msg, h.len)) {
                    std::uint32_t want[2];
                    std::memcpy(want, msg + 24, sizeof want);
                    if (want[1] && !((want[0] ^ l->flags) & want[1])) error = 0;
                }
        }
        if (dump && error == 0) {
            const std::size_t m = out.open(kDone, kMulti, h, pid);
            out.put(&error, sizeof error);
            out.close(m);
        } else if ((h.flags & 4 /*ACK*/) || error) {
            const std::size_t m = out.open(kError, 0, h, pid);
            out.put(&error, sizeof error);
            out.put(&h, sizeof h);
            out.close(m);
        }
        at += (h.len + 3) & ~std::size_t{3};
    }
    return out.b;
}

// How a reply goes out: the kernel fills datagrams of a page, which is all the
// room some readers have (glibc's getifaddrs), and a unix socket holds about
// ten. Where each datagram ends.
[[nodiscard]] inline std::vector<std::size_t> datagrams(const Bytes& b) {
    const std::size_t most = std::max<std::size_t>(3500, b.size() / 9 + 600);
    std::vector<std::size_t> ends;
    std::size_t from = 0, at = 0;
    while (at + 4 <= b.size()) {
        std::uint32_t n = 0;
        std::memcpy(&n, &b[at], 4);
        const std::size_t next = std::min(b.size(), at + ((std::max(n, 16u) + std::size_t{3}) & ~std::size_t{3}));
        if (next - from > most && at > from) { ends.push_back(at); from = at; }
        at = next;
    }
    if (b.size() > from) ends.push_back(b.size());
    return ends;
}

}  // namespace lx::kernel::rtnl
