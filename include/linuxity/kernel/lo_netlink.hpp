// linuxity/kernel/lo_netlink.hpp -- rtnetlink of a network namespace that is
// one on paper.
//
// Where the host lets nobody make network namespaces (Android), linuxity cuts
// the guest off by refusing it sockets, and what is left of the network is a
// loopback interface nobody can use. Sandboxes still set it up: bubblewrap
// gives `lo` its address and brings it up, and gives up if it can't. So that
// is what this can do: hold still while `lo` is configured, and describe it.
//
// Pure: bytes in, bytes out, as nl80211.hpp.
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <vector>

namespace lx::kernel::lo_netlink {

namespace detail {
inline constexpr std::uint16_t kError = 2, kDone = 3, kMulti = 2;
inline constexpr std::uint16_t kNewLink = 16, kGetLink = 18, kSetLink = 19, kNewAddr = 20, kGetAddr = 22, kGetRoute = 26;
struct Head { std::uint32_t len; std::uint16_t type, flags; std::uint32_t seq, pid; };

struct Out {
    std::vector<std::uint8_t> b;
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
};
}  // namespace detail

// What the kernel would say to `len` bytes of requests; `pid` is the port the
// reply is for.
[[nodiscard]] inline std::vector<std::uint8_t> answer(const std::uint8_t* req, std::size_t len, std::uint32_t pid) {
    using namespace detail;
    Out out;
    for (std::size_t at = 0; at + sizeof(Head) <= len;) {
        Head h;
        std::memcpy(&h, req + at, sizeof h);
        if (h.len < sizeof h || h.len > len - at) break;
        const bool dump = (h.flags & 0x300) == 0x300;
        const std::uint16_t part = dump ? kMulti : std::uint16_t{0};
        std::int32_t error = 0;
        switch (h.type) {
            case kGetLink: {
                const std::size_t m = out.open(kNewLink, part, h, pid);
                // ifinfomsg: family, pad, type LOOPBACK, index 1, flags UP LOOPBACK RUNNING LOWER_UP, change
                const std::uint16_t head[2] = {0, 772};
                const std::uint32_t rest[3] = {1, 0x10049, 0}, mtu = 65536;
                std::uint8_t info[16];
                std::memcpy(info, head, 4);
                std::memcpy(info + 4, rest, 12);
                out.put(info, sizeof info);
                out.attr(3 /*IFNAME*/, "lo", 3);
                out.attr(4 /*MTU*/, &mtu, sizeof mtu);
                out.close(m);
                break;
            }
            case kGetAddr:
                for (const bool six : {false, true}) {
                    const std::uint8_t v4[4] = {127, 0, 0, 1}, v6[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
                    const std::size_t m = out.open(kNewAddr, part, h, pid);
                    // ifaddrmsg: family, prefix length, flags PERMANENT, scope HOST, index 1
                    const std::uint8_t info[8] = {static_cast<std::uint8_t>(six ? 10 : 2), static_cast<std::uint8_t>(six ? 128 : 8), 0x80, 254, 1, 0, 0, 0};
                    out.put(info, sizeof info);
                    out.attr(1 /*ADDRESS*/, six ? v6 : v4, six ? 16 : 4);
                    if (!six) { out.attr(2 /*LOCAL*/, v4, 4); out.attr(3 /*LABEL*/, "lo", 3); }
                    out.close(m);
                }
                break;
            case kGetRoute: case kNewLink: case kSetLink: case kNewAddr: break;
            default: error = -95 /*EOPNOTSUPP*/; break;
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

}  // namespace lx::kernel::lo_netlink
