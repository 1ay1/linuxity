// SPDX-License-Identifier: LGPL-2.0-or-later
//
// Where an AF_UNIX socket actually lives.
//
// A guest binds a filesystem socket (/root/.gnupg/S.gpg-agent) and the
// runtime translates that into the overlay, so both peers resolve to the same
// node. That requires the HOST to permit a filesystem bind -- which is not
// universal: Android's SELinux policy denies AF_UNIX binds anywhere an app
// can write, including app-private storage, while permitting the ABSTRACT
// namespace (a \0-prefixed sun_path with no filesystem node at all).
//
// Measured on a Pixel 6a, outside linuxity entirely, as the `shell` domain:
//
//     ABSTRACT:\0                            bind=0  OK
//     /data/local/tmp/probe.sock             bind=-1 Permission denied
//     /data/local/tmp/arch-upper/probe.sock  bind=-1 Permission denied
//
// So the socket NAMESPACE is a host capability, not a constant. This header
// is the one place that decides which to use and how a guest path becomes an
// abstract name; abi/syscall.hpp's do_sockaddr_un consults it for bind and
// connect alike, which is what keeps the two peers meeting.
#ifndef LX_KERNEL_SOCKET_NS_HPP
#define LX_KERNEL_SOCKET_NS_HPP

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace lx::kernel {

// This environment has X11 displays of its own (the instance runs
// linuxity-x11): abstract X11 socket names mean those, not the host's
// (abi/syscall.hpp, do_sockaddr_un).
[[nodiscard]] inline std::atomic<bool>& own_x11() {
    static std::atomic<bool> on{false};
    return on;
}

// Sockets a service of this instance is about to listen on: its buses, its X
// display. The program an instance is started for runs at the same time as
// those, and one that connected first was told there was no bus (four cold
// starts out of five). systemd listens before it starts either; here whoever
// is early waits in connect() until the service answers (abi/syscall.hpp,
// do_connect_un), and everybody else pays nothing.
class SocketsDue {
public:
    // `starts`: a connection to it sets something going (an X server), so it
    // is not to be tried.
    void expect(std::string service, std::string path, bool starts) {
        const std::lock_guard g{mu_};
        drop([&](const Due& d) { return d.path == path; });
        due_.push_back({std::move(service), std::move(path), starts, Clock::now() + std::chrono::seconds{10}});
        any_.store(true, std::memory_order_release);
    }
    void ended(std::string_view service) {
        const std::lock_guard g{mu_};
        drop([&](const Due& d) { return d.service == service; });
    }
    void up(std::string_view path) {
        const std::lock_guard g{mu_};
        drop([&](const Due& d) { return d.path == path; });
    }
    [[nodiscard]] bool none() const noexcept { return !any_.load(std::memory_order_acquire); }
    enum class Is : std::uint8_t { other, due, due_starts };
    [[nodiscard]] Is what(std::string_view path) {
        const std::lock_guard g{mu_};
        drop([now = Clock::now()](const Due& d) { return now > d.until; });      // (it never came)
        for (const Due& d : due_)
            if (d.path == path) return d.starts ? Is::due_starts : Is::due;
        return Is::other;
    }

private:
    using Clock = std::chrono::steady_clock;
    struct Due { std::string service, path; bool starts; Clock::time_point until; };
    template <class F> void drop(F&& f) {
        std::erase_if(due_, f);
        any_.store(!due_.empty(), std::memory_order_release);
    }
    std::mutex mu_;
    std::vector<Due> due_;
    std::atomic<bool> any_{false};
};
[[nodiscard]] inline SocketsDue& sockets_due() {
    static SocketsDue s;
    return s;
}

// How this host wants AF_UNIX sockets named.
enum class SocketNs {
    // The normal answer: a real node in the overlay, visible to `ls`, with
    // filesystem permissions. Everything POSIX expects.
    filesystem,
    // The Android answer: no node, a name in the kernel's abstract namespace.
    // Invisible to the filesystem, so a guest that stats its own socket sees
    // nothing -- accepted because the alternative is no sockets at all.
    abstract,
};

// Derive the abstract NAME for a guest socket path.
//
// Must be a pure function of the GUEST path, never the host path: bind and
// connect translate at different times and (for bind) against the writable
// upper, so hashing the host path would give the two peers different names
// and they would never meet. The guest path is the thing both agree on.
//
// Namespaced with a prefix so two linuxity instances on one device don't
// collide with each other or with Android's own abstract sockets, and so the
// name is recognisable in `ss -x` output when debugging.
[[nodiscard]] inline std::string abstract_name_for(std::string_view guest_path,
                                                   std::uint64_t instance) {
    // FNV-1a over the guest path. A hash rather than the path itself because
    // sun_path is 108 bytes and a deep guest path plus a prefix would not fit
    // -- and truncating would silently alias two different sockets.
    std::uint64_t h = 1469598103934665603ull;
    for (const char c : guest_path) {
        h ^= static_cast<std::uint8_t>(c);
        h *= 1099511628211ull;
    }

    static constexpr char kHex[] = "0123456789abcdef";
    std::string out = "linuxity/";
    // The instance id keeps concurrent runs apart; without it two guests
    // would share one gpg-agent socket.
    for (int shift = 60; shift >= 0; shift -= 4)
        out.push_back(kHex[(instance >> shift) & 0xF]);
    out.push_back('/');
    for (int shift = 60; shift >= 0; shift -= 4)
        out.push_back(kHex[(h >> shift) & 0xF]);
    return out;
}

}  // namespace lx::kernel

#endif  // LX_KERNEL_SOCKET_NS_HPP
