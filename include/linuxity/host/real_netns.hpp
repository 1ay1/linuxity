// Real network namespaces for the guest.
//
// linuxity keeps most namespaces in its own tables, but a network namespace
// it only pretends to make leaves the guest on the host's network. So where
// the host lets an unprivileged process make one (inside a user namespace of
// its own), the guest's task makes it for real. The tracer then writes
// identity id maps, so the task keeps its uid and gid and every file check
// stays the same.
#pragma once

#if defined(__linux__)
#include <fcntl.h>
#include <sched.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <string>
#include <string_view>
#endif

#include <cstdint>

namespace lx::host {

inline constexpr std::uint64_t kCloneNewnet = 0x40000000, kCloneNewuser = 0x10000000;

// The flags a task unshares (or clones with) to get a real netns: a user
// namespace too, unless the tracer is root.
[[nodiscard]] inline std::uint64_t real_netns_flags() noexcept {
#if defined(__linux__)
    return ::getuid() == 0 ? kCloneNewnet : (kCloneNewuser | kCloneNewnet);
#else
    return 0;
#endif
}

inline constexpr std::uint64_t kCloneNewtime = 0x80;

// The same for a time namespace: clocks are the kernel's own (the vDSO reads
// them with no call at all), so the guest's is a real one or none.
[[nodiscard]] inline std::uint64_t real_timens_flags() noexcept {
#if defined(__linux__)
    return ::getuid() == 0 ? kCloneNewtime : (kCloneNewuser | kCloneNewtime);
#else
    return 0;
#endif
}
[[nodiscard]] inline bool host_can_timens() {
#if defined(__linux__)
    static const bool yes = [] {
        const pid_t pid = ::fork();
        if (pid < 0) return false;
        if (pid == 0) ::_exit(::unshare(static_cast<int>(real_timens_flags())) == 0 ? 0 : 1);
        int st = 0;
        return ::waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0;
    }();
    return yes;
#else
    return false;
#endif
}

// Can a task of ours make one? Asked by trying it in a child: a fork, and a
// network namespace made and torn down, half a millisecond of every start.
// So the answer is kept (with the other things linuxity caches for a host)
// for ten minutes, and only for where it was asked: the same boot and user,
// the same namespaces (a container or sandbox sharing the home directory is
// another place), the same seccomp state and security label.
namespace detail {
#if defined(__linux__)
[[nodiscard]] inline long long boot_second() noexcept {
    ::timespec rt{}, bt{};
    ::clock_gettime(CLOCK_REALTIME, &rt);
    ::clock_gettime(CLOCK_BOOTTIME, &bt);
    return static_cast<long long>(rt.tv_sec) - static_cast<long long>(bt.tv_sec);
}
// "" where there is nowhere to keep it.
[[nodiscard]] inline std::string netns_fact_path() {
    std::string dir;
    if (const char* x = std::getenv("XDG_CACHE_HOME"); x && *x == '/') dir = std::string{x} + "/linuxity";
    else if (const char* h = std::getenv("HOME"); h && *h == '/' && h[1]) dir = std::string{h} + "/.cache/linuxity";
    else if (const char* l = std::getenv("LINUXITY_HOME"); l && *l == '/') dir = std::string{l} + "/cache";
    return dir.empty() ? dir : dir + "/host-netns";
}
// Where the question is asked, as one line (the boot's second rounded, so
// that a clock read a moment apart gives the same).
[[nodiscard]] inline std::string netns_fact_key() {
    char buf[512];
    int n = std::snprintf(buf, sizeof buf, "2 %lld %u", (boot_second() + 2) / 4, static_cast<unsigned>(::getuid()));
    for (const char* ns : {"user", "mnt", "pid", "net"}) {
        char path[32];
        std::snprintf(path, sizeof path, "/proc/self/ns/%s", ns);
        struct ::stat st{};
        if (::stat(path, &st) != 0) return {};
        n += std::snprintf(buf + n, sizeof buf - static_cast<std::size_t>(n), " %llu", static_cast<unsigned long long>(st.st_ino));
    }
    n += std::snprintf(buf + n, sizeof buf - static_cast<std::size_t>(n), " %d %d ", ::prctl(PR_GET_SECCOMP), ::prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0));
    std::string key{buf, static_cast<std::size_t>(n)};
    if (const int fd = ::open("/proc/self/attr/current", O_RDONLY | O_CLOEXEC); fd >= 0) {
        char label[256];
        const ssize_t got = ::read(fd, label, sizeof label);
        ::close(fd);
        for (ssize_t i = 0; i < got; ++i) key.push_back(label[i] > ' ' ? label[i] : '_');
    }
    return key;
}
// 1 or 0 as kept, -1 if nothing current is.
[[nodiscard]] inline int netns_fact(const std::string& path, const std::string& key) noexcept {
    if (path.empty() || key.empty()) return -1;
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    char buf[1024];
    const ssize_t n = ::read(fd, buf, sizeof buf - 1);
    ::close(fd);
    if (n <= 0) return -1;
    buf[n] = 0;
    const char* nl = std::strchr(buf, '\n');
    if (!nl || std::string_view{buf, static_cast<std::size_t>(nl - buf)} != key) return -1;
    long long when = 0;
    int yes = -1;
    if (std::sscanf(nl + 1, "%lld %d", &when, &yes) != 2 || (yes != 0 && yes != 1)) return -1;
    const long long now = static_cast<long long>(::time(nullptr));
    if (now < when || now - when > 600) return -1;
    return yes;
}
inline void keep_netns_fact(const std::string& path, const std::string& key, bool yes) noexcept {
    if (path.empty() || key.empty()) return;
    // (whole or not at all: another start may be reading it)
    const std::string tmp = path + "." + std::to_string(::getpid());
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return;
    const std::string text = key + "\n" + std::to_string(static_cast<long long>(::time(nullptr))) + (yes ? " 1\n" : " 0\n");
    const bool whole = ::write(fd, text.data(), text.size()) == static_cast<ssize_t>(text.size());
    ::close(fd);
    if (!whole || ::rename(tmp.c_str(), path.c_str()) != 0) ::unlink(tmp.c_str());
}
#endif
} // namespace detail
[[nodiscard]] inline bool host_can_netns() {
#if defined(__linux__)
    static const bool yes = [] {
        const std::string kept = detail::netns_fact_path();
        const std::string key = kept.empty() ? kept : detail::netns_fact_key();
        if (const int k = detail::netns_fact(kept, key); k >= 0) return k == 1;
        const pid_t pid = ::fork();
        if (pid < 0) return false;
        if (pid == 0) ::_exit(::unshare(static_cast<int>(real_netns_flags())) == 0 ? 0 : 1);
        int st = 0;
        const bool can = ::waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0;
        detail::keep_netns_fact(kept, key, can);
        return can;
    }();
    return yes;
#else
    return false;
#endif
}

// Map the tracer's uid and gid to themselves in host task `tid`'s new user
// namespace. Only the parent namespace can write these, and the tracer is
// there. No-op when the tracer is root (no user namespace was made).
inline bool write_identity_maps(int tid) {
#if defined(__linux__)
    if (::getuid() == 0) return true;
    auto put = [&](const char* leaf, const char* body) {
        char path[64];
        std::snprintf(path, sizeof path, "/proc/%d/%s", tid, leaf);
        const int fd = ::open(path, O_WRONLY | O_CLOEXEC);
        if (fd < 0) return false;
        const auto n = static_cast<ssize_t>(std::strlen(body));
        const bool ok = ::write(fd, body, static_cast<std::size_t>(n)) == n;
        ::close(fd);
        return ok;
    };
    char u[32], g[32];
    std::snprintf(u, sizeof u, "%u %u 1\n", ::getuid(), ::getuid());
    std::snprintf(g, sizeof g, "%u %u 1\n", ::getgid(), ::getgid());
    // an unprivileged gid_map needs setgroups denied first; the guest's
    // setgroups is ours anyway
    (void)put("setgroups", "deny");
    return put("uid_map", u) && put("gid_map", g);
#else
    (void)tid;
    return false;
#endif
}

}  // namespace lx::host
