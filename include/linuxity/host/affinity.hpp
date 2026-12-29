// linuxity/host/affinity.hpp
//
// The supervisor may bind itself to one CPU for a while, to sit beside the
// guest task it is serving (runtime/linux/colocate.hpp). That is its own
// affair: nothing it starts on the host should be born with it.
//
//   - after fork() the child gets the full mask back by itself (the handler
//     registered here);
//   - before a posix_spawn, which runs no such handler, call
//     widen_affinity(): the supervisor lets go of its CPU first.
//
// And which cores of a phone are worth a guest's while (fast_cores).
#pragma once

#if defined(__linux__)
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <sys/types.h>
#include <unistd.h>
#include <atomic>
#include <cstddef>
#include <cstdio>
#include <cstdlib>

namespace lx::host {

// A core's capacity, 1024 for the largest there is; 0: the kernel doesn't
// say. Read once, by the supervisor's thread.
[[nodiscard]] inline long core_size(std::size_t c) noexcept {
    static long size[64];
    static bool known[64];
    if (c >= 64) return 0;
    if (known[c]) return size[c];
    known[c] = true;
    char path[64], buf[16] = {};
    std::snprintf(path, sizeof path, "/sys/devices/system/cpu/cpu%zu/cpu_capacity", c);
    const int fd = ::open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    const ::ssize_t n = ::read(fd, buf, sizeof buf - 1);
    ::close(fd);
    return size[c] = n > 0 ? std::atol(buf) : 0;
}

// Those of `of` at least 1/`part` as large as its largest; all of them when
// the kernel doesn't say.
[[nodiscard]] inline ::cpu_set_t fast_cores(const ::cpu_set_t& of, long part) noexcept {
    long top = 0;
    for (std::size_t c = 0; c < 64; ++c)
        if (CPU_ISSET(c, &of) && core_size(c) > top) top = core_size(c);
    if (top == 0) return of;
    ::cpu_set_t fast;
    CPU_ZERO(&fast);
    for (std::size_t c = 0; c < 64; ++c)
        if (CPU_ISSET(c, &of) && core_size(c) * part >= top) CPU_SET(c, &fast);
    return fast;
}

// How large a core must be for a guest: a third of the largest.
inline constexpr long kFastPart = 3;

// The guest was given its CPUs (--cpuset): they are not ours to choose.
inline std::atomic<bool> g_cpus_given{false};

inline std::atomic<bool> g_narrowed{false};
inline std::atomic<void (*)(void*) noexcept> g_widen{nullptr};
inline std::atomic<void*> g_widen_ctx{nullptr};
// A task of this process with the full mask, if `tid` is one the supervisor
// has narrowed (so /proc can show that task's lines for it), else 0.
inline std::atomic<::pid_t (*)(void*, ::pid_t) noexcept> g_twin{nullptr};

namespace detail {
inline ::cpu_set_t g_full_mask;
inline bool g_keep_child{false};
inline void widen_child() noexcept {
    if (g_keep_child) return;
    if (g_narrowed.load(std::memory_order_acquire)) (void)::sched_setaffinity(0, sizeof g_full_mask, &g_full_mask);
}
} // namespace detail

// For one fork() of the narrowed thread whose child is to stay beside it
// (a guest task): no widening in that child.
struct KeepChildNarrow {
    KeepChildNarrow() noexcept { detail::g_keep_child = true; }
    ~KeepChildNarrow() { detail::g_keep_child = false; }
    KeepChildNarrow(const KeepChildNarrow&) = delete;
    KeepChildNarrow& operator=(const KeepChildNarrow&) = delete;
};

// The calling thread is about to narrow itself; `full` is what to give back.
inline void note_narrowed(const ::cpu_set_t& full) noexcept {
    static const bool registered = [] { return ::pthread_atfork(nullptr, nullptr, &detail::widen_child) == 0; }();
    (void)registered;
    detail::g_full_mask = full;
    g_narrowed.store(true, std::memory_order_release);
}

inline void widen_affinity() noexcept {
    if (!g_narrowed.load(std::memory_order_acquire)) return;
    if (const auto f = g_widen.load(std::memory_order_acquire)) f(g_widen_ctx.load(std::memory_order_acquire));
}

[[nodiscard]] inline ::pid_t affinity_twin(::pid_t tid) noexcept {
    if (!g_narrowed.load(std::memory_order_acquire)) return 0;
    const auto f = g_twin.load(std::memory_order_acquire);
    return f ? f(g_widen_ctx.load(std::memory_order_acquire), tid) : 0;
}

} // namespace lx::host
#else
namespace lx::host {
inline void widen_affinity() noexcept {}
[[nodiscard]] inline int affinity_twin(int) noexcept { return 0; }
} // namespace lx::host
#endif
