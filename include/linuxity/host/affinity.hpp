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
#pragma once

#if defined(__linux__)
#include <pthread.h>
#include <sched.h>
#include <sys/types.h>
#include <atomic>

namespace lx::host {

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
