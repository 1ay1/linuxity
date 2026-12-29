// linuxity/runtime/linux/clock_anchor.hpp
//
// Keeping a phone's cores at speed while programs are being started.
//
// Android's governor sets a core's clock by how busy the tasks on it have
// been. A new process has been nothing yet, and what the one before it added
// up to goes with it when it exits. So a shell script, a configure or a
// package's install, which are one short program after another, run with the
// clock falling to its lowest at every start and climbing a step at a time:
// on a Titan 2 (4 cores of 2.5 GHz, which share a clock) at 950 MHz on
// average, linuxity or not. Kept at 2.5 GHz the same `date` takes 3.2 ms and
// not 9.0.
//
// The kernel has a way to ask for that (a task's uclamp), which Android leaves
// to those with privilege. But it also remembers how busy a task was when it
// last went to sleep, and counts on that much from the moment it wakes, for as
// long as it is runnable, whether it gets to run or not. So: one thread of the
// lowest class there is (SCHED_IDLE: it has the time nobody else on the core
// has a use for), which has been busy once, awake while programs start.
//
// What it costs is what the core would have idled between them. So that this
// stays little:
//
//   - it takes several starts in quick succession (kStarts in kWindowNs), not
//     a command typed now and then;
//   - it goes back to sleep soon after the last (kAfterNs);
//   - and if it had a good part of the time to itself, the core has little
//     to do: it leaves off for a while, longer each time in a row (kIdlePct,
//     kRestNs).
//
// Being busy once takes about kLearnNs. That is done on another core of the
// same clock, where it does as much good meanwhile. A sleep after a time of
// getting nothing takes some of it away again, so it is redone now and then.
//
// LINUXITY_NO_ANCHOR=1 turns it off.
#pragma once

#if defined(__linux__)

#include "linuxity/host/affinity.hpp"

#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <condition_variable>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <mutex>

namespace lx::runtime {

class ClockAnchor {
public:
    ClockAnchor() = default;
    ClockAnchor(const ClockAnchor&) = delete;
    ClockAnchor& operator=(const ClockAnchor&) = delete;
    ~ClockAnchor() { stop(); }

    // The supervisor's thread: a program starts. `home` is the core such
    // things happen on (-1: wherever), `may` those the guest has.
    void start(std::uint64_t now, int home, const ::cpu_set_t& may) {
        const std::uint64_t first = starts_[turn_];
        starts_[turn_] = now;
        turn_ = (turn_ + 1) % starts_.size();
        if (first == 0 || now - first > kWindowNs || now < rest_.load(std::memory_order_relaxed) || off_) return;
        if (home >= 0) home_.store(home, std::memory_order_relaxed);
        until_.store(now + kAfterNs, std::memory_order_release);
        if (!asleep_.load(std::memory_order_acquire)) return;
        std::lock_guard l{mu_};
        may_ = may;
        if (!up_ && !launch()) { off_ = true; return; }
        cv_.notify_one();
    }

    void stop() {
        {
            std::lock_guard l{mu_};
            if (!up_) return;
            quit_.store(true, std::memory_order_release);
        }
        cv_.notify_one();
        (void)::pthread_join(thread_, nullptr);
        up_ = false;
    }

private:
    static constexpr std::size_t kStarts = 4;                    // (a command is two: linuxity's own step, and it)
    static constexpr std::uint64_t kWindowNs = 80'000'000;
    static constexpr std::uint64_t kAfterNs = 25'000'000;
    static constexpr std::uint64_t kLearnNs = 100'000'000;
    static constexpr std::uint64_t kLookNs = 150'000'000;        // how long it judges the core by
    static constexpr unsigned kIdlePct = 35;
    static constexpr std::uint64_t kRestNs = 500'000'000;
    static constexpr std::uint64_t kRestMaxNs = 8'000'000'000;
    static constexpr int kGood = 2;                              // so many times it can sleep and still count

    [[nodiscard]] static std::uint64_t at(::clockid_t c) noexcept {
        ::timespec t{};
        ::clock_gettime(c, &t);
        return static_cast<std::uint64_t>(t.tv_sec) * 1'000'000'000ull + static_cast<std::uint64_t>(t.tv_nsec);
    }
    [[nodiscard]] static std::uint64_t now_ns() noexcept { return at(CLOCK_MONOTONIC); }

    [[nodiscard]] bool launch() {
        if (std::getenv("LINUXITY_NO_ANCHOR")) return false;
        // (every signal stays the supervisor's)
        ::sigset_t all, old;
        ::sigfillset(&all);
        if (::pthread_sigmask(SIG_BLOCK, &all, &old) != 0) return false;
        ::pthread_attr_t a;
        ::pthread_attr_init(&a);
        ::pthread_attr_setstacksize(&a, 64 * 1024);
        up_ = ::pthread_create(&thread_, &a, +[](void* self) -> void* {
            static_cast<ClockAnchor*>(self)->run();
            return nullptr;
        }, this) == 0;
        ::pthread_attr_destroy(&a);
        (void)::pthread_sigmask(SIG_SETMASK, &old, nullptr);
        return up_;
    }

    [[nodiscard]] bool wanted(std::uint64_t now) const noexcept {
        return now < until_.load(std::memory_order_acquire) && !quit_.load(std::memory_order_acquire);
    }

    static bool pin(int cpu) noexcept {
        ::cpu_set_t one;
        CPU_ZERO(&one);
        CPU_SET(static_cast<unsigned>(cpu), &one);
        return ::sched_setaffinity(0, sizeof one, &one) == 0;
    }

    // Another core of `may` whose clock is `home`'s too; -1: there is none.
    [[nodiscard]] static int sibling(int home, const ::cpu_set_t& may) noexcept {
        char path[80], buf[256];
        std::snprintf(path, sizeof path, "/sys/devices/system/cpu/cpu%d/cpufreq/related_cpus", home);
        const int fd = ::open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) return -1;
        const ssize_t n = ::read(fd, buf, sizeof buf - 1);
        ::close(fd);
        if (n <= 0) return -1;
        buf[n] = 0;
        for (char* p = buf;;) {
            char* e = nullptr;
            const long c = std::strtol(p, &e, 10);
            if (e == p) return -1;
            if (c >= 0 && c < CPU_SETSIZE && c != home && CPU_ISSET(static_cast<unsigned>(c), &may)) return static_cast<int>(c);
            p = e;
        }
    }

    // Be busy until `end`, or until there is no more use in it, or it is on
    // another core than `home` that things happen.
    void spin(std::uint64_t end, int home) const noexcept {
        for (;;) {
            for (int i = 0; i < 400; ++i) {
#if defined(__aarch64__)
                __asm__ volatile("isb");
#elif defined(__x86_64__)
                __asm__ volatile("pause");
#endif
            }
            const std::uint64_t now = now_ns();
            if (now >= end || !wanted(now) || home_.load(std::memory_order_relaxed) != home) return;
        }
    }

    void run() {
        ::sched_param none{};
        if (::sched_setscheduler(0, SCHED_IDLE, &none) != 0) return;   // (or it would take what others need)
        int good = 0;
        std::unique_lock l{mu_};
        for (;;) {
            asleep_.store(true, std::memory_order_release);
            cv_.wait(l, [&] { return quit_.load(std::memory_order_acquire) || wanted(now_ns()); });
            asleep_.store(false, std::memory_order_release);
            if (quit_.load(std::memory_order_acquire)) return;
            const ::cpu_set_t may = may_;
            l.unlock();
            if (home_.load(std::memory_order_relaxed) >= 0) work(may, good);
            l.lock();
        }
    }

    void work(const ::cpu_set_t& may, int& good) {
        if (good == 0) {
            const int home = home_.load(std::memory_order_relaxed), other = sibling(home, may);
            if (!pin(other >= 0 ? other : home)) return;
            const std::uint64_t c = at(CLOCK_THREAD_CPUTIME_ID);
            for (std::uint64_t now = now_ns(), end = now + kLearnNs; now < end && wanted(now); now = now_ns())
                spin(end, home_.load(std::memory_order_relaxed));
            if (at(CLOCK_THREAD_CPUTIME_ID) - c > kLearnNs * 7 / 10) good = kGood;
            // what it was is noted as it goes to sleep
            const ::timespec moment{0, 200'000};
            (void)::nanosleep(&moment, nullptr);
            if (good == 0) return rest();              // (they don't come so quickly after all)
        }
        while (good > 0 && wanted(now_ns()) && took_ < kLookNs) {
            const int home = home_.load(std::memory_order_relaxed);
            if (!pin(home)) return;
            // how much of the time it had is what nobody else wanted
            const std::uint64_t t = now_ns(), c = at(CLOCK_THREAD_CPUTIME_ID);
            spin(t + kLookNs - took_, home);
            took_ += now_ns() - t;
            had_ += at(CLOCK_THREAD_CPUTIME_ID) - c;
        }
        if (good > 0 && !wanted(now_ns())) --good;     // (it sleeps next)
        if (took_ < kLookNs) return;
        const bool idle = had_ * 100 > took_ * kIdlePct;
        took_ = had_ = 0;
        if (!idle) {
            rest_len_ = kRestNs;
            return;
        }
        rest();
    }
    void rest() noexcept {
        rest_.store(now_ns() + rest_len_, std::memory_order_relaxed);
        rest_len_ = std::min(rest_len_ * 2, kRestMaxNs);
        until_.store(0, std::memory_order_release);
    }

    std::array<std::uint64_t, kStarts> starts_{};   // the supervisor's thread only
    std::size_t turn_{0};
    bool off_{false};
    std::atomic<std::uint64_t> until_{0};           // awake till then
    std::atomic<std::uint64_t> rest_{0};            // and not again before this
    std::atomic<int> home_{-1};
    std::atomic<bool> asleep_{true};
    std::atomic<bool> quit_{false};
    std::mutex mu_;
    std::condition_variable cv_;
    ::cpu_set_t may_{};
    std::uint64_t rest_len_{kRestNs};               // its own thread's, as are these: time on the core, and how much of it it had
    std::uint64_t took_{0}, had_{0};
    ::pthread_t thread_{};
    bool up_{false};
};

} // namespace lx::runtime

#endif
