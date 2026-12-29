// linuxity/runtime/linux/colocate.hpp
//
// Where the tasks of a guest run, relative to the supervisor.
//
// Every stop of a traced task is two wake-ups: the task wakes the supervisor,
// and the supervisor's PTRACE_CONT wakes the task again. Left to itself the
// scheduler puts each on an idle CPU of its own, so both wake-ups cross CPUs
// (an interrupt, and a CPU that had just gone idle, at a clock speed fit for
// one half-used). Measured, a fork + exec + exit (eight stops) took 0.8 ms
// of CPU time that way and 0.45 ms with both sides on one CPU, where a stop
// is a plain switch between two tasks; a start of the whole runtime 4.4 ms
// against 3.0.
//
// One CPU for everything would serialize a guest that has work for many. So
// only a task in a run of stops is kept on the supervisor's CPU ("held"):
//
//   - a process that forks, and the child, which is born on the same CPU;
//   - a task whose stops come close together.
//
// and it is let go again (its own mask back) when
//
//   - it has made no stop for a couple of milliseconds: it is computing, or
//     asleep, and either way gains nothing from the place;
//   - it has to wait for the CPU there (the kernel counts the time a task
//     sits runnable, /proc/<tid>/schedstat): more runnable work than the one
//     CPU has time for. Nothing new is held for a while then.
//   - it makes a thread. A process with threads is never held.
//
// A guest that sets an affinity of its own is left alone from then on, and
// its children with it. sched_getaffinity is answered by the supervisor
// (abi/syscall.hpp), which reports a held task's mask as the one it had
// before: being held is not something a guest can see, short of asking which
// CPU it is on.
//
// The supervisor shares the CPU by being bound to it too, for as long as any
// task is held. What it starts on the host in that time must not inherit
// that: fork() is covered here (pthread_atfork), a posix_spawn asks first
// (host/affinity.hpp).
//
// Letting go is the work of a second thread, because a task that computes
// makes no stop for the supervisor to notice it at. It sleeps while nothing
// is held.
//
// On Android the place is chosen, not found: its scheduler puts a supervisor
// that is idle half the time on a small core, and raises a core's clock by how
// busy that core looks, so work that wanders leaves each one slow: a shell's
// starts of sed took 6.5 ms each on a Titan 2 and 3.8 ms all on one fast core.
// So it is the fastest core the app may use at that moment, which changes with
// the app being in front or not; a task gains from it by its own work too, and
// is let go for being quiet later. The system undoes every mask when the
// app comes to the front or leaves it, so what is given back is worked out
// anew: the fast cores (host/affinity.hpp) of those it leaves the app now.
// And that core's clock is kept up while programs start (clock_anchor.hpp).
// LINUXITY_NO_COLOCATE=1 turns it off anywhere.
#pragma once

#include "linuxity/host/affinity.hpp"
#include "linuxity/runtime/linux/clock_anchor.hpp"

#include <pthread.h>
#include <sched.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>

#include <array>
#include <atomic>
#include <cerrno>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <chrono>
#include <csignal>
#include <iterator>
#include <mutex>
#include <unordered_map>

namespace lx::runtime {

class Colocate {
public:
    Colocate() = default;
    Colocate(const Colocate&) = delete;
    Colocate& operator=(const Colocate&) = delete;
    ~Colocate() { stop(); }

    // From the supervisor's thread, before the first task runs.
    void arm() noexcept {
        if (armed_) return;
        armed_ = true;
        if (std::getenv("LINUXITY_NO_COLOCATE")) return;
        CPU_ZERO(&base_);
        if (::sched_getaffinity(0, sizeof base_, &base_) != 0 || CPU_COUNT(&base_) < 2) return;
        tracer_ = static_cast<::pid_t>(::syscall(SYS_gettid));
        on_ = true;
        // from the start: what the supervisor forks first (the guest's first
        // task) is then born beside it
        std::lock_guard l{mu_};
        (void)begin_episode();
    }
    [[nodiscard]] bool on() const noexcept { return on_; }
    // Is the supervisor on one CPU right now (and what it forks, with it)?
    [[nodiscard]] bool narrow() {
        if (!on_) return false;
        std::lock_guard l{mu_};
        return home_ >= 0;
    }

    // A task the supervisor started itself, stopped before its first step.
    // `born_narrow`: forked while narrow() and left that way.
    void adopt(::pid_t tid, bool born_narrow) {
        if (!on_) {
            if (born_narrow) widen(tid);
            return;
        }
        const std::uint64_t now = now_ns();
        Info& i = info_[tid];
        i.last = now;
        if (born_narrow) {
            if (!hold(tid, i, now, /*inherited=*/true)) widen(tid);
        } else {
            (void)hold(tid, i, now, /*inherited=*/false);
        }
    }

    // Every stop of a task, as it is reported.
    void at_stop(::pid_t tid) {
        if (!on_) return;
        const std::uint64_t now = now_ns();
        {
            std::lock_guard l{mu_};
            // the second thread is the one that lets go: if it isn't getting
            // to run, the machine is too busy for any of this
            if (home_ >= 0 && now > ticked_ && now - ticked_ > kOverdueNs) {
                end_episode();
                back_off(now);
            }
            for (std::size_t k = 0; k < n_held_; ++k)
                if (held_[k].tid == tid) { held_[k].touched = now; return; }
#if defined(__ANDROID__)
            if (home_ < 0) renew_base(now);
#endif
        }
        Info& i = info_[tid];
        const bool close = i.last != 0 && now - i.last < kCloseNs;
        i.last = now;
        if (!close) { i.streak = 0; return; }
        if (++i.streak >= kStreak) {
            i.streak = 0;
            (void)hold(tid, i, now, false);
        }
    }

    // `parent` made `child`: a process, or (thread) one more task of its own.
    void at_fork(::pid_t parent, ::pid_t child, bool thread) {
        if (!on_) return;
        const std::uint64_t now = now_ns();
        const Info pi = info_[parent];
        Info& ci = info_[child];
        ci.own = pi.own;
        ci.last = now;
        if (thread) {
            // it spreads out from here: neither stays, whatever the new one was born with
            info_[parent].threaded = true;
            ci.threaded = true;
            // (one of a process that had threads already, and so was not held:
            // it has everyone's mask, and nothing to ask)
            const bool held = release(parent);
            if (!ci.own && (held || !pi.threaded) && narrowed(child)) widen(child);
            return;
        }
        if (ci.own) return;
        // A second child while the first is still about: the parent has work
        // for more than one CPU (make -j, a pipeline). Its children go where
        // the scheduler likes, for as long as it keeps doing that.
        Info& pn = info_[parent];
        if (now < pn.fans_until || has_held_child(parent)) {
            pn.fans_until = now + kFanNs;
            release_children(parent);
            // (nor is the parent held: the kernel spreads out what is forked,
            // if it is born with the CPUs to spread to)
            if (kOneLine) (void)release(parent);
            if (narrowed(child)) widen(child);
            return;
        }
        if (is_held(parent)) {
            // born where its parent is
            if (!hold(child, ci, now, /*inherited=*/true, parent)) widen(child);
            return;
        }
        // (the parent may have been let go between the clone and this stop of
        // it, however long ago that was: what the child was born with is asked)
        const bool narrow = narrowed(child);
        (void)hold(parent, pn, now, false);
        if (!hold(child, ci, now, false, parent) && narrow) widen(child);
    }

    // The task is one thread again.
    void at_exec(::pid_t tid) {
        if (!on_) return;
        if (const auto it = info_.find(tid); it != info_.end()) it->second.threaded = false;
#if defined(__ANDROID__)
        int home;
        {
            std::lock_guard l{mu_};
            home = home_;
        }
        anchor_.start(now_ns(), home, base_);
#endif
    }

    void at_exit(::pid_t tid) {
        if (!on_) return;
        {
            std::lock_guard l{mu_};
            drop(tid);
        }
        info_.erase(tid);
        if (info_.size() > kInfoMax) prune();
    }

    // The guest gives this task a mask: its own business from here on.
    void guest_sets(::pid_t tid) {
        if (!on_) return;
        info_[tid].own = true;
        chosen_ = true;
        ++news_;
        (void)release(tid);
    }
    // What to tell every guest task that is held of where it may run, while
    // none has chosen for itself; news() changes when this does.
    [[nodiscard]] unsigned news() const noexcept { return news_; }
    [[nodiscard]] const ::cpu_set_t* everyones() const noexcept { return on_ && !chosen_ ? &base_ : nullptr; }

    // The mask to report for a task: false = ask the kernel.
    [[nodiscard]] bool mask_of(::pid_t tid, ::cpu_set_t& out) {
        if (!on_ || !is_held(tid)) return false;
        out = base_;
        return true;
    }

    // Nothing held, and the supervisor wherever the scheduler likes: before
    // it starts something on the host that would inherit its CPU.
    void pause() {
        if (!on_) return;
        std::lock_guard l{mu_};
        if (home_ >= 0) end_episode();
    }

    void stop() {
#if defined(__ANDROID__)
        anchor_.stop();
#endif
        if (!thread_up_) {
            if (on_) pause();
            on_ = false;
            return;
        }
        {
            std::lock_guard l{mu_};
            if (home_ >= 0) end_episode();
            quit_ = true;
        }
        cv_.notify_all();
        (void)::pthread_join(thread_, nullptr);
        if (tracer_stat_ >= 0) ::close(tracer_stat_);
        tracer_stat_ = -1;
        thread_up_ = false;
        on_ = false;
        if (host::g_widen_ctx.load(std::memory_order_acquire) == this) {
            host::g_widen.store(nullptr, std::memory_order_release);
            host::g_twin.store(nullptr, std::memory_order_release);
            host::g_widen_ctx.store(nullptr, std::memory_order_release);
        }
    }

private:
#if defined(__ANDROID__)
    static constexpr std::uint64_t kTickNs = 4'000'000;
    static constexpr std::uint64_t kSlowTickNs = 12'000'000;   // when none has stopped of late
    static constexpr std::uint64_t kQuietNs = 20'000'000;
    static constexpr std::uint64_t kOverdueNs = 60'000'000;
    static constexpr int kIdleTicks = 3;
    static constexpr std::uint64_t kBackoffMaxNs = 400'000'000;
    static constexpr std::uint64_t kFanNs = 40'000'000;
    static constexpr bool kOneLine = true;
    static constexpr std::uint64_t kRenewNs = 1'000'000'000;   // what the app may use is asked again
#else
    static constexpr std::uint64_t kTickNs = 1'000'000;      // how often the held are looked at
    static constexpr std::uint64_t kSlowTickNs = kTickNs;
    static constexpr std::uint64_t kQuietNs = 2'000'000;     // no stop for this long: let go
    static constexpr std::uint64_t kOverdueNs = 8'000'000;   // the second thread, this late: too busy
    static constexpr int kIdleTicks = 3;                     // nothing held: the supervisor goes free
    static constexpr std::uint64_t kBackoffMaxNs = 3'200'000'000; // ...twice as long each time, up to this
    static constexpr std::uint64_t kFanNs = 200'000'000;     // a parent of two at once: for this long
    static constexpr bool kOneLine = false;                  // the place is for one line of parents and children
#endif
    static constexpr std::uint64_t kCloseNs = 1'000'000;     // two stops this close are a run...
    static constexpr std::uint8_t kStreak = 2;               // ...and this many gaps in a row hold
    static constexpr std::uint64_t kBackoffNs = 100'000'000; // after the CPU was fought over...
    static constexpr std::uint64_t kTakenNs = 20'000'000;    // it is theirs for this long after a stop
    static constexpr std::uint64_t kCalmNs = 50'000'000;     // an episode this long was worth having
    static constexpr unsigned kContendedPct = 40;            // of the time, waiting for the CPU
    static constexpr unsigned kTracerPct = 25;               // the same for the supervisor itself
    static constexpr std::size_t kMaxHeld = 8;
    static constexpr std::size_t kInfoMax = 8192;

    struct Held {
        ::pid_t tid;
        ::pid_t parent;           // who made it, if it was held from birth (else 0)
        std::uint64_t touched;    // its last stop
        std::uint64_t delay;      // schedstat's run delay when last read...
        std::uint64_t seen;       // ...which was then (0: not yet)
    };
    struct Info {
        std::uint64_t last{0};    // its last stop while not held
        std::uint8_t streak{0};
        bool own{false};          // the guest chose its mask
        bool threaded{false};
        std::uint64_t fans_until{0};   // it has children side by side: none of them is held
    };

    [[nodiscard]] static std::uint64_t now_ns() noexcept {
        ::timespec t{};
        ::clock_gettime(CLOCK_MONOTONIC, &t);
        return static_cast<std::uint64_t>(t.tv_sec) * 1'000'000'000ull + static_cast<std::uint64_t>(t.tv_nsec);
    }

    void widen(::pid_t tid) const noexcept { (void)::sched_setaffinity(tid, sizeof base_, &base_); }
    // Does the task have a mask other than everyone's (so: one CPU, of our doing)?
    [[nodiscard]] bool narrowed(::pid_t tid) const noexcept {
        ::cpu_set_t m;
        CPU_ZERO(&m);
#if defined(__ANDROID__)
        // (everyone's changes, with what the system leaves the app)
        return ::sched_getaffinity(tid, sizeof m, &m) == 0 && CPU_COUNT(&m) == 1;
#else
        return ::sched_getaffinity(tid, sizeof m, &m) == 0 && !CPU_EQUAL(&m, &base_);
#endif
    }

    [[nodiscard]] bool is_held(::pid_t tid) {
        std::lock_guard l{mu_};
        for (std::size_t k = 0; k < n_held_; ++k)
            if (held_[k].tid == tid) return true;
        return false;
    }

    // (mu_ held) Off the list; true if it was on it.
    bool drop(::pid_t tid) {
        for (std::size_t k = 0; k < n_held_; ++k)
            if (held_[k].tid == tid) {
                held_[k] = held_[--n_held_];
                held_[n_held_] = Held{};
                return true;
            }
        return false;
    }

    bool release(::pid_t tid) {
        {
            std::lock_guard l{mu_};
            if (!drop(tid)) return false;
        }
        widen(tid);
        return true;
    }
    [[nodiscard]] bool has_held_child(::pid_t parent) {
        std::lock_guard l{mu_};
        for (std::size_t k = 0; k < n_held_; ++k)
            if (held_[k].parent == parent) return true;
        return false;
    }
    void release_children(::pid_t parent) {
        std::lock_guard l{mu_};
        for (std::size_t k = 0; k < n_held_;) {
            if (held_[k].parent != parent) { ++k; continue; }
            widen(held_[k].tid);
            held_[k] = held_[--n_held_];
            held_[n_held_] = Held{};
        }
    }
    // (mu_ held) Nothing is held for a while, longer each time in a row.
    void back_off(std::uint64_t now) {
        backoff_ = now + backoff_len_;
        backoff_len_ = backoff_len_ * 2 > kBackoffMaxNs ? kBackoffMaxNs : backoff_len_ * 2;
    }

    // (mu_ held) Is the place somebody else's at the moment? A child goes
    // where its parent is; anyone else waits until those there are quiet.
    // Of several programs side by side, each with its burst of stops as it
    // starts, one has the CPU that way, and not all of them.
    [[nodiscard]] bool taken(std::uint64_t now, ::pid_t parent) const noexcept {
        for (std::size_t k = 0; k < n_held_; ++k)
            if (parent != 0 && held_[k].tid == parent) return false;
        if (parent != 0) return true;
        for (std::size_t k = 0; k < n_held_; ++k)
            if (now < held_[k].touched + kTakenNs) return true;
        return false;
    }
    [[nodiscard]] bool hold(::pid_t tid, Info& i, std::uint64_t now, bool inherited, ::pid_t parent = 0) {
        if (i.own || i.threaded) return false;
        std::lock_guard l{mu_};
        if (now < backoff_ || n_held_ >= kMaxHeld) return false;
        for (std::size_t k = 0; k < n_held_; ++k)
            if (held_[k].tid == tid) { held_[k].touched = now; return true; }
        if (kOneLine && (now < i.fans_until || taken(now, parent))) return false;
        if (home_ < 0) {
            if (inherited || !begin_episode()) return false;
        }
        if (!inherited) {
            ::cpu_set_t one;
            CPU_ZERO(&one);
            CPU_SET(static_cast<unsigned>(home_), &one);
            if (::sched_setaffinity(tid, sizeof one, &one) != 0) return false;
        }
        held_[n_held_++] = {tid, parent, now, 0, 0};
        idle_ticks_ = 0;
        return true;
    }

#if defined(__ANDROID__)
    // (mu_ held, supervisor's thread, nothing held) What the system leaves the
    // app at this moment, less the small cores; given to every task again if
    // that is news.
    void renew_base(std::uint64_t now) {
        if (host::g_cpus_given.load(std::memory_order_relaxed) || now < renew_) return;
        renew_ = now + kRenewNs;
        const long n = ::sysconf(_SC_NPROCESSORS_CONF);
        ::cpu_set_t was, all;
        CPU_ZERO(&was);
        CPU_ZERO(&all);
        (void)::sched_getaffinity(0, sizeof was, &was);
        bool news = !CPU_EQUAL(&was, &base_);
        for (long c = 0; c < n && c < CPU_SETSIZE; ++c) CPU_SET(static_cast<unsigned>(c), &all);
        if (::sched_setaffinity(0, sizeof all, &all) == 0 && ::sched_getaffinity(0, sizeof all, &all) == 0) {
            const ::cpu_set_t fast = host::fast_cores(all, host::kFastPart);
            news = news || !CPU_EQUAL(&fast, &base_);
            base_ = fast;
            if (news) ++news_;
        }
        (void)::sched_setaffinity(0, sizeof base_, &base_);
        if (!news) return;
        for (const auto& [tid, i] : info_)
            if (!i.own) widen(tid);
    }
    // The largest core there is for it: the one this thread is on if that is
    // one of them, else whichever of them the kernel takes.
    [[nodiscard]] int fastest_core() {
        const ::cpu_set_t top = host::fast_cores(base_, 1);
        const int here = ::sched_getcpu();
        if (here < 0 || here >= CPU_SETSIZE || CPU_ISSET(static_cast<unsigned>(here), &top)) return here;
        return ::sched_setaffinity(0, sizeof top, &top) == 0 ? ::sched_getcpu() : here;
    }
    std::uint64_t renew_{0};
    ClockAnchor anchor_;
#endif

    // Small cores (Intel's E cores, the little half of an Arm pair) are no
    // place to keep a guest: a run of stops is short, the work in between
    // is the guest's.
    [[nodiscard]] bool small_core(int cpu) {
        if (cpu < 0 || cpu >= CPU_SETSIZE) return true;
        if (!sizes_known_) {
            sizes_known_ = true;
            CPU_ZERO(&small_);
            char buf[512];
            if (const int fd = ::open("/sys/devices/cpu_atom/cpus", O_RDONLY | O_CLOEXEC); fd >= 0) {
                const ssize_t n = ::read(fd, buf, sizeof buf - 1);
                ::close(fd);
                if (n > 0) {
                    buf[n] = 0;
                    // "12-19" or "8,10-15"
                    for (char* p = buf; *p;) {
                        char* e = nullptr;
                        const long a = std::strtol(p, &e, 10);
                        if (e == p) break;
                        long b = a;
                        if (*e == '-') { p = e + 1; b = std::strtol(p, &e, 10); }
                        for (long c = a; c <= b && c < CPU_SETSIZE; ++c) CPU_SET(static_cast<unsigned>(c), &small_);
                        p = *e == ',' ? e + 1 : e;
                        if (*e != ',') break;
                    }
                }
            }
#if defined(__aarch64__)
            // (capacity 1024 is the largest core there is)
            for (int c = 0; c < CPU_SETSIZE && c < 256; ++c) {
                if (!CPU_ISSET(static_cast<unsigned>(c), &base_)) continue;
                char path[64];
                std::snprintf(path, sizeof path, "/sys/devices/system/cpu/cpu%d/cpu_capacity", c);
                const int fd = ::open(path, O_RDONLY | O_CLOEXEC);
                if (fd < 0) break;
                const ssize_t n = ::read(fd, buf, sizeof buf - 1);
                ::close(fd);
                if (n > 0) { buf[n] = 0; if (std::atol(buf) < 900) CPU_SET(static_cast<unsigned>(c), &small_); }
            }
#endif
        }
        return CPU_ISSET(static_cast<unsigned>(cpu), &small_);
    }

    // (mu_ held, supervisor's thread) The CPU it is on becomes the place.
    [[nodiscard]] bool begin_episode() {
#if defined(__ANDROID__)
        renew_base(now_ns());
        const int c = fastest_core();
        if (c < 0 || c >= CPU_SETSIZE || CPU_COUNT(&base_) < 2) return false;
#else
        const int c = ::sched_getcpu();
        if (c < 0 || c >= CPU_SETSIZE || !CPU_ISSET(static_cast<unsigned>(c), &base_) || small_core(c)) return false;
#endif
        if (!thread_up_ && !start_thread()) { on_ = false; return false; }
        ::cpu_set_t one;
        CPU_ZERO(&one);
        CPU_SET(static_cast<unsigned>(c), &one);
        host::note_narrowed(base_);
        if (::sched_setaffinity(0, sizeof one, &one) != 0) { host::g_narrowed.store(false, std::memory_order_release); return false; }
        host::g_widen_ctx.store(this, std::memory_order_release);
        host::g_widen.store(+[](void* self) noexcept { static_cast<Colocate*>(self)->pause(); }, std::memory_order_release);
        host::g_twin.store(+[](void* self, ::pid_t tid) noexcept -> ::pid_t {
            auto* me = static_cast<Colocate*>(self);
            return me->is_held(tid) ? me->placer_.load(std::memory_order_acquire) : 0;
        }, std::memory_order_release);
        home_ = c;
        slow_ = false;
        idle_ticks_ = 0;
        ticked_ = now_ns();
        began_ = ticked_;
        tracer_seen_ = 0;
        cv_.notify_all();
        return true;
    }

    // (mu_ held, either thread)
    void end_episode() {
        for (std::size_t k = 0; k < n_held_; ++k) {
            widen(held_[k].tid);
            held_[k] = Held{};
        }
        n_held_ = 0;
        (void)::sched_setaffinity(tracer_, sizeof base_, &base_);
        host::g_narrowed.store(false, std::memory_order_release);
        home_ = -1;
    }

    void prune() {
        const std::uint64_t now = now_ns();
        for (auto it = info_.begin(); it != info_.end();)
            it = (!it->second.own && now - it->second.last > 10'000'000'000ull) ? info_.erase(it) : std::next(it);
    }

    // ---- the second thread ------------------------------------------------

    [[nodiscard]] bool start_thread() {
        // every signal stays the supervisor's: one left open here would be
        // taken here, and a SIGCHLD it waits for with sigtimedwait is one
        ::sigset_t all, old;
        ::sigfillset(&all);
        if (::pthread_sigmask(SIG_BLOCK, &all, &old) != 0) return false;
        ::pthread_attr_t at;
        ::pthread_attr_init(&at);
        ::pthread_attr_setstacksize(&at, 64 * 1024);
        const int rc = ::pthread_create(&thread_, &at, +[](void* self) -> void* {
            static_cast<Colocate*>(self)->run();
            return nullptr;
        }, this);
        ::pthread_attr_destroy(&at);
        (void)::pthread_sigmask(SIG_SETMASK, &old, nullptr);
        thread_up_ = rc == 0;
        return thread_up_;
    }

    // What the kernel has counted of `tid` waiting for a CPU, in ns; false
    // if it can't be read (the task is gone, or the kernel keeps no count).
    [[nodiscard]] static bool run_delay(::pid_t tid, std::uint64_t& out) noexcept {
        char path[48];
        std::snprintf(path, sizeof path, "/proc/%d/schedstat", static_cast<int>(tid));
        const int fd = ::open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) return false;
        const bool good = run_delay_of(fd, out);
        ::close(fd);
        return good;
    }
    [[nodiscard]] static bool run_delay_of(int fd, std::uint64_t& out) noexcept {
        char buf[96];
        const ssize_t n = ::pread(fd, buf, sizeof buf - 1, 0);
        if (n <= 0) return false;
        buf[n] = 0;
        char* e = nullptr;
        (void)std::strtoull(buf, &e, 10);            // time on a CPU
        if (!e || *e != ' ') return false;
        out = std::strtoull(e + 1, nullptr, 10);     // time waiting for one
        return true;
    }

    void run() {
        std::unique_lock l{mu_};
        placer_.store(static_cast<::pid_t>(::syscall(SYS_gettid)), std::memory_order_release);
        // (the supervisor's own, asked at every tick: kept open)
        char own[48];
        std::snprintf(own, sizeof own, "/proc/%d/schedstat", static_cast<int>(tracer_));
        tracer_stat_ = ::open(own, O_RDONLY | O_CLOEXEC);
        // a kernel without the count can't say when the CPU is fought over
        if (std::uint64_t d = 0; !run_delay(placer_.load(std::memory_order_relaxed), d)) blind_ = true;
        for (;;) {
            cv_.wait(l, [&] { return quit_ || home_ >= 0; });
            if (quit_) return;
            (void)cv_.wait_for(l, std::chrono::nanoseconds(slow_ ? kSlowTickNs : kTickNs), [&] { return quit_; });
            if (quit_) return;
            if (home_ < 0) continue;
            if (blind_) {
                // (said once, by never holding again)
                end_episode();
                backoff_ = ~std::uint64_t{0};
                continue;
            }
            tick(l);
        }
    }

    void tick(std::unique_lock<std::mutex>& l) {
        std::array<Held, kMaxHeld> at{};
        const std::size_t n = n_held_;
        for (std::size_t k = 0; k < n; ++k) at[k] = held_[k];
        l.unlock();
        std::array<std::uint64_t, kMaxHeld> delay{};
        std::array<bool, kMaxHeld> read{};
        for (std::size_t k = 0; k < n; ++k) read[k] = run_delay(at[k].tid, delay[k]);
        std::uint64_t tracer_delay = 0;
        const bool tracer_read = tracer_stat_ >= 0 ? run_delay_of(tracer_stat_, tracer_delay) : run_delay(tracer_, tracer_delay);
        const std::uint64_t now = now_ns();
        l.lock();
        if (home_ < 0) return;
        ticked_ = now;
        slow_ = true;
        for (std::size_t k = 0; k < n_held_; ++k)
            if (now < held_[k].touched + 4 * kTickNs) slow_ = false;
#if defined(__ANDROID__)
        if (!narrowed(tracer_)) {   // undone by the system, and so is everyone's
            end_episode();
            renew_ = 0;
            return;
        }
#endif
        bool fought = false;
        // the supervisor serves every task, held or not: it must not wait
        if (tracer_read) {
            if (tracer_seen_ != 0 && now > tracer_seen_ &&
                (tracer_delay - tracer_delay_) * 100 > (now - tracer_seen_) * kTracerPct)
                fought = true;
            tracer_delay_ = tracer_delay;
            tracer_seen_ = now;
        }
        for (std::size_t k = 0; k < n; ++k) {
            Held* h = nullptr;
            for (std::size_t j = 0; j < n_held_; ++j)
                if (held_[j].tid == at[k].tid) h = &held_[j];
            if (!h) continue;
            // (it may have stopped since `now` was read)
            bool go = now > h->touched && now - h->touched > kQuietNs;
            if (!go && read[k] && h->seen != 0 && now > h->seen &&
                (delay[k] - h->delay) * 100 > (now - h->seen) * kContendedPct) {
                go = true;
                fought = true;
            }
            if (go) {
                const ::pid_t tid = h->tid;
                (void)drop(tid);
                widen(tid);
            } else if (read[k]) {
                h->delay = delay[k];
                h->seen = now;
            }
        }
        if (fought) {
            // fought over: everyone goes, not just the one that was caught waiting
            back_off(now);
            end_episode();
            return;
        }
        if (now - began_ > kCalmNs) backoff_len_ = kBackoffNs;
        if (n_held_ != 0) { idle_ticks_ = 0; return; }
        if (++idle_ticks_ >= kIdleTicks) end_episode();
    }

    bool armed_{false};
    bool on_{false};
    bool chosen_{false};          // some task has a mask of the guest's own making
    unsigned news_{1};
    ::pid_t tracer_{0};
    int tracer_stat_{-1};         // its schedstat, the second thread's
    ::cpu_set_t base_{};          // the supervisor's mask as it started: everyone's, unless told otherwise
    ::cpu_set_t small_{};
    bool sizes_known_{false};
    std::unordered_map<::pid_t, Info> info_;   // the supervisor's thread only

    std::mutex mu_;               // everything below
    std::condition_variable cv_;
    std::array<Held, kMaxHeld> held_{};
    std::size_t n_held_{0};
    int home_{-1};                // the CPU, while anything is held (or was a moment ago)
    int idle_ticks_{0};
    bool slow_{false};            // the second thread's pace
    std::uint64_t backoff_{0};    // no holding before this
    std::uint64_t backoff_len_{kBackoffNs};
    std::uint64_t began_{0};      // this episode
    std::uint64_t ticked_{0};     // the second thread's last look (or when the episode began)
    std::uint64_t tracer_delay_{0}, tracer_seen_{0};
    bool quit_{false};
    bool blind_{false};
    ::pthread_t thread_{};
    bool thread_up_{false};
    std::atomic<::pid_t> placer_{0};   // the second thread: never narrowed
};

} // namespace lx::runtime
