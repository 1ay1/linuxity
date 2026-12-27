// Calls that hand the kernel a thread id in memory, included inside class
// Syscalls (abi/syscall.hpp): PI futexes and timers that signal one thread.
// The guest writes its own tids there, and the host knows only its own.
// (Robust futexes are settled as a task exits: robust_on_exit, ptrace_trap.hpp.)

    // futex(word, op, ...) for the PI operations, which is all the filter
    // traps. The word is the kernel's: owner tid | WAITERS | OWNER_DIED, 0 when
    // free, and userspace takes and drops it alone while nobody waits. So
    // every change here is one no guest thread can be making as well: a word
    // that isn't 0 can't be taken in userspace, and one with WAITERS set can't
    // be dropped there. No priority is lent to the owner.
    [[nodiscard]] Outcome do_futex_pi([[maybe_unused]] const Regs& r) {
        if constexpr (requires { mem_.host_tid_of(0); mem_.set_ret_now(0); }) {
            constexpr std::uint32_t kPrivate = 128, kRealtime = 256;
            constexpr std::uint32_t kWake = 1, kWakeOp = 5, kLockPi = 6, kUnlockPi = 7, kTrylockPi = 8,
                                    kWaitBitset = 9, kLockPi2 = 13;
            constexpr std::uint32_t kWaiters = 0x80000000u, kTid = 0x3fffffffu;
            const auto op = static_cast<std::uint32_t>(r.arg[1]);
            const std::uint32_t cmd = op & 0x7f, priv = op & kPrivate;
            // the requeue pair: libcs that used it take ENOSYS for "do without".
            // The rest get here only where no filter lets them by.
            constexpr std::uint32_t kWaitRequeuePi = 11, kCmpRequeuePi = 12;
            if (cmd == kWaitRequeuePi || cmd == kCmpRequeuePi) return eno(Errno::enosys);
            if (cmd != kLockPi && cmd != kUnlockPi && cmd != kTrylockPi && cmd != kLockPi2) return fwd();
            const std::uint64_t word = r.arg[0];
            if (word & 3) return eno(Errno::einval);
            std::array<std::uint32_t, 1> cur{};
            if (!mem_.copy_in(uaddr(word), std::as_writable_bytes(std::span{cur}))) return eno(Errno::efault);
            const std::uint32_t v = cur[0], owner = v & kTid;
            const auto self = static_cast<std::uint32_t>(global_to_view(ids().tid));
            const auto put = [this, word](std::uint32_t n) {
                const std::array<std::uint32_t, 1> w{n};
                return mem_.copy_out(uaddr(word), std::as_bytes(std::span{w})).has_value();
            };
            if (cmd == kUnlockPi) {
                if (owner != self) return eno(Errno::eperm);
                if (!(v & kWaiters)) return put(0) ? val(0) : eno(Errno::efault);
                // free, but still not for userspace to take, until whoever is
                // woken has it or it turns out nobody waits
                if (!put(kWaiters)) return eno(Errno::efault);
                GuestCalls gc;
                gc.steps = {{Sysno::futex, {word, kWake | priv, 1, 0, 0, 0}}};
                gc.before_resume = [this, put](std::int64_t woken) {
                    if (woken == 0) (void)put(0);
                    mem_.set_ret_now(0);
                };
                return gc;
            }
            if (owner == self) return eno(Errno::edeadlk);
            if (owner == 0 && v != 0) return put(v | self) ? val(0) : eno(Errno::efault);
            if (owner != 0 && mem_.host_tid_of(global_of_view(static_cast<std::int32_t>(owner))) <= 0)
                return eno(Errno::esrch);
            if (owner != 0 && cmd == kTrylockPi) return eno(Errno::eagain);
            if (!(v & kWaiters)) {
                // Set WAITERS in one go with userspace: FUTEX_WAKE_OP, waking
                // nobody (a stack slot nobody waits on; a comparison that
                // never holds). Then look again.
                constexpr std::uint64_t kOrBit31 = std::uint64_t{(2u | 8u) << 28 | 31u << 12 | 0xfffu};
                GuestCalls gc;
                const std::uint64_t quiet = (mem_.stack_pointer() - 512) & ~std::uint64_t{15};
                gc.steps = {{Sysno::futex, {quiet, kWakeOp | priv, 0, 0, word, kOrBit31}}};
                gc.retry_if_zero_ns = 1;
                return gc;
            }
            // Sleep until the word changes, then the guest's own call runs
            // again. LOCK_PI's deadline is on the realtime clock, LOCK_PI2's
            // on the one its flag says; both absolute, as WAIT_BITSET's.
            const std::uint32_t clock = cmd == kLockPi ? kRealtime : op & kRealtime;
            Virtualize w{0};
            w.wait_call = Virtualize::WaitCall{Sysno::futex, {word, kWaitBitset | priv | (r.arg[3] ? clock : 0), v, r.arg[3], 0, 0xffffffffu}};
            return w;
        }
        return fwd();
    }

    // timer_create(clock, sigevent, id): SIGEV_THREAD_ID names the thread to
    // signal; what a libc's SIGEV_THREAD is made of.
    [[nodiscard]] Outcome do_timer_create([[maybe_unused]] const Regs& r) {
        std::optional<std::array<std::byte, 16>> was;   // the guest's bytes, once ours are in
        const auto on_clock = [&]() -> Outcome {
            const auto c = alarm_clock_for(r.arg[0]);
            if (!c) {
                if (was) restore_after_ = {r.arg[1] + 8, *was};
                return fwd();
            }
            GuestCalls gc;
            gc.steps = {{Sysno::timer_create, {*c, r.arg[1], r.arg[2], 0, 0, 0}}};
            if (was)
                gc.before_resume = [this, at = r.arg[1] + 8, b = *was](std::int64_t) { (void)mem_.copy_out(uaddr(at), b); };
            return gc;
        };
        if constexpr (requires { mem_.host_tid_of(0); }) {
            const std::uint64_t at = r.arg[1] ? r.arg[1] + 8 : 0;   // signo, notify, tid
            std::array<std::byte, 16> b{};
            std::array<std::int32_t, 3> f{};
            if (!at || !mem_.copy_in(uaddr(at), b)) return on_clock();
            std::memcpy(f.data(), b.data(), sizeof f);
            if (f[1] != 4 /*SIGEV_THREAD_ID*/) return on_clock();
            const std::int32_t g = f[2] > 0 ? global_of_view(f[2]) : 0;
            const std::array<std::int32_t, 1> host{g > 0 ? static_cast<std::int32_t>(mem_.host_tid_of(g)) : -1};
            if (host[0] <= 0) return eno(Errno::einval);
            if (!mem_.copy_out(uaddr(at + 8), std::as_bytes(std::span{host}))) return eno(Errno::efault);
            was = b;
        }
        return on_clock();
    }

    // The clock behind CLOCK_REALTIME_ALARM(8) or CLOCK_BOOTTIME_ALARM(9), for
    // a guest with CAP_WAKE_ALARM whose host has none to give: the same time,
    // only it won't wake a suspended machine.
    [[nodiscard]] std::optional<std::uint64_t> alarm_clock_for(std::uint64_t clock) {
        const auto c = static_cast<std::uint32_t>(clock);
        if ((c != 8 && c != 9) || !creds::capable(me(), 35 /*CAP_WAKE_ALARM*/)) return std::nullopt;
        return c == 8 ? 0 : 7;
    }

    // May the caller look into the process the call's first argument names
    // (the host's id by now)? The kernel's PTRACE_MODE_READ, in guest ids.
    [[nodiscard]] bool may_read_task([[maybe_unused]] const Regs& r) {
        if constexpr (requires { mem_.guest_pid_of_host(0); }) {
            const auto host = static_cast<std::int32_t>(r.arg[0]);
            std::int32_t g = host > 0 ? mem_.guest_pid_of_host(host) : 0;
            if (g > 0 && !k_.procs().find(g)) g = k_.procs().thread_group_of(g);
            const auto& c = me();
            const auto* t = g > 0 ? k_.procs().find(g) : nullptr;
            if (!t || t->pid == c.pid || creds::capable(c, 19 /*CAP_SYS_PTRACE*/)) return true;
            for (std::size_t i = 0; i < 3; ++i)
                if (t->uids[i] != c.uids[0] || t->gids[i] != c.gids[0]) return false;
        }
        return true;
    }

    // get_robust_list, migrate_pages, move_pages on another process.
    [[nodiscard]] Outcome do_task_pages(const Regs& r, Sysno sc) {
        if (!may_read_task(r)) return eno(Errno::eperm);
        if (sc == Sysno::get_robust_list || !creds::capable(me(), creds::kCapSysNice)) return fwd();
        // CAP_SYS_NICE moves pages other processes share as well: ours to
        // grant, but the host moves only what is the process's own.
        constexpr std::uint64_t kMove = 2, kMoveAll = 4;
        if (sc == Sysno::move_pages)
            return r.arg[5] & kMoveAll ? Outcome{ArgRewrite{5, (r.arg[5] & ~kMoveAll) | kMove}} : fwd();
        if constexpr (requires { mem_.set_ret_now(0); }) {
            // a node outside the task's is refused for want of the capability;
            // with it, what's left to say is that there's no such node
            GuestCalls gc;
            gc.steps = {{Sysno::migrate_pages, {r.arg[0], r.arg[1], r.arg[2], r.arg[3], 0, 0}}};
            gc.before_resume = [this](std::int64_t rc) { if (rc == -EPERM) mem_.set_ret_now(-EINVAL); };
            return gc;
        }
        return fwd();
    }
