// sched_set*/sched_get* and mlock*, included inside class Syscalls
// (abi/syscall.hpp).
//
// Who may take which policy, or lock how much, is judged by the guest's own
// ids and limits; then the host is asked. Where it refuses (realtime,
// deadline and big locks take privilege there) the task runs on as it was,
// and linuxity keeps what it was given, to read back and pass on to children.

    struct SchedAttr {   // struct sched_attr, VER1
        std::uint32_t size, policy;
        std::uint64_t flags;
        std::int32_t nice;
        std::uint32_t prio;
        std::uint64_t runtime, deadline, period;
        std::uint32_t util_min, util_max;
    };
    static_assert(sizeof(SchedAttr) == 56);
    static constexpr std::uint32_t kSchedAttrV0 = 48, kResetOnFork = 0x40000000;
    enum SchedPolicy : std::int32_t { kNormal = 0, kFifo = 1, kRr = 2, kBatch = 3, kIdle = 5, kDeadline = 6 };

    std::unordered_map<std::int32_t, kernel::Sched> thread_sched_;   // by tid, like thread_nice_

    // What linuxity keeps for task `g` of process `p`, or null: the host's stands.
    [[nodiscard]] const kernel::Sched* sched_kept(std::int32_t g, const kernel::ProcInfo& p) const {
        if (g != p.pid)
            if (const auto it = thread_sched_.find(g); it != thread_sched_.end())
                return it->second.policy >= 0 ? &it->second : nullptr;
        const auto& s = p.sched;
        return s.policy < 0 || (s.reset_on_fork && s.owner != p.pid) ? nullptr : &s;
    }

    // A limit the host holds a task to. Android's SELinux refuses prlimit64 on
    // any process but one's own, but its /proc file has them all, in order.
#if defined(__linux__)
    [[nodiscard]] static bool host_rlimit(::pid_t task, std::size_t res, struct ::rlimit& l) {
        if (::syscall(SYS_prlimit64, task, static_cast<int>(res), nullptr, &l) == 0) return true;
        std::FILE* f = host::fopen_cloexec(("/proc/" + std::to_string(task) + "/limits").c_str(), "r");
        if (!f) return false;
        char line[160], soft[24], hard[24];
        bool got = false;
        for (std::size_t i = 0; std::fgets(line, sizeof line, f); ++i)   // a heading, then resource 0
            if (i == res + 1) got = std::strlen(line) > 26 && std::sscanf(line + 26, "%23s %23s", soft, hard) == 2;
        std::fclose(f);
        if (!got) return false;
        const auto num = [](const char* s) { return *s == 'u' ? RLIM_INFINITY : static_cast<rlim_t>(std::strtoull(s, nullptr, 10)); };
        l = {num(soft), num(hard)};
        return true;
    }
#endif
    // One of `p`'s soft limits as the guest has it.
    [[nodiscard]] std::uint64_t guest_rlimit(const kernel::ProcInfo& p, [[maybe_unused]] int host_task, std::size_t res) const {
        if (p.soft_over[res]) return p.soft_over[res] - 1;
#if defined(__linux__)
        if (struct ::rlimit l{}; host_rlimit(host_task, res, l)) return l.rlim_cur;
#endif
        return 0;
    }

#if defined(__linux__)
    struct SchedTask {
        std::int32_t g{0};
        kernel::ProcInfo* p{nullptr};
        ::pid_t host{0};
        SchedAttr now{};
    };
    // The task a sched_* call names (the entry translation made it the
    // host's id by now) and how it is scheduled, as the guest knows it.
    [[nodiscard]] std::optional<SchedTask> sched_task(const Regs& r) {
        if constexpr (requires { mem_.host_tid_of(0); mem_.guest_pid_of_host(0); }) {
            const auto pid = static_cast<std::int32_t>(r.arg[0]);
            if (pid < 0) return std::nullopt;
            SchedTask t;
            (void)me();   // the caller may not have a record yet
            t.g = pid ? mem_.guest_pid_of_host(pid) : ids().tid;
            t.host = pid ? pid : static_cast<::pid_t>(mem_.host_tid());
            if (t.g <= 0) return std::nullopt;
            t.p = k_.procs().find_mut(t.g);
            if (!t.p) t.p = k_.procs().find_mut(pid ? k_.procs().thread_group_of(t.g) : ids().pid);
            if (!t.p || ::syscall(SYS_sched_getattr, t.host, &t.now, sizeof t.now, 0) != 0) return std::nullopt;
            const auto ni = thread_nice_.find(t.g);
            t.now.nice = t.g != t.p->pid && ni != thread_nice_.end() ? ni->second : t.p->nice;
            if (const auto* k = sched_kept(t.g, *t.p)) {
                t.now.policy = static_cast<std::uint32_t>(k->policy);
                t.now.prio = static_cast<std::uint32_t>(k->prio);
                t.now.flags = (k->dl_flags & ~std::uint64_t{1}) | (k->reset_on_fork ? 1u : 0u);
                t.now.runtime = k->runtime;
                t.now.deadline = k->deadline;
                t.now.period = k->period;
            }
            return t;
        } else {
            return std::nullopt;
        }
    }

    // kcmp(pid1, pid2, KCMP_SYSVSEM): do they share a SEM_UNDO list? Where
    // semaphores are linuxity's own so are those, one a process; two that
    // have none are as good as the same to the kernel. (the pids are the
    // host's by now, as above)
    [[nodiscard]] Outcome do_kcmp(const Regs& r) {
        constexpr std::uint64_t kSysvsem = 6;
        if constexpr (requires { mem_.guest_pid_of_host(0); })
            if (static_cast<std::uint32_t>(r.arg[2]) == kSysvsem && !host_has_sysv()) {
                std::array<const void*, 2> list{};
                for (std::size_t i = 0; i < 2; ++i) {
                    const auto g = mem_.guest_pid_of_host(static_cast<::pid_t>(r.arg[i]));
                    if (g <= 0) return eno(Errno::esrch);
                    list[i] = k_.procs().ipc().undo_of(k_.procs().find(g) ? g : k_.procs().thread_group_of(g));
                }
                return val(list[0] == list[1] ? 0 : std::less<>{}(list[0], list[1]) ? 1 : 2);
            }
        return fwd();
    }
#endif

    [[nodiscard]] Outcome do_sched_set([[maybe_unused]] const Regs& r, [[maybe_unused]] Sysno sc) {
#if defined(__linux__)
        const auto found = sched_task(r);
        if (!found) return fwd();
        const auto& [g, p, host, now] = *found;
        SchedAttr want = now;
        want.size = sizeof want;
        want.flags = 0;
        // arguments the kernel refuses before it looks at who asks are left
        // to it, unless what it would say depends on what we keep
        if (sc == Sysno::sched_setattr) {
            const std::uint64_t at = r.arg[1];
            std::array<std::uint32_t, 1> size{};
            if (!at || static_cast<std::uint32_t>(r.arg[2]) ||
                !mem_.copy_in(uaddr(at), std::as_writable_bytes(std::span{size})))
                return fwd();
            const std::uint32_t n = size[0] ? size[0] : kSchedAttrV0;
            if (n < kSchedAttrV0 || n > sizeof(SchedAttr)) return fwd();
            SchedAttr a{};
            if (!mem_.copy_in(uaddr(at), std::as_writable_bytes(std::span{&a, 1}).first(n))) return fwd();
            constexpr std::uint64_t kKeepPolicy = 0x08, kKeepParams = 0x10;
            if ((a.flags & ~std::uint64_t{0x7f}) || static_cast<std::int32_t>(a.policy) < 0) return fwd();
            want.flags = a.flags & ~(kKeepPolicy | kKeepParams);
            if (a.flags & kKeepPolicy) want.flags = (want.flags & ~std::uint64_t{1}) | (now.flags & 1);
            else want.policy = a.policy;
            if (!(a.flags & kKeepParams)) {
                want.nice = std::clamp(a.nice, -20, 19);
                want.prio = a.prio;
                want.runtime = a.runtime;
                want.deadline = a.deadline;
                want.period = a.period;
            }
            want.util_min = a.util_min;
            want.util_max = a.util_max;
        } else {
            const bool with_policy = sc == Sysno::sched_setscheduler;
            const auto pol = static_cast<std::int32_t>(r.arg[1]);
            const std::uint64_t at = r.arg[with_policy ? 2 : 1];
            std::array<std::int32_t, 1> prio{};
            if (!at || (with_policy && pol < 0) ||
                !mem_.copy_in(uaddr(at), std::as_writable_bytes(std::span{prio})))
                return fwd();
            if (with_policy) want.policy = static_cast<std::uint32_t>(pol) & ~kResetOnFork;
            want.flags = with_policy ? ((static_cast<std::uint32_t>(pol) & kResetOnFork) ? 1u : 0u) : now.flags & 1;
            want.prio = static_cast<std::uint32_t>(prio[0]);
            want.runtime = want.deadline = want.period = 0;
        }
        const auto pol = static_cast<std::int32_t>(want.policy), was = static_cast<std::int32_t>(now.policy);
        const bool fair = pol == kNormal || pol == kBatch, rt = pol == kFifo || pol == kRr;
        if (!fair && !rt && pol != kIdle && pol != kDeadline) return fwd();
        if (want.prio > 99 || rt != (want.prio != 0)) return eno(Errno::einval);
        if (pol == kDeadline) {
            const std::uint64_t period = want.period ? want.period : want.deadline;
            if (!want.deadline || want.runtime < 1024 || ((want.deadline | period) >> 63) ||
                want.runtime > want.deadline || want.deadline > period)
                return eno(Errno::einval);
        }

        // user_check_sched_setscheduler, in the guest's terms
        const auto& c = me();
        const auto can_nice = [&](int nice) {
            return static_cast<std::uint64_t>(20 - nice) <= guest_rlimit(*p, host, 13 /*RLIMIT_NICE*/);
        };
        bool priv = c.uids[1] != p->uids[1] && c.uids[1] != p->uids[0];
        priv = priv || pol == kDeadline || (fair && want.nice < now.nice && !can_nice(want.nice)) ||
               (was == kIdle && pol != kIdle && !can_nice(now.nice)) || ((now.flags & 1) && !(want.flags & 1));
        if (rt && !priv) {
            const std::uint64_t lim = guest_rlimit(*p, host, 14 /*RLIMIT_RTPRIO*/);
            priv = (pol != was && lim == 0) || (want.prio > now.prio && want.prio > lim);
        }
        if (priv && !creds::capable(c, creds::kCapSysNice)) return eno(Errno::eperm);

        const auto ask = [&](const SchedAttr& a) { return ::syscall(SYS_sched_setattr, host, &a, 0) == 0 ? 0 : errno; };
        int err = ask(want);
        if (err == EPERM && fair) {
            // perhaps only the nice is out of the host user's reach
            SchedAttr cur{}, a = want;
            if (::syscall(SYS_sched_getattr, host, &cur, sizeof cur, 0) == 0) {
                a.nice = cur.nice;
                err = ask(a);
            }
        }
        if (err && err != EPERM) return eno(wire::errno_from_host(err));
        kernel::Sched keep{};
        if (err == EPERM)
            keep = {pol, static_cast<std::int32_t>(want.prio), (want.flags & 1) != 0, p->pid,
                    want.flags, want.runtime, want.deadline, want.period ? want.period : want.deadline};
        const bool main = g == p->pid;
        if (fair) {
            if (main) p->nice = want.nice;
            else thread_nice_[g] = want.nice;
        }
        if (main) p->sched = keep;
        else if (keep.policy >= 0 || p->sched.policy >= 0) thread_sched_[g] = keep;
        else thread_sched_.erase(g);
        return val(0);
#else
        return fwd();
#endif
    }

    [[nodiscard]] Outcome do_sched_get([[maybe_unused]] const Regs& r, [[maybe_unused]] Sysno sc) {
#if defined(__linux__)
        const auto t = sched_task(r);
        if (!t) return fwd();
        if (sc == Sysno::sched_getattr) {
            const auto n = static_cast<std::uint32_t>(r.arg[2]);
            if (!r.arg[1] || n < kSchedAttrV0 || n > 4096 || static_cast<std::uint32_t>(r.arg[3])) return fwd();
            SchedAttr a = t->now;
            const auto pol = static_cast<std::int32_t>(a.policy);
            if (pol != kNormal && pol != kBatch) a.nice = 0;
            a.size = std::min<std::uint32_t>(n, sizeof a);
            return mem_.copy_out(uaddr(r.arg[1]), std::as_bytes(std::span{&a, 1}).first(a.size)) ? val(0) : eno(Errno::efault);
        }
        const auto* k = sched_kept(t->g, *t->p);
        if (!k) return fwd();
        if (sc == Sysno::sched_getscheduler)
            return val(k->policy | (k->reset_on_fork ? static_cast<std::int64_t>(kResetOnFork) : 0));
        if (!r.arg[1]) return sc == Sysno::sched_getparam ? eno(Errno::einval) : eno(Errno::efault);
        if (sc == Sysno::sched_getparam) {
            const std::array<std::int32_t, 1> prio{k->prio};
            return mem_.copy_out(uaddr(r.arg[1]), std::as_bytes(std::span{prio})) ? val(0) : eno(Errno::efault);
        }
        // sched_rr_get_interval: 100 ms for round robin, none for the rest
        const std::array<std::int64_t, 2> ts{0, k->policy == kRr ? 100'000'000 : 0};
        return mem_.copy_out(uaddr(r.arg[1]), std::as_bytes(std::span{ts})) ? val(0) : eno(Errno::efault);
#else
        return fwd();
#endif
    }

#if defined(__linux__)
    // Would `len` more bytes locked be past the limit `max` the host holds
    // `task` to? And how much that makes.
    [[nodiscard]] static bool past_memlock(int task, std::uint64_t len, std::uint64_t max, std::uint64_t& total) {
        std::uint64_t locked = 0;
        char path[48], line[128];
        std::snprintf(path, sizeof path, "/proc/%d/status", task);
        if (std::FILE* f = host::fopen_cloexec(path, "r")) {
            while (std::fgets(line, sizeof line, f))
                if (std::strncmp(line, "VmLck:", 6) == 0) locked = std::strtoull(line + 6, nullptr, 10) << 10;
            std::fclose(f);
        }
        total = locked + len;
        return total > max;
    }
    // The parts of [at, at+len) of `task`'s memory that locking makes its own
    // copies of (private and writable), and those it only reads in.
    struct Fill { std::uint64_t at, len; bool write; };
    [[nodiscard]] static std::vector<Fill> fills_of(int task, std::uint64_t at, std::uint64_t len) {
        std::vector<Fill> out;
        std::FILE* f = host::fopen_cloexec(("/proc/" + std::to_string(task) + "/maps").c_str(), "r");
        if (!f) return {{at, len, false}};
        char line[4352], prot[5];
        unsigned long lo = 0, hi = 0;
        while (std::fgets(line, sizeof line, f)) {
            if (std::sscanf(line, "%lx-%lx %4s", &lo, &hi, prot) != 3 || hi <= at) continue;
            if (lo >= at + len) break;
            const std::uint64_t a = std::max<std::uint64_t>(lo, at), b = std::min<std::uint64_t>(hi, at + len);
            const bool w = prot[1] == 'w' && prot[3] == 'p';
            if (!out.empty() && out.back().write == w && out.back().at + out.back().len == a) out.back().len += b - a;
            else if (out.size() == 16) { out = {{at, len, false}}; break; }
            else out.push_back({a, b - a, w});
        }
        std::fclose(f);
        return out;
    }
#endif

    // mmap(MAP_LOCKED), which is all of mmap that comes here: past what the
    // host lets its user lock, brought in and not locked, as do_mlock has it.
    [[nodiscard]] Outcome do_mmap_locked([[maybe_unused]] const Regs& r) {
#if defined(__linux__)
        if constexpr (requires { mem_.host_tid(); }) {
            constexpr std::uint64_t kLocked = 0x2000, kPopulate = 0x8000;
            struct ::rlimit l{};
            std::uint64_t total = 0;
            if (!(r.arg[3] & kLocked) || !creds::capable(me(), 14 /*CAP_IPC_LOCK*/) || !host_rlimit(mem_.host_tid(), 8, l) ||
                l.rlim_cur == RLIM_INFINITY || !past_memlock(mem_.host_tid(), (r.arg[1] + 4095) & ~std::uint64_t{4095}, l.rlim_cur, total))
                return fwd();
            return ArgRewrite{3, (r.arg[3] & ~kLocked) | kPopulate};
        }
#endif
        return fwd();
    }

    // mlock/mlock2/mlockall past what the host lets its user lock, by a guest
    // that may: the pages are checked and brought in as the kernel would, but
    // the host can still swap them.
    [[nodiscard]] Outcome do_mlock([[maybe_unused]] const Regs& r, [[maybe_unused]] Sysno sc) {
#if defined(__linux__)
        if constexpr (requires { mem_.host_tid(); }) {
            const auto& p = me();
            const bool cap = creds::capable(p, 14 /*CAP_IPC_LOCK*/);
            if (!cap && !p.soft_over[8 /*RLIMIT_MEMLOCK*/]) return fwd();
            const int task = mem_.host_tid();
            struct ::rlimit l{};
            if (!host_rlimit(task, 8, l) || l.rlim_cur == RLIM_INFINITY) return fwd();
            if (sc == Sysno::mlockall) {
                const auto f = static_cast<std::uint32_t>(r.arg[0]);
                if (!f || (f & ~7u) || f == 4) return fwd();
                if (!cap) return fwd();
                if (f & 1 /*MCL_CURRENT*/) me().locked_all = true;
                return val(0);
            }
            if (sc == Sysno::mlock2 && (r.arg[2] & ~std::uint64_t{1})) return fwd();
            const std::uint64_t page = 4096, off = r.arg[0] & (page - 1);
            const std::uint64_t len = (r.arg[1] + off + page - 1) & ~(page - 1);
            if (len < r.arg[1]) return fwd();
            std::uint64_t total = 0;
            if (!past_memlock(task, len, l.rlim_cur, total)) return fwd();
            if (!cap && total > p.soft_over[8] - 1) return fwd();
            GuestCalls gc;
            constexpr std::uint64_t kAdvNormal = 0, kPopulateRead = 22, kPopulateWrite = 23;
            gc.steps = {{Sysno::madvise, {r.arg[0] - off, len, kAdvNormal, 0, 0, 0}}};   // ENOMEM on a hole
            if (sc == Sysno::mlock || !(r.arg[2] & 1))
                for (const Fill& f : fills_of(task, r.arg[0] - off, len))
                    gc.steps.push_back({Sysno::madvise, {f.at, f.len, f.write ? kPopulateWrite : kPopulateRead, 0, 0, 0}});
            gc.result_of = 0;
            // a mapping (or an old kernel) that can't be populated is locked all the same
            if constexpr (requires { mem_.set_ret_now(0); })
                gc.before_resume = [this](std::int64_t rc) { if (rc == -EINVAL) mem_.set_ret_now(0); };
            return gc;
        }
#endif
        return fwd();
    }
