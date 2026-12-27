// linuxity/runtime/linux/uring.inc
//
// io_uring, the host's own, for a guest whose paths are not the host's.
//
// Included inside PtraceTrap's class body.
//
// A ring is real: the guest makes it with the host's io_uring_setup, maps it,
// and the host kernel runs what is put into it. Reads, writes, accepts,
// polls, timeouts -- whatever names only descriptors -- run as they would
// anywhere, and a wait for completions (io_uring_enter with nothing to
// submit) never stops in linuxity at all.
//
// What the kernel must not be given as it is: an entry that stands for a
// system call linuxity serves itself. An open, a stat, a rename, an unlink
// name a path of the guest's tree; a connect to a unix socket names a file.
// The kernel would read those from the ring long after any stop of ours,
// with the guest's path meaning the host's file of that name.
//
// So io_uring_enter stops when it submits, and the entries it is about to
// submit are looked through (the ring is mapped here as well). One of those
// kinds is taken out of the kernel's hands, and the submission becomes a run
// of steps, each a system call the task makes from the same instruction:
//
//   1. what is queued before that entry is submitted, by an io_uring_enter
//      for just that many: entries are started in the order they were queued
//      (a write, then the stat of its file);
//   2. the task makes the system call the entry stands for, registers changed
//      at the stop, and it is served like any other the guest makes, by the
//      same code;
//   3. its result is written into the entry, which becomes a no-op that
//      completes with exactly that result (IORING_NOP_INJECT_RESULT, Linux
//      6.11; before that a message to the ring itself, IORING_OP_MSG_RING,
//      5.18);
//   4. and so on for what is left, the last step an io_uring_enter with the
//      guest's own wait. It returns the sum.
//
// The kernel then finds a no-op where the open was and posts its completion
// in order. Such an entry is done at submission rather than in the
// background, which is where a kernel does an open too when it can. Linked
// behind another entry, it is made once that one was started: not held back
// until it ended, nor cancelled if it failed.
//
// A close stays the kernel's: all linuxity has to do about one is forget
// what it noted about the descriptor, which it does as the close is
// submitted. So a close at the end of a chain waits for the chain.
//
// A ring that asks for a kernel thread to poll it (SQPOLL) gets none: that
// thread would take entries with no stop for us to look at them. The ring is
// made without, and reads to its owner as one whose thread is always asleep
// and wants waking (IORING_SQ_NEED_WAKEUP), which every user of such a ring
// has to do anyway. The wake-up is an io_uring_enter, and submits.
//
// While linuxity holds a ring the kernel keeps it, so it lets go as soon as
// the guest has: a ring's descriptor is marked in the guest's descriptor
// table (kernel::FileNamespace's quiet mark, which follows a dup and a fork),
// so that every close of one stops here.
//
// Not offered, each failing the way an older kernel would: waitid (its pids
// would be the host's; the probe says so beforehand), filters of BPF on a
// ring's operations and restrictions on a whole task (Linux 7).

public:
    struct UringFate { bool forward; std::int64_t ret; };

    // An io_uring call of the current task, after next() gave it out: what
    // becomes of it. Nothing for any other call. `sys` is the dispatcher, for
    // the caller's identity as it has it.
    template <class K, class D>
    [[nodiscard]] std::optional<UringFate> uring_call(const abi::Regs& ar, K& k, D& sys) {
        using S = abi::Sysno;
        namespace U = abi::wire::uring;
        const S sc = abi::decode(kTraceeArch, ar.nr);
        if (sc != S::io_uring_setup && sc != S::io_uring_enter && sc != S::io_uring_register) return std::nullopt;
        if (uring_mode() == UringMode::none) return UringFate{false, -ENOSYS};
        Task& t = tasks_[cur_];
        std::function<void(std::int64_t)> then;
        if (sc == S::io_uring_setup) {
            U::Params p{};
            if (!uring_peek(cur_, ar.arg[1], &p, sizeof p)) return UringFate{true, 0};   // the kernel's EFAULT
            if (p.flags & ~U::kSetupKnown) return UringFate{false, -EINVAL};
            const std::uint32_t asked = p.flags;
            if (asked & U::kSetupSqPoll) {
                // what a ring with a thread can't be, said as the kernel says it
                if (asked & (U::kSetupCoopTaskrun | U::kSetupTaskrunFlag | U::kSetupDeferTaskrun | U::kSetupSqRewind))
                    return UringFate{false, -EINVAL};
                if ((asked & U::kSetupSqAff) && p.sq_thread_cpu >= static_cast<std::uint32_t>(::sysconf(_SC_NPROCESSORS_CONF)))
                    return UringFate{false, -EINVAL};
                const std::uint32_t without = asked & ~(U::kSetupSqPoll | U::kSetupSqAff | U::kSetupSingleIssuer);
                if (!uring_poke(cur_, ar.arg[1] + offsetof(U::Params, flags), &without, sizeof without))
                    return UringFate{false, -EFAULT};
            }
            uring_any_ = true;
            uring_sweep();
            then = [this, &k, w = cur_, at = ar.arg[1], asked](std::int64_t ret) {
                if (asked & U::kSetupSqPoll) {
                    std::uint32_t now = asked;
                    if (ret >= 0 && uring_peek(w, at + offsetof(U::Params, flags), &now, sizeof now))
                        now |= asked & (U::kSetupSqPoll | U::kSetupSqAff | U::kSetupSingleIssuer);
                    (void)uring_poke(w, at + offsetof(U::Params, flags), &now, sizeof now);
                }
                if (ret < 0 || !uring_adopt(w, static_cast<int>(ret), at)) return;
                if (!(asked & U::kSetupRegisteredFdOnly))
                    k.files().set_fd_quiet_in(gpid_of(host_tgid_of(w)), static_cast<int>(ret));
            };
        } else if (sc == S::io_uring_enter) {
            // a ring we know nothing of can't be looked through: nothing is
            // submitted to it. (Anything else there, the kernel refuses.)
            if (const int e = uring_refuse_for_ == cur_ ? std::exchange(uring_refuse_, 0) : 0) return UringFate{false, -e};
            // closes on their way to the kernel: the descriptors' notes go now
            for (const int fd : std::exchange(t.uring_forget, {})) {
                if (fd_is_ring(cur_, fd)) continue;   // (the kernel closes no ring through a ring)
                k.files().unbind_fd(fd);
                ig_fd_closed(fd);
            }
            // connects to a unix socket's path: the kernel makes them, to
            // the path as the host has it (it may have to wait for room)
            if (!t.uring_paths.empty()) uring_host_paths(cur_, t, sys);
            if (t.uring_run.on && t.uring_run.step != UringRun::Step::none)
                then = [this, w = cur_](std::int64_t ret) { uring_enter_done(w, ret); };
        } else {
            const std::uint32_t what = static_cast<std::uint32_t>(ar.arg[1]);
            const std::uint32_t op = what & ~U::kRegisterUseRegisteredRing;
            const bool by_index = what & U::kRegisterUseRegisteredRing;
            const int fd = static_cast<int>(ar.arg[0]);
            const std::uint64_t arg = ar.arg[2];
            const std::uint32_t n = static_cast<std::uint32_t>(ar.arg[3]);
            switch (op) {
                case U::kRegisterBpfFilter:
                    return UringFate{false, -EINVAL};
                case U::kRegisterProbe:
                    then = [this, w = cur_, arg, n](std::int64_t ret) { if (ret >= 0) uring_fix_probe(w, arg, n); };
                    break;
                case U::kRegisterPersonality:
                    then = [this, w = cur_, fd, by_index, who = kernel::Creds{sys.caller_creds()}](std::int64_t ret) {
                        if (Ring* g = ret > 0 ? ring_of(w, fd, by_index) : nullptr) g->personas[static_cast<std::uint32_t>(ret)] = who;
                    };
                    break;
                case U::kRegisterFileAllocRange: {
                    struct { std::uint32_t off, len; std::uint64_t resv; } range{};
                    if (!uring_peek(cur_, arg, &range, sizeof range)) break;
                    then = [this, w = cur_, fd, by_index, range](std::int64_t ret) {
                        Ring* g = ret == 0 ? ring_of(w, fd, by_index) : nullptr;
                        if (!g) return;
                        g->alloc_lo = range.off;
                        g->alloc_hi = range.off + range.len;
                    };
                    break;
                }
                case U::kUnregisterPersonality:
                    then = [this, w = cur_, fd, by_index, n](std::int64_t ret) {
                        if (Ring* g = ret == 0 ? ring_of(w, fd, by_index) : nullptr) g->personas.erase(n);
                    };
                    break;
                case U::kRegisterRestrictions: {
                    if (fd == -1 && !by_index) return UringFate{false, -EINVAL};   // a whole task's
                    Restrictions rs;
                    for (std::uint32_t i = 0; i < n && i < 512; ++i) {
                        U::Restriction x{};
                        if (!uring_peek(cur_, arg + i * sizeof x, &x, sizeof x)) break;
                        if (x.opcode == 1) rs.ops[x.arg / 64] |= std::uint64_t{1} << (x.arg % 64);
                        else if (x.opcode == 2) rs.allowed |= x.arg;
                        else if (x.opcode == 3) rs.required |= x.arg;
                    }
                    then = [this, w = cur_, fd, by_index, rs](std::int64_t ret) {
                        if (Ring* g = ret == 0 ? ring_of(w, fd, by_index) : nullptr) g->restrictions = rs;
                    };
                    break;
                }
                case U::kRegisterEnableRings:
                    then = [this, w = cur_, fd, by_index](std::int64_t ret) {
                        if (Ring* g = ret == 0 ? ring_of(w, fd, by_index) : nullptr) g->disabled = false;
                    };
                    break;
                case U::kRegisterRingFds:
                    // by its index alone a ring has no descriptor a message
                    // could be sent to: as before 5.18, where there are none
                    if (uring_mode() == UringMode::msg) return UringFate{false, -EINVAL};
                    then = [this, w = cur_, arg, n](std::int64_t ret) {
                        for (std::int64_t i = 0; i < ret && i < n; ++i) {
                            U::RsrcUpdate u{};
                            if (!uring_peek(w, arg + static_cast<std::uint64_t>(i) * sizeof u, &u, sizeof u)) break;
                            if (Ring* g = ring_of(w, static_cast<int>(u.data), false)) uring_pin(w, *g, u.offset);
                        }
                    };
                    break;
                case U::kUnregisterRingFds: {
                    // which ones, read now: the kernel leaves the list as it is
                    std::vector<std::uint32_t> gone;
                    for (std::uint32_t i = 0; i < n && i < 64; ++i) {
                        U::RsrcUpdate u{};
                        if (!uring_peek(cur_, arg + i * sizeof u, &u, sizeof u)) break;
                        gone.push_back(u.offset);
                    }
                    then = [this, w = cur_, gone = std::move(gone)](std::int64_t ret) {
                        const auto it = ring_reg_.find(w);
                        if (it == ring_reg_.end()) return;
                        for (std::int64_t i = 0; i < ret && static_cast<std::size_t>(i) < gone.size(); ++i)
                            if (gone[static_cast<std::size_t>(i)] < it->second.size())
                                it->second[gone[static_cast<std::size_t>(i)]] = 0;
                        uring_unpin(w);
                    };
                    break;
                }
                case U::kRegisterResizeRings:
                    then = [this, w = cur_, fd, by_index, arg](std::int64_t ret) {
                        if (ret != 0) return;
                        U::Params p{};
                        Ring* g = ring_of(w, fd, by_index);
                        if (!g) return;
                        uring_unmap(*g);
                        if (!uring_peek(w, arg, &p, sizeof p) || !uring_map(*g, p)) uring_drop(g);   // unknown from here on
                        else uring_wants_waking(w, *g);
                    };
                    break;
                default: break;
            }
        }
        if (then)
            t.on_exit = [then = std::move(then), before = std::move(t.on_exit)](std::int64_t ret) {
                if (before) before(ret);
                then(ret);
            };
        return UringFate{true, 0};
    }

    // The identity an entry asked to be served as (its `personality`), for
    // the call of the current task about to be dispatched; null: its own.
    [[nodiscard]] kernel::Creds* uring_persona() {
        if (!uring_personas_) return nullptr;
        const auto it = tasks_.find(cur_);
        if (it == tasks_.end() || it->second.uring.empty()) return nullptr;
        UringStep& u = it->second.uring.back();
        if (!u.persona || u.phase != 0 || it->second.guest_regs.nr() != u.as.nr() || it->second.guest_regs.pc() != u.as.pc())
            return nullptr;
        return &*u.persona;
    }

private:
    enum class UringMode : std::uint8_t { none, inject, msg };

    // IORING_REGISTER_RESTRICTIONS, as far as it is about entries
    struct Restrictions {
        std::array<std::uint64_t, 4> ops{};
        std::uint8_t allowed{0}, required{0};
        [[nodiscard]] bool lets(std::uint8_t op, std::uint8_t flags) const noexcept {
            return (ops[op / 64] >> (op % 64) & 1) && (flags & required) == required && !(flags & ~(allowed | required));
        }
    };
    // One ring of a guest's, as we hold it: a descriptor of our own (taken
    // from the task that made it) and the submission side mapped.
    struct Ring {
        std::uint64_t id{0};
        int fd{-1};                            // -1: it has none (REGISTERED_FD_ONLY)
        std::uint32_t flags{0};                // IORING_SETUP_*, as the guest asked
        std::uint8_t* sq{nullptr};
        std::size_t sq_len{0};
        std::uint8_t* sqes{nullptr};
        std::size_t sqes_len{0};
        // memory of the guest's own (NO_MMAP): where, in the process that made it
        std::uint64_t user_sq{0}, user_sqes{0};
        std::uint32_t entries{0}, sqe_size{64};
        std::uint32_t off_head{0}, off_tail{0}, off_array{0}, off_flags{0};
        // the completion side, to read what came of an entry: mapped, or (NO_MMAP) in user_sq's memory
        std::uint8_t* cq{nullptr};
        std::size_t cq_len{0};
        std::uint32_t cq_entries{0}, cqe_size{16}, off_cq_head{0}, off_cq_tail{0}, off_cqes{0};
        bool disabled{false};                  // made R_DISABLED and not enabled yet: nothing is submitted
        std::optional<Restrictions> restrictions;
        std::unordered_map<std::uint32_t, kernel::Creds> personas;
        std::uint32_t alloc_lo{0}, alloc_hi{0};   // the slots a file may be given by itself (hi 0: any)
        std::unordered_map<::pid_t, int> users;   // processes that have it open, and a number each has it under
        std::unordered_set<::pid_t> pinned;       // threads that registered it (it outlives their close)
        [[nodiscard]] bool no_array() const noexcept { return flags & abi::wire::uring::kSetupNoSqArray; }
        [[nodiscard]] bool sqpoll() const noexcept { return flags & abi::wire::uring::kSetupSqPoll; }
        [[nodiscard]] bool rewinds() const noexcept { return flags & abi::wire::uring::kSetupSqRewind; }
        [[nodiscard]] bool mapped() const noexcept { return sq && sqes; }
    };
    std::vector<std::unique_ptr<Ring>> rings_;
    std::uint64_t ring_ids_{0};
    std::unordered_map<::pid_t, std::vector<std::uint64_t>> ring_reg_;     // thread -> its registered rings
    int uring_refuse_{0};         // the enter next() just gave out is answered with this error, unsubmitted
    ::pid_t uring_refuse_for_{0}; // ...whose it is
    bool uring_any_{false};       // a guest has asked for a ring
    bool uring_personas_{false};  // an entry has been served as another identity

    [[nodiscard]] static long uring_sys(abi::Sysno nr, long a = 0, long b = 0, long c = 0, long d = 0, long e = 0,
                                        long f = 0) {
        return ::syscall(static_cast<long>(encode(kTraceeArch, nr)), a, b, c, d, e, f);
    }
    [[nodiscard]] static bool uring_peek(::pid_t w, std::uint64_t at, void* to, std::size_t n) {
        ::iovec l{to, n}, r{reinterpret_cast<void*>(at), n};
        if (::process_vm_readv(w, &l, 1, &r, 1, 0) == static_cast<::ssize_t>(n)) return true;
        if (errno == EFAULT) return false;
        // (a task that made itself undumpable: word by word, as its tracer)
        auto* out = static_cast<unsigned char*>(to);
        for (std::size_t off = 0; off < n; off += sizeof(long)) {
            errno = 0;
            const long word = ::ptrace(PTRACE_PEEKDATA, w, reinterpret_cast<void*>(at + off), nullptr);
            if (word == -1 && errno != 0) return false;
            std::memcpy(out + off, &word, std::min(sizeof(long), n - off));
        }
        return true;
    }
    [[nodiscard]] static bool uring_poke(::pid_t w, std::uint64_t at, const void* from, std::size_t n) {
        ::iovec l{const_cast<void*>(from), n}, r{reinterpret_cast<void*>(at), n};
        return ::process_vm_writev(w, &l, 1, &r, 1, 0) == static_cast<::ssize_t>(n);
    }
    // A word of ring g's submission ring, and one of its entries, as task w has them.
    [[nodiscard]] static std::uint32_t uring_word(::pid_t w, const Ring& g, std::uint32_t off) {
        if (g.sq) return __atomic_load_n(reinterpret_cast<const std::uint32_t*>(g.sq + off), __ATOMIC_ACQUIRE);
        std::uint32_t v = 0;
        (void)uring_peek(w, g.user_sq + off, &v, sizeof v);
        return v;
    }
    [[nodiscard]] static bool uring_get(::pid_t w, const Ring& g, std::uint32_t slot, abi::wire::uring::Sqe& s) {
        const std::uint64_t off = static_cast<std::uint64_t>(slot) * g.sqe_size;
        if (g.sqes) { std::memcpy(&s, g.sqes + off, sizeof s); return true; }
        return uring_peek(w, g.user_sqes + off, &s, sizeof s);
    }
    static void uring_put(::pid_t w, const Ring& g, std::uint32_t slot, const abi::wire::uring::Sqe& s) {
        const std::uint64_t off = static_cast<std::uint64_t>(slot) * g.sqe_size;
        if (g.sqes) std::memcpy(g.sqes + off, &s, sizeof s);
        else (void)uring_poke(w, g.user_sqes + off, &s, sizeof s);
    }
    // Where ring g's completions have got to, and the one at a position.
    [[nodiscard]] static std::uint32_t uring_cq_word(::pid_t w, const Ring& g, std::uint32_t off) {
        if (g.cq) return __atomic_load_n(reinterpret_cast<const std::uint32_t*>(g.cq + off), __ATOMIC_ACQUIRE);
        std::uint32_t v = 0;
        if (g.user_sq) (void)uring_peek(w, g.user_sq + off, &v, sizeof v);
        return v;
    }
    [[nodiscard]] static std::uint32_t uring_cq_tail(::pid_t w, const Ring& g) { return uring_cq_word(w, g, g.off_cq_tail); }
    [[nodiscard]] static bool uring_cqe(::pid_t w, const Ring& g, std::uint32_t at, abi::wire::uring::Cqe& c) {
        const std::uint64_t off = g.off_cqes + static_cast<std::uint64_t>(at & (g.cq_entries - 1)) * g.cqe_size;
        if (g.cq) { std::memcpy(&c, g.cq + off, sizeof c); return true; }
        return g.user_sq && uring_peek(w, g.user_sq + off, &c, sizeof c);
    }
    // Did an entry with this user_data complete since the completions stood
    // at `from`, and with what? (Nothing: it is still running, or went well
    // and was asked to say nothing of that.)
    [[nodiscard]] static std::optional<std::int32_t> uring_result_since(::pid_t w, const Ring& g, std::uint32_t from,
                                                                        std::uint64_t user_data) {
        namespace U = abi::wire::uring;
        std::optional<std::int32_t> res;
        if (!g.cq_entries) return res;
        const std::uint32_t tail = uring_cq_tail(w, g);
        if (tail - from > g.cq_entries) return res;   // (gone round: can't tell)
        for (std::uint32_t at = from; at != tail;) {
            U::Cqe c{};
            if (!uring_cqe(w, g, at, c)) break;
            if (c.user_data == user_data && !(c.flags & U::kCqeSkip)) res = c.res;
            at += (g.flags & U::kSetupCqeMixed) && (c.flags & U::kCqe32) ? 2 : 1;
        }
        return res;
    }
    // A ring that asked for a polling thread says the thread sleeps.
    static void uring_wants_waking(::pid_t w, const Ring& g) {
        if (!g.sqpoll()) return;
        if (g.sq) {
            __atomic_or_fetch(reinterpret_cast<std::uint32_t*>(g.sq + g.off_flags), abi::wire::uring::kSqNeedWakeup, __ATOMIC_RELEASE);
        } else {
            const std::uint32_t v = uring_word(w, g, g.off_flags) | abi::wire::uring::kSqNeedWakeup;
            (void)uring_poke(w, g.user_sq + g.off_flags, &v, sizeof v);
        }
    }

    // Whether this host's io_uring can carry a result of ours, and how; the
    // last operation its kernel knows; and the operations whose failing
    // leaves what is linked behind them to go on (a failed mkdir does on
    // Linux 6 and 7, a failed open doesn't; it has changed between kernels,
    // so it is measured). Found out once, with a ring of our own, when a
    // guest first asks for one.
    struct UringHost {
        UringMode mode{UringMode::none};
        std::uint8_t last_op{0};
        std::array<std::uint64_t, 4> goes_on{};
        [[nodiscard]] bool link_survives(std::uint8_t op) const noexcept { return goes_on[op / 64] >> (op % 64) & 1; }
    };
    [[nodiscard]] static const UringHost& uring_host() {
        static const UringHost h = uring_probe();
        return h;
    }
    [[nodiscard]] static UringMode uring_mode() { return uring_host().mode; }
    [[nodiscard]] static UringHost uring_probe() {
        UringHost host;
#if defined(__ANDROID__)
        // an app's own filter kills whoever as much as asks
        return host;
#else
        namespace U = abi::wire::uring;
        using S = abi::Sysno;
        const char* env = std::getenv("LINUXITY_URING");
        if (env && std::strcmp(env, "off") == 0) return host;
        U::Params p{};
        const int fd = static_cast<int>(uring_sys(S::io_uring_setup, 4, reinterpret_cast<long>(&p)));
        if (fd < 0) return host;
        (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
        const std::size_t sq_len = p.sq_off.array + p.sq_entries * sizeof(std::uint32_t);
        const std::size_t cq_len = p.cq_off.cqes + p.cq_entries * sizeof(U::Cqe);
        const std::size_t es_len = p.sq_entries * sizeof(U::Sqe);
        const auto map = [fd](std::size_t len, std::uint64_t off) {
            void* m = ::mmap(nullptr, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, static_cast<::off_t>(off));
            return m == MAP_FAILED ? nullptr : static_cast<std::uint8_t*>(m);
        };
        std::uint8_t* sq = map(sq_len, U::kOffSqRing);
        std::uint8_t* cq = map(cq_len, U::kOffCqRing);
        std::uint8_t* es = map(es_len, U::kOffSqes);
        // one entry in, and what completion came of it
        const auto run = [&](const U::Sqe& s) -> std::optional<U::Cqe> {
            auto* tail = reinterpret_cast<std::uint32_t*>(sq + p.sq_off.tail);
            const std::uint32_t mask = *reinterpret_cast<std::uint32_t*>(sq + p.sq_off.ring_mask);
            const std::uint32_t at = *tail & mask;
            std::memcpy(es + at * sizeof s, &s, sizeof s);
            reinterpret_cast<std::uint32_t*>(sq + p.sq_off.array)[at] = at;
            __atomic_store_n(tail, *tail + 1, __ATOMIC_RELEASE);
            if (uring_sys(S::io_uring_enter, fd, 1, 0, 0) != 1) return std::nullopt;
            auto* head = reinterpret_cast<std::uint32_t*>(cq + p.cq_off.head);
            if (*head == __atomic_load_n(reinterpret_cast<std::uint32_t*>(cq + p.cq_off.tail), __ATOMIC_ACQUIRE)) return std::nullopt;
            const std::uint32_t cmask = *reinterpret_cast<std::uint32_t*>(cq + p.cq_off.ring_mask);
            U::Cqe c{};
            std::memcpy(&c, cq + p.cq_off.cqes + (*head & cmask) * sizeof c, sizeof c);
            __atomic_store_n(head, *head + 1, __ATOMIC_RELEASE);
            return c;
        };
        // a ring is told from another by kcmp, and taken from a guest by pidfd_getfd
        bool can = uring_sys(S::kcmp, ::getpid(), ::getpid(), 0 /*KCMP_FILE*/, fd, fd) == 0;
        if (const int pfd = static_cast<int>(uring_sys(S::pidfd_open, ::getpid(), 0)); pfd >= 0) {
            const int dup = static_cast<int>(uring_sys(S::pidfd_getfd, pfd, fd, 0));
            if (dup >= 0) ::close(dup); else can = false;
            ::close(pfd);
        } else {
            can = false;
        }
        if (sq && cq && es && can && !(p.flags & U::kSetupNoSqArray)) {
            U::Sqe s{};
            s.opcode = U::op::nop;
            s.len = static_cast<std::uint32_t>(-7);
            s.op_flags = U::kNopInjectResult;
            s.user_data = 0x11;
            if (!(env && std::strcmp(env, "msg") == 0))
                if (const auto c = run(s); c && c->user_data == 0x11 && c->res == -7) host.mode = UringMode::inject;
            if (host.mode == UringMode::none) {
                // (a refused no-op left its own completion behind: run() read past it)
                s = U::Sqe{};
                s.opcode = U::op::msg_ring;
                s.flags = U::kSqeSkipSuccess;
                s.fd = fd;
                s.len = static_cast<std::uint32_t>(-7);
                s.off = 0x22;
                if (const auto c = run(s); c && c->user_data == 0x22 && c->res == -7) host.mode = UringMode::msg;
            }
            struct { U::ProbeHead h; U::ProbeOp ops[256]; } pr{};
            if (uring_sys(S::io_uring_register, fd, U::kRegisterProbe, reinterpret_cast<long>(&pr), 256) == 0)
                host.last_op = pr.h.last_op;
            else
                host.mode = UringMode::none;
            // Each operation, made to fail with a no-op linked behind it:
            // was the no-op cancelled? Nothing here can change anything: the
            // paths don't exist, the descriptors are a socket to nowhere and
            // /dev/null opened the wrong way.
            if (host.mode == UringMode::inject) {
                const int sk = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
                const int rd = ::open("/dev/null", O_RDONLY | O_CLOEXEC), wr = ::open("/dev/null", O_WRONLY | O_CLOEXEC);
                static const char none[] = "/nonexistent-linuxity/a", none2[] = "/nonexistent-linuxity/b", attr[] = "user.x";
                struct { std::uint16_t family; char path[26]; } un{1, "/nonexistent-linuxity/s"};
                struct { std::uint64_t name; std::uint32_t namelen, pad; std::uint64_t iov, iovlen, control, controllen; std::uint32_t flags, pad2; } mh{};
                mh.name = reinterpret_cast<std::uint64_t>(&un);
                mh.namelen = sizeof un;
                struct { std::uint64_t flags, mode, resolve; } how{};
                static char buf[256];
                const auto p64 = [](const void* v) { return reinterpret_cast<std::uint64_t>(v); };
                const std::uint64_t cwd = static_cast<std::uint64_t>(static_cast<std::int64_t>(AT_FDCWD));
                struct Try { std::uint8_t op; std::int64_t fd; std::uint64_t addr, off; std::uint32_t len; std::uint64_t addr3; std::uint32_t index; };
                const Try tries[] = {
                    {U::op::openat, AT_FDCWD, p64(none), 0, 0, 0, 0},
                    {U::op::openat2, AT_FDCWD, p64(none), p64(&how), sizeof how, 0, 0},
                    {U::op::statx, AT_FDCWD, p64(none), p64(buf), 0x7ff, 0, 0},
                    {U::op::renameat, AT_FDCWD, p64(none), p64(none2), static_cast<std::uint32_t>(cwd), 0, 0},
                    {U::op::unlinkat, AT_FDCWD, p64(none), 0, 0, 0, 0},
                    {U::op::mkdirat, AT_FDCWD, p64(none), 0, 0, 0, 0},
                    {U::op::symlinkat, AT_FDCWD, p64(attr), p64(none), 0, 0, 0},
                    {U::op::linkat, AT_FDCWD, p64(none), p64(none2), static_cast<std::uint32_t>(cwd), 0, 0},
                    {U::op::setxattr, 0, p64(attr), p64(buf), 1, p64(none), 0},
                    {U::op::getxattr, 0, p64(attr), p64(buf), 1, p64(none), 0},
                    {U::op::fgetxattr, rd, p64(attr), p64(buf), 1, 0, 0},
                    {U::op::fsetxattr, rd, p64(attr), p64(buf), 1, 0, 0},
                    {U::op::socket, 9999, 0, 0, 0, 0, 0},
                    {U::op::bind, sk, p64(&un), sizeof un, 0, 0, 0},
                    {U::op::sendmsg, sk, p64(&mh), 0, 0, 0, 0},
                    {U::op::send, sk, p64(buf), p64(&un), 1, 0, sizeof un},
                    {U::op::ftruncate, sk, 0, 1, 0, 0, 0},
                    {U::op::fsync, sk, 0, 0, 0, 0, 0},
                    {U::op::sync_file_range, sk, 0, 0, 1, 0, 0},
                    {U::op::fallocate, sk, 1, 0, 0, 0, 0},
                    {U::op::fadvise, sk, 0, 0, 1, 0, 0},
                    {U::op::madvise, 0, 1, 0, 4096, 0, 0},
                    {U::op::shutdown, rd, 0, 0, 0, 0, 0},
                    {U::op::epoll_ctl, sk, 0, 1, 0, 0, 0},
                    {U::op::read, wr, p64(buf), 0, 1, 0, 0},
                    {U::op::write, rd, p64(buf), 0, 1, 0, 0},
                    {U::op::recv, rd, p64(buf), 0, 1, 0, 0},
                };
                auto* tail = reinterpret_cast<std::uint32_t*>(sq + p.sq_off.tail);
                auto* head = reinterpret_cast<std::uint32_t*>(cq + p.cq_off.head);
                auto* ctail = reinterpret_cast<std::uint32_t*>(cq + p.cq_off.tail);
                const std::uint32_t mask = p.sq_entries - 1, cmask = p.cq_entries - 1;
                for (const Try& t : tries) {
                    if (sk < 0 || rd < 0 || wr < 0 || t.op > host.last_op) break;
                    U::Sqe a{}, b{};
                    a.opcode = t.op;
                    a.flags = U::kSqeLink;
                    a.fd = static_cast<std::int32_t>(t.fd);
                    a.addr = t.addr;
                    a.off = t.off;
                    a.len = t.len;
                    a.addr3 = t.addr3;
                    a.file_index = t.index;
                    a.user_data = 1;
                    b.opcode = U::op::nop;
                    b.user_data = 2;
                    for (const U::Sqe* s : {&a, &b}) {
                        const std::uint32_t at = *tail & mask;
                        std::memcpy(es + at * sizeof *s, s, sizeof *s);
                        reinterpret_cast<std::uint32_t*>(sq + p.sq_off.array)[at] = at;
                        __atomic_store_n(tail, *tail + 1, __ATOMIC_RELEASE);
                    }
                    // (waited for, but never for long: none of these has anything to wait on)
                    struct { std::int64_t sec, nsec; } ts{0, 200 * 1000 * 1000};
                    struct { std::uint64_t sigmask; std::uint32_t sigmask_sz, min_wait; std::uint64_t ts; } ext{0, 0, 0, p64(&ts)};
                    (void)uring_sys(S::io_uring_enter, fd, 2, 2, 1 /*GETEVENTS*/ | 8 /*EXT_ARG*/, reinterpret_cast<long>(&ext), sizeof ext);
                    std::int32_t first = 0, second = 1;
                    std::uint32_t got = 0;
                    for (std::uint32_t h = *head; h != __atomic_load_n(ctail, __ATOMIC_ACQUIRE); ++h, ++got) {
                        U::Cqe c{};
                        std::memcpy(&c, cq + p.cq_off.cqes + (h & cmask) * sizeof c, sizeof c);
                        (c.user_data == 1 ? first : second) = c.res;
                    }
                    __atomic_store_n(head, __atomic_load_n(ctail, __ATOMIC_ACQUIRE), __ATOMIC_RELEASE);
                    if (got != 2) break;   // something still runs in this ring: no more from it
                    if (first < 0 && second == 0) host.goes_on[t.op / 64] |= std::uint64_t{1} << (t.op % 64);
                }
                if (sk >= 0) ::close(sk);
                if (rd >= 0) ::close(rd);
                if (wr >= 0) ::close(wr);
            }
        }
        if (sq) ::munmap(sq, sq_len);
        if (cq) ::munmap(cq, cq_len);
        if (es) ::munmap(es, es_len);
        ::close(fd);
        return host;
#endif
    }

    [[nodiscard]] Ring* ring_by_id(std::uint64_t id) {
        for (const auto& g : rings_)
            if (g->id == id) return g.get();
        return nullptr;
    }
    [[nodiscard]] static bool ring_is(const Ring& g, ::pid_t w, int fd) {
        return fd >= 0 && g.fd >= 0 && uring_sys(abi::Sysno::kcmp, ::getpid(), w, 0 /*KCMP_FILE*/, g.fd, fd) == 0;
    }
    // The ring task w means by `fd`: a descriptor of its process, or the
    // index of one the thread registered. Null if it is none we hold.
    [[nodiscard]] Ring* ring_of(::pid_t w, int fd, bool by_index) {
        if (by_index) {
            const auto it = ring_reg_.find(w);
            if (it == ring_reg_.end() || fd < 0 || static_cast<std::size_t>(fd) >= it->second.size()) return nullptr;
            return ring_by_id(it->second[static_cast<std::size_t>(fd)]);
        }
        if (fd < 0) return nullptr;
        const ::pid_t tg = host_tgid_of(w);
        for (const auto& g : rings_)
            if (const auto it = g->users.find(tg); it != g->users.end() && it->second == fd && ring_is(*g, w, fd))
                return g.get();
        for (const auto& g : rings_)
            if (ring_is(*g, w, fd)) {
                g->users[tg] = fd;
                return g.get();
            }
        return nullptr;
    }
    [[nodiscard]] static bool fd_is_ring(::pid_t w, int fd) {
        char path[64], to[64];
        std::snprintf(path, sizeof path, "/proc/%d/fd/%d", static_cast<int>(w), fd);
        const ::ssize_t n = ::readlink(path, to, sizeof to - 1);
        return n > 0 && std::string_view(to, static_cast<std::size_t>(n)) == "anon_inode:[io_uring]";
    }
    void uring_pin(::pid_t w, Ring& g, std::uint32_t index) {
        if (index >= 64) return;
        auto& slots = ring_reg_[w];
        if (slots.size() <= index) slots.resize(index + 1, 0);
        slots[index] = g.id;
        g.pinned.insert(w);
    }

    // Ring g's submission side: p says how many entries and where.
    [[nodiscard]] bool uring_map(Ring& g, const abi::wire::uring::Params& p) {
        namespace U = abi::wire::uring;
        g.entries = p.sq_entries;
        g.sqe_size = (g.flags & U::kSetupSqe128) ? 128 : 64;
        g.off_head = p.sq_off.head;
        g.off_tail = p.sq_off.tail;
        g.off_array = p.sq_off.array;
        g.off_flags = p.sq_off.flags;
        g.cq_entries = p.cq_entries;
        g.cqe_size = (g.flags & U::kSetupCqe32) ? 32 : 16;
        g.off_cq_tail = p.cq_off.tail;
        g.off_cq_head = p.cq_off.head;
        g.off_cqes = p.cq_off.cqes;
        if (g.cq_entries & (g.cq_entries - 1)) g.cq_entries = 0;
        if (g.entries == 0 || g.entries > (1u << 20)) return false;
        if (g.flags & U::kSetupNoMmap) {
            g.user_sq = p.cq_off.user_addr;      // one piece of memory for both rings
            g.user_sqes = p.sq_off.user_addr;
            return g.user_sq != 0 && g.user_sqes != 0;
        }
        g.sq_len = g.no_array() ? std::max({g.off_head, g.off_tail, g.off_flags}) + sizeof(std::uint32_t)
                                : g.off_array + g.entries * sizeof(std::uint32_t);
        g.sqes_len = static_cast<std::size_t>(g.entries) * g.sqe_size;
        void* a = ::mmap(nullptr, g.sq_len, PROT_READ | PROT_WRITE, MAP_SHARED, g.fd, static_cast<::off_t>(U::kOffSqRing));
        void* b = ::mmap(nullptr, g.sqes_len, PROT_READ | PROT_WRITE, MAP_SHARED, g.fd, static_cast<::off_t>(U::kOffSqes));
        g.sq = a == MAP_FAILED ? nullptr : static_cast<std::uint8_t*>(a);
        g.sqes = b == MAP_FAILED ? nullptr : static_cast<std::uint8_t*>(b);
        if (g.cq_entries) {
            g.cq_len = g.off_cqes + static_cast<std::size_t>(g.cq_entries) * g.cqe_size;
            void* c = ::mmap(nullptr, g.cq_len, PROT_READ, MAP_SHARED, g.fd, static_cast<::off_t>(U::kOffCqRing));
            g.cq = c == MAP_FAILED ? nullptr : static_cast<std::uint8_t*>(c);
            if (!g.cq) g.cq_entries = 0;
        }
        if (g.mapped()) return true;
        uring_unmap(g);
        return false;
    }
    static void uring_unmap(Ring& g) {
        if (g.sq) ::munmap(g.sq, g.sq_len);
        if (g.sqes) ::munmap(g.sqes, g.sqes_len);
        if (g.cq) ::munmap(g.cq, g.cq_len);
        g.sq = g.sqes = g.cq = nullptr;
    }
    // io_uring_setup returned `fd` to task w (the index it registered the
    // ring under, if that is all it asked for): take a descriptor of the
    // ring for ourselves and map it. One we couldn't take stays unknown,
    // and nothing can be submitted to it.
    [[nodiscard]] bool uring_adopt(::pid_t w, int fd, std::uint64_t params_at) {
        using S = abi::Sysno;
        namespace U = abi::wire::uring;
        U::Params p{};
        if (!uring_peek(w, params_at, &p, sizeof p)) return false;
        const ::pid_t tg = host_tgid_of(w);
        auto g = std::make_unique<Ring>();
        g->id = ++ring_ids_;
        g->flags = p.flags;
        g->disabled = p.flags & U::kSetupRDisabled;
        const bool index_only = p.flags & U::kSetupRegisteredFdOnly;
        if (!index_only) {
            const int pfd = static_cast<int>(uring_sys(S::pidfd_open, tg, 0));
            if (pfd < 0) return false;
            g->fd = static_cast<int>(uring_sys(S::pidfd_getfd, pfd, fd, 0));
            ::close(pfd);
            if (g->fd < 0) return false;
            (void)::fcntl(g->fd, F_SETFD, FD_CLOEXEC);
        }
        if (!uring_map(*g, p)) { if (g->fd >= 0) ::close(g->fd); return false; }
        uring_wants_waking(w, *g);
        if (index_only) uring_pin(w, *g, static_cast<std::uint32_t>(fd));
        else g->users[tg] = fd;
        rings_.push_back(std::move(g));
        return true;
    }
    // Let go of a ring: while we hold it the kernel keeps it, and whatever
    // waits in it, alive.
    void uring_drop(Ring* g) {
        uring_unmap(*g);
        if (g->fd >= 0) ::close(g->fd);
        std::erase_if(rings_, [&](const auto& x) { return x.get() == g; });
    }
    void uring_drop_unused() {
        for (std::size_t i = rings_.size(); i-- > 0;)
            if (rings_[i]->users.empty() && rings_[i]->pinned.empty()) uring_drop(rings_[i].get());
    }
    // A number process `tg` has ring g open under, none of lo..hi; -1 if none.
    [[nodiscard]] static int uring_held(::pid_t tg, const Ring& g, int lo, int hi) {
        char dir[40];
        std::snprintf(dir, sizeof dir, "/proc/%d/fd", static_cast<int>(tg));
        ::DIR* d = ::opendir(dir);
        if (!d) return -1;
        int held = -1;
        while (const ::dirent* e = ::readdir(d)) {
            if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
            const int fd = std::atoi(e->d_name);
            if ((fd >= lo && fd <= hi) || !fd_is_ring(tg, fd) || !ring_is(g, tg, fd)) continue;
            held = fd;
            break;
        }
        ::closedir(d);
        return held;
    }
    // Task w is about to close its descriptors lo..hi (or to put something
    // else in their place).
    void uring_fds_go(::pid_t w, int lo, int hi) {
        const ::pid_t tg = host_tgid_of(w);
        bool any = false;
        for (const auto& g : rings_) {
            const auto it = g->users.find(tg);
            if (it == g->users.end() || it->second < lo || it->second > hi) continue;
            if (const int other = uring_held(tg, *g, lo, hi); other >= 0) it->second = other;
            else { g->users.erase(it); any = true; }
        }
        if (any) uring_drop_unused();
    }
    // Who still has which ring: asked of the kernel, for all of them. For
    // what no stop of ours told (a descriptor sent to another process).
    void uring_sweep() {
        for (const auto& g : rings_)
            for (auto it = g->users.begin(); it != g->users.end();) {
                if (ring_is(*g, it->first, it->second)) { ++it; continue; }
                if (const int other = uring_held(it->first, *g, 0, -1); other >= 0) { it->second = other; ++it; }
                else it = g->users.erase(it);
            }
        uring_drop_unused();
    }
    // The threads' registrations of a ring, after one changed.
    void uring_unpin(::pid_t w) {
        const auto it = ring_reg_.find(w);
        for (const auto& g : rings_) {
            const bool still = it != ring_reg_.end() &&
                               std::find(it->second.begin(), it->second.end(), g->id) != it->second.end();
            if (!still) g->pinned.erase(w);
        }
        uring_drop_unused();
    }
    // A new image: its close-on-exec descriptors went, and so did what the
    // thread had registered.
    void uring_execed(::pid_t w) {
        const ::pid_t tg = host_tgid_of(w);
        ring_reg_.erase(w);
        for (const auto& g : rings_) {
            g->pinned.erase(w);
            const auto it = g->users.find(tg);
            if (it == g->users.end()) continue;
            if (const int fd = uring_held(tg, *g, 0, -1); fd >= 0) it->second = fd;
            else g->users.erase(it);
        }
        uring_drop_unused();
    }
    // A forked child has its parent's descriptors (a thread is its process).
    void uring_forked(::pid_t parent_tg, ::pid_t child) {
        const ::pid_t child_tg = host_tgid_of(child);
        if (child_tg == parent_tg) return;
        for (const auto& g : rings_)
            if (const auto it = g->users.find(parent_tg); it != g->users.end()) g->users[child_tg] = it->second;
    }
    void uring_task_gone(::pid_t w) {
        ring_reg_.erase(w);
        for (const auto& g : rings_) {
            g->pinned.erase(w);
            g->users.erase(w);   // (a process's id is its first thread's, the last to be reaped)
        }
        uring_drop_unused();
    }

    // What becomes of one entry about to be submitted.
    enum class UringWay : std::uint8_t { kernel, fail, call };
    struct UringAs {
        abi::Sysno nr{};
        std::array<std::uint64_t, 6> a{};
        bool install{false};   // what it gives goes into a registered-file slot, not a descriptor
    };
    [[nodiscard]] static bool uring_unix_addr(::pid_t w, std::uint64_t at) {
        std::uint16_t family = 0;
        return at != 0 && uring_peek(w, at, &family, sizeof family) && family == 1 /*AF_UNIX*/;
    }
    // A sendmsg that names a unix socket by path, or states who sends it:
    // both are the guest's to say in its own terms.
    [[nodiscard]] static bool uring_msg_ours(::pid_t w, std::uint64_t msg) {
        struct { std::uint64_t name; std::uint32_t namelen, pad; std::uint64_t iov, iovlen, control, controllen; } h{};
        if (!msg || !uring_peek(w, msg, &h, sizeof h)) return false;
        if (h.name && h.namelen >= 2 && uring_unix_addr(w, h.name)) return true;
        if (!h.control || h.controllen < 16) return false;
        std::array<unsigned char, 512> c{};
        const std::size_t n = std::min<std::size_t>(h.controllen, c.size());
        if (!uring_peek(w, h.control, c.data(), n)) return false;
        for (std::size_t at = 0; at + 16 <= n;) {
            std::uint64_t len = 0;
            std::int32_t level = 0, type = 0;
            std::memcpy(&len, c.data() + at, 8);
            std::memcpy(&level, c.data() + at + 8, 4);
            std::memcpy(&type, c.data() + at + 12, 4);
            if (level == 1 /*SOL_SOCKET*/ && type == 2 /*SCM_CREDENTIALS*/) return true;
            if (len < 16) break;
            at += (len + 7) & ~std::uint64_t{7};
        }
        return false;
    }
    // Is descriptor `fd` of task w a file or a directory (what fanotify tells about)?
    [[nodiscard]] static bool uring_fd_is_file(::pid_t w, int fd) {
        char path[64];
        std::snprintf(path, sizeof path, "/proc/%d/fd/%d", static_cast<int>(w), fd);
        struct ::stat st{};
        return ::stat(path, &st) == 0 && (S_ISREG(st.st_mode) || S_ISDIR(st.st_mode));
    }
    // `watched`: a fanotify group of the guest's is open, and what is read
    // and written is its to hear of (and to allow).
    [[nodiscard]] static UringWay uring_way(::pid_t w, const Ring& g, const abi::wire::uring::Sqe& s, UringAs& as,
                                            int& err, bool watched) {
        namespace U = abi::wire::uring;
        using S = abi::Sysno;
        const bool fixed = s.flags & U::kSqeFixedFile;
        const auto fd = static_cast<std::uint64_t>(static_cast<std::int64_t>(s.fd));   // AT_FDCWD stays negative
        const auto dfd2 = static_cast<std::uint64_t>(static_cast<std::int64_t>(static_cast<std::int32_t>(s.len)));
        const auto fail = [&](int e) { err = e; return UringWay::fail; };
        // A call of ours for this entry. Not in a ring that polls for its
        // completions, which has reads and writes only, nor where the ring's
        // owner forbade the operation.
        const auto call = [&](UringAs a) {
            if (g.flags & U::kSetupIoPoll) return fail(EINVAL);
            if (g.restrictions && !g.restrictions->lets(s.opcode, s.flags)) return fail(EACCES);
            if (s.personality && !g.personas.count(s.personality)) return fail(EINVAL);
            as = a;
            return UringWay::call;
        };
        // names a path: a registered file can't be what it starts from
        const auto by_path = [&](UringAs a) { return fixed ? fail(EBADF) : call(a); };
        // Fields the operation has no use for are to be zero. (`junk`: any of them set.)
        const bool buf = s.buf_index != 0, slot = s.file_index != 0;
        if (watched && !fixed && !(s.flags & U::kSqeBufferSelect) && !s.op_flags && s.fd >= 0) {
            // the plain calls say the same: at the file's own position (-1), or at one given
            const bool here = s.off == ~std::uint64_t{0};
            switch (s.opcode) {
                case U::op::read: case U::op::read_fixed:
                    if (!uring_fd_is_file(w, s.fd)) break;
                    return call(here ? UringAs{S::read, {fd, s.addr, s.len}} : UringAs{S::pread64, {fd, s.addr, s.len, s.off}});
                case U::op::write: case U::op::write_fixed:
                    if (!uring_fd_is_file(w, s.fd)) break;
                    return call(here ? UringAs{S::write, {fd, s.addr, s.len}} : UringAs{S::pwrite64, {fd, s.addr, s.len, s.off}});
                case U::op::readv:
                    if (!uring_fd_is_file(w, s.fd)) break;
                    return call(here ? UringAs{S::readv, {fd, s.addr, s.len}} : UringAs{S::preadv, {fd, s.addr, s.len, s.off, 0}});
                case U::op::writev:
                    if (!uring_fd_is_file(w, s.fd)) break;
                    return call(here ? UringAs{S::writev, {fd, s.addr, s.len}} : UringAs{S::pwritev, {fd, s.addr, s.len, s.off, 0}});
                default: break;
            }
        }
        switch (s.opcode) {
            case U::op::openat:
            case U::op::openat2: {
                if (buf) return fail(EINVAL);
                const bool two = s.opcode == U::op::openat2;
                UringAs a = two ? UringAs{S::openat2, {fd, s.addr, s.off, s.len}} : UringAs{S::openat, {fd, s.addr, s.op_flags, s.len}};
                // into a slot: close-on-exec means nothing there, and is refused
                if (slot && !two && (s.op_flags & O_CLOEXEC)) return fail(EINVAL);
                a.install = slot;
                return by_path(a);
            }
            case U::op::statx:
                if (buf || slot) return fail(EINVAL);
                return by_path({S::statx, {fd, s.addr, s.op_flags, s.len, s.off}});
            case U::op::renameat:
                if (buf || slot) return fail(EINVAL);
                return by_path({S::renameat2, {fd, s.addr, dfd2, s.off, s.op_flags}});
            case U::op::unlinkat:
                if (buf || slot || s.off || s.len || (s.op_flags & ~0x200u /*AT_REMOVEDIR*/)) return fail(EINVAL);
                return by_path({S::unlinkat, {fd, s.addr, s.op_flags}});
            case U::op::mkdirat:
                if (buf || slot || s.off || s.op_flags) return fail(EINVAL);
                return by_path({S::mkdirat, {fd, s.addr, s.len}});
            case U::op::symlinkat:
                if (buf || slot || s.len || s.op_flags) return fail(EINVAL);
                return by_path({S::symlinkat, {s.addr, fd, s.off}});
            case U::op::linkat:
                if (buf || slot) return fail(EINVAL);
                return by_path({S::linkat, {fd, s.addr, dfd2, s.off, s.op_flags}});
            case U::op::setxattr:  return by_path({S::setxattr, {s.addr3, s.addr, s.off, s.len, s.op_flags}});
            case U::op::getxattr:
                if (s.op_flags) return fail(EINVAL);
                return by_path({S::getxattr, {s.addr3, s.addr, s.off, s.len}});
            // on a descriptor: a registered file has no number to call it by
            case U::op::fsetxattr:
                return fixed ? UringWay::kernel : call({S::fsetxattr, {fd, s.addr, s.off, s.len, s.op_flags}});
            case U::op::fgetxattr:
                if (s.op_flags) return UringWay::kernel;   // (refused there)
                return fixed ? UringWay::kernel : call({S::fgetxattr, {fd, s.addr, s.off, s.len}});
            case U::op::socket: {
                // the families whose sockets may be linuxity's to make or to refuse
                const bool ours = s.fd == 2 /*AF_INET*/ || s.fd == 10 /*AF_INET6*/ || s.fd == 16 /*AF_NETLINK*/ || s.fd == 17 /*AF_PACKET*/;
                if (!ours || buf || s.addr || s.op_flags) return UringWay::kernel;
                if (slot && (s.off & O_CLOEXEC)) return UringWay::kernel;   // (refused there)
                UringAs a{S::socket, {fd, s.off, s.len}};
                a.install = slot;
                return call(a);
            }
            case U::op::connect:
                // (made by the kernel, its address put right as it is submitted:
                // see uring_host_paths)
                return UringWay::kernel;
            case U::op::bind:
                if (!uring_unix_addr(w, s.addr)) return UringWay::kernel;
                if (fixed) return fail(EOPNOTSUPP);
                if (buf || s.len || s.op_flags || slot) return fail(EINVAL);
                return call({S::bind, {fd, s.addr, s.off}});
            case U::op::sendmsg:
                if (!uring_msg_ours(w, s.addr)) return UringWay::kernel;
                if (fixed) return fail(EOPNOTSUPP);
                return call({S::sendmsg, {fd, s.addr, s.op_flags}});
            case U::op::send:
                if (!uring_unix_addr(w, s.off)) return UringWay::kernel;
                if (fixed) return fail(EOPNOTSUPP);
                return call({S::sendto, {fd, s.addr, s.len, s.op_flags, s.off, s.file_index & 0xffffu}});
            case U::op::send_zc:
                return uring_unix_addr(w, s.off) ? fail(EOPNOTSUPP) : UringWay::kernel;
            case U::op::sendmsg_zc:
                return uring_msg_ours(w, s.addr) ? fail(EOPNOTSUPP) : UringWay::kernel;
            case U::op::waitid: return fail(EINVAL);         // its pids would be the host's
            case U::op::pipe:
                return (s.op_flags & 0x80 /*O_NOTIFICATION_PIPE*/) ? fail(EINVAL) : UringWay::kernel;
            default:
                // one the kernel knows and this doesn't: who knows what it names
                return s.opcode > U::op::last_known && s.opcode <= uring_host().last_op ? fail(EINVAL) : UringWay::kernel;
        }
    }
    // Operations a program is told beforehand it can't have.
    [[nodiscard]] static constexpr bool uring_op_refused(std::uint8_t op) noexcept {
        return op == abi::wire::uring::op::waitid || op > abi::wire::uring::op::last_known;
    }
    void uring_fix_probe(::pid_t w, std::uint64_t at, std::uint32_t n) {
        namespace U = abi::wire::uring;
        U::ProbeHead h{};
        if (!uring_peek(w, at, &h, sizeof h)) return;
        for (std::uint32_t i = 0; i < n && i < h.ops_len; ++i) {
            U::ProbeOp o{};
            const std::uint64_t oa = at + sizeof h + i * sizeof o;
            if (!uring_peek(w, oa, &o, sizeof o)) return;
            if (!(o.flags & 1) || !uring_op_refused(o.op)) continue;
            o.flags &= static_cast<std::uint16_t>(~1u);
            (void)uring_poke(w, oa, &o, sizeof o);
        }
    }

    // The entries in `t.uring_paths` (of the ring the io_uring_enter now at
    // its entry submits to) connect to unix sockets by path: each gets the
    // address the dispatcher would give the connect call, in memory of the
    // task's the kernel reads before that io_uring_enter returns.
    template <class D>
    void uring_host_paths(::pid_t w, Task& t, D& sys) {
        namespace U = abi::wire::uring;
        const auto slots = std::exchange(t.uring_paths, {});
        Ring* g = ring_by_id(t.uring_paths_ring);
        if (!g) return;
        Regs now{};
        if (!Regs::fetch(w, now)) return;
        std::uint64_t at = (now.sp() - 1024) & ~std::uint64_t{15};
        for (const std::uint32_t slot : slots) {
            U::Sqe s{};
            if (!uring_get(w, *g, slot, s)) continue;
            abi::Regs q{};
            q.nr = encode(kTraceeArch, abi::Sysno::connect);
            q.arg = {(s.flags & U::kSqeFixedFile) ? ~std::uint64_t{0} : static_cast<std::uint64_t>(static_cast<std::int64_t>(s.fd)), s.addr, s.off};
            const abi::Outcome o = sys.dispatch(q);
            if (o.template get_if<abi::Forward>()) continue;
            std::int64_t err = -EOPNOTSUPP;
            if (const auto* v = o.template get_if<abi::Virtualize>()) {
                if (v->ret < 0) err = v->ret;
            } else if (const auto* sr = o.template get_if<abi::SockRewrite>(); sr && sr->new_len >= 2 && sr->new_len <= 110) {
                std::array<unsigned char, 112> sa{};
                sa[0] = 1;   // AF_UNIX
                std::memcpy(sa.data() + 2, sr->host_path.data(), std::min<std::size_t>(sr->host_path.size(), sr->new_len - 2));
                at -= 128;
                if (uring_poke(w, at, sa.data(), sr->new_len)) {
                    s.addr = at;
                    s.off = sr->new_len;
                    uring_put(w, *g, slot, s);
                    continue;
                }
                err = -EFAULT;
            }
            uring_put_result(w, *g, slot, err, t.uring_paths_fd);
        }
    }

    // Entry `slot` of ring g completes with `ret` and does nothing else.
    // `fd`: the ring as the task's io_uring_enter named it, -1 if by index.
    // `its_own`: ret is what the operation itself came to (not a refusal of
    // ours, nor a cancellation), so a negative one cuts the chain behind it
    // only if that operation's failing does.
    void uring_put_result(::pid_t w, Ring& g, std::uint32_t slot, std::int64_t ret, int fd, bool its_own = false) {
        namespace U = abi::wire::uring;
        if (slot >= g.entries) return;
        U::Sqe s{};
        if (!uring_get(w, g, slot, s)) return;
        if (fd < 0)
            if (const auto it = g.users.find(host_tgid_of(w)); it != g.users.end()) fd = it->second;
        // (a descriptor that is none fails before the operation is asked)
        const bool on_fd = s.opcode == U::op::fsetxattr || s.opcode == U::op::fgetxattr;
        const bool survives = its_own && ret < 0 && fd >= 0 && !g.restrictions && uring_host().link_survives(s.opcode) &&
                              !(on_fd && ret == -EBADF);
        U::Sqe n{};
        n.flags = s.flags & static_cast<std::uint8_t>(~(U::kSqeFixedFile | U::kSqeBufferSelect));
        n.user_data = s.user_data;
        n.personality = s.personality;
        n.fd = -1;
        if (uring_mode() == UringMode::inject && !survives) {
            n.opcode = U::op::nop;
            n.len = static_cast<std::uint32_t>(ret);
            n.op_flags = U::kNopInjectResult;
        } else if (ret == 0) {
            n.opcode = U::op::nop;
        } else if (fd >= 0) {
            // a message to the ring itself: its own completion is left out,
            // the one it posts has our result
            n.opcode = U::op::msg_ring;
            n.flags |= U::kSqeSkipSuccess;
            n.fd = fd;
            n.len = static_cast<std::uint32_t>(ret);
            n.off = s.user_data;
        } else {
            n.opcode = U::op::nop;
            n.op_flags = ~0u;       // nothing can say it: EINVAL
        }
        uring_put(w, g, slot, n);
    }

    // A free slot of ring g's registered files, among those it gives out
    // by itself; else why there is none, as a negative errno. The kernel
    // lists the files of a ring it is asked about.
    [[nodiscard]] static std::int64_t uring_free_slot(const Ring& g) {
        if (g.fd < 0) return -ENFILE;
        char path[64], line[512];
        std::snprintf(path, sizeof path, "/proc/self/fdinfo/%d", g.fd);
        std::FILE* f = host::fopen_cloexec(path, "r");
        if (!f) return -ENFILE;
        std::vector<bool> used;
        bool in = false;
        while (std::fgets(line, sizeof line, f)) {
            unsigned n = 0;
            if (!in) {
                if (std::sscanf(line, "UserFiles: %u", &n) == 1) { used.assign(n, false); in = true; }
                continue;
            }
            char name[16]{};
            if (std::sscanf(line, " %u: %15s", &n, name) < 1 || !std::strchr(line, ':') || !(line[0] == ' ' || (line[0] >= '0' && line[0] <= '9'))) break;
            if (n < used.size() && std::strcmp(name, "<none>") != 0) used[n] = true;
        }
        std::fclose(f);
        if (!in) return -ENFILE;
        if (used.empty()) return -ENXIO;
        const std::size_t hi = g.alloc_hi ? std::min<std::size_t>(g.alloc_hi, used.size()) : used.size();
        for (std::size_t i = g.alloc_lo; i < hi; ++i)
            if (!used[i]) return static_cast<std::int64_t>(i);
        return -ENFILE;
    }

    // How many ring positions the entry at one takes: two for an operation
    // of 128 bytes in a ring of entries of both sizes.
    [[nodiscard]] static std::uint32_t uring_width(const Ring& g, std::uint8_t op) noexcept {
        namespace U = abi::wire::uring;
        return (g.flags & U::kSetupSqeMixed) && (op == U::op::nop128 || op == U::op::uring_cmd128) ? 2 : 1;
    }

    // Put the task on an io_uring_enter of its run for `n` entries: the last
    // one (the guest's own wait and all) or one for what goes first.
    [[nodiscard]] bool uring_enter_as(::pid_t w, Regs& rr, Task& t, std::uint32_t n, bool last) {
        namespace U = abi::wire::uring;
        UringRun& run = t.uring_run;
        Regs to = run.entry;
        to.set_nr(run.entry.nr());
        to.set_arg(1, n);
        if (!last) {
            // (completions that are due are posted before it returns: what
            // failed at once is then known)
            to.set_arg(2, 0);
            to.set_arg(3, (run.entry.arg(3) & U::kEnterRegisteredRing) | U::kEnterGetevents);
            to.set_arg(4, 0);
            to.set_arg(5, 0);
        }
        run.step = last ? UringRun::Step::last : UringRun::Step::first;
        run.n = n;
        bool same = true;
        for (int k = 0; k < 6; ++k) same = same && to.arg(k) == rr.arg(k);
        if (same && to.nr() == rr.nr()) return true;
        if (!to.store(w) || !to.commit_nr(w)) return false;
        rr = to;
        return true;
    }
    // An entry that ends by itself, and says so: one of ours linked behind
    // it can wait for it. (Not what waits on someone else, an accept or a
    // read of a pipe: its end may be up to what the guest does next.)
    [[nodiscard]] static bool uring_ends_by_itself(::pid_t w, const abi::wire::uring::Sqe& s) {
        namespace U = abi::wire::uring;
        if (s.flags & U::kSqeSkipSuccess) return false;
        switch (s.opcode) {
            case U::op::fsync: case U::op::sync_file_range: case U::op::fallocate: case U::op::ftruncate: case U::op::fadvise:
                return true;
            case U::op::read: case U::op::write: case U::op::readv: case U::op::writev:
            case U::op::read_fixed: case U::op::write_fixed:
                return !(s.flags & U::kSqeFixedFile) && s.fd >= 0 && uring_fd_is_file(w, s.fd);
            default: return false;
        }
    }
    // Put the task on a wait for one more completion of ring g's than there
    // is, or a fiftieth of a second: the entry its next one is linked behind
    // is still running.
    [[nodiscard]] bool uring_wait_as(::pid_t w, Regs& rr, Task& t, const Ring& g) {
        namespace U = abi::wire::uring;
        UringRun& run = t.uring_run;
        struct { std::uint64_t sigmask; std::uint32_t sigmask_sz, min_wait; std::uint64_t ts; std::int64_t sec, nsec; } arg{};
        const std::uint64_t at = (run.entry.sp() - 1024 - 64) & ~std::uint64_t{15};
        arg.ts = at + 24;
        arg.nsec = 20 * 1000 * 1000;
        if (!uring_poke(w, at, &arg, sizeof arg)) return false;
        const std::uint32_t ready = uring_cq_tail(w, g) - uring_cq_word(w, g, g.off_cq_head);
        Regs to = run.entry;
        to.set_nr(run.entry.nr());
        to.set_arg(1, 0);
        to.set_arg(2, ready + 1);
        to.set_arg(3, (run.entry.arg(3) & U::kEnterRegisteredRing) | U::kEnterGetevents | U::kEnterExtArg);
        to.set_arg(4, at);
        to.set_arg(5, 24);
        if (!to.store(w) || !to.commit_nr(w)) return false;
        rr = to;
        run.step = UringRun::Step::wait;
        return true;
    }
    // The io_uring_enter of a run returned `ret`.
    void uring_enter_done(::pid_t w, std::int64_t ret) {
        const auto it = tasks_.find(w);
        if (it == tasks_.end()) return;
        UringRun& run = it->second.uring_run;
        if (!run.on) return;
        Regs r{};
        if (!Regs::fetch(w, r)) return;
        const bool restart = ret <= -512 && ret >= -516;
        const auto back_to_it = [&] {
            run.step = UringRun::Step::none;
            run.expect = true;
            Regs back = run.entry;
            back.set_arg(1, run.total - run.done);
            back.rewind_to_syscall();
            back.skip_call();
            (void)(back.store(w) && back.commit_skip(w));
        };
        // (however a wait ended: the entry looks again when it comes round)
        if (run.step == UringRun::Step::wait) return back_to_it();
        if (run.step == UringRun::Step::first && ret == static_cast<std::int64_t>(run.n)) {
            // on to what is left, from the same instruction. If the entry
            // just ahead failed already, what is linked behind it won't be
            // made; if it is still running, and sure to end, it is waited for.
            if (std::exchange(run.link_any, false))
                if (const Ring* g = ring_by_id(run.link_ring)) {
                    if (const auto res = uring_result_since(w, *g, run.link_tail, run.link_ud))
                        run.cancel = *res < 0 && run.link_soft && (*res == -ECANCELED || !uring_host().link_survives(run.link_op));
                    else
                        run.wait = run.link_waits;
                }
            run.done += run.n;
            return back_to_it();
        }
        // Where the guest's call ends: with the sum, or with why nothing went.
        if (restart && run.done == 0) {
            // (made again by the kernel's own rules, as the guest made it)
            for (int k = 0; k < 6; ++k) r.set_arg(k, run.entry.arg(k));
            (void)r.store(w);
            run = {};
            return;
        }
        const std::int64_t sum = run.done + std::max<std::int64_t>(ret, 0);
        std::int64_t out = sum > 0 || ret >= 0 ? sum : ret;
        // a ring with a thread takes all it is handed, as far as its owner is told
        if (run.sqpoll && out >= 0) out = static_cast<std::int64_t>(run.entry.arg(1));
        for (int k = 0; k < 6; ++k) r.set_arg(k, run.entry.arg(k));
        r.set_ret(out);
        (void)r.store(w);
        run = {};
    }

    // A system call entry of task w, ring or not, before it is given out.
    // An io_uring_enter about to submit something that is ours becomes
    // another call (rr is then that call, already the task's registers).
    void uring_at_entry(::pid_t w, Regs& rr, Task& t) {
        using S = abi::Sysno;
        namespace U = abi::wire::uring;
        const S sc = abi::decode(kTraceeArch, rr.nr());
        while (!t.uring.empty()) {
            const UringStep& u = t.uring.back();
            if (rr.pc() != u.entry.pc() || rr.sp() != u.entry.sp()) break;   // (a signal handler's call, say)
            if (rr.nr() == u.as.nr()) return;       // the call made in its place, coming in again
            t.uring.pop_back();                     // never finished: the task went elsewhere
        }
        if (sc == S::close) return uring_fds_go(w, static_cast<int>(rr.arg(0)), static_cast<int>(rr.arg(0)));
        if (sc == S::dup2 || sc == S::dup3) {
            if (rr.arg(0) != rr.arg(1)) uring_fds_go(w, static_cast<int>(rr.arg(1)), static_cast<int>(rr.arg(1)));
            return;
        }
        if (sc == S::close_range) {
            if (!(rr.arg(2) & 6 /*UNSHARE, CLOEXEC*/))
                uring_fds_go(w, static_cast<int>(std::min<std::uint64_t>(rr.arg(0), INT_MAX)),
                             static_cast<int>(std::min<std::uint64_t>(rr.arg(1), INT_MAX)));
            return;
        }
        if (sc != S::io_uring_enter) return;
        UringRun& run = t.uring_run;
        const bool going_on = run.on && std::exchange(run.expect, false) && run.entry.pc() == rr.pc() && run.entry.sp() == rr.sp();
        if (!going_on) run = {};
        const Regs& asked = going_on ? run.entry : rr;
        // (flags newer than this was written for: as a kernel of then)
        const auto refuse = [&](int e) { uring_refuse_ = e; uring_refuse_for_ = w; run = {}; };
        if (asked.arg(3) & ~std::uint64_t{0xff}) return refuse(EINVAL);
        const bool by_index = asked.arg(3) & U::kEnterRegisteredRing;
        const int fd = static_cast<int>(asked.arg(0));
        Ring* g = ring_of(w, fd, by_index);
        const bool wakes = asked.arg(3) & (U::kEnterSqWakeup | U::kEnterSqWait);
        if (!going_on && static_cast<std::uint32_t>(rr.arg(1)) == 0 && !(g && g->sqpoll() && wakes)) return;
        if (!g) {
            if (by_index) return refuse(fd < 0 || fd >= 16 ? EINVAL : EBADF);
            if (fd_is_ring(w, fd)) return refuse(EOPNOTSUPP);
            run = {};
            return;
        }
        const std::uint32_t head = g->rewinds() ? 0 : uring_word(w, *g, g->off_head);
        const std::uint32_t queued = g->rewinds() ? static_cast<std::uint32_t>(rr.arg(1)) : uring_word(w, *g, g->off_tail) - head;
        if (!going_on) {
            run.on = true;
            run.entry = rr;
            run.sqpoll = g->sqpoll();
            // (a ring with a thread: all that is queued is what there is to submit)
            run.total = run.sqpoll ? queued : static_cast<std::uint32_t>(rr.arg(1));
        }
        const std::uint32_t left = run.total - run.done;
        const std::uint32_t n = g->disabled ? 0 : std::min({left, queued, g->entries});
        std::vector<int> closes;
        std::vector<std::uint32_t> paths;
        // the entry before the one looked at: is that one linked behind it, to be cancelled if it fails?
        bool prev_soft = false;
        std::uint64_t prev_ud = 0;
        std::uint8_t prev_op = 0;
        std::uint32_t prev_slot = 0;
        bool prev_linked = false;
        abi::wire::uring::Sqe prev_sqe{};
        // the entry this one is linked behind is still running: wait for it, or see what came of it
        if (going_on && run.wait) {
            if (const auto res = uring_result_since(w, *g, run.link_tail, run.link_ud)) {
                run.wait = false;
                run.cancel = *res < 0 && run.link_soft && (*res == -ECANCELED || !uring_host().link_survives(run.link_op));
            } else if (uring_wait_as(w, rr, t, *g)) {
                return;
            } else {
                run.wait = false;
            }
        }
        const bool cancel = std::exchange(run.cancel, false);
        // what goes to the kernel with this step: its closes and its connects by path
        const auto hand_over = [&] {
            t.uring_forget = std::move(closes);
            t.uring_paths = std::move(paths);
            t.uring_paths_ring = g->id;
            t.uring_paths_fd = by_index ? -1 : fd;
        };
        for (std::uint32_t i = 0; i < n;) {
            std::uint32_t slot = (head + i) & (g->entries - 1);
            if (!g->no_array()) slot = uring_word(w, *g, g->off_array + slot * static_cast<std::uint32_t>(sizeof(std::uint32_t)));
            U::Sqe s{};
            if (slot >= g->entries || !uring_get(w, *g, slot, s)) { ++i; continue; }   // the kernel drops it
            const std::uint32_t width = uring_width(*g, s.opcode);
            UringAs as{};
            int err = 0;
            const UringWay way = uring_way(w, *g, s, as, err, watching_);
            // (a message of ours carries a result, and cuts nothing)
            const bool soft_before = std::exchange(prev_soft, (s.flags & U::kSqeLink) && !(s.flags & U::kSqeHardlink) && s.opcode != U::op::msg_ring);
            const std::uint64_t ud_before = std::exchange(prev_ud, s.user_data);
            const std::uint8_t op_before = std::exchange(prev_op, s.opcode);
            const std::uint32_t slot_before = std::exchange(prev_slot, slot);
            const bool linked_before = std::exchange(prev_linked, (s.flags & (U::kSqeLink | U::kSqeHardlink)) != 0);
            const U::Sqe sqe_before = std::exchange(prev_sqe, s);
            if (way == UringWay::kernel) {
                if (s.opcode == U::op::close && !(s.flags & U::kSqeFixedFile) && !s.file_index && s.fd >= 0) closes.push_back(s.fd);
                if (s.opcode == U::op::connect && paths.size() < 7 && uring_unix_addr(w, s.addr)) paths.push_back(slot);
                else if (s.opcode == U::op::connect && uring_unix_addr(w, s.addr)) uring_put_result(w, *g, slot, -ENOBUFS, by_index ? -1 : fd);
                i += width;
                continue;
            }
            if (way == UringWay::fail) {
                uring_put_result(w, *g, slot, -err, by_index ? -1 : fd);
                i += width;
                continue;
            }
            // What is queued before it goes first. (Not from a ring that
            // starts at its first entry every time: there it waits its turn.)
            if (i > 0 && !g->rewinds()) {
                // The link from the entry just ahead to this one is ours to
                // keep: left in, the kernel would hold that entry back for
                // more of its chain, and run it in the background.
                if (linked_before) {
                    U::Sqe before{};
                    if (uring_get(w, *g, slot_before, before)) {
                        before.flags &= static_cast<std::uint8_t>(~(U::kSqeLink | U::kSqeHardlink));
                        uring_put(w, *g, slot_before, before);
                    }
                }
                if (uring_enter_as(w, rr, t, i, /*last=*/false)) {
                    hand_over();
                    run.link_any = linked_before;
                    run.link_soft = soft_before;
                    run.link_waits = linked_before && uring_ends_by_itself(w, sqe_before);
                    run.link_ud = ud_before;
                    run.link_op = op_before;
                    run.link_ring = g->id;
                    run.link_tail = uring_cq_tail(w, *g);
                } else {
                    run = {};
                }
                return;
            }
            // (first in line, and what it was linked behind has just failed)
            if (cancel && i == 0) {
                uring_put_result(w, *g, slot, -ECANCELED, by_index ? -1 : fd);
                i += width;
                continue;
            }
            UringStep u;
            u.entry = run.entry;
            u.ring = g->id;
            u.slot = slot;
            u.ring_fd = by_index ? -1 : fd;
            u.install = as.install;
            u.file_index = s.file_index;
            if (s.personality)
                if (const auto p = g->personas.find(s.personality); p != g->personas.end()) {
                    u.persona = p->second;
                    uring_personas_ = true;
                }
            Regs to = run.entry;
            to.set_nr(encode(kTraceeArch, as.nr));
            for (int k = 0; k < 6; ++k) to.set_arg(k, as.a[static_cast<std::size_t>(k)]);
            if (!to.store(w) || !to.commit_nr(w)) { run = {}; return; }
            rr = to;
            u.as = rr;
            run.step = UringRun::Step::none;
            if (t.uring.size() >= 4) t.uring.erase(t.uring.begin());
            t.uring.push_back(std::move(u));
            any_on_done_ = true;
            return;
        }
        // All the kernel's from here: as the guest made it, if nothing was
        // done yet. Never for more entries than were looked at: another
        // thread may be queueing behind them.
        const std::uint32_t go = g->disabled ? left : n;
        if (!going_on && !run.sqpoll && go == left) {
            hand_over();
            run = {};
            return;
        }
        if (uring_enter_as(w, rr, t, go, /*last=*/true)) hand_over();
        else run = {};
    }

    // Task w is about to run on, no call of its being served. If the call
    // just over is one made in place of an io_uring_enter, the next one of
    // its entry is made, or its result goes into the ring and the task back
    // onto its io_uring_enter.
    void uring_done(::pid_t w, Task& t) {
        using S = abi::Sysno;
        namespace U = abi::wire::uring;
        Regs r{};
        if (!Regs::fetch(w, r)) return;
        UringStep& u = t.uring.back();
        // Not over: about to be made again (it had to wait), or this is
        // some other call's end (a signal handler's).
        if (r.pc() != u.entry.pc() || r.sp() != u.entry.sp() || t.guest_regs.nr() != u.as.nr()) return;
        auto ret = static_cast<std::int64_t>(r.ret());
        // The task makes `nr` next, from the same instruction: nothing more
        // of this call is to run (at its entry still, if it was answered
        // there), and the instruction is next.
        const auto next_call = [&](std::uint64_t nr, std::array<std::uint64_t, 6> a) {
            Regs to = u.entry;
            to.set_nr(nr);
            for (int k = 0; k < 6; ++k) to.set_arg(k, a[static_cast<std::size_t>(k)]);
            u.as = to;
            to.rewind_to_syscall();
            to.skip_call();
            (void)(to.store(w) && to.commit_skip(w));
        };
        // what it gave goes into a registered-file slot of the ring's, and
        // the descriptor it came as is closed again
        if (u.install && u.phase == 0 && ret >= 0) {
            struct { std::uint32_t offset, resv; std::uint64_t fds; std::int32_t fd, pad; } up{};
            const std::uint64_t at = (u.entry.sp() - 1024) & ~std::uint64_t{15};
            Ring* g = ring_by_id(u.ring);
            // any free slot: one is picked here, the registering call has no way to ask
            const std::int64_t slot = u.file_index != U::kFileIndexAlloc ? std::int64_t{u.file_index} - 1
                                    : g ? uring_free_slot(*g) : -ENFILE;
            up.offset = static_cast<std::uint32_t>(slot);
            up.fds = at + offsetof(decltype(up), fd);
            up.fd = static_cast<std::int32_t>(ret);
            u.keep = ret;
            u.res = slot < 0 ? slot : u.file_index == U::kFileIndexAlloc ? slot : 0;
            u.phase = 1;
            if (slot >= 0 && uring_poke(w, at, &up, sizeof up)) {
                const bool by_index = u.ring_fd < 0;
                next_call(encode(kTraceeArch, S::io_uring_register),
                          {by_index ? u.entry.arg(0) : static_cast<std::uint64_t>(u.ring_fd),
                           U::kRegisterFilesUpdate | (by_index ? U::kRegisterUseRegisteredRing : 0u), at, 1});
                return;
            }
            if (slot >= 0) u.res = -EFAULT;   // (no stack to put it on)
            ret = 1;                          // straight to the close
        }
        if (u.install && u.phase == 1) {
            if (ret < 0) u.res = ret;
            u.phase = 2;
            next_call(encode(kTraceeArch, S::close), {static_cast<std::uint64_t>(u.keep)});
            return;
        }
        if (u.install && u.phase == 2) ret = u.res;
        const UringStep s = std::move(u);
        t.uring.pop_back();
        // (interrupted, to be made again by the kernel's own rules: then the
        // whole thing starts over, after the signal's handler)
        if (!(ret <= -512 && ret >= -516))
            if (Ring* g = ring_by_id(s.ring)) uring_put_result(w, *g, s.slot, ret, s.ring_fd, /*its_own=*/true);
        // back onto the io_uring_enter, for what is left of it
        UringRun& run = t.uring_run;
        Regs back = s.entry;
        if (run.on && run.entry.pc() == s.entry.pc() && run.entry.sp() == s.entry.sp()) {
            run.expect = true;
            back.set_arg(1, run.total - run.done);
        }
        back.rewind_to_syscall();
        back.skip_call();
        (void)(back.store(w) && back.commit_skip(w));
    }
