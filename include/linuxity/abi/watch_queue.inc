// Notification pipes (watch_queue(7)), included inside class Syscalls
// (abi/syscall.hpp): pipe2(O_NOTIFICATION_PIPE), its two ioctls and
// KEYCTL_WATCH_KEY.
//
// What such a pipe carries is key events, and the keyrings are linuxity's own
// (kernel/keys.hpp): nothing of theirs happens in the host's kernel, so a
// pipe of its making would stay silent. The pipe the guest gets is therefore
// an ordinary one in packet mode, whose other end linuxity keeps and writes
// the notifications to, one packet each: a read returns whole notifications,
// poll and select work, and a notification that finds the queue full is lost
// and says so, as the kernel's does. Where the kernel can hand several
// notifications to one read, this hands one.

#if defined(__linux__)
    struct WatchFilter { std::uint32_t type, info_filter, info_mask; std::array<std::uint32_t, 8> subtypes; };
    struct WatchQueue {
        int wfd{-1};              // our end
        std::uint32_t notes{0};   // how many it holds; none until it is sized
        bool lost{false};         // the loss is in the queue, or was the last thing read
        bool filtered{false};
        std::vector<WatchFilter> filter;
    };
    struct KeyWatch { std::uint64_t queue; std::uint32_t id; };
    std::map<std::uint64_t, WatchQueue> watch_queues_;               // by the pipe's inode
    std::map<std::int32_t, std::vector<KeyWatch>> key_watches_;      // by the key's serial
    bool key_events_hooked_{false};

    static constexpr std::uint32_t kWatchMeta = 0, kWatchKey = 1, kWatchRemoval = 0, kWatchLoss = 1;

    // The queue behind the caller's fd, or none.
    [[nodiscard]] std::pair<std::uint64_t, WatchQueue*> watch_queue_of(int fd) {
        if (fd < 0 || watch_queues_.empty()) return {0, nullptr};
        if constexpr (requires { mem_.host_tid(); }) {
            struct ::stat st{};
            const std::string link = "/proc/" + std::to_string(mem_.host_tid()) + "/fd/" + std::to_string(fd);
            if (::stat(link.c_str(), &st) != 0 || !S_ISFIFO(st.st_mode)) return {0, nullptr};
            const auto it = watch_queues_.find(st.st_ino);
            if (it != watch_queues_.end()) return {it->first, &it->second};
        }
        return {0, nullptr};
    }
    // One notification into a queue: {type:24 subtype:8, info, ...}. False
    // when nobody holds the reading end any more.
    [[nodiscard]] bool watch_post(WatchQueue& q, std::uint32_t type, std::uint32_t subtype, std::uint32_t id,
                                  std::uint64_t rest, bool checked) {
        struct ::pollfd p{q.wfd, 0, 0};
        if (::poll(&p, 1, 0) > 0 && (p.revents & (POLLERR | POLLNVAL))) return false;
        if (checked && q.filtered) {
            const std::uint32_t info = 16u | (id << 8);
            const bool wanted = std::ranges::any_of(q.filter, [&](const WatchFilter& f) {
                return f.type == type && (f.subtypes[subtype / 32] & (1u << (subtype % 32))) &&
                       (info & f.info_mask) == f.info_filter;
            });
            if (!wanted) return true;
        }
        int unread = 0;
        (void)::ioctl(q.wfd, FIONREAD, &unread);
        const auto said_lost = [&] {
            // after what is queued, once: the reader learns something is missing
            if (std::exchange(q.lost, true)) return;
            const std::uint32_t loss[2] = {kWatchMeta | (kWatchLoss << 24), 8u};
            if (::write(q.wfd, loss, sizeof loss) < 0) q.lost = false;
        };
        if (q.notes == 0) return true;   // never sized: it holds nothing
        if (static_cast<std::uint32_t>(unread + 15) / 16 >= q.notes) { said_lost(); return true; }
        std::uint32_t rec[4] = {type | (subtype << 24), 16u | (id << 8), static_cast<std::uint32_t>(rest),
                                static_cast<std::uint32_t>(rest >> 32)};
        if (::write(q.wfd, rec, sizeof rec) < 0) said_lost();
        else q.lost = false;
        return true;
    }
    void watch_drop_queue(std::uint64_t ino) {
        if (const auto it = watch_queues_.find(ino); it != watch_queues_.end()) {
            ::close(it->second.wfd);
            watch_queues_.erase(it);
        }
        for (auto k = key_watches_.begin(); k != key_watches_.end();) {
            std::erase_if(k->second, [&](const KeyWatch& w) { return w.queue == ino; });
            k = k->second.empty() ? key_watches_.erase(k) : std::next(k);
        }
    }
    // Something happened to a key (kernel::Keyrings::Event): tell its watchers.
    void key_event(std::int32_t key, int what, std::uint32_t aux) {
        const auto it = key_watches_.find(key);
        if (it == key_watches_.end()) return;
        const auto watches = it->second;   // a queue found closed is dropped as we go
        for (const KeyWatch& w : watches) {
            const auto q = watch_queues_.find(w.queue);
            if (q == watch_queues_.end()) continue;
            const bool open = what == kernel::Keyrings::gone
                ? watch_post(q->second, kWatchMeta, kWatchRemoval, w.id, static_cast<std::uint32_t>(key), false)
                : watch_post(q->second, kWatchKey, static_cast<std::uint32_t>(what), w.id,
                             static_cast<std::uint32_t>(key) | (std::uint64_t{aux} << 32), true);
            if (!open) watch_drop_queue(w.queue);
        }
        if (what == kernel::Keyrings::gone) key_watches_.erase(key);
    }
#endif

    // pipe2(fds, flags) with O_NOTIFICATION_PIPE (the filter traps no other)
    [[nodiscard]] Outcome do_pipe2(const Regs& r) {
#if defined(__linux__)
        constexpr std::uint64_t kNotify = 0x80, kDirect = 0x4000, kNonblock = 0x800, kCloexec = 0x80000;
        if (!(r.arg[1] & kNotify)) return fwd();
        if (r.arg[1] & ~(kNotify | kDirect | kNonblock | kCloexec)) return eno(Errno::einval);
        if constexpr (requires { mem_.host_tid(); }) {
            GuestCalls gc;
            gc.steps = {{Sysno::pipe2, {r.arg[0], (r.arg[1] & ~kNotify) | kDirect, 0, 0, 0, 0}}};
            gc.before_resume = [this, at = r.arg[0]](std::int64_t rc) {
                if (rc != 0) return;
                std::array<std::int32_t, 2> fds{};
                if (!mem_.copy_in(uaddr(at), std::as_writable_bytes(std::span{fds}))) return;
                // The writing end, for us too. It has to be this very one:
                // packet mode is the writer's, set when the pipe is made and
                // by nothing later. (The guest has it as well, where a
                // notification pipe would refuse a write.)
                const int host = mem_.host_tid_of(ids().pid);
                const int p = static_cast<int>(::syscall(SYS_pidfd_open, host, 0));
                const int w = p < 0 ? -1 : static_cast<int>(::syscall(SYS_pidfd_getfd, p, fds[1], 0));
                if (p >= 0) ::close(p);
                struct ::stat st{};
                if (w < 0 || ::fstat(w, &st) != 0) {
                    if (w >= 0) ::close(w);
                    return;
                }
                (void)::fcntl(w, F_SETFD, FD_CLOEXEC);
                (void)::fcntl(w, F_SETFL, ::fcntl(w, F_GETFL) | O_NONBLOCK);
                if (const auto old = watch_queues_.find(st.st_ino); old != watch_queues_.end()) watch_drop_queue(old->first);
                watch_queues_[st.st_ino].wfd = w;
            };
            return gc;
        }
#endif
        return fwd();
    }

    // IOC_WATCH_QUEUE_SET_SIZE and IOC_WATCH_QUEUE_SET_FILTER on such a pipe;
    // nullopt for every other request and every other fd.
    [[nodiscard]] std::optional<Outcome> watch_ioctl(const Regs& r) {
#if defined(__linux__)
        constexpr std::uint32_t kSetSize = 0x5760, kSetFilter = 0x5761, kTypes = 2;
        const auto req = static_cast<std::uint32_t>(r.arg[1]);
        if ((req != kSetSize && req != kSetFilter) || watch_queues_.empty()) return std::nullopt;
        const auto [ino, q] = watch_queue_of(static_cast<int>(r.arg[0]));
        if (!q) return std::nullopt;
        if (req == kSetSize) {
            const std::uint64_t n = r.arg[2];
            if (n == 0 || n > 512) return eno(Errno::einval);
            if (q->notes) return eno(Errno::ebusy);
            q->notes = static_cast<std::uint32_t>((n + 31) / 32 * 32);
            // a packet each, and one more for the word that some were lost;
            // an ordinary user's pipe goes no further than 1 MiB
            q->notes = std::min<std::uint32_t>(q->notes, 254);
            (void)::fcntl(q->wfd, F_SETPIPE_SZ, static_cast<int>((q->notes + 1) * 4096));
            return val(0);
        }
        if (!r.arg[2]) {
            q->filter.clear();
            q->filtered = false;
            return val(0);
        }
        std::uint32_t head[2]{};
        if (!mem_.copy_in(uaddr(r.arg[2]), std::as_writable_bytes(std::span{head}))) return eno(Errno::efault);
        if (head[0] == 0 || head[0] > 16 || head[1] != 0) return eno(Errno::einval);
        std::vector<std::uint32_t> raw(head[0] * std::size_t{11});
        if (!mem_.copy_in(uaddr(r.arg[2] + 8), std::as_writable_bytes(std::span{raw}))) return eno(Errno::efault);
        std::vector<WatchFilter> f;
        for (std::size_t i = 0; i < head[0]; ++i) {
            const std::uint32_t* t = raw.data() + i * 11;
            if ((t[1] & ~t[2]) || (t[2] & 0x7f /*WATCH_INFO_LENGTH*/)) return eno(Errno::einval);
            if (t[0] >= kTypes) continue;
            WatchFilter x{t[0], t[1], t[2], {}};
            std::copy_n(t + 3, 8, x.subtypes.begin());
            f.push_back(x);
        }
        q->filter = std::move(f);
        q->filtered = true;
        return val(0);
#else
        (void)r;
        return std::nullopt;
#endif
    }

    // keyctl(KEYCTL_WATCH_KEY, key, queue_fd, watch_id): watch_id -1 ends it
    [[nodiscard]] Outcome do_watch_key(const Regs& r) {
#if defined(__linux__)
        auto& keys = k_.procs().keys();
        const auto c = key_caller();
        const auto wid = static_cast<std::int32_t>(r.arg[3]);
        if (wid < -1 || wid > 0xff) return eno(Errno::einval);
        kernel::Keyrings::Key seen;
        if (const auto e = keys.describe(c, static_cast<std::int32_t>(r.arg[1]), seen); e < 0) return val(e);
        const std::int64_t key = keys.id_of(c, static_cast<std::int32_t>(r.arg[1]), true);
        if (key < 0) return val(key);
        const auto [ino, q] = watch_queue_of(static_cast<int>(r.arg[2]));
        if (!q) {
            // an fd that is none at all, or one that is no such pipe
            const int h = open_tracee_fd(static_cast<int>(r.arg[2]));
            if (h >= 0) ::close(h);
            return eno(h >= 0 ? Errno::einval : Errno::ebadf);
        }
        auto& list = key_watches_[static_cast<std::int32_t>(key)];
        const auto mine = std::ranges::find_if(list, [&](const KeyWatch& w) { return w.queue == ino; });
        if (wid >= 0) {
            if (mine != list.end()) return eno(Errno::ebusy);
            if (!std::exchange(key_events_hooked_, true))
                keys.set_event_sink([this](std::int32_t k, int what, std::uint32_t aux) { key_event(k, what, aux); });
            list.push_back({ino, static_cast<std::uint32_t>(wid)});
            return val(0);
        }
        if (mine == list.end()) {
            if (list.empty()) key_watches_.erase(static_cast<std::int32_t>(key));
            return val(-57 /*EBADSLT*/);
        }
        (void)watch_post(*q, kWatchMeta, kWatchRemoval, mine->id, static_cast<std::uint32_t>(key), false);
        list.erase(mine);
        if (list.empty()) key_watches_.erase(static_cast<std::int32_t>(key));
        return val(0);
#else
        (void)r;
        return eno(Errno::enotsup);
#endif
    }
