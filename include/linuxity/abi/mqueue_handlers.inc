// POSIX message queues, linuxity's own, included inside class Syscalls
// (abi/syscall.hpp). For a host without them: Android's kernel has no
// CONFIG_POSIX_MQUEUE, and its filter wouldn't let an app at them if it had.
//
// The messages are here. What the guest holds is a FIFO, opened once more for
// every mq_open: a real fd with its own access mode and O_NONBLOCK, which
// forks, dups, closes and polls like any other. Two pages are all it can
// hold, and what is in it says how the queue is: nothing (empty), one page
// (room and messages both), two (full). So poll and select answer as they do
// on a queue, and a call that has to wait does it in the guest's own kernel,
// in a ppoll of the fd.

#if defined(__linux__)
private:
    struct MqQueue {
        std::uint32_t uid{0}, gid{0}, mode{0};
        std::uint32_t maker{0};                 // the real uid it is counted against
        std::int64_t maxmsg{10}, msgsize{8192};
        std::uint64_t bytes{0};                 // ...with this many
        std::map<std::uint32_t, std::deque<std::string>, std::greater<>> msgs;   // by priority
        std::int64_t count{0};
        std::string path;                       // the FIFO's; empty once unlinked
        int fifo{-1};                           // our own end
        int level{0};                           // pages in it
        std::set<std::int32_t> readers;         // tasks that went to wait for a message
        // mq_notify: whom to tell of a message to the empty queue, and how
        std::int32_t notify_pid{0};
        int notify_held{0};                     // fds it had on the queue as it asked
        int notify_how{0}, notify_sig{0};
        std::uint64_t notify_value{0};
        std::array<char, 32> cookie{};
        std::string notify_sock;
        ::pid_t owner{::getpid()};

        MqQueue() = default;
        MqQueue(const MqQueue&) = delete;
        MqQueue& operator=(const MqQueue&) = delete;
        ~MqQueue() {
            if (fifo >= 0) ::close(fifo);
            if (!path.empty() && ::getpid() == owner) ::unlink(path.c_str());
        }
        void settle() {
            static const std::string page(static_cast<std::size_t>(::getpagesize()), '\0');
            const int want = count == 0 ? 0 : count < maxmsg ? 1 : 2;
            while (level < want && ::write(fifo, page.data(), page.size()) > 0) ++level;
            std::string sink(page.size(), '\0');
            while (level > want && ::read(fifo, sink.data(), sink.size()) > 0) --level;
        }
    };
    using MqRef = std::shared_ptr<MqQueue>;
    std::map<std::pair<std::uint64_t, std::string>, MqRef> mq_names_;   // by IPC namespace and name
    std::map<std::pair<::dev_t, ::ino_t>, MqRef> mq_all_;               // by FIFO, the unlinked ones too
    std::uint64_t mq_next_{0};
    std::map<std::uint64_t, std::string> mq_socks_;                     // stand-ins for SIGEV_THREAD's (by inode)
    int mq_sock_{-1};

    [[nodiscard]] std::int64_t mq_limit(const char* path, std::int64_t otherwise) {
        const std::string* v = k_.procs().sysctl(path);
        return v ? std::strtoll(v->c_str(), nullptr, 10) : otherwise;
    }
    [[nodiscard]] Errno mq_name(std::uint64_t at, std::string& name) {
        if (!at) return Errno::efault;
        name = read_cstr(uaddr(at));
        if (cstr_fault_) return Errno::efault;
        if (name.empty()) return Errno::enoent;
        if (name == "." || name == ".." || name.find('/') != std::string::npos) return Errno::eacces;
        return name.size() > 255 ? Errno::enametoolong : Errno::ok;
    }
    // How many fds guest process `pid` has on `q`.
    [[nodiscard]] int mq_held_by(std::int32_t pid, const MqQueue& q) {
        const int host = mem_.host_tid_of(pid);
        struct ::stat mine{}, st{};
        if (host <= 0 || ::fstat(q.fifo, &mine) != 0) return 0;
        DIR* d = ::opendir(("/proc/" + std::to_string(host) + "/fd").c_str());
        if (!d) return 0;
        int held = 0;
        while (const ::dirent* e = ::readdir(d))
            held += e->d_name[0] != '.' && ::fstatat(::dirfd(d), e->d_name, &st, 0) == 0 && st.st_dev == mine.st_dev &&
                    st.st_ino == mine.st_ino;
        ::closedir(d);
        return held;
    }
    // Whoever asked to be told takes that back by closing an fd on the queue:
    // it has fewer than it had.
    [[nodiscard]] bool mq_asked(const MqQueue& q) {
        return q.notify_pid && mq_held_by(q.notify_pid, q) >= q.notify_held;
    }
    // An unlinked queue goes with the last fd on it.
    void mq_sweep() {
        const auto pids = k_.procs().pids();
        std::erase_if(mq_all_, [&](const auto& e) {
            return e.second->path.empty() &&
                   std::ranges::none_of(pids, [&](std::int32_t p) { return mq_held_by(p, *e.second) > 0; });
        });
    }
    [[nodiscard]] bool mq_fits(std::uint32_t uid, std::uint64_t more, std::uint64_t limit) const {
        for (const auto& [_, q] : mq_all_) if (q->maker == uid) more += q->bytes;
        return more <= limit;
    }
    void mq_drop(std::uint64_t ns, const std::string& name) {
        const auto it = mq_names_.find({ns, name});
        if (it == mq_names_.end()) return;
        ::unlink(it->second->path.c_str());
        it->second->path.clear();
        mq_names_.erase(it);
    }
    // The queue behind the caller's fd (null: it is none), and the fd's flags.
    [[nodiscard]] MqRef mq_of(int fd, unsigned& flags) {
        struct ::stat st{};
        if (mq_all_.empty() || fd < 0 || host_fstat(fd, st) != Errno::ok || !S_ISFIFO(st.st_mode)) return {};
        const auto it = mq_all_.find({st.st_dev, st.st_ino});
        if (it == mq_all_.end()) return {};
        flags = fdinfo_flags(mem_.host_tid(), std::to_string(fd).c_str());
        return it->second;
    }

    struct MqAttr { std::int64_t flags{0}, maxmsg{0}, msgsize{0}, curmsgs{0}, pad[4]{}; };

    // mqueue_create_attr() and mqueue_get_inode()
    [[nodiscard]] Errno mq_make(std::uint64_t ns, const std::string& name, std::uint32_t mode, const MqAttr* a, MqRef& out) {
        apply_map_writes();   // a write to /proc/sys/fs/mqueue a moment ago
        const auto& m = me();
        const bool cap = creds::capable(m, creds::kCapSysResource);
        const auto here = std::ranges::count_if(mq_names_, [&](const auto& e) { return e.first.first == ns; });
        if (!cap && here >= mq_limit("/proc/sys/fs/mqueue/queues_max", 256)) return Errno::enospc;
        const std::int64_t msg_max = mq_limit("/proc/sys/fs/mqueue/msg_max", 10);
        const std::int64_t size_max = mq_limit("/proc/sys/fs/mqueue/msgsize_max", 8192);
        auto q = std::make_shared<MqQueue>();
        q->maxmsg = a ? a->maxmsg : std::min<std::int64_t>(msg_max, 10);
        q->msgsize = a ? a->msgsize : std::min<std::int64_t>(size_max, 8192);
        if (q->maxmsg <= 0 || q->msgsize <= 0) return Errno::einval;
        if (q->maxmsg > (cap ? 65536 : msg_max) || q->msgsize > (cap ? 16 << 20 : size_max)) return Errno::einval;
        // struct msg_msg and struct posix_msg_tree_node, as the kernel counts
        q->bytes = static_cast<std::uint64_t>(q->maxmsg) * 48 +
                   static_cast<std::uint64_t>(std::min<std::int64_t>(q->maxmsg, 32768)) * 48 +
                   static_cast<std::uint64_t>(q->maxmsg * q->msgsize);
        q->maker = m.uids[0];
        const std::uint64_t limit = guest_rlimit(m, mem_.host_tid(), 12 /*RLIMIT_MSGQUEUE*/);
        if (!mq_fits(q->maker, q->bytes, limit)) {
            mq_sweep();
            if (!mq_fits(q->maker, q->bytes, limit)) return Errno::emfile;
        }
        q->uid = m.uids[3];
        q->gid = m.gids[3];
        q->mode = mode;
        q->path = k_.procs().ipc().seg_dir() + "/mq-" + std::to_string(++mq_next_);
        if (::mkfifo(q->path.c_str(), 0600) != 0) return wire::errno_from_host(errno);
        q->fifo = ::open(q->path.c_str(), O_RDWR | O_NONBLOCK | O_CLOEXEC);
        struct ::stat st{};
        if (q->fifo < 0 || ::fcntl(q->fifo, F_SETPIPE_SZ, 2 * ::getpagesize()) < 0 || ::fstat(q->fifo, &st) != 0)
            return wire::errno_from_host(errno);
        mq_all_[{st.st_dev, st.st_ino}] = q;
        mq_names_[{ns, name}] = q;
        out = std::move(q);
        return Errno::ok;
    }

    // mq_open(name, oflag, mode, attr)
    [[nodiscard]] Outcome mq_open_here(const Regs& r) {
        const std::uint64_t ns = me().ns[kernel::NsKind::ipc], flags = r.arg[1];
        MqAttr attr;
        if (r.arg[3] && !mem_.copy_in(uaddr(r.arg[3]), std::as_writable_bytes(std::span{&attr, 1}))) return eno(Errno::efault);
        std::string name;
        if (const Errno e = mq_name(r.arg[0], name); e != Errno::ok) return eno(e);
        const bool creat = wire::has(flags, wire::OpenFlag::creat), excl = wire::has(flags, wire::OpenFlag::excl);
        const auto it = mq_names_.find({ns, name});
        const bool fresh = it == mq_names_.end();
        MqRef q;
        if (fresh) {
            if (!creat) return eno(Errno::enoent);
            const std::uint32_t mode = static_cast<std::uint32_t>(r.arg[2]) & 07777u & ~guest_umask();
            if (const Errno e = mq_make(ns, name, mode, r.arg[3] ? &attr : nullptr, q); e != Errno::ok) return eno(e);
        } else {
            q = it->second;
            if (creat && excl) return eno(Errno::eexist);
            const auto acc = flags & 3;
            if (acc == 3) return eno(Errno::einval);
            if (!creds::permitted(me(), q->mode, q->uid, q->gid, acc == 0 ? 4 : acc == 1 ? 2 : 6, false))
                return eno(Errno::eacces);
        }
        constexpr std::uint64_t kNonblock = 04000, kCloexec = 02000000;
        GuestCalls gc;
        gc.strings = {q->path};
        gc.steps = {{Sysno::openat, {static_cast<std::uint64_t>(std::int64_t{-100}) /*AT_FDCWD*/, GuestCalls::str0,
                                     (flags & (3 | kNonblock)) | kCloexec, 0, 0, 0}}};
        gc.before_resume = [this, ns, name, fresh](std::int64_t fd) {
            if (fd < 0 && fresh) mq_drop(ns, name);
        };
        return gc;
    }

    [[nodiscard]] Outcome mq_unlink_here(const Regs& r) {
        const std::uint64_t ns = me().ns[kernel::NsKind::ipc];
        std::string name;
        if (const Errno e = mq_name(r.arg[0], name); e != Errno::ok) return eno(e);
        const auto it = mq_names_.find({ns, name});
        if (it == mq_names_.end()) return eno(Errno::enoent);
        if (me().uids[3] != it->second->uid && !creds::capable(me(), creds::kCapFowner)) return eno(Errno::eacces);
        mq_drop(ns, name);
        if (mq_all_.size() > mq_names_.size() + 16) mq_sweep();
        return val(0);
    }

    // The absolute CLOCK_REALTIME deadline at `at`, if there is one.
    [[nodiscard]] Errno mq_deadline(std::uint64_t at, std::optional<std::int64_t>& ns) {
        if (!at) return Errno::ok;
        std::array<std::int64_t, 2> ts{};
        if (!mem_.copy_in(uaddr(at), std::as_writable_bytes(std::span{ts}))) return Errno::efault;
        if (ts[0] < 0 || ts[1] < 0 || ts[1] >= 1'000'000'000) return Errno::einval;
        ns = ts[0] > INT64_MAX / 1'000'000'000 - 1 ? INT64_MAX : ts[0] * 1'000'000'000 + ts[1];
        return Errno::ok;
    }
    // Sleep until the fd says the queue has changed, then look again.
    [[nodiscard]] Outcome mq_wait(int fd, short events, std::optional<std::int64_t> until) {
        std::int64_t left = 0;
        if (until) {
            ::timespec now{};
            ::clock_gettime(CLOCK_REALTIME, &now);
            left = *until - (std::int64_t{now.tv_sec} * 1'000'000'000 + now.tv_nsec);
            if (left <= 0) return eno(Errno::etimedout);
        }
        using W = Virtualize::WaitCall;
        Virtualize v{0};
        v.wait_call = W{Sysno::ppoll, {W::word(0), 1, until ? W::word(1) : 0, 0, 8, 0},
                        {static_cast<std::uint32_t>(fd) | static_cast<std::uint64_t>(events) << 32,
                         static_cast<std::uint64_t>(left / 1'000'000'000), static_cast<std::uint64_t>(left % 1'000'000'000)}};
        v.wait_any = true;
        return v;
    }

    // mq_timedsend(fd, text, len, prio, deadline)
    [[nodiscard]] Outcome mq_send_here(const Regs& r) {
        std::optional<std::int64_t> until;
        if (const Errno e = mq_deadline(r.arg[4], until); e != Errno::ok) return eno(e);
        const auto prio = static_cast<std::uint32_t>(r.arg[3]);
        if (prio >= 32768) return eno(Errno::einval);
        unsigned flags = 0;
        const int fd = static_cast<int>(r.arg[0]);
        const MqRef q = mq_of(fd, flags);
        if (!q || (flags & 3) == 0) return eno(Errno::ebadf);
        if (r.arg[2] > static_cast<std::uint64_t>(q->msgsize)) return eno(Errno::emsgsize);
        std::string text(r.arg[2], '\0');
        if (!text.empty() && !mem_.copy_in(uaddr(r.arg[1]), std::as_writable_bytes(std::span{text}))) return eno(Errno::efault);
        if (q->count >= q->maxmsg) return flags & 04000u ? eno(Errno::eagain) : mq_wait(fd, POLLOUT, until);
        q->msgs[prio].push_back(std::move(text));
        // someone already waiting for it is not told of it as well
        if (q->count++ == 0 && q->notify_pid && !mq_awaited(*q)) mq_tell(*q);
        q->settle();
        return val(0);
    }
    // mq_timedreceive(fd, buf, len, &prio, deadline)
    [[nodiscard]] Outcome mq_receive_here(const Regs& r) {
        std::optional<std::int64_t> until;
        if (const Errno e = mq_deadline(r.arg[4], until); e != Errno::ok) return eno(e);
        unsigned flags = 0;
        const int fd = static_cast<int>(r.arg[0]);
        const MqRef q = mq_of(fd, flags);
        if (!q || (flags & 3) == 1) return eno(Errno::ebadf);
        q->readers.erase(ids().tid);
        if (r.arg[2] < static_cast<std::uint64_t>(q->msgsize)) return eno(Errno::emsgsize);
        if (q->count == 0) {
            if (flags & 04000u) return eno(Errno::eagain);
            Outcome o = mq_wait(fd, POLLIN, until);
            if (const auto* v = o.template get_if<Virtualize>(); v && v->wait_call) q->readers.insert(ids().tid);
            return o;
        }
        const auto top = q->msgs.begin();
        const std::uint32_t prio = top->first;
        const std::string text = std::move(top->second.front());
        top->second.pop_front();
        if (top->second.empty()) q->msgs.erase(top);
        --q->count;
        q->settle();
        if (r.arg[3] && !mem_.copy_out(uaddr(r.arg[3]), std::as_bytes(std::span{&prio, 1}))) return eno(Errno::efault);
        if (!text.empty() && !mem_.copy_out(uaddr(r.arg[1]), std::as_bytes(std::span{text}))) return eno(Errno::efault);
        return val(static_cast<std::int64_t>(text.size()));
    }

    // Is a task that went to wait for a message still at it? (A signal may
    // have ended that without the call being made again.)
    [[nodiscard]] bool mq_awaited(MqQueue& q) {
        std::erase_if(q.readers, [&](std::int32_t tid) {
            const int host = mem_.host_tid_of(tid);
            if (host <= 0) return true;
            std::ifstream f{"/proc/" + std::to_string(host) + "/syscall"};
            std::string in;
            if (!(f >> in)) return false;   // not ours to see: believe it
            return in != "running" && in != std::to_string(SYS_ppoll);
        });
        return !q.readers.empty();
    }
    // The process that asked is told, once.
    void mq_tell(MqQueue& q) {
        const bool asked = mq_asked(q);
        const std::int32_t pid = std::exchange(q.notify_pid, 0);
        if (!asked) return;
        if (q.notify_how == SIGEV_SIGNAL && q.notify_sig) {
            siginfo_t si{};
            si.si_signo = q.notify_sig;
            si.si_code = SI_MESGQ;
            si.si_pid = mem_.host_tid_of(ids().pid);   // the guest's by the time it is seen
            si.si_uid = ::getuid();
            si.si_value.sival_ptr = reinterpret_cast<void*>(q.notify_value);
            (void)mem_.queue_signal(pid, q.notify_sig, &si);
        } else if (q.notify_how == SIGEV_THREAD) {
            mq_cookie(q, 1 /*NOTIFY_WOKENUP*/);
        }
    }
    void mq_cookie(MqQueue& q, char what) {
        if (mq_sock_ < 0) mq_sock_ = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        sockaddr_un to{};
        to.sun_family = AF_UNIX;
        std::memcpy(to.sun_path + 1, q.notify_sock.data(), q.notify_sock.size());
        q.cookie.back() = what;
        (void)::sendto(mq_sock_, q.cookie.data(), q.cookie.size(), MSG_DONTWAIT, reinterpret_cast<sockaddr*>(&to),
                       static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + 1 + q.notify_sock.size()));
    }

    // mq_notify(fd, sigevent)
    [[nodiscard]] Outcome mq_notify_here(const Regs& r) {
        struct { std::uint64_t value; std::int32_t signo, how; } ev{};
        std::array<char, 32> cookie{};
        if (r.arg[1]) {
            if (!mem_.copy_in(uaddr(r.arg[1]), std::as_writable_bytes(std::span{&ev, 1}))) return eno(Errno::efault);
            if (ev.how != SIGEV_NONE && ev.how != SIGEV_SIGNAL && ev.how != SIGEV_THREAD) return eno(Errno::einval);
            if (ev.how == SIGEV_SIGNAL && (ev.signo < 0 || ev.signo > 64)) return eno(Errno::einval);
            if (ev.how == SIGEV_THREAD && !mem_.copy_in(uaddr(ev.value), std::as_writable_bytes(std::span{cookie})))
                return eno(Errno::efault);
        }
        unsigned flags = 0;
        const MqRef q = mq_of(static_cast<int>(r.arg[0]), flags);
        if (!q) return eno(Errno::ebadf);
        const std::int32_t pid = ids().pid;
        if (!r.arg[1]) {
            if (q->notify_pid == pid) {
                q->notify_pid = 0;
                if (q->notify_how == SIGEV_THREAD) mq_cookie(*q, 2 /*NOTIFY_REMOVED*/);
            }
            return val(0);
        }
        if (mq_asked(*q)) return eno(Errno::ebusy);
        const auto take = [this, q, pid, ev, cookie](std::string sock) {
            q->notify_pid = pid;
            q->notify_held = mq_held_by(pid, *q);
            q->notify_how = ev.how;
            q->notify_sig = ev.signo;
            q->notify_value = ev.value;
            q->cookie = cookie;
            q->notify_sock = std::move(sock);
        };
        if (ev.how != SIGEV_THREAD) {
            take({});
            return val(0);
        }
        // SIGEV_THREAD: libc has a thread read cookies from a netlink socket,
        // which the kernel alone can write to. Put a socket in its place that
        // we can, under the same number; the thread, asleep in its recv by
        // now, is made to call that again.
        const std::uint64_t ino = socket_inode(ev.signo);
        if (!ino) {
            struct ::stat st{};
            return eno(host_fstat(ev.signo, st) == Errno::ok ? Errno::enotsock : Errno::ebadf);
        }
        if (const auto s = mq_socks_.find(ino); s != mq_socks_.end()) {
            take(s->second);
            return val(0);
        }
        const std::string sock = "lx-mq-" + std::to_string(::getpid()) + "-" + std::to_string(++mq_next_);
        GuestCalls gc;
        gc.strings = {std::string{"\1\0\0", 3} + sock};   // AF_UNIX, abstract
        gc.steps = {{Sysno::socket, {AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, 0, 0, 0}},
                    {Sysno::bind, {GuestCalls::prev_of(0), GuestCalls::str0, 3 + sock.size(), 0, 0, 0}},
                    {Sysno::dup3, {GuestCalls::prev_of(0), static_cast<std::uint64_t>(ev.signo), O_CLOEXEC, 0, 0, 0}},
                    {Sysno::close, {GuestCalls::prev_of(0), 0, 0, 0, 0, 0}}};
        gc.finish = [this, take, sock, fd = ev.signo](const std::vector<std::int64_t>& rets) -> std::int64_t {
            for (const std::int64_t v : rets) if (v < 0) return v;
            mq_socks_[socket_inode(fd)] = sock;
            take(sock);
            mem_.kick_recv(fd);
            return 0;
        };
        return gc;
    }

    // mq_getsetattr(fd, new, old)
    [[nodiscard]] Outcome mq_attr_here(const Regs& r) {
        MqAttr want;
        if (r.arg[1]) {
            if (!mem_.copy_in(uaddr(r.arg[1]), std::as_writable_bytes(std::span{&want, 1}))) return eno(Errno::efault);
            if (want.flags & ~std::int64_t{04000}) return eno(Errno::einval);
        }
        unsigned flags = 0;
        const MqRef q = mq_of(static_cast<int>(r.arg[0]), flags);
        if (!q) return eno(Errno::ebadf);
        if (r.arg[2]) {
            const MqAttr now{flags & 04000u, q->maxmsg, q->msgsize, q->count, {}};
            if (!mem_.copy_out(uaddr(r.arg[2]), std::as_bytes(std::span{&now, 1}))) return eno(Errno::efault);
        }
        if (!r.arg[1]) return val(0);
        GuestCalls gc;
        gc.steps = {{Sysno::fcntl, {r.arg[0], 4 /*F_SETFL*/, static_cast<std::uint64_t>(want.flags), 0, 0, 0}}};
        return gc;
    }
#endif

    [[nodiscard]] Outcome do_mq(Sysno sc, const Regs& r) {
#if defined(__linux__)
        if constexpr (requires { mem_.kick_recv(0); }) {
            if (!host::has_posix_mq()) switch (sc) {
                case Sysno::mq_open:         return mq_open_here(r);
                case Sysno::mq_unlink:       return mq_unlink_here(r);
                case Sysno::mq_timedsend:    return mq_send_here(r);
                case Sysno::mq_timedreceive: return mq_receive_here(r);
                case Sysno::mq_notify:       return mq_notify_here(r);
                case Sysno::mq_getsetattr:   return mq_attr_here(r);
                default: break;
            }
        }
#endif
        if (sc == Sysno::mq_open) return do_mq_open(r);
        if (sc == Sysno::mq_unlink) return do_mq_unlink(r);
        return fwd();
    }
