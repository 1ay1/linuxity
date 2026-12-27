// linuxity/abi/fanotify_handlers.inc
//
// Included INSIDE class Syscalls (syscall.hpp): fanotify, answered from
// kernel/fanotify.hpp. While any group exists the backend shows the
// dispatcher every call that touches a file (reads and writes run native
// otherwise), and each goes through three steps:
//
//   fan_gate    before it runs: calls on a fanotify fd are answered here, and
//               one a permission mark covers waits for its answer
//   fan_plan    also before: names what it is about to do, while an unlink's
//               name and a close's fd still exist
//   the commit  at its exit, with its result: the groups that asked are told
//
// The guest holds an eventfd, so poll, select and epoll on it are native. It
// is readable while the group's queue is not empty.

#if defined(__linux__)
private:
    using FanGroup = kernel::fanotify::Group;
    using FanObject = kernel::fanotify::Object;
    using FanHappening = kernel::fanotify::Happening;
    static constexpr std::string_view kFanName = "fanotify:[";

    std::map<std::uint64_t, FanGroup> fan_groups_;
    std::uint64_t fan_next_group_{1}, fan_next_question_{1};
    std::function<void(std::int64_t)> fan_commit_;

    // A file, where it is, and whether any mark could be about it.
    struct FanSpot {
        std::shared_ptr<FanObject> self, dir;
        std::string name, fs;
        std::uint64_t mount{0};
        std::uint32_t nlink{0};
        bool cares{false};
    };
    // A call held up by permission events, by thread. It is run again and
    // again until every group has answered.
    struct FanWait {
        Regs call;
        std::vector<std::pair<FanSpot, std::uint64_t>> asks;   // what, which event
        std::size_t ask{0};
        std::vector<std::uint64_t> groups;      // still to ask about asks[ask]
        std::uint64_t group{0}, question{0};    // being asked; 0 = nobody yet
        int tries{0};
    };
    std::map<std::int32_t, FanWait> fan_waits_;
    // The program an exec through ld.so has it open: the kernel opened that,
    // so the loader's own open, reads and close of it are nobody's business.
    std::map<std::int32_t, std::string> fan_loading_;
    std::int32_t fan_quiet_tid_{0};

public:
    [[nodiscard]] bool fanotify_active() const noexcept { return !fan_groups_.empty(); }
    // What the call just dispatched does if it succeeds; for its exit.
    [[nodiscard]] std::function<void(std::int64_t)> take_fan_commit() {
        auto f = std::exchange(fan_commit_, {});
        if (!f) return f;
        // other tasks' calls may come between
        return [this, f = std::move(f), pid = ids().pid, ns = k_.files().current_mnt_ns()](std::int64_t rc) {
            k_.files().set_current_pid(pid);
            k_.files().set_current_mnt_ns(ns);
            f(rc);
        };
    }

    // The current task is about to exit; its files are still open. The last
    // thread out closes them.
    void fan_task_exits() {
        if (fan_groups_.empty()) return;
        if constexpr (requires { mem_.host_tid(); }) {
            const std::int32_t pid = ids().pid;
            std::ifstream st{"/proc/" + std::to_string(mem_.host_tid()) + "/status"};
            for (std::string l; std::getline(st, l);)
                if (l.starts_with("Threads:")) { if (std::atoi(l.c_str() + 8) > 1) return; break; }
            k_.files().set_current_pid(pid);
            k_.files().set_current_mnt_ns(k_.procs().ns_of(pid)[kernel::NsKind::mnt]);
            std::vector<int> fds;
            k_.files().for_each_fd([&](std::int32_t p, int fd, const std::string&) { if (p == pid) fds.push_back(fd); });
            std::ranges::sort(fds);
            for (const int fd : fds) if (auto c = fan_close(fd, /*exiting=*/true)) c();
        }
    }
    // Groups nobody has open any more go, and whoever waits on them runs on.
    void fan_sweep() {
        if constexpr (requires { mem_.host_tid_of(0); }) {
            for (auto it = fan_groups_.begin(); it != fan_groups_.end();) {
                const std::string name = std::string{kFanName} + std::to_string(it->first) + "]";
                const std::string want = "eventfd-id: " + std::to_string(it->second.signal_id) + "\n";
                bool held = false;
                k_.files().for_each_fd([&](std::int32_t pid, int fd, const std::string& p) {
                    if (held || p != name) return;
                    const int host = mem_.host_tid_of(pid);
                    if (host <= 0) return;
                    std::ifstream f{"/proc/" + std::to_string(host) + "/fdinfo/" + std::to_string(fd)};
                    const std::string text{std::istreambuf_iterator<char>{f}, {}};
                    held = text.find(want) != std::string::npos;
                });
                if (held) { ++it; continue; }
                ::close(it->second.signal);
                it = fan_groups_.erase(it);
            }
            std::erase_if(fan_waits_, [&](const auto& w) { return mem_.host_tid_of(w.first) <= 0; });
        }
    }

private:
    // -- naming files ---------------------------------------------------------
    [[nodiscard]] std::shared_ptr<FanObject> fan_stat(const std::string& path, std::string& host, std::uint32_t& nlink) {
        const auto pc = k_.files().classify(path, /*for_write=*/false, /*follow=*/false);
        struct ::stat st{};
        if (pc.realm != kernel::Realm2::host_backed || ::lstat(pc.host_path.c_str(), &st) != 0) return nullptr;
        host = pc.host_path;
        nlink = static_cast<std::uint32_t>(st.st_nlink);
        return std::make_shared<FanObject>(FanObject{path, st.st_dev, st.st_ino, S_ISDIR(st.st_mode), {}, std::string(8, '\0'), {}});
    }
    void fan_fill(FanObject& o, const std::string& host) {
        struct ::statfs sf{};
        if (::statfs(host.c_str(), &sf) == 0) std::memcpy(o.fsid.data(), &sf.f_fsid, 8);
        const std::array<std::uint32_t, 2> head{kHandleBytes, kHandleType};
        const std::uint64_t id = handle_id(o.path, o.dev, o.ino);
        o.handle.assign(reinterpret_cast<const char*>(head.data()), sizeof head);
        o.handle.append(reinterpret_cast<const char*>(&id), sizeof id);
    }
    // Which filesystem a path is on: a tmpfs of the guest's, or the rest.
    [[nodiscard]] std::string fan_fs(const std::string& path) {
        const auto* m = k_.files().mount_table().deepest(path);
        if (!m || m->producer) return "virtual";
        const auto at = m->host_base.find("/linuxity-tmp");
        return at == std::string::npos ? "root" : m->host_base.substr(at, m->host_base.find('/', at + 1) - at);
    }
    // `path` is canonical but for a final symlink. `host` overrides where the
    // file itself is looked up (an fd's /proc link).
    [[nodiscard]] FanSpot fan_spot(const std::string& path, const std::string& via = {}) {
        FanSpot s;
        if (path.empty() || path.front() != '/') return s;
        std::string host, dir_host;
        std::uint32_t n = 0;
        s.self = fan_stat(path, host, s.nlink);
        if (!via.empty()) {
            struct ::stat st{};
            if (::stat(via.c_str(), &st) == 0) {
                host = via;
                s.nlink = static_cast<std::uint32_t>(st.st_nlink);
                s.self = std::make_shared<FanObject>(FanObject{path, st.st_dev, st.st_ino, S_ISDIR(st.st_mode), {}, std::string(8, '\0'), {}});
            }
        }
        if (path != "/") {
            const auto slash = path.rfind('/');
            s.dir = fan_stat(slash == 0 ? std::string{"/"} : path.substr(0, slash), dir_host, n);
            s.name = path.substr(slash + 1);
        }
        for (const auto& [id, g] : fan_groups_)
            for (const auto& m : g.marks)
                s.cares |= m.type != 0 || (s.self && m.on(*s.self)) || (s.dir && m.on(*s.dir));
        if (!s.cares) return s;
        s.fs = fan_fs(path);
        s.mount = k_.files().mount_of(path).id;
        if (s.self) {
            fan_fill(*s.self, host);
            // follow an fd's link to the file, but pin a symlink itself
            if (const int fd = ::open(host.c_str(), O_PATH | O_CLOEXEC | (via.empty() ? O_NOFOLLOW : 0)); fd >= 0)
                s.self->pin = std::shared_ptr<const int>(new int(fd), [](const int* p) { ::close(*p); delete p; });
        }
        if (s.dir) fan_fill(*s.dir, dir_host);
        return s;
    }
    [[nodiscard]] FanSpot fan_spot_of_fd(int fd) {
        const std::string path{k_.files().path_of_fd(fd)};
        if (path.empty() || path.front() != '/' || k_.files().fd_quiet(fd)) return {};
        if constexpr (requires { mem_.host_tid(); })
            return fan_spot(path, "/proc/" + std::to_string(mem_.host_tid()) + "/fd/" + std::to_string(fd));
        else
            return fan_spot(path);
    }

    // -- telling the groups ------------------------------------------------------
    struct FanWho { std::int32_t pid, tid; int host; };
    [[nodiscard]] FanWho fan_who() {
        const auto id = ids();
        int host = 0;
        if constexpr (requires { mem_.host_tid_of(0); }) host = mem_.host_tid_of(id.pid);
        return {id.pid, id.tid, host};
    }
    [[nodiscard]] static FanHappening fan_event(const FanWho& who, const FanSpot& s, std::uint64_t mask, bool by_path) {
        FanHappening h;
        h.mask = mask;
        h.target = s.self;
        h.dir = s.dir;
        h.name = s.name;
        h.by_path = by_path;
        h.mount = s.mount;
        h.fs = s.fs;
        h.is_dir = s.self && s.self->dir;
        h.pid = who.pid;
        h.tid = who.tid;
        h.host_pid = who.host;
        return h;
    }
    void fan_tell(const FanHappening& h) {
        for (auto& [id, g] : fan_groups_) {
            bool from = false, to = false;
            const std::uint64_t mask = g.wants(h, from, to);
            if (mask && g.push(g.make(h, mask, from, to))) fan_signal(g);
        }
    }
    void fan_tell(const FanWho& who, const FanSpot& s, std::uint64_t mask, bool by_path = true) {
        if (s.cares) fan_tell(fan_event(who, s, mask, by_path));
    }
    // What only the object itself hears of: its link count, its end, a move.
    void fan_tell_self(const FanWho& who, FanSpot s, std::uint64_t mask) {
        s.dir = {};
        fan_tell(who, s, mask, false);
    }
    // The eventfd is readable exactly while there is something to read. (A
    // guest blocked in a read of it may have taken the count since.)
    static void fan_signal(const FanGroup& g) {
        ::pollfd p{g.signal, POLLIN, 0};
        const bool up = ::poll(&p, 1, 0) == 1 && (p.revents & POLLIN);
        const bool want = !g.queue.empty();
        std::uint64_t one = 1;
        if (want && !up) (void)!::write(g.signal, &one, sizeof one);
        ::iovec v{&one, sizeof one};
        // (by number: Android's libc has it only from API 33 on)
        if (!want && up) (void)!::syscall(SYS_preadv2, g.signal, &v, 1, -1L, 0L, 8 /*RWF_NOWAIT*/);
    }

    // -- what a call does ----------------------------------------------------------
    // Which file a call opens to run or read, for the calls that name one.
    struct FanPath { int arg; bool at; bool follow; };
    [[nodiscard]] std::string fan_path(const Regs& r, FanPath p, int dirfd_arg = -1) {
        Regs q = r;
        if (dirfd_arg >= 0) q.arg[0] = r.arg[static_cast<std::size_t>(dirfd_arg)];
        const auto i = static_cast<std::size_t>(p.arg);
        if (r.arg[i] == 0) return p.at ? std::string{k_.files().path_of_fd(static_cast<std::int32_t>(q.arg[0]))} : std::string{};
        const std::string raw = read_cstr(uaddr(r.arg[i]));
        if (raw.empty()) return p.at ? std::string{k_.files().path_of_fd(static_cast<std::int32_t>(q.arg[0]))} : std::string{};
        const std::string abs = resolve_raw(q, raw, p.at, p.follow);
        if (p.follow) return k_.files().canonical(abs);
        const auto slash = abs.rfind('/');
        if (slash == std::string::npos || slash == 0) return abs;
        const std::string dir = k_.files().canonical(abs.substr(0, slash));
        return (dir == "/" ? std::string{} : dir) + abs.substr(slash);
    }
    // The open(2) flags of an open call, nothing if it isn't one.
    [[nodiscard]] std::optional<std::uint64_t> fan_open_flags(Sysno sc, const Regs& r) {
        switch (sc) {
            case Sysno::open:    return r.arg[1];
            case Sysno::openat:  return r.arg[2];
            case Sysno::creat:   return wire::open_flag_for(arch_, wire::OpenFlag::creat) | wire::open_flag_for(arch_, wire::OpenFlag::trunc) | 1u;
            case Sysno::openat2: return get_u64(r.arg[2]);
            default: return std::nullopt;
        }
    }
    [[nodiscard]] std::string fan_open_path(Sysno sc, const Regs& r, std::uint64_t flags) {
        const bool at = sc == Sysno::openat || sc == Sysno::openat2;
        return fan_path(r, {at ? 1 : 0, at, !wire::has_for(arch_, flags, wire::OpenFlag::nofollow)});
    }
    [[nodiscard]] static bool fan_reads(Sysno sc) noexcept {
        return sc == Sysno::read || sc == Sysno::readv || sc == Sysno::pread64 || sc == Sysno::preadv ||
               sc == Sysno::preadv2 || sc == Sysno::getdents64 || sc == Sysno::getdents;
    }

    // Is this fd the last on its open file? `exiting`: the process's lower
    // fds are closed already.
    [[nodiscard]] bool fan_last_ref(int fd, bool exiting) {
        const std::int32_t me_pid = ids().pid;
        const std::string path{k_.files().path_of_fd(fd)};
        bool other = false;
        if constexpr (requires { mem_.host_tid_of(0); }) {
            const int mine = mem_.host_tid_of(me_pid);
            k_.files().for_each_fd([&](std::int32_t pid, int n, const std::string& p) {
                if (other || p != path || (pid == me_pid && (n == fd || (exiting && n < fd)))) return;
                const int host = mem_.host_tid_of(pid);
                other = host > 0 && ::syscall(SYS_kcmp, mine, host, 0 /*KCMP_FILE*/, fd, n) == 0;
            });
        }
        return !other;
    }
    // The closing of `fd`, to be told once it has happened; empty if nobody
    // asked or others still have the file open.
    [[nodiscard]] std::function<void()> fan_close(int fd, bool exiting) {
        FanSpot s = fan_spot_of_fd(fd);
        if (!s.cares) return {};
        unsigned flags = 0;
        if constexpr (requires { mem_.host_tid(); }) flags = fdinfo_flags(mem_.host_tid(), std::to_string(fd).c_str());
        if (wire::has_for(arch_, flags, wire::OpenFlag::path) || !fan_last_ref(fd, exiting)) return {};
        const std::uint64_t what = (flags & 3u) ? kernel::fanotify::kCloseWrite : kernel::fanotify::kCloseNowrite;
        return [this, s = std::move(s), what, who = fan_who()] { fan_tell(who, s, what); };
    }

    // A name went away: marks follow the file, and end with it.
    void fan_unnamed(const std::string& path, const FanSpot& was) {
        for (auto& [id, g] : fan_groups_) {
            std::erase_if(g.marks, [&](const auto& m) { return m.type == 0 && was.self && m.on(*was.self) && (was.nlink <= 1 || was.self->dir); });
            for (auto& m : g.marks) if (m.path == path) m.path.clear();
        }
    }
    void fan_renamed(const std::string& from, const std::string& to) {
        using T = std::remove_cvref_t<decltype(k_.files().mount_table())>;
        for (auto& [id, g] : fan_groups_)
            for (auto& m : g.marks) if (!m.path.empty() && T::under(m.path, from)) m.path = T::join(to, T::below(m.path, from));
    }
    [[nodiscard]] bool fan_open_somewhere(const std::string& path) {
        bool open = false;
        k_.files().for_each_fd([&](std::int32_t, int, const std::string& p) { open |= p == path; });
        return open;
    }

    void fan_plan(const Sysno sc, const Regs& r) {
        namespace fn = kernel::fanotify;
        const FanWho who = fan_who();
        fan_commit_ = {};
        const int fd0 = static_cast<std::int32_t>(r.arg[0]);

        if (const auto flags = fan_open_flags(sc, r)) {
            if (wire::has_for(arch_, *flags, wire::OpenFlag::path) || wire::is_tmpfile(arch_, *flags)) return;
            const std::string path = fan_open_path(sc, r, *flags);
            if (const auto it = fan_loading_.find(who.pid); it != fan_loading_.end() && it->second == path) {
                fan_loading_.erase(it);
                fan_quiet_tid_ = who.tid;
                return;
            }
            const bool existed = fan_spot(path).self != nullptr;
            const bool trunc = wire::has_for(arch_, *flags, wire::OpenFlag::trunc);
            fan_commit_ = [this, who, path, existed, trunc](std::int64_t rc) {
                if (rc < 0) return;
                const FanSpot s = fan_spot(path);   // a copy-up may have moved it
                if (!s.self) return;
                if (!existed) fan_tell(who, s, fn::kCreate, false);
                else if (trunc) fan_tell(who, s, fn::kModify, false);
                fan_tell(who, s, fn::kOpen);
            };
            return;
        }
        // on fds: `out` is written, `in` read, for a positive result
        const auto moves = [&](int in, int out, bool zero_counts = false) {
            FanSpot from = in >= 0 ? fan_spot_of_fd(in) : FanSpot{}, to = out >= 0 ? fan_spot_of_fd(out) : FanSpot{};
            if (!from.cares && !to.cares) return;
            fan_commit_ = [this, who, from = std::move(from), to = std::move(to), zero_counts](std::int64_t rc) {
                if (rc < 0 || (rc == 0 && !zero_counts)) return;
                fan_tell(who, from, fn::kAccess);
                fan_tell(who, to, fn::kModify);
            };
        };
        const auto attrib = [&](FanSpot s, std::uint64_t what = fn::kAttrib, bool by_path = false) {
            if (!s.cares) return;
            fan_commit_ = [this, who, s = std::move(s), what, by_path](std::int64_t rc) { if (rc >= 0) fan_tell(who, s, what, by_path); };
        };
        const auto created = [&](std::string path) {
            fan_commit_ = [this, who, path = std::move(path)](std::int64_t rc) { if (rc >= 0) fan_tell(who, fan_spot(path), fn::kCreate, false); };
        };
        const auto removed = [&](std::string path, bool rmdir) {
            FanSpot s = fan_spot(path);
            const bool gone = s.self && (rmdir || s.nlink <= 1) && !fan_open_somewhere(path);
            fan_commit_ = [this, who, s = std::move(s), path = std::move(path), rmdir, gone](std::int64_t rc) {
                if (rc < 0) return;
                if (!rmdir) fan_tell_self(who, s, fn::kAttrib);
                if (gone) fan_tell_self(who, s, fn::kDeleteSelf);
                fan_tell(who, s, fn::kDelete, false);
                fan_unnamed(path, s);
            };
        };
        const auto renamed = [&](std::string from, std::string to, bool exchange) {
            FanSpot a = fan_spot(from), b = fan_spot(to);
            fan_commit_ = [this, who, a = std::move(a), b = std::move(b), from = std::move(from), to = std::move(to),
                           exchange](std::int64_t rc) {
                if (rc < 0 || from == to) return;
                const auto one = [&](const FanSpot& src, const FanSpot& dst, const FanSpot* over) {
                    FanHappening h = fan_event(who, src, fn::kRename, false);
                    h.dir2 = dst.dir;
                    h.name2 = dst.name;
                    if (src.cares || dst.cares) {
                        fan_tell(h);
                        fan_tell(fan_event(who, src, fn::kMovedFrom, false));
                        FanHappening t = fan_event(who, dst, fn::kMovedTo, false);
                        t.target = src.self;
                        t.is_dir = h.is_dir;
                        fan_tell(t);
                    }
                    if (over && over->self) {
                        fan_tell_self(who, *over, fn::kAttrib);
                        if (over->nlink <= 1 || over->self->dir) fan_tell_self(who, *over, fn::kDeleteSelf);
                    }
                    fan_tell_self(who, src, fn::kMoveSelf);
                };
                one(a, b, exchange ? nullptr : &b);
                if (exchange) {
                    one(b, a, nullptr);
                    fan_renamed(from, "/\1");
                    fan_renamed(to, from);
                    fan_renamed("/\1", to);
                } else {
                    if (b.self) fan_unnamed(to, b);
                    fan_renamed(from, to);
                }
            };
        };

        switch (sc) {
            case Sysno::read: case Sysno::readv: case Sysno::pread64: case Sysno::preadv: case Sysno::preadv2:
                return moves(fd0, -1);
            case Sysno::getdents64: case Sysno::getdents: return moves(fd0, -1, true);
            case Sysno::write: case Sysno::writev: case Sysno::pwrite64: case Sysno::pwritev: case Sysno::pwritev2:
                return moves(-1, fd0);
            case Sysno::sendfile: return moves(static_cast<std::int32_t>(r.arg[1]), fd0);
            case Sysno::copy_file_range: case Sysno::splice: return moves(fd0, static_cast<std::int32_t>(r.arg[2]));
            case Sysno::fallocate: return attrib(fan_spot_of_fd(fd0), fn::kModify, true);
            case Sysno::ftruncate: return attrib(fan_spot_of_fd(fd0), fn::kModify);
            case Sysno::truncate:  return attrib(fan_spot(fan_path(r, {0, false, true})), fn::kModify);

            case Sysno::close: case Sysno::dup2: case Sysno::dup3: {
                const int fd = sc == Sysno::close ? fd0 : static_cast<std::int32_t>(r.arg[1]);
                if (sc != Sysno::close && fd == fd0) return;
                const bool group = k_.files().path_of_fd(fd).starts_with(kFanName);
                auto c = fan_close(fd, false);
                if (!c && !group) return;
                fan_commit_ = [this, c = std::move(c), group](std::int64_t rc) {
                    if (rc < 0) return;
                    if (c) c();
                    if (group) fan_sweep();
                };
                return;
            }
            case Sysno::close_range: {
                if (r.arg[2] & 4) return;       // CLOSE_RANGE_CLOEXEC
                std::vector<std::function<void()>> all;
                const auto pid = who.pid;
                k_.files().for_each_fd([&](std::int32_t p, int fd, const std::string&) {
                    if (p == pid && static_cast<unsigned>(fd) >= static_cast<unsigned>(r.arg[0]) && static_cast<unsigned>(fd) <= static_cast<unsigned>(r.arg[1]))
                        if (auto c = fan_close(fd, true)) all.push_back(std::move(c));
                });
                fan_commit_ = [this, all = std::move(all)](std::int64_t rc) {
                    if (rc < 0) return;
                    for (const auto& c : all) c();
                    fan_sweep();
                };
                return;
            }

            case Sysno::mkdir: case Sysno::mknod: return created(fan_path(r, {0, false, false}));
            case Sysno::mkdirat: case Sysno::mknodat: return created(fan_path(r, {1, true, false}));
            case Sysno::symlink:   return created(fan_path(r, {1, false, false}));
            case Sysno::symlinkat: return created(fan_path(r, {2, true, false}, 1));
            case Sysno::link: case Sysno::linkat: {
                const bool at = sc == Sysno::linkat;
                FanSpot old = fan_spot(fan_path(r, {at ? 1 : 0, at, at && (r.arg[4] & 0x400)}));
                std::string to = at ? fan_path(r, {3, true, false}, 2) : fan_path(r, {1, false, false});
                fan_commit_ = [this, who, old = std::move(old), to = std::move(to)](std::int64_t rc) {
                    if (rc < 0) return;
                    fan_tell_self(who, old, fn::kAttrib);
                    fan_tell(who, fan_spot(to), fn::kCreate, false);
                };
                return;
            }
            case Sysno::unlink:   return removed(fan_path(r, {0, false, false}), false);
            case Sysno::rmdir:    return removed(fan_path(r, {0, false, false}), true);
            case Sysno::unlinkat: return removed(fan_path(r, {1, true, false}), r.arg[2] & 0x200);
            case Sysno::rename:   return renamed(fan_path(r, {0, false, false}), fan_path(r, {1, false, false}), false);
            case Sysno::renameat: case Sysno::renameat2:
                return renamed(fan_path(r, {1, true, false}), fan_path(r, {3, true, false}, 2),
                               sc == Sysno::renameat2 && (r.arg[4] & 2));

            case Sysno::fchmod: case Sysno::fchown: case Sysno::fsetxattr: case Sysno::fremovexattr:
                return attrib(fan_spot_of_fd(fd0));
            case Sysno::chmod: case Sysno::chown: case Sysno::setxattr: case Sysno::removexattr:
            case Sysno::utime: case Sysno::utimes:
                return attrib(fan_spot(fan_path(r, {0, false, true})));
            case Sysno::lchown: case Sysno::lsetxattr: case Sysno::lremovexattr:
                return attrib(fan_spot(fan_path(r, {0, false, false})));
            case Sysno::fchmodat: case Sysno::futimesat: return attrib(fan_spot(fan_path(r, {1, true, true})));
            case Sysno::fchmodat2: case Sysno::utimensat: return attrib(fan_spot(fan_path(r, {1, true, !(r.arg[3] & 0x100)})));
            case Sysno::fchownat: return attrib(fan_spot(fan_path(r, {1, true, !(r.arg[4] & 0x100)})));
            default: return;
        }
    }

    // An exec that will go ahead: the kernel opens the program and what
    // interprets it, reads them, and drops the close-on-exec fds.
    void fan_exec(const Regs& r, bool at, const Outcome& o) {
        namespace fn = kernel::fanotify;
        if (const auto* v = o.template get_if<Virtualize>(); v && v->ret < 0) return;
        const FanWho who = fan_who();
        const std::string prog = fan_path(r, {at ? 1 : 0, at, !(at && (r.arg[4] & 0x100))});
        const auto run = [&](const std::string& path) {
            const FanSpot s = fan_spot(path);
            fan_tell(who, s, fn::kOpen | fn::kOpenExec);
            fan_tell(who, s, fn::kAccess);
            fan_tell(who, s, fn::kCloseNowrite);
        };
        run(prog);
        const auto pc = k_.files().classify(prog);
        std::string interp = loader::read_elf_interp(pc.host_path);
        if (interp.empty()) interp = loader::read_shebang(pc.host_path).interp;
        if (!interp.empty()) run(k_.files().canonical(k_.files().absolutize(interp)));
        if (o.template get_if<ExecInterp>()) fan_loading_[who.pid] = prog;
        if constexpr (requires { mem_.host_tid(); }) {
            std::vector<int> fds;
            k_.files().for_each_fd([&](std::int32_t p, int fd, const std::string&) { if (p == who.pid) fds.push_back(fd); });
            for (const int fd : fds)
                if (wire::has_for(arch_, fdinfo_flags(mem_.host_tid(), std::to_string(fd).c_str()), wire::OpenFlag::cloexec))
                    if (auto c = fan_close(fd, false)) c();
        }
    }
    // The fd an open just gave (note_opened_fd has bound its path).
    void fan_opened(int fd) {
        if (fan_quiet_tid_ && std::exchange(fan_quiet_tid_, 0) == ids().tid) k_.files().set_fd_quiet(fd);
    }

    // -- before a call ---------------------------------------------------------------
    [[nodiscard]] std::optional<Outcome> fan_gate(const Sysno sc, const Regs& r) {
        if (sc == Sysno::read || sc == Sysno::write || sc == Sysno::ioctl)
            if (FanGroup* g = fan_group(static_cast<std::int32_t>(r.arg[0]))) {
                if (sc == Sysno::read) return fan_read(*g, r);
                if (sc == Sysno::write) return fan_write(*g, r);
                if (r.arg[1] == 0x541b) {       // FIONREAD
                    std::size_t n = 0;
                    for (const auto& e : g->queue) n += g->length(e);
                    return put_u32(r.arg[2], static_cast<std::uint32_t>(n)) ? val(0) : eno(Errno::efault);
                }
            }
        return fan_ask(sc, r);
    }

    // Permission events: hold the call until every group that asked to be
    // asked has said yes.
    [[nodiscard]] std::optional<Outcome> fan_ask(const Sysno sc, const Regs& r) {
        namespace fn = kernel::fanotify;
        const std::int32_t tid = ids().tid;
        auto it = fan_waits_.find(tid);
        if (it != fan_waits_.end() && (it->second.call.nr != r.nr || it->second.call.arg != r.arg)) {
            fan_waits_.erase(it);           // a signal handler's call: that wait is over
            it = fan_waits_.end();
        }
        if (it == fan_waits_.end()) {
            std::uint64_t asked = 0;
            for (const auto& [id, g] : fan_groups_) for (const auto& m : g.marks) asked |= m.mask & fn::kPerm;
            if (!asked) return std::nullopt;
            FanWait w;
            w.call = r;
            const auto add = [&](const FanSpot& s, std::uint64_t what) { if (s.cares && s.self && (asked & what)) w.asks.emplace_back(s, what); };
            if (const auto flags = fan_open_flags(sc, r)) {
                if (!wire::has_for(arch_, *flags, wire::OpenFlag::path)) {
                    const std::string path = fan_open_path(sc, r, *flags);
                    const auto l = fan_loading_.find(ids().pid);
                    if (l == fan_loading_.end() || l->second != path) add(fan_spot(path), fn::kOpenPerm);
                }
            } else if (sc == Sysno::execve || sc == Sysno::execveat) {
                const bool at = sc == Sysno::execveat;
                const FanSpot s = fan_spot(fan_path(r, {at ? 1 : 0, at, !(at && (r.arg[4] & 0x100))}));
                add(s, fn::kOpenExecPerm);
                add(s, fn::kOpenPerm);
                add(s, fn::kAccessPerm);
            } else if (fan_reads(sc)) {
                add(fan_spot_of_fd(static_cast<std::int32_t>(r.arg[0])), fn::kAccessPerm);
            }
            if (w.asks.empty()) return std::nullopt;
            it = fan_waits_.emplace(tid, std::move(w)).first;
            fan_line_up(it->second);
        }
        FanWait& w = it->second;
        while (w.ask < w.asks.size()) {
            if (w.group) {
                const auto g = fan_groups_.find(w.group);
                if (g != fan_groups_.end()) {
                    const auto q = g->second.questions.find(w.question);
                    if (q != g->second.questions.end()) {
                        const std::uint32_t a = q->second.answer;
                        if (!a) {
                            if (++w.tries % 64 == 0) fan_sweep();
                            return Outcome{Virtualize::retry_after(w.tries < 64 ? 100'000 : 1'000'000)};
                        }
                        g->second.questions.erase(q);
                        if (a == fn::kDeny) { fan_waits_.erase(it); return eno(Errno::eperm); }
                    }
                }
                w.group = 0;                // yes, or nobody left to say no
                w.tries = 0;
            }
            if (w.groups.empty()) {
                if (++w.ask < w.asks.size()) fan_line_up(w);
                continue;
            }
            const std::uint64_t id = w.groups.front();
            w.groups.erase(w.groups.begin());
            const auto g = fan_groups_.find(id);
            if (g == fan_groups_.end()) continue;
            const auto& [spot, what] = w.asks[w.ask];
            const FanHappening h = fan_event(fan_who(), spot, what, true);
            bool from = false, to = false;
            if (!g->second.wants(h, from, to)) continue;
            auto e = g->second.make(h, what, from, to);
            e.perm = fan_next_question_++;
            const auto question = e.perm;
            if (!g->second.push(std::move(e))) continue;
            g->second.questions[question] = {};
            fan_signal(g->second);
            w.group = id;
            w.question = question;
        }
        fan_waits_.erase(it);
        return std::nullopt;
    }
    void fan_line_up(FanWait& w) {
        w.groups.clear();
        for (const auto& [id, g] : fan_groups_) if (g.priority() > 0) w.groups.push_back(id);
        std::ranges::stable_sort(w.groups, std::greater{}, [&](std::uint64_t id) { return fan_groups_.at(id).priority(); });
    }

    // -- the calls on the group itself ---------------------------------------------------
    [[nodiscard]] FanGroup* fan_group(int fd) {
        const std::string_view name = k_.files().path_of_fd(fd);
        if (!name.starts_with(kFanName)) return nullptr;
        const auto it = fan_groups_.find(std::strtoull(name.data() + kFanName.size(), nullptr, 10));
        return it == fan_groups_.end() ? nullptr : &it->second;
    }

    [[nodiscard]] Outcome do_fanotify_init(const Regs& r) {
        namespace fi = kernel::fanotify::init;
        const auto flags = static_cast<std::uint32_t>(r.arg[0]), ef = static_cast<std::uint32_t>(r.arg[1]);
        const bool admin = creds::capable(me(), 21 /*CAP_SYS_ADMIN*/);
        const std::uint32_t fids = flags & fi::kFidBits;
        if (!admin && ((flags & fi::kAdminOnly) || !fids)) return eno(Errno::eperm);
        if (flags & ~fi::kAll) return eno(Errno::einval);
        if ((flags & fi::kPidfd) && (flags & fi::kTid)) return eno(Errno::einval);
        using F = wire::OpenFlag;
        std::uint64_t ok_bits = 3u | 02000u /*APPEND*/ | 04000u /*NONBLOCK*/ | 04010000u /*SYNC, DSYNC*/ | 01000000u /*NOATIME*/;
        ok_bits |= wire::open_flag_for(arch_, F::cloexec) | 0100000u | 0400000u;   // LARGEFILE, on either arch
        if ((ef & ~ok_bits) || (ef & 3u) == 3u) return eno(Errno::einval);
        if (fids && (flags & fi::kClass)) return eno(Errno::einval);
        if ((flags & fi::kName) && !(flags & fi::kDirFid)) return eno(Errno::einval);
        if ((flags & fi::kTargetFid) && (!(flags & fi::kName) || !(flags & fi::kFid))) return eno(Errno::einval);
        if ((flags & fi::kClass) == fi::kClass) return eno(Errno::einval);
        if constexpr (requires { mem_.host_tid_of(0); }) {
            FanGroup g;
            g.id = fan_next_group_++;
            g.flags = flags;
            g.event_flags = ef;
            g.admin = admin;
            GuestCalls gc;
            gc.steps = {{Sysno::eventfd2, {0, (flags & fi::kCloexec ? 0x80000u : 0u) | (flags & fi::kNonblock ? 0x800u : 0u), 0, 0, 0, 0}}};
            gc.finish = [this, g = std::move(g)](const std::vector<std::int64_t>& rets) mutable -> std::int64_t {
                const auto fd = static_cast<int>(rets.front());
                if (fd < 0) return fd;
                const int host = mem_.host_tid_of(ids().pid);
                const int p = static_cast<int>(::syscall(SYS_pidfd_open, host, 0));
                g.signal = p < 0 ? -1 : static_cast<int>(::syscall(SYS_pidfd_getfd, p, fd, 0));
                if (p >= 0) ::close(p);
                if (g.signal < 0) return -static_cast<std::int64_t>(Errno::enosys);   // the host is older than 5.6
                std::ifstream f{"/proc/self/fdinfo/" + std::to_string(g.signal)};
                for (std::string l; std::getline(f, l);)
                    if (l.starts_with("eventfd-id: ")) g.signal_id = std::strtoull(l.c_str() + 12, nullptr, 10);
                k_.files().bind_fd(fd, std::string{kFanName} + std::to_string(g.id) + "]");
                const auto id = g.id;
                fan_groups_.emplace(id, std::move(g));
                return fd;
            };
            return gc;
        } else {
            return eno(Errno::enosys);
        }
    }

    // fanotify_mark(fd, flags, mask, dirfd, path)
    [[nodiscard]] Outcome do_fanotify_mark(const Regs& r) {
        namespace fn = kernel::fanotify;
        namespace fm = fn::mark;
        namespace fi = fn::init;
        const int fd = static_cast<std::int32_t>(r.arg[0]);
        const auto flags = static_cast<std::uint32_t>(r.arg[1]);
        std::uint64_t mask = r.arg[2];
        if (mask >> 32 || (flags & ~fm::kAll)) return eno(Errno::einval);
        const std::uint32_t type = flags & fm::kType, cmd = flags & (fm::kAdd | fm::kRemove | fm::kFlush);
        if (type == fm::kType) return eno(Errno::einval);
        if (cmd == fm::kFlush) {
            if (flags & ~(fm::kType | fm::kFlush)) return eno(Errno::einval);
        } else if ((cmd != fm::kAdd && cmd != fm::kRemove) || !mask) {
            return eno(Errno::einval);
        }
        constexpr std::uint64_t kValid = fn::kFdEvents | fn::kInodeEvents | fn::kFsError | fn::kPerm | fn::kOnChild | fn::kOnDir;
        if (mask & ~kValid) return eno(Errno::einval);
        const std::uint32_t ign = flags & (fm::kIgnoredMask | fm::kIgnore);
        if (ign == (fm::kIgnoredMask | fm::kIgnore)) return eno(Errno::einval);
        struct ::stat st{};
        if (host_fstat(fd, st) != Errno::ok) return eno(Errno::ebadf);
        FanGroup* g = fan_group(fd);
        if (!g) return eno(Errno::einval);
        if (type && !creds::capable(me(), 21)) return eno(Errno::eperm);
        if (!g->priority() && (mask & fn::kPerm)) return eno(Errno::einval);
        if ((mask & fn::kFsError) && type != fm::kFilesystem) return eno(Errno::einval);
        if ((flags & fm::kEvictable) && type) return eno(Errno::einval);
        if ((mask & (fn::kInodeEvents | fn::kFsError)) && (!g->fid_mode() || type == fm::kMount)) return eno(Errno::einval);
        if ((mask & fn::kRename) && !(g->flags & fi::kName)) return eno(Errno::einval);
        if (cmd == fm::kFlush) {
            std::erase_if(g->marks, [&](const auto& m) { return m.type == type; });
            return val(0);
        }

        std::string path;
        if (r.arg[4] == 0) {
            const int at = static_cast<std::int32_t>(r.arg[3]);
            if (at != wire::kAtFdCwd && host_fstat(at, st) != Errno::ok) return eno(Errno::ebadf);
            path = std::string{at == wire::kAtFdCwd ? k_.files().cwd() : k_.files().path_of_fd(at)};
            if (path.empty() || path.front() != '/') return eno(Errno::enodev);
        } else {
            if (bad_cstr(r, 4)) return eno(Errno::efault);
            auto p = mount_path(r, r.arg[3], r.arg[4], !(flags & fm::kDontFollow), false);
            if (!p) return eno(p.error());
            path = std::move(*p);
        }
        std::string host;
        std::uint32_t nlink = 0;
        const auto obj = fan_stat(path, host, nlink);
        if ((flags & fm::kOnlyDir) && !(obj ? obj->dir : mount_path_is_dir(path))) return eno(Errno::enotdir);
        if (!obj) return eno(Errno::enodev);    // /proc and its kind: no filesystem to name
        if (!guest_may(path, 4)) return eno(Errno::eacces);
        const bool strict = (g->flags & fi::kTargetFid) || (mask & fn::kRename) || ign == fm::kIgnore;
        if (cmd == fm::kAdd && strict && !type && !obj->dir && (mask & (fn::kDirent | fn::kOnChild | fn::kOnDir)))
            return eno(Errno::enotdir);
        std::uint64_t umask = 0;
        if (type || !obj->dir) {
            mask &= ~fn::kOnChild;
            umask = fn::kOnChild;
            // a group that names parents hears of a file through its own mark
            if ((g->flags & fi::kDirFid) && cmd == fm::kAdd && !ign) mask |= fn::kOnChild;
        }
        if (cmd == fm::kAdd && ign == fm::kIgnore && !(flags & fm::kSurvModify) && (type || obj->dir))
            return eno(type ? Errno::einval : Errno::eisdir);

        const std::uint64_t mount = k_.files().mount_of(path).id;
        const std::string fs = fan_fs(path);
        const auto it = std::ranges::find_if(g->marks, [&](const auto& m) {
            return m.type == type && (type == fm::kMount ? m.mount == mount : type == fm::kFilesystem ? m.fs == fs : m.on(*obj));
        });
        if (cmd == fm::kRemove) {
            if (it == g->marks.end()) return eno(Errno::enoent);
            (ign ? it->ignore : it->mask) &= ~mask;
            if (!((it->mask | it->ignore) & ~umask)) g->marks.erase(it);
            return val(0);
        }
        fn::Mark fresh;
        fresh.type = type;
        fresh.path = path;
        fresh.dev = obj->dev;
        fresh.ino = obj->ino;
        fresh.mount = mount;
        fresh.fs = fs;
        fresh.evictable = flags & fm::kEvictable;
        fn::Mark& m = it == g->marks.end() ? g->marks.emplace_back(std::move(fresh)) : *it;
        if ((flags & fm::kEvictable) && !m.evictable) return eno(Errno::eexist);
        if (!(flags & fm::kEvictable)) m.evictable = false;
        if (ign == fm::kIgnoredMask && m.new_ignore) return eno(Errno::eexist);
        if (ign) {
            if (ign == fm::kIgnore && m.ignore && !m.new_ignore) return eno(Errno::eexist);
            if (m.surv_modify && !(flags & fm::kSurvModify) && ign == fm::kIgnore) return eno(Errno::eexist);
            m.new_ignore |= ign == fm::kIgnore;
            m.surv_modify |= (flags & fm::kSurvModify) != 0;
            m.ignore |= mask;
        } else {
            m.mask |= mask;
        }
        return val(0);
    }

    [[nodiscard]] Outcome fan_read(FanGroup& g, const Regs& r) {
        namespace fi = kernel::fanotify::init;
        const std::uint64_t buf = r.arg[1], room = r.arg[2];
        if (g.queue.empty()) {
            fan_signal(g);
            if constexpr (requires { mem_.host_tid(); })
                if (fdinfo_flags(mem_.host_tid(), std::to_string(static_cast<std::int32_t>(r.arg[0])).c_str()) & 04000u)
                    return eno(Errno::eagain);
            // sleep in the eventfd's own read, then look again
            Virtualize v{0};
            v.wait_call = {Sysno::read, {r.arg[0], buf, 8, 0, 0, 0}};
            v.wait_any = true;
            return v;
        }
        struct Taken { kernel::fanotify::Event e; int fd_step{-1}, pid_step{-1}; std::string path; };
        std::vector<Taken> taken;
        GuestCalls gc;
        std::map<int, std::size_t> strings;
        std::size_t used = 0;
        const bool writes = (g.event_flags & 3u) != 0;
        while (!g.queue.empty() && gc.steps.size() < 64) {
            const std::size_t n = g.length(g.queue.front());
            if (used + n > room) break;
            used += n;
            Taken t{std::move(g.queue.front()), -1, -1, {}};
            g.queue.pop_front();
            if (!g.fid_mode() && t.e.object && t.e.object->pin) {
                std::string via = "/proc/" + std::to_string(::getpid()) + "/fd/" + std::to_string(*t.e.object->pin);
                // written through, a file still in the image needs its copy first
                if (writes)
                    if (const auto pc = k_.files().classify(t.e.object->path, /*for_write=*/true, true); pc.realm == kernel::Realm2::host_backed)
                        via = pc.host_path;
                const auto [s, fresh] = strings.try_emplace(*t.e.object->pin, gc.strings.size());
                if (fresh) gc.strings.push_back(std::move(via));
                t.fd_step = static_cast<int>(gc.steps.size());
                t.path = t.e.object->path;
                gc.steps.push_back({Sysno::openat, {static_cast<std::uint64_t>(wire::kAtFdCwd), GuestCalls::str0 + s->second, g.event_flags, 0, 0, 0}});
            }
            if ((g.flags & fi::kPidfd) && t.e.host_pid > 0) {
                t.pid_step = static_cast<int>(gc.steps.size());
                gc.steps.push_back({Sysno::pidfd_open, {static_cast<std::uint64_t>(t.e.host_pid), 0, 0, 0, 0, 0}});
            }
            taken.push_back(std::move(t));
        }
        fan_signal(g);
        if (taken.empty()) return eno(Errno::einval);       // not even one fits
        auto deliver = [this, id = g.id, taken = std::move(taken), buf](const std::vector<std::int64_t>& rets) -> std::int64_t {
            const auto it = fan_groups_.find(id);
            if (it == fan_groups_.end()) return -static_cast<std::int64_t>(Errno::ebadf);
            std::string out;
            std::int64_t failed = 0;
            for (const Taken& t : taken) {
                const auto got = [&](int step) { return step < 0 || static_cast<std::size_t>(step) >= rets.size() ? -1 : rets[static_cast<std::size_t>(step)]; };
                const std::int64_t fd = got(t.fd_step);
                if (t.fd_step >= 0 && fd < 0) {             // can't be opened: an event with no fd is no use
                    failed = fd;
                    if (t.e.perm) if (auto q = it->second.questions.find(t.e.perm); q != it->second.questions.end()) q->second.answer = kernel::fanotify::kDeny;
                    continue;
                }
                if (fd >= 0) {
                    k_.files().bind_fd(static_cast<int>(fd), t.path);
                    k_.files().set_fd_quiet(static_cast<int>(fd));
                }
                if (t.e.perm) if (auto q = it->second.questions.find(t.e.perm); q != it->second.questions.end()) q->second.fd = static_cast<int>(fd);
                const std::int32_t pid = t.e.pid > 0 ? std::max(k_.procs().view_pid(t.e.pid), 0) : 0;
                out += it->second.record(t.e, pid, static_cast<std::int32_t>(fd), static_cast<std::int32_t>(got(t.pid_step)));
            }
            if (out.empty()) return failed;
            if (!mem_.copy_out(uaddr(buf), std::as_bytes(std::span{out}))) return -static_cast<std::int64_t>(Errno::efault);
            return static_cast<std::int64_t>(out.size());
        };
        if (gc.steps.empty()) return val(deliver({}));
        gc.finish = std::move(deliver);
        return gc;
    }

    [[nodiscard]] Outcome fan_write(FanGroup& g, const Regs& r) {
        namespace fn = kernel::fanotify;
        if (r.arg[2] < 8) return eno(Errno::einval);
        std::array<std::uint32_t, 2> a{};       // fd, response
        if (!mem_.copy_in(uaddr(r.arg[1]), std::as_writable_bytes(std::span{a}))) return eno(Errno::efault);
        const int fd = static_cast<std::int32_t>(a[0]);
        const std::uint32_t answer = a[1] & 3u;
        if ((a[1] & ~0x33u) || (answer != fn::kAllow && answer != fn::kDeny)) return eno(Errno::einval);
        if ((a[1] & 0x10u) && !(g.flags & fn::init::kAudit)) return eno(Errno::einval);
        if (fd < 0) return eno(Errno::einval);
        for (auto& [id, q] : g.questions)
            if (q.fd == fd && !q.answer) { q.answer = answer; q.fd = -1; return val(8); }
        return eno(Errno::enoent);
    }
#else
public:
    [[nodiscard]] static constexpr bool fanotify_active() noexcept { return false; }
private:
    [[nodiscard]] Outcome do_fanotify_init(const Regs&) { return eno(Errno::enosys); }
    [[nodiscard]] Outcome do_fanotify_mark(const Regs&) { return eno(Errno::enosys); }
#endif
