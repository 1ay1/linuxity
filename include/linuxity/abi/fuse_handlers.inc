// linuxity/abi/fuse_handlers.inc
//
// Included INSIDE class Syscalls (syscall.hpp): FUSE mounts (kernel/fuse.hpp
// has the connection). A mount is a scratch directory. Before a call looks at
// a name in it, the daemon is asked and the directory made to agree; the call
// then goes its ordinary way over real files. What changes the tree is asked
// of the daemon first, and done here only if it did it. A file's contents are
// fetched when it is opened, and go back when it is closed.
//
// So, unlike the kernel's: two programs that have a file open at once see each
// other's writes, but the daemon sees them at the close; and what the daemon
// changes in a file shows from the next open on.

#if defined(__linux__)
private:
    struct FuseStamp {
        std::int64_t size{-1}, sec{0}, nsec{0};
        bool operator==(const FuseStamp&) const = default;
    };
    struct FuseNode {
        std::uint64_t id{0};
        kernel::fuse::Attr attr{};
        std::chrono::steady_clock::time_point got{}, until{};
        bool filled{false};       // the contents are here
        bool made{false};         // just created: empty at the daemon's
        FuseStamp stamp{};        // our file as it was when the two agreed
        std::uint32_t emptied{0}; // how often its contents were let go
    };
    struct FuseMount {
        std::unique_ptr<kernel::fuse::Connection> conn;
        std::string dir;                         // the host directory it is shown in
        std::uint32_t minor{0};                  // its device is 0:minor
        std::uint32_t user{0};
        bool others{false};                      // allow_other
        std::map<std::string, FuseNode> nodes;   // by path from its root: "", "/a", "/a/b"
    };
    // A task's call that is waiting for a daemon.
    struct FuseCall {
        std::uint64_t nr{0};
        std::array<std::uint64_t, 6> args{};
        std::chrono::steady_clock::time_point since{};
        std::uint32_t waits{0};
        std::map<FuseMount*, kernel::fuse::Talk> talks;
        // what it took as known the first time, and has written back: the same
        // each time it is made again, whatever others ask meanwhile
        std::map<std::pair<FuseMount*, std::string>, bool> known;
        std::set<std::pair<FuseMount*, std::string>> pushed;
        std::map<std::pair<FuseMount*, std::string>, std::uint32_t> filling;   // FuseNode::emptied when it began to
    };
    struct FusePlace { FuseMount* m{nullptr}; std::string rel; };

    std::vector<std::unique_ptr<FuseMount>> fuse_mounts_;
    std::map<std::int32_t, FuseCall> fuse_calls_;       // by task
    std::map<std::uint64_t, int> fuse_devices_;         // opened, not mounted: the guest's socket -> our end
    std::uint64_t fuse_layout_{0};
    std::uint32_t fuse_minor_{0x700};
    int fuse_listener_{-1};
    std::string fuse_address_;

    [[nodiscard]] static Outcome fuse_error(int e) { return eno(static_cast<Errno>(e)); }

    // -- /dev/fuse -----------------------------------------------------------

    // The task makes a socket and connects it to ours: that needs no leave to
    // reach into another process, which Android and Yama may not give.
    [[nodiscard]] Outcome fuse_open_device(std::uint64_t flags) {
        if constexpr (!requires { mem_.host_tid_of(0); }) {
            (void)flags;
            return eno(Errno::enodev);
        } else {
            ::sockaddr_un sa{};
            sa.sun_family = AF_UNIX;
            if (fuse_listener_ < 0) {
                std::string dir = host::tmp_path("linuxity-fusedev-" + std::to_string(::getpid()) + "-XXXXXX");
                if (!::mkdtemp(dir.data())) return eno(Errno::enodev);
                fuse_address_ = dir + "/s";
                const int s = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
                if (s < 0 || fuse_address_.size() >= sizeof sa.sun_path) {
                    if (s >= 0) ::close(s);
                    (void)::rmdir(dir.c_str());
                    return eno(Errno::enodev);
                }
                std::memcpy(sa.sun_path, fuse_address_.c_str(), fuse_address_.size() + 1);
                if (::bind(s, reinterpret_cast<const ::sockaddr*>(&sa), sizeof sa) != 0 || ::listen(s, 64) != 0) {
                    ::close(s);
                    std::error_code ec;
                    std::filesystem::remove_all(dir, ec);
                    return eno(Errno::enodev);
                }
                fuse_listener_ = s;
            }
            std::memcpy(sa.sun_path, fuse_address_.c_str(), fuse_address_.size() + 1);
            const std::uint64_t type = SOCK_SEQPACKET | (flags & static_cast<std::uint64_t>(SOCK_CLOEXEC | SOCK_NONBLOCK));
            GuestCalls gc;
            gc.strings = {kernel::fuse::bytes_of(sa)};
            gc.steps = {{Sysno::socket, {AF_UNIX, type, 0, 0, 0, 0}},
                        {Sysno::connect, {GuestCalls::prev_of(0), GuestCalls::str0, sizeof sa, 0, 0, 0}}};
            gc.finish = [this, host = mem_.host_tid()](const std::vector<std::int64_t>& rets) -> std::int64_t {
                if (rets.empty()) return -static_cast<std::int64_t>(Errno::enodev);
                if (rets[0] < 0) return rets[0];
                const int ours = ::accept4(fuse_listener_, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
                const std::uint64_t ino = fuse_socket_of(host, static_cast<int>(rets[0]));
                if (rets.size() < 2 || rets[1] != 0 || ours < 0 || !ino) {
                    if (ours >= 0) ::close(ours);
                    return rets[0];      // (a device whose mount will fail)
                }
                fuse_sweep_devices();
                if (const auto old = fuse_devices_.find(ino); old != fuse_devices_.end()) ::close(old->second);
                fuse_devices_[ino] = ours;
                return rets[0];
            };
            return gc;
        }
    }
    [[nodiscard]] static std::uint64_t fuse_socket_of(int host, int fd) {
        struct ::stat st{};
        const std::string link = "/proc/" + std::to_string(host) + "/fd/" + std::to_string(fd);
        return ::stat(link.c_str(), &st) == 0 && S_ISSOCK(st.st_mode) ? static_cast<std::uint64_t>(st.st_ino) : 0;
    }
    // Those closed again without a mount.
    void fuse_sweep_devices() {
        for (auto it = fuse_devices_.begin(); it != fuse_devices_.end();) {
            char c = 0;
            if (::recv(it->second, &c, 1, MSG_PEEK | MSG_DONTWAIT) == 0) {
                ::close(it->second);
                it = fuse_devices_.erase(it);
            } else ++it;
        }
    }

    // -- mount and umount ----------------------------------------------------

    [[nodiscard]] static bool fuse_type(std::string_view t) noexcept { return t == "fuse" || t.starts_with("fuse."); }

    [[nodiscard]] Outcome fuse_mount(const std::string& at, const std::string& type, std::string source,
                                     std::string_view options, std::uint32_t attrs) {
        if constexpr (!requires { mem_.host_tid(); }) {
            return eno(Errno::enodev);
        } else {
            int fd = -1;
            std::uint32_t mode = 0, group = 0;
            auto m = std::make_unique<FuseMount>();
            for (const auto& [k, v] : split_opts(options)) {
                const auto n = static_cast<std::uint32_t>(std::strtoul(v.c_str(), nullptr, k == "rootmode" ? 8 : 10));
                if (k == "fd") fd = static_cast<int>(n);
                else if (k == "rootmode") mode = n;
                else if (k == "user_id") m->user = n;
                else if (k == "group_id") group = n;
                else if (k == "allow_other") m->others = true;
            }
            const auto dev = fd < 0 ? fuse_devices_.end() : fuse_devices_.find(fuse_socket_of(mem_.host_tid(), fd));
            if (dev == fuse_devices_.end() || !S_ISDIR(mode)) return eno(Errno::einval);
            if (!mount_path_is_dir(at)) return eno(Errno::enotdir);
            m->dir = host::tmp_path(std::string{kernel::fuse::kDirName} + std::to_string(::getpid()) + "-XXXXXX");
            if (!::mkdtemp(m->dir.data())) return eno(Errno::enospc);
            auto tree = k_.files().new_scratch(m->dir, type, source.empty() ? type : std::move(source));
            if (tree.empty()) return eno(Errno::enodev);
            tree.front().attrs = attrs;
            tree.front().minor = m->minor = ++fuse_minor_;
            tree.front().options = "user_id=" + std::to_string(m->user) + ",group_id=" + std::to_string(group) + (m->others ? ",allow_other" : "");
            if (const Errno e = k_.files().attach_tree(std::move(tree), at); e != Errno::ok) return eno(e);
            fuse_own(m->dir, mode & 07777u, m->user, group);
            m->conn = std::make_unique<kernel::fuse::Connection>(dev->second);
            fuse_devices_.erase(dev);
            m->conn->start();
            fuse_mounts_.push_back(std::move(m));
            return val(0);
        }
    }
    // The directory of a mount goes with the last place it is mounted at.
    void fuse_unmounted() {
        std::erase_if(fuse_mounts_, [&](const auto& m) {
            if (::access(m->dir.c_str(), F_OK) == 0) return false;
            for (auto& [task, c] : fuse_calls_) c.talks.erase(m.get());
            return true;
        });
    }

    // -- what a mount shows --------------------------------------------------

    [[nodiscard]] std::optional<FusePlace> fuse_at(const std::string& abs) {
        if (abs.empty() || abs.front() != '/') return std::nullopt;
        const auto pc = k_.files().classify(abs, /*for_write=*/false, /*follow=*/false);
        if (pc.realm != kernel::Realm2::host_backed || !kernel::fuse::shown(pc.host_path)) return std::nullopt;
        for (const auto& m : fuse_mounts_)
            if (kernel::FileNamespace::Table::under(pc.host_path, m->dir))
                return FusePlace{m.get(), pc.host_path.substr(m->dir.size())};
        return std::nullopt;
    }
    // Mode and owner as the daemon has them. The host's own are ours to use.
    void fuse_own(const std::string& host, std::uint32_t mode, std::uint32_t uid, std::uint32_t gid) {
        auto& meta = k_.files().meta();
        const std::string key = k_.files().key_of(host);
        meta.set_mode(key, mode);
        meta.set_owner(key, uid, gid);
    }
    [[nodiscard]] static FuseStamp fuse_stamp(const std::string& host) {
        struct ::stat st{};
        if (::lstat(host.c_str(), &st) != 0) return {};
        return {st.st_size, st.st_mtim.tv_sec, st.st_mtim.tv_nsec};
    }
    // Written to here since the daemon last had it?
    [[nodiscard]] static bool fuse_dirty(const FuseMount& m, const std::string& rel, const FuseNode& n) {
        if (!S_ISREG(n.attr.mode)) return false;
        const FuseStamp now = fuse_stamp(m.dir + rel);
        return now.size >= 0 && (n.made ? now.size > 0 : n.stamp.size >= 0 && now != n.stamp);
    }
    void fuse_forget(FuseMount& m, const std::string& rel) {
        m.nodes.erase(rel);
        for (auto i = m.nodes.lower_bound(rel + "/"); i != m.nodes.end() && i->first.starts_with(rel + "/");) i = m.nodes.erase(i);
    }
    void fuse_remove(FuseMount& m, const std::string& rel) {
        fuse_forget(m, rel);
        const std::string host = m.dir + rel;
        struct ::stat st{};
        if (rel.empty() || ::lstat(host.c_str(), &st) != 0) return;
        std::error_code ec;
        std::filesystem::remove_all(host, ec);
        k_.files().meta().forget(k_.files().key_of(host));
        k_.files().host_tree_changed();
    }
    [[nodiscard]] static std::chrono::nanoseconds fuse_span(std::uint64_t s, std::uint32_t ns) {
        return std::chrono::seconds{std::min<std::uint64_t>(s, 86400)} + std::chrono::nanoseconds{ns};
    }

    [[nodiscard]] kernel::fuse::Who fuse_who() {
        const auto& p = me();
        return {p.uids[3], p.gids[3], static_cast<std::uint32_t>(ids().pid)};
    }

    // Make our `rel` what the daemon says it is. (A symlink's text is asked for.)
    FuseNode& fuse_apply(FuseMount& m, kernel::fuse::Talk& t, const std::string& rel, std::uint64_t id,
                         const kernel::fuse::Attr& a, std::chrono::nanoseconds valid) {
        using kernel::fuse::Op;
        const std::string host = m.dir + rel;
        std::string target;
        if (S_ISLNK(a.mode)) target = m.conn->ask(t, fuse_who(), Op::readlink, id).data;
        struct ::stat st{};
        bool there = ::lstat(host.c_str(), &st) == 0;
        const auto old = m.nodes.find(rel);
        // (what is only in a listing so far has no node, and is what the name is)
        const auto same_link = [&] {
            std::error_code ec;
            return std::filesystem::read_symlink(host, ec).native() == target;
        };
        const bool other = there && !rel.empty() &&
            ((st.st_mode & S_IFMT) != (a.mode & S_IFMT) || (old != m.nodes.end() && old->second.id != id) ||
             (S_ISLNK(a.mode) && !same_link()));
        if (other) {
            fuse_remove(m, rel);
            there = false;
        }
        FuseNode& n = m.nodes[rel];
        const bool changed = n.id != id || n.attr.size != a.size || n.attr.mtime != a.mtime || n.attr.mtimensec != a.mtimensec;
        if (!there) {
            n.filled = false;
            n.stamp = {};
            fuse_make(host, a.mode, target);
            k_.files().host_tree_changed();
        }
        // Ours is newer, or in somebody's hands: what they have open stays as
        // it is (emptied, the next thing they wrote would have taken the zeros
        // to the daemon). The change is seen once they are done.
        const bool mine = there && S_ISREG(a.mode) && n.id && (fuse_dirty(m, rel, n) || (changed && n.filled && fuse_held(host)));
        const kernel::fuse::Attr had = n.attr;
        n.id = id;
        n.attr = a;
        if (mine) {
            n.attr.size = had.size;
            n.attr.mtime = had.mtime;
            n.attr.mtimensec = had.mtimensec;
        }
        n.got = std::chrono::steady_clock::now();
        n.until = n.got + valid;
        if (S_ISREG(a.mode) && !mine && (changed || !there)) {
            // the size and times show; the contents wait for an open
            (void)::truncate(host.c_str(), 0);
            (void)::truncate(host.c_str(), static_cast<::off_t>(a.size));
            n.filled = false;
            n.made = false;
            ++n.emptied;
        }
        if (!mine) {
            const std::array<::timespec, 2> ts{{{static_cast<::time_t>(a.atime), static_cast<long>(a.atimensec)},
                                                {static_cast<::time_t>(a.mtime), static_cast<long>(a.mtimensec)}}};
            (void)::utimensat(AT_FDCWD, host.c_str(), ts.data(), AT_SYMLINK_NOFOLLOW);
            if (!n.made) n.stamp = fuse_stamp(host);
        }
        fuse_own(host, a.mode & 07777u, a.uid, a.gid);
        return n;
    }
    static void fuse_make(const std::string& host, std::uint32_t mode, const std::string& target) {
        if (S_ISDIR(mode)) (void)::mkdir(host.c_str(), 0700);
        else if (S_ISLNK(mode)) (void)::symlink(target.c_str(), host.c_str());
        else if (S_ISFIFO(mode)) (void)::mkfifo(host.c_str(), 0600);
        else if (const int fd = ::open(host.c_str(), O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, (mode & 0111u) ? 0700 : 0600); fd >= 0) ::close(fd);
    }

    struct FuseSeen {
        FuseNode* node{nullptr};     // what is there
        std::uint64_t parent{0};     // its directory's id, 0 if that isn't there
        bool link{false};            // a symlink is on the way
        int error{0};
    };
    // Walk to `rel`, asking for each name that may have changed.
    [[nodiscard]] FuseSeen fuse_show(FuseCall& c, FuseMount& m, const std::string& rel) {
        using kernel::fuse::Op;
        kernel::fuse::Talk& t = fuse_talk(m);
        const auto who = fuse_who();
        // Only what was known before this call began is taken as known: what it
        // asks must be the same each time it is made again.
        const auto fresh = [&](const std::string& path, const FuseNode* n) {
            const auto k = c.known.try_emplace({&m, path}, n && n->id && n->until > c.since).first;
            return n && n->id && k->second;
        };
        FuseSeen s;
        FuseNode* at = &m.nodes[""];
        if (!fresh("", at)) {
            const auto& r = m.conn->ask(t, who, Op::getattr, kernel::fuse::kRoot, kernel::fuse::bytes_of(kernel::fuse::GetattrIn{}));
            if (r.error) { s.error = r.error; return s; }
            const auto o = r.template as<kernel::fuse::AttrOut>();
            at = &fuse_apply(m, t, "", kernel::fuse::kRoot, o.attr, fuse_span(o.attr_valid, o.attr_valid_nsec));
        }
        s.node = at;
        std::size_t from = 0;
        while (from < rel.size()) {
            const std::size_t end = std::min(rel.find('/', from + 1), rel.size());
            const std::string path = rel.substr(0, end), name = rel.substr(from + 1, end - from - 1);
            if (!S_ISDIR(at->attr.mode)) {
                s.link = S_ISLNK(at->attr.mode);
                s.node = nullptr;
                s.parent = 0;
                return s;
            }
            s.parent = at->id;
            const auto known = m.nodes.find(path);
            if (fresh(path, known == m.nodes.end() ? nullptr : &known->second)) at = &known->second;
            else {
                const auto& r = m.conn->ask(t, who, Op::lookup, at->id, kernel::fuse::name_of(name));
                if (r.error && r.error != ENOENT) { s.node = nullptr; s.error = r.error; return s; }
                const auto o = r.template as<kernel::fuse::EntryOut>();
                if (r.error || o.nodeid == 0) {
                    fuse_remove(m, path);
                    s.node = nullptr;
                    if (end != rel.size()) s.parent = 0;
                    return s;
                }
                at = &fuse_apply(m, t, path, o.nodeid, o.attr,
                                 std::min(fuse_span(o.entry_valid, o.entry_valid_nsec), fuse_span(o.attr_valid, o.attr_valid_nsec)));
            }
            s.node = at;
            from = end;
        }
        return s;
    }

    // Everything a directory holds, by name; the rest is asked for with each.
    [[nodiscard]] int fuse_list(FuseMount& m, const std::string& rel, std::uint64_t id) {
        using namespace kernel::fuse;
        Talk& t = fuse_talk(m);
        const auto who = fuse_who();
        const auto& o = m.conn->ask(t, who, Op::opendir, id, bytes_of(OpenIn{}));
        if (o.error && o.error != ENOSYS) return o.error;
        const std::uint64_t fh = o.template as<OpenOut>().fh;
        std::map<std::string, std::uint32_t> names;
        for (std::uint64_t off = 0;;) {
            const auto& r = m.conn->ask(t, who, Op::readdir, id, bytes_of(ReadIn{fh, off, 32768, 0, 0, 0, 0}));
            if (r.error) return r.error;
            std::string_view d{r.data};
            const std::uint64_t before = off;
            while (d.size() >= sizeof(Dirent)) {
                Dirent e{};
                std::memcpy(&e, d.data(), sizeof e);
                if (e.namelen == 0 || e.namelen > 255 || sizeof e + e.namelen > d.size()) break;
                const std::string name{d.substr(sizeof e, e.namelen)};
                // (the daemon is a guest: a name of its may not lead out of here)
                if (name != "." && name != ".." && name.find('/') == name.npos && name.find('\0') == name.npos) names[name] = e.type;
                off = e.off;
                d.remove_prefix(std::min(d.size(), (sizeof e + e.namelen + 7) & ~std::size_t{7}));
            }
            if (r.data.empty() || off == before) break;
        }
        m.conn->tell(who, Op::releasedir, id, bytes_of(ReleaseIn{fh, 0, 0, 0}));
        const std::string host = m.dir + rel;
        std::vector<std::string> gone;
        if (DIR* d = ::opendir(host.c_str())) {
            while (const dirent* e = ::readdir(d)) {
                const std::string n{e->d_name};
                if (n == "." || n == "..") continue;
                if (const auto i = names.find(n); i == names.end()) gone.push_back(n);
                else names.erase(i);
            }
            ::closedir(d);
        }
        for (const std::string& n : gone) fuse_remove(m, rel + "/" + n);
        for (const auto& [n, type] : names)
            fuse_make(host + "/" + n, type == DT_UNKNOWN ? S_IFREG : type << 12, ".");
        if (!names.empty()) k_.files().host_tree_changed();
        return 0;
    }

    static constexpr std::uint32_t kFuseChunk = 128 * 1024;    // of a write
    static constexpr std::size_t kFuseAhead = 8;               // requests on their way at once
    // Of a read, a page: libfuse splices larger answers, which then come in
    // pieces that those of its other threads can get between.
    static constexpr std::uint32_t kFuseRead = 4096;
    static constexpr std::size_t kFuseReadAhead = 64;

    // The contents of a file.
    [[nodiscard]] int fuse_fill(FuseMount& m, const std::string& rel, FuseNode& n) {
        using namespace kernel::fuse;
        if (n.filled || n.made || !S_ISREG(n.attr.mode) || fuse_dirty(m, rel, n)) return 0;
        Talk& t = fuse_talk(m);
        const auto who = fuse_who();
        // It has changed at the daemon's since this call began on it: what
        // was read is gone from here, and is not the file any more.
        FuseCall& call = fuse_calls_[ids().tid];
        if (call.filling.try_emplace({&m, rel}, n.emptied).first->second != n.emptied) fuse_anew(call, m, t);
        const auto& o = m.conn->ask(t, who, Op::open, n.id, bytes_of(OpenIn{O_RDONLY, 0}));
        if (o.error && o.error != ENOSYS) return o.error;
        const std::uint64_t fh = o.template as<OpenOut>().fh;
        const std::string host = m.dir + rel;
        const int fd = ::open(host.c_str(), O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0) return EIO;
        const std::unique_ptr<const int, void (*)(const int*)> close_it{&fd, [](const int* p) { ::close(*p); }};
        const std::uint64_t size = n.attr.size;
        std::uint64_t off = 0;
        for (;;) {
            for (std::size_t k = 0; k < kFuseReadAhead; ++k) {
                const std::uint64_t at = off + k * kFuseRead;
                if (k && at >= size) break;
                if (t.at + k < t.steps.size()) continue;      // sent already
                m.conn->want(t, k, who, Op::read, n.id, bytes_of(ReadIn{fh, at, kFuseRead, 0, 0, O_RDONLY, 0}));
            }
            const auto& r = m.conn->ask(t, who, Op::read, n.id);
            if (r.error) return r.error;
            const std::size_t got = Connection::last(t).size;
            if (!Connection::last(t).spent) {
                if (got && ::pwrite(fd, r.data.data(), got, static_cast<::off_t>(off)) != static_cast<::ssize_t>(got)) return ENOSPC;
                // (half here while the rest is waited for, it isn't a file
                // somebody wrote to, to be sent back)
                if (got) n.stamp = fuse_stamp(host);
                Connection::spend(t);
            }
            off += got;
            if (got < kFuseRead || (size && off >= size)) break;
        }
        m.conn->tell(who, Op::release, n.id, bytes_of(ReleaseIn{fh, O_RDONLY, 0, 0}));
        (void)::ftruncate(fd, static_cast<::off_t>(off));
        const std::array<::timespec, 2> ts{{{static_cast<::time_t>(n.attr.atime), static_cast<long>(n.attr.atimensec)},
                                            {static_cast<::time_t>(n.attr.mtime), static_cast<long>(n.attr.mtimensec)}}};
        (void)::futimens(fd, ts.data());
        n.filled = true;
        n.stamp = fuse_stamp(host);
        return 0;
    }

    // ...and back, if they were written to here. Done, the call begins anew:
    // it is another one from here on, with nothing to write back.
    [[nodiscard]] int fuse_push(FuseMount& m, const std::string& rel) {
        using namespace kernel::fuse;
        const auto it = m.nodes.find(rel);
        if (it == m.nodes.end() || !fuse_dirty(m, rel, it->second)) return 0;
        FuseCall& call = fuse_calls_[ids().tid];
        if (call.pushed.contains({&m, rel})) return 0;      // (somebody goes on writing)
        FuseNode& n = it->second;
        Talk& t = fuse_talk(m);
        const auto who = fuse_who();
        const std::string host = m.dir + rel;
        const FuseStamp now = fuse_stamp(host);
        const int fd = ::open(host.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0) return EIO;
        const std::unique_ptr<const int, void (*)(const int*)> close_it{&fd, [](const int* p) { ::close(*p); }};
        const auto size = static_cast<std::uint64_t>(now.size);
        const bool shorter = size < n.attr.size;
        const std::uint32_t how = O_WRONLY | (shorter && m.conn->truncates() ? O_TRUNC : 0);
        const auto& o = m.conn->ask(t, who, Op::open, n.id, bytes_of(OpenIn{how, 0}));
        if (o.error && o.error != ENOSYS) return o.error;
        const std::uint64_t fh = o.template as<OpenOut>().fh;
        const std::uint32_t chunk = std::min(m.conn->max_write(), kFuseChunk);
        int error = 0;
        std::string buf;
        for (std::uint64_t off = 0; off < size && !error; off += chunk) {
            for (std::size_t k = 0; k < kFuseAhead && off + k * chunk < size; ++k) {
                if (t.at + k < t.steps.size()) continue;      // sent already
                const std::uint64_t at = off + k * chunk;
                buf.resize(static_cast<std::size_t>(std::min<std::uint64_t>(chunk, size - at)));
                if (::pread(fd, buf.data(), buf.size(), static_cast<::off_t>(at)) != static_cast<::ssize_t>(buf.size())) return EIO;
                m.conn->want(t, k, who, Op::write, n.id,
                             bytes_of(WriteIn{fh, at, static_cast<std::uint32_t>(buf.size()), 0, 0, O_WRONLY, 0}) + buf);
            }
            const auto& w = m.conn->ask(t, who, Op::write, n.id);
            error = w.error ? w.error : w.template as<WriteOut>().size == 0 ? EIO : 0;
        }
        if (!error && shorter && !m.conn->truncates()) {
            SetattrIn sa{};
            sa.valid = kSetSize | 64 /*FATTR_FH*/;
            sa.fh = fh;
            sa.size = size;
            const auto& s = m.conn->ask(t, who, Op::setattr, n.id, bytes_of(sa));
            if (s.error && s.error != ENOSYS) error = s.error;
            else if (!s.error) n.attr = s.template as<AttrOut>().attr;
        }
        if (!error) {
            const auto& f = m.conn->ask(t, who, Op::flush, n.id, bytes_of(FlushIn{fh, 0, 0, 0}));
            if (f.error && f.error != ENOSYS) error = f.error;
        }
        m.conn->tell(who, Op::release, n.id, bytes_of(ReleaseIn{fh, O_WRONLY, 0, 0}));
        n.made = false;
        n.filled = true;
        n.stamp = now;
        n.until = {};       // its times are the daemon's to say
        call.pushed.insert({&m, rel});
        if (error) return error;
        fuse_anew(call, m, t);
    }
    // The call begins again, with nothing asked yet.
    [[noreturn]] static void fuse_anew(FuseCall& call, FuseMount& m, kernel::fuse::Talk& t) {
        m.conn->drop(t);
        call.known.clear();
        call.filling.clear();
        call.waits = 0;
        throw kernel::fuse::Waiting{};
    }
    // Has any process this file of ours open? (By the file: the names differ
    // from one mount namespace to another.)
    [[nodiscard]] bool fuse_held(const std::string& host) {
        bool open = false;
        if constexpr (requires { mem_.host_tid_of(0); }) {
            struct ::stat want{};
            if (::lstat(host.c_str(), &want) != 0) return false;
            k_.files().for_each_fd([&](std::int32_t pid, int fd, const std::string&) {
                if (open) return;
                const std::string link = "/proc/" + std::to_string(mem_.host_tid_of(pid)) + "/fd/" + std::to_string(fd);
                struct ::stat st{};
                open = ::stat(link.c_str(), &st) == 0 && st.st_dev == want.st_dev && st.st_ino == want.st_ino;
            });
        }
        return open;
    }

    // What is there, as the daemon has it: on a device of the mount's own (the
    // document portal tells its files from the user's by that).
    [[nodiscard]] wire::StatFields fuse_stat(const FuseMount& m, const std::string& rel, const FuseNode& n) {
        const auto ns = [](std::uint64_t s, std::uint32_t f) { return static_cast<std::int64_t>(s) * 1'000'000'000 + f; };
        const auto& a = n.attr;
        wire::StatFields h;
        h.mode = a.mode;
        h.dev = makedev(0, m.minor);
        h.ino = a.ino;
        h.nlink = a.nlink;
        h.rdev = a.rdev;
        h.size = a.size;
        h.blksize = a.blksize ? a.blksize : 4096;
        h.blocks = static_cast<std::int64_t>(a.blocks);
        h.atime_ns = ns(a.atime, a.atimensec);
        h.mtime_ns = ns(a.mtime, a.mtimensec);
        h.ctime_ns = ns(a.ctime, a.ctimensec);
        h.uid = ns_id(a.uid, false);
        h.gid = ns_id(a.gid, true);
        if (fuse_dirty(m, rel, n)) {     // written to here, not yet there
            const FuseStamp now = fuse_stamp(m.dir + rel);
            h.size = static_cast<std::uint64_t>(now.size);
            h.blocks = (now.size + 511) / 512;
            h.mtime_ns = now.sec * 1'000'000'000 + now.nsec;
        }
        return h;
    }

    // -- the gate ------------------------------------------------------------

    [[nodiscard]] kernel::fuse::Talk& fuse_talk(FuseMount& m) { return fuse_calls_[ids().tid].talks[&m]; }

    // Ahead of every call while something is mounted: ask what it needs asked.
    // An outcome is the call's; none lets it go its ordinary way.
    [[nodiscard]] std::optional<Outcome> fuse_gate(Sysno sc, const Regs& r) {
        if (const std::uint64_t v = k_.files().layout_version(); v != fuse_layout_) {
            fuse_layout_ = v;
            fuse_unmounted();
            if (fuse_mounts_.empty()) { fuse_calls_.clear(); return std::nullopt; }
        }
        const auto now = std::chrono::steady_clock::now();
        const std::int32_t tid = ids().tid;
        auto it = fuse_calls_.find(tid);
        const bool again = it != fuse_calls_.end() && it->second.nr == r.nr && std::equal(it->second.args.begin(), it->second.args.end(), r.arg.begin());
        if (it != fuse_calls_.end() && !again) fuse_call_done(it);
        if (!again) {
            if (fuse_calls_.size() > 256) {
                for (auto i = fuse_calls_.begin(); i != fuse_calls_.end();) {
                    if (now - i->second.since > std::chrono::minutes{5}) fuse_call_done(i++);
                    else ++i;
                }
            }
            it = fuse_calls_.try_emplace(tid).first;
            it->second.nr = r.nr;
            std::copy_n(r.arg.begin(), it->second.args.size(), it->second.args.begin());
            it->second.since = now;
        }
        for (auto& [m, t] : it->second.talks) t.at = 0;
        try {
            auto o = fuse_before(sc, r, it->second);
            fuse_call_done(it);
            return o;
        } catch (const kernel::fuse::Waiting&) {
            // most answers take a fraction of a millisecond
            const std::uint32_t n = it->second.waits++;
            return Virtualize::retry_after(n < 20 ? 50'000 : n < 100 ? 500'000 : 5'000'000);
        }
    }
    void fuse_call_done(typename std::map<std::int32_t, FuseCall>::iterator it) {
        for (auto& [m, t] : it->second.talks) m->conn->drop(t);
        fuse_calls_.erase(it);
    }

    // The path arguments of a call, the mounting ones included.
    [[nodiscard]] static PathArgs fuse_path_args(Sysno sc, const Regs& r) noexcept {
        switch (sc) {
            case Sysno::mount: return (r.arg[3] & 0x3000 /*MS_BIND, MS_MOVE*/) ? PathArgs{0, -1, 1, -1} : PathArgs{1};
            case Sysno::open_tree: return {1, 0};
            case Sysno::inotify_add_watch: return {1};
            default: return path_args(sc);
        }
    }

    [[nodiscard]] std::optional<Outcome> fuse_before(Sysno sc, const Regs& r, FuseCall& c) {
        using kernel::fuse::Op;
        switch (sc) {
            case Sysno::close: case Sysno::fsync: case Sysno::fdatasync: {
                const int fd = static_cast<int>(r.arg[0]);
                const auto p = fuse_at(std::string{k_.files().path_of_fd(fd)});
                const int e = p ? fuse_push(*p->m, p->rel) : 0;
                if (!e) return std::nullopt;
                if (sc != Sysno::close) return fuse_error(e);
                // closed all the same, and told
                k_.files().unbind_fd(fd);
                GuestCalls gc;
                gc.steps = {{Sysno::close, {r.arg[0], 0, 0, 0, 0, 0}}};
                gc.finish = [e](const std::vector<std::int64_t>&) { return -static_cast<std::int64_t>(e); };
                return gc;
            }
            case Sysno::dup2: case Sysno::dup3:
                // (the kernel closes what was there, and tells nobody how that went)
                if (r.arg[0] != r.arg[1])
                    if (const auto p = fuse_at(std::string{k_.files().path_of_fd(static_cast<int>(r.arg[1]))})) (void)fuse_push(*p->m, p->rel);
                return std::nullopt;
            case Sysno::exit_group: case Sysno::exit: case Sysno::close_range:
                fuse_push_all();
                return std::nullopt;
            case Sysno::execve: case Sysno::execveat:
                fuse_push_all();
                break;
            case Sysno::fstat: {
                const std::string g{k_.files().path_of_fd(static_cast<int>(r.arg[0]))};
                const auto p = fuse_at(g);
                if (!p) return std::nullopt;
                const auto s = fuse_show(c, *p->m, p->rel);
                return s.node ? std::optional<Outcome>{write_statbuf(uaddr(r.arg[1]), fuse_stat(*p->m, p->rel, *s.node))} : std::nullopt;
            }
            case Sysno::fchmod: case Sysno::fchown: {
                const auto p = fuse_at(std::string{k_.files().path_of_fd(static_cast<int>(r.arg[0]))});
                if (!p) return std::nullopt;
                const auto s = fuse_show(c, *p->m, p->rel);
                if (s.error) return fuse_error(s.error);
                return s.node ? fuse_set(sc, r, 0, *p, *s.node) : std::nullopt;
            }
            default: break;
        }
        const PathArgs a = fuse_path_args(sc, r);
        if (a.path < 0) return std::nullopt;
        std::string abs, abs2;
        FuseSeen one, two;
        const bool follow = path_args(sc).path < 0 || leaf_followed(sc, r);
        const auto p = fuse_reach(r, c, a.path, a.dirfd, follow, abs, one);
        if (p && !p->m->others && me().uids[3] != p->m->user) return eno(Errno::eacces);
        if (one.error) return fuse_error(one.error);
        const auto q = a.path2 < 0 ? std::nullopt : fuse_reach(r, c, a.path2, a.dirfd2, false, abs2, two);
        if (q && !q->m->others && me().uids[3] != q->m->user) return eno(Errno::eacces);
        if (two.error) return fuse_error(two.error);
        if (!p && !q) return std::nullopt;
        // (the ordinary way has the answer: EROFS, EXDEV)
        const auto fixed = [&](const auto& place, const std::string& g, const FuseSeen& s) {
            return place && (!s.node || fuse_changes(sc)) && k_.files().read_only(g);
        };
        if (fixed(p, abs, one) || fixed(q, abs2, two)) return std::nullopt;
        if (a.path2 >= 0) return p && q && p->m == q->m ? fuse_two(sc, r, *p, one, *q, two) : std::nullopt;
        return fuse_one(sc, r, a, abs, *p, one);
    }
    [[nodiscard]] static bool fuse_changes(Sysno sc) noexcept {
        switch (sc) {
            case Sysno::mkdir: case Sysno::mkdirat: case Sysno::mknod: case Sysno::mknodat: case Sysno::unlink:
            case Sysno::unlinkat: case Sysno::rmdir: case Sysno::symlink: case Sysno::symlinkat: case Sysno::chmod:
            case Sysno::fchmodat: case Sysno::fchmodat2: case Sysno::chown: case Sysno::lchown: case Sysno::fchownat:
            case Sysno::utime: case Sysno::utimes: case Sysno::utimensat: case Sysno::futimesat: case Sysno::truncate:
            case Sysno::rename: case Sysno::renameat: case Sysno::renameat2: case Sysno::link: case Sysno::linkat:
                return true;
            default: return false;
        }
    }
    void fuse_push_all() {
        std::vector<std::string> open;
        const std::int32_t pid = ids().pid;
        k_.files().for_each_fd_path_in(pid, [&](int, const std::string& p) { open.push_back(p); });
        std::ranges::sort(open);
        const auto dup = std::ranges::unique(open);
        open.erase(dup.begin(), dup.end());
        for (const std::string& g : open) if (const auto p = fuse_at(g)) (void)fuse_push(*p->m, p->rel);
    }

    // The place a path argument names, if that is on one of the mounts, with
    // everything on the way there made to show.
    [[nodiscard]] std::optional<FusePlace> fuse_reach(const Regs& r, FuseCall& c, int path, int dirfd, bool follow,
                                                      std::string& abs, FuseSeen& seen) {
        const std::string raw = null_path_arg(r, path) ? std::string{} : read_cstr(uaddr(r.arg[static_cast<std::size_t>(path)]));
        if (raw.empty() && dirfd < 0) return std::nullopt;
        Regs q = r;
        if (dirfd >= 0) q.arg[0] = r.arg[static_cast<std::size_t>(dirfd)];
        // "d/.." and "d/." are directories, whatever link leads to d
        const std::string_view leaf = std::string_view{raw}.substr(raw.rfind('/') + 1);
        follow = follow || leaf == ".." || leaf == ".";
        std::string last;
        std::optional<FusePlace> found;
        for (int round = 0; round < 40; ++round) {
            abs = raw.empty() ? std::string{k_.files().path_of_fd(static_cast<int>(q.arg[0]))} : resolve_raw(q, raw, dirfd >= 0, false);
            if (follow && !raw.empty()) abs = k_.files().resolve_links(abs);
            const auto p = fuse_at(abs);
            if (!p) return std::nullopt;
            found = p;
            seen = fuse_show(c, *p->m, p->rel);
            if (seen.error) return found;
            const bool on = seen.link || (follow && seen.node && S_ISLNK(seen.node->attr.mode));
            if (!on || p->rel == last) break;
            last = p->rel;      // the link is here now: it leads on
        }
        // written by a program that was killed before it could close it
        if (seen.node)
            if (const auto n = found->m->nodes.find(found->rel); n != found->m->nodes.end() && fuse_dirty(*found->m, found->rel, n->second) && !fuse_held(found->m->dir + found->rel))
                (void)fuse_push(*found->m, found->rel);
        return found;
    }

    // An entry a request made: known from now on, and made here by the call itself.
    void fuse_made(FuseMount& m, const std::string& rel, const kernel::fuse::Reply& r) {
        const auto o = r.template as<kernel::fuse::EntryOut>();
        FuseNode& n = m.nodes[rel];
        n = {};
        n.id = o.nodeid;
        n.attr = o.attr;
        n.made = S_ISREG(o.attr.mode);
    }

    [[nodiscard]] std::optional<Outcome> fuse_one(Sysno sc, const Regs& r, const PathArgs& a, const std::string& abs,
                                                  const FusePlace& p, const FuseSeen& s) {
        using namespace kernel::fuse;
        FuseMount& m = *p.m;
        Talk& t = fuse_talk(m);
        const auto who = fuse_who();
        const std::string name = name_of(std::string_view{p.rel}.substr(p.rel.rfind('/') + 1));
        const auto arg = [&](int i) { return static_cast<std::uint32_t>(r.arg[static_cast<std::size_t>(i)]); };
        const auto make = [&](Op op, const std::string& payload) -> std::optional<Outcome> {
            if (s.node || !s.parent) return std::nullopt;       // EEXIST, ENOENT
            const auto& o = m.conn->ask(t, who, op, s.parent, payload);
            if (o.error) return fuse_error(o.error);
            fuse_made(m, p.rel, o);
            return std::nullopt;
        };
        switch (sc) {
            case Sysno::stat: case Sysno::lstat: case Sysno::newfstatat: case Sysno::statx: {
                if (!s.node) return std::nullopt;
                const std::string raw = read_cstr(uaddr(r.arg[static_cast<std::size_t>(a.path)]));
                const bool empty_ok = (sc == Sysno::newfstatat && (r.arg[3] & 0x1000)) || (sc == Sysno::statx && (r.arg[2] & 0x1000));
                if ((raw.empty() && !empty_ok) || (raw.ends_with('/') && !S_ISDIR(s.node->attr.mode))) return std::nullopt;
                const auto h = fuse_stat(m, p.rel, *s.node);
                return sc == Sysno::statx ? write_statx(uaddr(r.arg[4]), h, abs)
                                          : write_statbuf(uaddr(r.arg[static_cast<std::size_t>(a.path) + 1]), h);
            }
            case Sysno::open: case Sysno::openat: case Sysno::openat2: case Sysno::creat: {
                std::uint64_t flags = 0, mode = 0;
                if (sc == Sysno::openat2) {
                    std::array<std::uint64_t, 2> how{};
                    if (!mem_.copy_in(uaddr(r.arg[2]), std::as_writable_bytes(std::span{how}))) return std::nullopt;
                    flags = how[0];
                    mode = how[1];
                } else if (sc == Sysno::creat) {
                    flags = wire::bits(wire::OpenFlag::creat) | wire::bits(wire::OpenFlag::wronly) | wire::bits(wire::OpenFlag::trunc);
                    mode = r.arg[1];
                } else {
                    flags = r.arg[static_cast<std::size_t>(a.path) + 1];
                    mode = r.arg[static_cast<std::size_t>(a.path) + 2];
                }
                if (wire::has_for(arch_, flags, wire::OpenFlag::path)) return std::nullopt;
                if (!s.node) {
                    if (!wire::has(flags, wire::OpenFlag::creat) || !s.parent) return std::nullopt;
                    const std::uint32_t mask = guest_umask(), bits = static_cast<std::uint32_t>(mode) & 07777u & ~mask;
                    const auto& o = m.conn->ask(t, who, Op::create, s.parent,
                                                bytes_of(CreateIn{O_CREAT | O_EXCL | O_RDWR, S_IFREG | bits, mask, 0}) + name);
                    if (o.error == ENOSYS) return make(Op::mknod, bytes_of(MknodIn{S_IFREG | bits, 0, mask, 0}) + name);
                    if (o.error) return fuse_error(o.error);
                    fuse_made(m, p.rel, o);
                    if (o.data.size() >= sizeof(EntryOut) + sizeof(OpenOut)) {
                        OpenOut f{};
                        std::memcpy(&f, o.data.data() + sizeof(EntryOut), sizeof f);
                        m.conn->tell(who, Op::release, m.nodes[p.rel].id, bytes_of(ReleaseIn{f.fh, O_RDWR, 0, 0}));
                    }
                    return std::nullopt;
                }
                if (S_ISDIR(s.node->attr.mode)) {
                    const int e = fuse_list(m, p.rel, s.node->id);
                    return e ? std::optional<Outcome>{fuse_error(e)} : std::nullopt;
                }
                if (wire::has(flags, wire::OpenFlag::trunc) && wire::writable(flags)) return std::nullopt;
                const int e = fuse_fill(m, p.rel, *s.node);
                // (one that may only be written to has nothing to show)
                return e && !(e == EACCES && (flags & 3u) == 1u) ? std::optional<Outcome>{fuse_error(e)} : std::nullopt;
            }
            case Sysno::execve: case Sysno::execveat: case Sysno::mount: case Sysno::open_tree: {
                if (!s.node) return std::nullopt;
                const int e = S_ISREG(s.node->attr.mode) ? fuse_fill(m, p.rel, *s.node) : 0;
                return e ? std::optional<Outcome>{fuse_error(e)} : std::nullopt;
            }
            case Sysno::mkdir: case Sysno::mkdirat: {
                const std::uint32_t mask = guest_umask();
                return make(Op::mkdir, bytes_of(MkdirIn{arg(a.path + 1) & 07777u & ~mask, mask}) + name);
            }
            case Sysno::mknod: case Sysno::mknodat: {
                const std::uint32_t mask = guest_umask(), mode = arg(a.path + 1);
                return make(Op::mknod, bytes_of(MknodIn{((mode & S_IFMT) ? mode : mode | S_IFREG) & ~mask, arg(a.path + 2), mask, 0}) + name);
            }
            case Sysno::symlink: case Sysno::symlinkat:
                return make(Op::symlink, name + name_of(read_cstr(uaddr(r.arg[0]))));
            case Sysno::unlink: case Sysno::unlinkat: case Sysno::rmdir: {
                const bool dir = sc == Sysno::rmdir || (sc == Sysno::unlinkat && (r.arg[2] & 0x200 /*AT_REMOVEDIR*/));
                if (!s.node || !s.parent || S_ISDIR(s.node->attr.mode) != dir) return std::nullopt;
                const auto& o = m.conn->ask(t, who, dir ? Op::rmdir : Op::unlink, s.parent, name);
                if (o.error) return fuse_error(o.error);
                fuse_forget(m, p.rel);
                if (dir) {       // whatever we still show in it is gone too
                    std::error_code ec;
                    for (const auto& e : std::filesystem::directory_iterator{m.dir + p.rel, ec}) std::filesystem::remove_all(e.path(), ec);
                }
                return std::nullopt;
            }
            case Sysno::chmod: case Sysno::fchmodat: case Sysno::fchmodat2: case Sysno::chown: case Sysno::lchown:
            case Sysno::fchownat: case Sysno::truncate: case Sysno::utimensat:
                return s.node ? fuse_set(sc, r, a.path, p, *s.node) : std::nullopt;
            default: return std::nullopt;
        }
    }

    // chmod, chown, truncate and utimensat are the daemon's to do.
    [[nodiscard]] std::optional<Outcome> fuse_set(Sysno sc, const Regs& r, int path, const FusePlace& p, FuseNode& n) {
        using namespace kernel::fuse;
        const auto arg = [&](int i) { return static_cast<std::uint32_t>(r.arg[static_cast<std::size_t>(path + i)]); };
        SetattrIn s{};
        switch (sc) {
            case Sysno::chmod: case Sysno::fchmod: case Sysno::fchmodat: case Sysno::fchmodat2:
                s.valid = kSetMode;
                s.mode = (n.attr.mode & S_IFMT) | (arg(1) & 07777u);
                break;
            case Sysno::truncate:
                if (static_cast<std::int64_t>(r.arg[1]) < 0) return std::nullopt;
                s.valid = kSetSize;
                s.size = r.arg[1];
                break;
            case Sysno::utimensat: {
                constexpr std::int64_t kNow = 0x3fffffff, kOmit = 0x3ffffffe;
                std::array<std::int64_t, 4> v{0, kNow, 0, kNow};
                if (r.arg[2] && !mem_.copy_in(uaddr(r.arg[2]), std::as_writable_bytes(std::span{v}))) return eno(Errno::efault);
                ::timespec now{};
                (void)::clock_gettime(CLOCK_REALTIME, &now);
                for (const std::size_t i : {0u, 2u}) {
                    if (v[i + 1] == kNow) { v[i] = now.tv_sec; v[i + 1] = now.tv_nsec; }
                    else if (v[i + 1] == kOmit) continue;
                    else if (v[i + 1] < 0 || v[i + 1] > 999'999'999) return eno(Errno::einval);
                    s.valid |= i ? kSetMtime : kSetAtime;
                }
                s.atime = static_cast<std::uint64_t>(v[0]);
                s.atimensec = static_cast<std::uint32_t>(v[1]);
                s.mtime = static_cast<std::uint64_t>(v[2]);
                s.mtimensec = static_cast<std::uint32_t>(v[3]);
                if (!s.valid) return val(0);
                break;
            }
            default:
                s.uid = arg(1);
                s.gid = arg(2);
                s.valid = (s.uid != ~0u ? kSetUid : 0u) | (s.gid != ~0u ? kSetGid : 0u);
                if (!s.valid) return val(0);
                break;
        }
        // what was written here is older than this
        if (const int e = fuse_push(*p.m, p.rel)) return fuse_error(e);
        Talk& t = fuse_talk(*p.m);
        const auto& o = p.m->conn->ask(t, fuse_who(), Op::setattr, n.id, bytes_of(s));
        if (o.error) return fuse_error(o.error);
        const auto now = o.template as<AttrOut>();
        n.made = false;
        if (sc == Sysno::truncate && n.filled) {      // whoever has it open sees it too
            const std::string host = p.m->dir + p.rel;
            (void)::truncate(host.c_str(), static_cast<::off_t>(s.size));
            n.stamp = fuse_stamp(host);
            n.attr = now.attr;
        }
        (void)fuse_apply(*p.m, t, p.rel, n.id, now.attr, fuse_span(now.attr_valid, now.attr_valid_nsec));
        return val(0);
    }

    [[nodiscard]] std::optional<Outcome> fuse_two(Sysno sc, const Regs& r, const FusePlace& p, const FuseSeen& one,
                                                  const FusePlace& q, const FuseSeen& two) {
        using namespace kernel::fuse;
        FuseMount& m = *p.m;
        if (!one.node || !one.parent || !two.parent) return std::nullopt;
        Talk& t = fuse_talk(m);
        const auto who = fuse_who();
        const std::string from = name_of(std::string_view{p.rel}.substr(p.rel.rfind('/') + 1)),
                          to = name_of(std::string_view{q.rel}.substr(q.rel.rfind('/') + 1));
        if (sc == Sysno::link || sc == Sysno::linkat) {
            if (two.node || S_ISDIR(one.node->attr.mode)) return std::nullopt;
            const auto& o = m.conn->ask(t, who, Op::link, two.parent, bytes_of(LinkIn{one.node->id}) + to);
            return o.error ? std::optional<Outcome>{fuse_error(o.error)} : std::nullopt;
        }
        const std::uint64_t flags = sc == Sysno::renameat2 ? r.arg[4] : 0;
        if (p.rel == q.rel || ((flags & 1) && two.node)) return std::nullopt;
        if (flags & ~std::uint64_t{1}) return eno(Errno::einval);      // (as a daemon without RENAME2)
        const bool dir = S_ISDIR(one.node->attr.mode);
        if (two.node && S_ISDIR(two.node->attr.mode) != dir) return std::nullopt;
        if (const int e = fuse_push(m, p.rel)) return fuse_error(e);
        const auto& o = m.conn->ask(t, who, Op::rename, one.parent, bytes_of(RenameIn{two.parent}) + from + to);
        if (o.error) return fuse_error(o.error);
        fuse_remove(m, q.rel);
        std::vector<std::pair<std::string, FuseNode>> moved;
        for (auto i = m.nodes.lower_bound(p.rel); i != m.nodes.end() && i->first.starts_with(p.rel); ++i)
            if (i->first.size() == p.rel.size() || i->first[p.rel.size()] == '/')
                moved.emplace_back(q.rel + i->first.substr(p.rel.size()), i->second);
        fuse_forget(m, p.rel);
        for (auto& [k, n] : moved) m.nodes[k] = std::move(n);
        return std::nullopt;
    }
#endif
