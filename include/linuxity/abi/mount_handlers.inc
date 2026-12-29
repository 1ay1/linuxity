// linuxity/abi/mount_handlers.inc
//
// Included INSIDE class Syscalls (syscall.hpp): mounts. Nothing is mounted on
// the host. A guest's mount changes its mount table (kernel/mount_table.hpp),
// which every path lookup goes through: a tmpfs is a scratch directory, a
// bind names the source's host directory, proc and its kind are linuxity's
// own. Both APIs are here, mount(2) and the fd-based one (fsopen, open_tree,
// move_mount), over the same table.
//
// A filesystem that needs a real device or driver (ext4, overlay) can't be
// made. Mounting one is accepted and remembered, so init scripts carry on and
// the matching umount works; the directory stays as it was.
#include "linuxity/host/win_posix.hpp"

private:
    std::set<std::string> paper_mounts_;

    // What fsopen, fspick and fsconfig build up, by the number in the name
    // their fd is bound to ("fscontext:[N]").
    struct FsContext {
        std::string type, source;
        std::vector<std::pair<std::string, std::string>> opts;
        bool ro{false};
        bool created{false};
        std::string picked;     // fspick: the mount to reconfigure
    };
    std::map<std::uint64_t, FsContext> fs_contexts_;
    std::uint64_t next_fs_context_{1};

    [[nodiscard]] static bool known_fs_type(std::string_view t) noexcept {
        return makes_fs(t) || t == "ext4" || t == "overlay" || t == "bind" || t == "none";
    }
    // The ones that really appear.
    [[nodiscard]] static bool makes_fs(std::string_view t) noexcept {
        return t == "proc" || t == "sysfs" || t == "tmpfs" || t == "ramfs" ||
               t == "devtmpfs" || t == "devpts" || t == "mqueue";
    }
    [[nodiscard]] bool may_mount() { return creds::capable(me(), 21 /*CAP_SYS_ADMIN*/); }

    // Does a mount option exist for this filesystem? (fsconfig says EINVAL.)
    [[nodiscard]] static bool known_mount_opt(std::string_view type, std::string_view key) noexcept {
        const auto in = [&](std::initializer_list<std::string_view> l) { return std::ranges::find(l, key) != l.end(); };
        if (type == "tmpfs" || type == "devtmpfs")
            return in({"size", "nr_blocks", "nr_inodes", "mode", "uid", "gid", "huge", "mpol", "inode32",
                       "inode64", "noswap", "quota", "usrquota", "grpquota"});
        if (type == "ramfs") return key == "mode";
        if (type == "proc") return in({"hidepid", "gid", "subset"});
        if (type == "devpts") return in({"uid", "gid", "mode", "ptmxmode", "newinstance", "max"});
        return !makes_fs(type);
    }

    // The options of a mount, "k=v,k2".
    [[nodiscard]] static std::vector<std::pair<std::string, std::string>> split_opts(std::string_view s) {
        std::vector<std::pair<std::string, std::string>> v;
        while (!s.empty()) {
            const auto c = s.find(',');
            const std::string_view one = s.substr(0, c);
            const auto eq = one.find('=');
            if (!one.empty())
                v.emplace_back(std::string{one.substr(0, eq)}, eq == one.npos ? std::string{} : std::string{one.substr(eq + 1)});
            if (c == s.npos) break;
            s.remove_prefix(c + 1);
        }
        return v;
    }

    struct NewFs {
        typename kernel::FileNamespace::Tree tree;
        std::uint32_t mode{0755}, uid{0}, gid{0};
        bool scratch{false};
        Errno error{Errno::ok};
    };
    [[nodiscard]] NewFs make_fs(const std::string& type, std::string source,
                                const std::vector<std::pair<std::string, std::string>>& opts) {
        auto& fs = k_.files();
        NewFs n;
        if (source.empty()) source = "none";
        if (type == "tmpfs" || type == "ramfs") {
            std::string dir = host::tmp_path("linuxity-tmpfs-" + std::to_string(::getpid()) + "-XXXXXX");
            if (!::mkdtemp(dir.data())) { n.error = Errno::enospc; return n; }
            // its root is 1777 (ramfs: 755) and the mounter's unless asked otherwise
            n.mode = type == "tmpfs" ? 01777u : 0755u;
            n.uid = me().uids[3];
            n.gid = me().gids[3];
            for (const auto& [k, v] : opts) {
                if (k == "mode") n.mode = static_cast<std::uint32_t>(std::strtoul(v.c_str(), nullptr, 8)) & 07777u;
                if (k == "uid") n.uid = static_cast<std::uint32_t>(std::strtoul(v.c_str(), nullptr, 10));
                if (k == "gid") n.gid = static_cast<std::uint32_t>(std::strtoul(v.c_str(), nullptr, 10));
            }
            (void)::chmod(dir.c_str(), static_cast<mode_t>(n.mode | 0700u));
            n.scratch = true;
            n.tree = fs.new_scratch(std::move(dir), type, std::move(source));
            return n;
        }
#if defined(__linux__)
        // the mounter's IPC namespace's queues, whoever looks at them later
        if (type == "mqueue") {
            const std::uint64_t ns = me().ns[kernel::NsKind::ipc];
            if (ns) mq_sweep_.used = true;
            n.tree = fs.new_produced(
                [ns, prefix = mq_host_name(ns, {}), &procs = k_.procs()](std::string_view abs) {
                    return vfs::mqueue_node(abs, "/dev/mqueue", prefix,
                                            [ns](std::string_view name) { return mq_host_name(ns, name); },
                                            ns && !procs.ns_in_use(kernel::NsKind::ipc, ns));
                },
                "/dev/mqueue", type, std::move(source));
            if (n.tree.empty()) n.error = Errno::enodev;
            return n;
        }
#endif
        const char* origin = type == "proc" ? "/proc" : type == "sysfs" ? "/sys" : type == "devpts" ? "/dev/pts"
                           : type == "devtmpfs" ? "/dev" : "";
        n.tree = fs.new_like(origin, type, std::move(source));
        if (n.tree.empty()) n.error = Errno::enodev;
        return n;
    }
    // Its root's mode and owner, once it has a path.
    void own_new_fs(const NewFs& n, const std::string& at) {
        if (!n.scratch) return;
        auto& meta = k_.files().meta();
        if ((n.mode & 0700u) != 0700u) meta.set_mode(at, n.mode);
        if (n.uid || n.gid) meta.set_owner(at, n.uid, n.gid);
    }

    // The path a mount call names, symlinks followed unless told not to.
    [[nodiscard]] Result<std::string> mount_path(const Regs& r, std::uint64_t dirfd, std::uint64_t ptr, bool follow,
                                                 bool empty_ok) {
        if (ptr == 0 && !empty_ok) return err<std::string>(Errno::efault);
        const std::string raw = ptr ? read_cstr(uaddr(ptr)) : std::string{};
        const int fd = static_cast<std::int32_t>(dirfd);
        auto& fs = k_.files();
        if (raw.empty()) {
            if (!empty_ok) return err<std::string>(Errno::enoent);
            if (fd == wire::kAtFdCwd) return ok(std::string{fs.cwd()});
            const std::string_view p = fs.path_of_fd(fd);
            if (p.empty()) return err<std::string>(Errno::ebadf);
            return ok(std::string{p});
        }
        const bool relative = raw.front() != '/' && fd != wire::kAtFdCwd;
        if (relative && fs.path_of_fd(fd).empty()) return err<std::string>(host_fd_open(fd) ? Errno::enotdir : Errno::ebadf);
        Regs at = r;
        at.arg[0] = dirfd;
        std::string abs = resolve_raw(at, raw, /*at=*/true, follow);
        // /proc/self/fd/N is the file open there (bubblewrap mounts by it)
        if (const int held = follow ? magic_fd_of(abs) : -1; held >= 0) {
            const std::string_view p = fs.path_of_fd(held);
            if (p.empty()) return err<std::string>(Errno::enoent);
            // ...unless that is itself such a link, held by O_PATH|O_NOFOLLOW:
            // nothing mounts on those (they go when the fd does)
            if (magic_fd_of(std::string{p}) >= 0) return err<std::string>(Errno::enoent);
            abs = std::string{p};
        } else if (follow) {
            abs = fs.canonical(abs);
        } else if (const auto slash = abs.rfind('/'); slash != std::string::npos && slash != 0) {
            const std::string dir = fs.canonical(abs.substr(0, slash));
            abs = (dir == "/" ? std::string{} : dir) + abs.substr(slash);
        }
        const auto pc = fs.classify(abs, false, follow);
        if (pc.realm == kernel::Realm2::absent) return err<std::string>(pc.error);
        if (pc.realm == kernel::Realm2::host_backed) {
            struct ::stat st{};
            if (::lstat(pc.host_path.c_str(), &st) != 0) return err<std::string>(errno == ENOTDIR ? Errno::enotdir : Errno::enoent);
        }
        return ok(std::move(abs));
    }
    // A namespace's file, to be mounted: it stands for that namespace from
    // then on, whatever becomes of the process. Empty: it is no such file.
    [[nodiscard]] kernel::FileNamespace::Tree ns_tree(const Regs& r, std::uint64_t dirfd, std::uint64_t ptr) {
        const std::string raw = ptr ? read_cstr(uaddr(ptr)) : std::string{};
        if (raw.empty()) return {};
        Regs at = r;
        at.arg[0] = dirfd;
        const std::string abs = resolve_raw(at, raw, /*at=*/true, true);
        if (abs.find("/ns/") == std::string::npos) return {};
        const auto ns = ns_at(abs);
        if (!ns) return {};
        return k_.files().new_produced(
            [id = ns->id](std::string_view) -> Result<kernel::VirtualFile> {
                kernel::VirtualFile vf;
                vf.ino = id;
                return ok(std::move(vf));
            },
            std::string{kNsMounts} + ns->text(), "nsfs", "nsfs");
    }
    [[nodiscard]] bool mount_path_is_dir(const std::string& abs) {
        const auto pc = k_.files().classify(abs);
        if (pc.realm == kernel::Realm2::host_backed) {
            struct ::stat st{};
            return ::stat(pc.host_path.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
        }
        const auto vf = k_.files().produce(pc.virtual_path.empty() ? abs : pc.virtual_path);
        return vf && vf->is_dir;
    }
    // The initial namespace's own mounts are every process's root and /proc:
    // a remount of one is accepted and changes nothing.
    [[nodiscard]] bool fixed_mount(const std::string& at) {
        const auto& t = k_.files().mount_table();
        const auto* m = t.at(at);
        return m && !m->guest && t.selected() == 0;
    }

    // mount(2)'s MS_ flags as mount attributes.
    [[nodiscard]] static std::uint32_t attrs_of_ms(std::uint64_t f) noexcept {
        namespace a = kernel::mnt_attr;
        std::uint32_t v = static_cast<std::uint32_t>(f & 0xf);   // rdonly nosuid nodev noexec: the same bits
        if (f & 0x400) v |= a::kNoatime;
        if (f & 0x800) v |= a::kNodiratime;
        if (f & 0x1000000) v = (v & ~a::kAtime) | a::kStrictatime;
        if (f & 0x100) v |= a::kNosymfollow;
        return v;
    }

    [[nodiscard]] Outcome do_mount(const Regs& r) {
        constexpr std::uint64_t kRemount = 0x20, kBind = 0x1000, kMove = 0x2000, kRec = 0x4000,
                                kUnbindable = 0x20000, kPrivate = 0x40000, kSlave = 0x80000, kShared = 0x100000,
                                kPropagation = kUnbindable | kPrivate | kSlave | kShared;
        auto& fs = k_.files();
        // the kernel copies its arguments in before it asks who is calling
        const std::string type = r.arg[2] ? read_string(uaddr(r.arg[2])) : std::string{};
        std::uint64_t f = r.arg[3];
        if ((f & 0xffff0000u) == 0xc0ed0000u) f &= 0xffff;   // MS_MGC_VAL
        const auto tgt = mount_path(r, static_cast<std::uint64_t>(wire::kAtFdCwd), r.arg[1], true, false);
        if (!tgt) return eno(tgt.error());
        if (!may_mount()) return eno(Errno::eperm);

        if (f & kRemount) {
            if (fixed_mount(*tgt) || paper_mounts_.count(*tgt)) return val(0);
            // MS_BIND changes the mount, a plain remount the filesystem; with
            // one mount of each the two are the same
            std::uint32_t clear = 0x1ff & ~kernel::mnt_attr::kIdmap;
            clear |= kernel::mnt_attr::kNosymfollow;
            return eno_or_ok(fs.set_mount_attrs(*tgt, attrs_of_ms(f), clear, false));
        }
        if ((f & kBind) == 0 && (f & kPropagation)) {
            const std::uint64_t kind = f & kPropagation;
            // one of them, with nothing but MS_REC and MS_SILENT
            if ((kind & (kind - 1)) || (f & ~(kPropagation | kRec | 0x8000))) return eno(Errno::einval);
            if (paper_mounts_.count(*tgt)) return val(0);
            using P = kernel::Propagation;
            return eno_or_ok(fs.set_propagation(*tgt, kind == kShared ? P::shared : kind == kSlave ? P::slave
                                                    : kind == kPrivate ? P::priv : P::unbindable, f & kRec));
        }
        if (f & (kBind | kMove)) {
            if (f & kBind)
                if (auto ns = ns_tree(r, static_cast<std::uint64_t>(wire::kAtFdCwd), r.arg[0]); !ns.empty())
                    return mount_path_is_dir(*tgt) ? eno(Errno::enotdir) : eno_or_ok(fs.attach_tree(std::move(ns), *tgt));
            const auto src = mount_path(r, static_cast<std::uint64_t>(wire::kAtFdCwd), r.arg[0], true, false);
            if (!src) return eno(src.error() == Errno::efault ? Errno::einval : src.error());
            if (mount_path_is_dir(*src) != mount_path_is_dir(*tgt)) return eno(Errno::enotdir);
            if (f & kMove) {
                if (paper_mounts_.erase(*src)) { paper_mounts_.insert(*tgt); return val(0); }
                return eno_or_ok(fs.move_mount(*src, *tgt));
            }
            auto tree = fs.copy_tree(*src, f & kRec);
            if (tree.empty()) return eno(Errno::einval);
            return eno_or_ok(fs.attach_tree(std::move(tree), *tgt));
        }
        if (type.empty()) return eno(Errno::einval);
#if defined(__linux__)
        if (fuse_type(type))
            return fuse_mount(*tgt, type, r.arg[0] ? read_string(uaddr(r.arg[0])) : std::string{},
                              r.arg[4] ? read_string(uaddr(r.arg[4])) : std::string{}, attrs_of_ms(f));
#endif
        if (!known_fs_type(type)) return eno(Errno::enodev);
        if (!makes_fs(type)) { paper_mounts_.insert(*tgt); return val(0); }
        if (!mount_path_is_dir(*tgt)) return eno(Errno::enotdir);
        NewFs n = make_fs(type, r.arg[0] ? read_string(uaddr(r.arg[0])) : std::string{},
                          split_opts(r.arg[4] ? read_string(uaddr(r.arg[4])) : std::string{}));
        if (n.error != Errno::ok) { paper_mounts_.insert(*tgt); return val(0); }
        n.tree.front().attrs = attrs_of_ms(f);
        const NewFs facts{{}, n.mode, n.uid, n.gid, n.scratch};
        if (const Errno e = fs.attach_tree(std::move(n.tree), *tgt); e != Errno::ok) return eno(e);
        own_new_fs(facts, *tgt);
        return val(0);
    }
    [[nodiscard]] static Outcome eno_or_ok(Errno e) { return e == Errno::ok ? val(0) : eno(e); }

    // Does some process sit in, or hold a file of, the mount at `at`? The
    // tables name what it had open; /proc says whether it still does.
    [[nodiscard]] bool mount_in_use(const std::string& at) {
        bool busy = false;
#if defined(__linux__)
        if constexpr (requires { mem_.host_tid_of(0); }) {
            const auto& table = k_.files().mount_table();
            const auto* m = table.at(at);
            if (!m || m->host_base.empty()) return false;
            k_.files().for_each_use(at, [&](std::int32_t pid, int fd) {
                if (busy || k_.procs().ns_of(pid)[kernel::NsKind::mnt] != table.selected()) return;
                const auto* p = k_.procs().find(pid);
                const int host = mem_.host_tid_of(pid);
                if (!p || p->state == 'Z' || host <= 0) return;
                // its directory too: one entered before the mount went on
                // top is the directory underneath, which keeps nothing busy
                std::array<char, 4096> buf{};
                const std::string link = "/proc/" + std::to_string(host) + (fd < 0 ? std::string{"/cwd"} : "/fd/" + std::to_string(fd));
                const auto n = ::readlink(link.c_str(), buf.data(), buf.size());
                const std::string_view file{buf.data(), n > 0 ? static_cast<std::size_t>(n) : 0};
                busy = !file.empty() && (std::remove_cvref_t<decltype(table)>::under(file, m->host_base) ||
                                         (!m->upper.empty() && std::remove_cvref_t<decltype(table)>::under(file, m->upper)));
            });
        }
#endif
        return busy;
    }

    [[nodiscard]] Outcome do_umount(const Regs& r) {
        constexpr std::uint64_t kDetach = 2, kExpire = 4, kNofollow = 8;
        const std::uint64_t f = r.arg[1];
        if (f & ~std::uint64_t{0xf}) return eno(Errno::einval);
        if ((f & kExpire) && (f & (kDetach | 1))) return eno(Errno::einval);
        const auto tgt = mount_path(r, static_cast<std::uint64_t>(wire::kAtFdCwd), r.arg[0], !(f & kNofollow), false);
        if (!tgt) return eno(tgt.error());
        if (!may_mount()) return eno(Errno::eperm);
        auto& fs = k_.files();
        if (paper_mounts_.erase(*tgt)) return val(0);
        if (!fs.is_mount_point(*tgt)) return eno(Errno::einval);
        if (fixed_mount(*tgt)) return val(0);
        if (!(f & kDetach) && mount_in_use(*tgt)) return eno(Errno::ebusy);
        std::vector<std::int32_t> pids;
        if (f & kDetach) {
            const auto mns = me().ns[kernel::NsKind::mnt];
            for (const std::int32_t p : k_.procs().pids())
                if (k_.procs().ns_of(p)[kernel::NsKind::mnt] == mns) pids.push_back(p);
        }
        return eno_or_ok(fs.umount_guest(*tgt, f & kDetach, pids));
    }

    // pivot_root(new_root, put_old), on our mount table. Only inside a mount
    // namespace of the guest's own; elsewhere it is the host's root.
    [[nodiscard]] Outcome do_pivot_root(const Regs& r) {
        const auto mns = me().ns[kernel::NsKind::mnt];
        if (!mns || !may_mount()) return eno(Errno::eperm);
        std::array<std::string, 2> at;
        for (std::size_t i = 0; i < 2; ++i) {
            auto p = mount_path(r, static_cast<std::uint64_t>(wire::kAtFdCwd), r.arg[i], true, false);
            if (!p) return eno(p.error());
            if (!mount_path_is_dir(*p)) return eno(Errno::enotdir);
            at[i] = std::move(*p);
        }
        std::vector<std::int32_t> pids;
        for (const std::int32_t p : k_.procs().pids())
            if (k_.procs().ns_of(p)[kernel::NsKind::mnt] == mns) pids.push_back(p);
        return eno_or_ok(k_.files().pivot_root(at[0], at[1], pids));
    }

    // -- the fd-based API ---------------------------------------------------
    // An fd the guest gets for `path`: O_PATH on its host file, or on a
    // stand-in of the same kind for one of our virtual ones. What it means is
    // the name it is bound to.
    [[nodiscard]] Outcome give_path_fd(const std::string& path, bool cloexec) {
        const auto pc = k_.files().classify(path);
        GuestCalls gc;
        gc.strings = {pc.realm == kernel::Realm2::host_backed ? pc.host_path
                      : mount_path_is_dir(path) ? std::string{"/"} : std::string{"/dev/null"}};
        std::uint64_t flags = wire::open_flag_for(arch_, wire::OpenFlag::path);
        if (cloexec) flags |= wire::open_flag_for(arch_, wire::OpenFlag::cloexec);
        gc.steps = {{Sysno::openat, {static_cast<std::uint64_t>(wire::kAtFdCwd), GuestCalls::str0, flags, 0, 0, 0}}};
        gc.before_resume = [this, path](std::int64_t fd) {
            if (fd >= 0) k_.files().bind_fd(static_cast<int>(fd), path);
        };
        return gc;
    }

    std::string last_tree_;     // what the open_tree(OPEN_TREE_CLONE) just made is kept as
    [[nodiscard]] Outcome do_open_tree(const Regs& r) {
        last_tree_.clear();
        constexpr std::uint64_t kClone = 1, kCloexec = 0x80000, kNofollow = 0x100, kNoAuto = 0x800, kEmpty = 0x1000,
                                kRecursive = 0x8000;
        const auto f = static_cast<std::uint32_t>(r.arg[2]);
        if (f & ~(kClone | kCloexec | kNofollow | kNoAuto | kEmpty | kRecursive)) return eno(Errno::einval);
        if ((f & (kRecursive | kClone)) == kRecursive) return eno(Errno::einval);
        if ((f & kClone) && !may_mount()) return eno(Errno::eperm);
        if ((f & kClone) && !(f & kNofollow))
            if (auto ns = ns_tree(r, r.arg[0], r.arg[1]); !ns.empty()) {
                last_tree_ = k_.files().keep_detached(std::move(ns));
                return give_path_fd(last_tree_, f & kCloexec);
            }
        auto path = mount_path(r, r.arg[0], r.arg[1], !(f & kNofollow), f & kEmpty);
        if (!path) return eno(path.error());
        if (f & kClone) {
            auto tree = k_.files().copy_tree(*path, f & kRecursive);
            if (tree.empty()) return eno(Errno::einval);
            path = k_.files().keep_detached(std::move(tree));
            last_tree_ = *path;
        }
        return give_path_fd(*path, f & kCloexec);
    }

    [[nodiscard]] Outcome do_move_mount(const Regs& r) {
        constexpr std::uint64_t kFSymlinks = 1, kFEmpty = 4, kTSymlinks = 0x10, kTEmpty = 0x40, kSetGroup = 0x100,
                                kBeneath = 0x200, kAll = 0x377;
        const auto f = static_cast<std::uint32_t>(r.arg[4]);
        if (!may_mount()) return eno(Errno::eperm);
        if (f & ~kAll) return eno(Errno::einval);
        if ((f & (kSetGroup | kBeneath)) == (kSetGroup | kBeneath)) return eno(Errno::einval);
        auto& fs = k_.files();
        // a filesystem that exists on paper only
        const std::string_view held = fs.path_of_fd(static_cast<std::int32_t>(r.arg[0]));
        const bool paper = held.starts_with("papermount:") && empty_cstr_arg(r, 1);
        Result<std::string> from = paper ? ok(std::string{}) : mount_path(r, r.arg[0], r.arg[1], f & kFSymlinks, f & kFEmpty);
        if (!from) return eno(from.error());
        const auto to = mount_path(r, r.arg[2], r.arg[3], f & kTSymlinks, f & kTEmpty);
        if (!to) return eno(to.error());
        if (paper) { paper_mounts_.insert(*to); return val(0); }
        if (f & kSetGroup) return eno_or_ok(fs.join_mount_group(*from, *to));
        if (!fs.is_mount_point(*from)) return eno(Errno::einval);
        if (mount_path_is_dir(*from) != mount_path_is_dir(*to)) return eno(Errno::enotdir);
        return eno_or_ok(fs.move_mount(*from, *to, f & kBeneath));
    }

    [[nodiscard]] FsContext* fs_context(std::uint64_t fd, Errno& why) {
        const std::string_view name = k_.files().path_of_fd(static_cast<std::int32_t>(fd));
        why = Errno::einval;
        if (name.starts_with("fscontext:[")) {
            const auto it = fs_contexts_.find(std::strtoull(name.data() + 11, nullptr, 10));
            if (it != fs_contexts_.end()) return &it->second;
        }
#if defined(__linux__)
        struct ::stat st{};
        if (name.empty() && host_fstat(static_cast<std::int32_t>(fd), st) != Errno::ok) why = Errno::ebadf;
#endif
        return nullptr;
    }
    // The context's fd: an epoll one, whose reads fail. (Its messages are
    // read until that fails; we have none.)
    [[nodiscard]] Outcome give_fs_context(FsContext c, bool cloexec) {
        const std::uint64_t n = next_fs_context_++;
        if (fs_contexts_.size() > 256) fs_contexts_.erase(fs_contexts_.begin());   // closes aren't reported here
        fs_contexts_.emplace(n, std::move(c));
        return give_named_fd("fscontext:[" + std::to_string(n) + "]", cloexec);
    }
    [[nodiscard]] Outcome give_named_fd(std::string name, bool cloexec) {
        GuestCalls gc;
        gc.steps = {{Sysno::epoll_create1, {cloexec ? 0x80000u : 0u, 0, 0, 0, 0, 0}}};
        gc.before_resume = [this, name = std::move(name)](std::int64_t fd) {
            if (fd >= 0) k_.files().bind_fd(static_cast<int>(fd), name);
        };
        return gc;
    }

    [[nodiscard]] Outcome do_fsopen(const Regs& r) {
        if (!may_mount()) return eno(Errno::eperm);
        if (r.arg[1] & ~std::uint64_t{1}) return eno(Errno::einval);
        if (bad_cstr(r, 0)) return eno(Errno::efault);
        FsContext c;
        c.type = read_string(uaddr(r.arg[0]));
        if (c.type == "bind" || c.type == "none" || !(known_fs_type(c.type) || listed_fs_type(c.type)))
            return eno(Errno::enodev);
        return give_fs_context(std::move(c), r.arg[1] & 1);
    }
    // Is it in the guest's /proc/filesystems? Opening a context takes no
    // more than the name being registered; only making the filesystem
    // looks for its device.
    [[nodiscard]] bool listed_fs_type(std::string_view type) {
        if (type.empty() || type.find_first_of("\t\n") != std::string_view::npos) return false;
        const std::string line = "\t" + std::string{type} + "\n";
#if defined(__linux__)
        // (on Linux the file the guest reads is the host kernel's own list)
        if (std::FILE* f = host::fopen_cloexec("/proc/filesystems", "r")) {
            std::string all(8192, '\0');
            all.resize(std::fread(all.data(), 1, all.size(), f));
            std::fclose(f);
            if (all.find(line) != std::string::npos) return true;
        }
#endif
        const auto vf = k_.files().produce("/proc/filesystems");
        if (!vf) return false;
        const std::string_view all{reinterpret_cast<const char*>(vf->bytes.data()), vf->bytes.size()};
        return all.find(line) != std::string_view::npos;
    }

    [[nodiscard]] Outcome do_fspick(const Regs& r) {
        if (!may_mount()) return eno(Errno::eperm);
        const auto f = static_cast<std::uint32_t>(r.arg[2]);
        if (f & ~0xfu) return eno(Errno::einval);
        const auto at = mount_path(r, r.arg[0], r.arg[1], !(f & 2), f & 8);
        if (!at) return eno(at.error());
        const auto* m = k_.files().mount_table().at(*at);
        if (!m) return eno(Errno::einval);
        FsContext c;
        c.type = m->fstype;
        c.source = m->source;
        c.ro = m->ro();
        c.created = true;
        c.picked = *at;
        return give_fs_context(std::move(c), f & 1);
    }

    [[nodiscard]] Outcome do_fsconfig(const Regs& r) {
        enum : std::uint32_t { set_flag, set_string, set_binary, set_path, set_path_empty, set_fd, create, reconfigure, create_excl };
        const auto cmd = static_cast<std::uint32_t>(r.arg[1]);
        const bool key = r.arg[2] != 0, value = r.arg[3] != 0;
        const auto aux = static_cast<std::int32_t>(r.arg[4]);
        if (static_cast<std::int32_t>(r.arg[0]) < 0) return eno(Errno::einval);
        bool good = false;
        switch (cmd) {
            case set_flag:       good = key && !value && !aux; break;
            case set_string:     good = key && value && !aux; break;
            case set_binary:     good = key && value && aux > 0 && aux <= 1024 * 1024; break;
            case set_path: case set_path_empty: good = key && value && (aux == wire::kAtFdCwd || aux >= 0); break;
            case set_fd:         good = key && !value && aux >= 0; break;
            case create: case create_excl: case reconfigure: good = !key && !value && !aux; break;
            default: return eno(Errno::enotsup);
        }
        if (!good) return eno(Errno::einval);
        Errno why{};
        FsContext* c = fs_context(r.arg[0], why);
        if (!c) return eno(why);
        switch (cmd) {
            case create: case create_excl:
                if (c->created) return eno(Errno::ebusy);
                if (!may_mount()) return eno(Errno::eperm);
                // a disk filesystem is made from a block device, and there are none
                if (!known_fs_type(c->type)) return eno(c->source.empty() ? Errno::einval : Errno::enotblk);
                c->created = true;
                return val(0);
            case reconfigure:
                if (c->picked.empty()) return eno(Errno::ebusy);
                if (!may_mount()) return eno(Errno::eperm);
                if (fixed_mount(c->picked)) return val(0);
                return eno_or_ok(k_.files().set_mount_attrs(c->picked, c->ro ? 1u : 0u, 1u, false));
            default: break;
        }
        if (c->created && c->picked.empty()) return eno(Errno::ebusy);
        if (bad_cstr(r, 2) || (cmd == set_string && bad_cstr(r, 3))) return eno(Errno::efault);
        const std::string k = read_string(uaddr(r.arg[2]));
        const std::string v = cmd == set_string || cmd == set_path || cmd == set_path_empty
                                  ? read_string(uaddr(r.arg[3])) : std::string{};
        if (cmd == set_flag && (k == "ro" || k == "rw")) { c->ro = k == "ro"; return val(0); }
        if (cmd == set_flag && (k == "sync" || k == "async" || k == "dirsync" || k == "lazytime" || k == "nolazytime" ||
                                k == "mand" || k == "nomand" || k == "silent"))
            return val(0);
        if (k == "source") {
            if (cmd != set_string || !c->source.empty()) return eno(Errno::einval);
            c->source = v;
            return val(0);
        }
        if (!known_mount_opt(c->type, k)) return eno(Errno::einval);
        c->opts.emplace_back(k, v);
        return val(0);
    }

    [[nodiscard]] Outcome do_fsmount(const Regs& r) {
        namespace a = kernel::mnt_attr;
        if (!may_mount()) return eno(Errno::eperm);
        if (r.arg[1] & ~std::uint64_t{1}) return eno(Errno::einval);
        const auto attrs = static_cast<std::uint32_t>(r.arg[2]);
        if (attrs & ~(0xffu | a::kNosymfollow) || (attrs & a::kAtime) > a::kStrictatime) return eno(Errno::einval);
        Errno why{};
        FsContext* c = fs_context(r.arg[0], why);
        if (!c) return eno(why);
        if (!c->created || !c->picked.empty()) return eno(Errno::einval);
        const bool cloexec = r.arg[1] & 1;
        NewFs n;
        if (makes_fs(c->type)) n = make_fs(c->type, c->source, c->opts);
        const auto id = std::strtoull(k_.files().path_of_fd(static_cast<std::int32_t>(r.arg[0])).data() + 11, nullptr, 10);
        const bool ro = c->ro;
        fs_contexts_.erase(id);      // one mount per context
        if (n.tree.empty()) return give_named_fd("papermount:[" + std::to_string(id) + "]", cloexec);
        n.tree.front().attrs = attrs | (ro ? a::kRdonly : 0u);
        const NewFs facts{{}, n.mode, n.uid, n.gid, n.scratch};
        const std::string at = k_.files().keep_detached(std::move(n.tree));
        own_new_fs(facts, at);
        return give_path_fd(at, cloexec);
    }

    // struct mount_attr
    struct MountAttrs {
        std::uint64_t set{0}, clr{0};
        std::optional<kernel::Propagation> to;
        [[nodiscard]] bool empty() const noexcept { return !set && !clr && !to; }
    };
    [[nodiscard]] Errno read_mount_attrs(std::uint64_t at, std::uint64_t size, MountAttrs& out) {
        namespace a = kernel::mnt_attr;
        if (size > 4096) return Errno::e2big;
        if (size < 32) return Errno::einval;
        if (!may_mount()) return Errno::eperm;
        std::vector<std::byte> raw(size);
        if (!mem_.copy_in(uaddr(at), raw)) return Errno::efault;
        if (std::ranges::any_of(raw.begin() + 32, raw.end(), [](std::byte b) { return b != std::byte{}; }))
            return Errno::e2big;
        std::array<std::uint64_t, 4> v{};
        std::memcpy(v.data(), raw.data(), sizeof v);
        const auto [set, clr, prop, userns] = v;
        constexpr std::uint64_t kSettable = 0xffu | a::kNosymfollow | a::kIdmap;
        using P = kernel::Propagation;
        switch (prop) {
            case 0: break;
            case 0x20000:  out.to = P::unbindable; break;
            case 0x40000:  out.to = P::priv; break;
            case 0x80000:  out.to = P::slave; break;
            case 0x100000: out.to = P::shared; break;
            default: return Errno::einval;
        }
        if ((set | clr) & ~kSettable) return Errno::einval;
        // the atime setting is one value: replace all of it or none
        if (clr & a::kAtime ? (clr & a::kAtime) != a::kAtime || (set & a::kAtime) > a::kStrictatime
                            : (set & a::kAtime) != 0)
            return Errno::einval;
        out.set = set;
        out.clr = clr;
        return Errno::ok;
    }
    [[nodiscard]] Errno apply_mount_attrs(const std::string& at, const MountAttrs& m, bool rec) {
        if (m.empty() || paper_mounts_.count(at)) return Errno::ok;
        if (!k_.files().is_mount_point(at)) return Errno::einval;
        // no filesystem here can map ids
        if ((m.set | m.clr) & kernel::mnt_attr::kIdmap) return Errno::einval;
        if (m.to)
            if (const Errno e = k_.files().set_propagation(at, *m.to, rec); e != Errno::ok) return e;
        if ((m.set | m.clr) && !fixed_mount(at))
            return k_.files().set_mount_attrs(at, static_cast<std::uint32_t>(m.set), static_cast<std::uint32_t>(m.clr), rec);
        return Errno::ok;
    }

    // mount_setattr(dfd, path, flags, attr, size)
    [[nodiscard]] Outcome do_mount_setattr(const Regs& r) {
        constexpr std::uint64_t kNofollow = 0x100, kNoAuto = 0x800, kEmpty = 0x1000, kRecursive = 0x8000;
        const auto f = static_cast<std::uint32_t>(r.arg[2]);
        if (f & ~(kNofollow | kNoAuto | kEmpty | kRecursive)) return eno(Errno::einval);
        MountAttrs a;
        if (const Errno e = read_mount_attrs(r.arg[3], r.arg[4], a); e != Errno::ok) return eno(e);
        if (a.empty()) return val(0);
        const auto at = mount_path(r, r.arg[0], r.arg[1], !(f & kNofollow), f & kEmpty);
        if (!at) {
            if (at.error() == Errno::ebadf && k_.files().path_of_fd(static_cast<std::int32_t>(r.arg[0])).starts_with("papermount:"))
                return val(0);
            return eno(at.error());
        }
        return eno_or_ok(apply_mount_attrs(*at, a, f & kRecursive));
    }

    // ustat(dev, buf): the free space of the mounted filesystem with that
    // device number. The host would answer for any of ITS mounts, and on
    // btrfs not even for the numbers stat gives.
    [[nodiscard]] Outcome do_ustat(const Regs& r) {
#if defined(__linux__)
        const auto want = static_cast<std::uint32_t>(r.arg[0]);
        const auto packed = [](::dev_t d) {     // the kernel's new_encode_dev
            const unsigned ma = major(d), mi = minor(d);
            return static_cast<std::uint32_t>((mi & 0xff) | (ma << 8) | ((mi & ~0xffu) << 12));
        };
        for (const auto& m : k_.files().mount_table().list()) {
            for (const std::string& dir : {m.upper, m.host_base}) {
                struct ::stat st{};
                struct ::statfs sf{};
                if (dir.empty() || ::stat(dir.c_str(), &st) != 0 || packed(st.st_dev) != want ||
                    ::statfs(dir.c_str(), &sf) != 0)
                    continue;
                std::array<std::byte, 32> u{};      // tfree 0, tinode 8, fname 16, fpack 22
                const auto bfree = static_cast<std::int32_t>(sf.f_bfree);
                const auto ffree = static_cast<std::uint64_t>(sf.f_ffree);
                std::memcpy(u.data(), &bfree, 4);
                std::memcpy(u.data() + 8, &ffree, 8);
                if (!mem_.copy_out(uaddr(r.arg[1]), u)) return eno(Errno::efault);
                return val(0);
            }
        }
#endif
        (void)r;
        return eno(Errno::einval);
    }
