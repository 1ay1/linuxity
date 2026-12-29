// Inode flags, included inside class Syscalls (abi/syscall.hpp): the
// FS_IOC_[GS]ETFLAGS and FS_IOC_FS[GS]ETXATTR ioctls (chattr, lsattr),
// file_getattr and file_setattr, and what the flags forbid.
//
// The host keeps every flag it lets its user set. Immutable and append-only
// take privilege there, so linuxity keeps those two (kernel/meta_store.hpp)
// and refuses here what the kernel would.
#include "linuxity/host/win_posix.hpp"

    static constexpr std::uint32_t kFlagImmutable = 0x10, kFlagAppend = 0x20;       // FS_*_FL
    static constexpr std::uint32_t kXflagImmutable = 0x8, kXflagAppend = 0x10;      // FS_XFLAG_*
    struct Fsxattr { std::uint32_t xflags, extsize, nextents, projid, cowextsize; std::array<std::uint32_t, 2> pad; };
    static_assert(sizeof(Fsxattr) == 28);

    [[nodiscard]] static constexpr std::uint32_t to_xflags(std::uint32_t f) noexcept {
        return (f & kFlagImmutable ? kXflagImmutable : 0u) | (f & kFlagAppend ? kXflagAppend : 0u);
    }
    [[nodiscard]] static constexpr std::uint32_t from_xflags(std::uint32_t x) noexcept {
        return (x & kXflagImmutable ? kFlagImmutable : 0u) | (x & kXflagAppend ? kFlagAppend : 0u);
    }

    // The name a file's flags are kept under: no symlink in it anywhere.
    [[nodiscard]] std::string flags_name(const std::string& abs, bool follow = true) {
        if (abs.empty() || abs.front() != '/') return {};
        if (follow) return k_.files().canonical(abs);
        const auto s = abs.rfind('/');
        const std::string dir = s == 0 ? std::string{} : k_.files().canonical(abs.substr(0, s));
        return (dir == "/" ? std::string{} : dir) + abs.substr(s);
    }

    // May the caller give `path` the flags `now`? Both of ours take
    // CAP_LINUX_IMMUTABLE, all of them being the owner.
    [[nodiscard]] Errno may_set_flags(const std::string& path, std::uint32_t now) {
        if (owner_of(path).first != me().uids[3] && !creds::capable(me(), 3 /*CAP_FOWNER*/)) return Errno::eacces;
        if (now != k_.files().meta().flags_of(path) && !creds::capable(me(), 9 /*CAP_LINUX_IMMUTABLE*/)) return Errno::eperm;
        return Errno::ok;
    }

#if defined(__linux__)
    static constexpr unsigned long kGetFlags = 0x80086601, kSetFlags = 0x40086602, kFsGetXattr = 0x801c581f,
                                   kFsSetXattr = 0x401c5820;

    // One of the four ioctls, or nothing: the host's to answer.
    [[nodiscard]] std::optional<Outcome> flags_ioctl(const Regs& r, std::uint64_t request) {
        if (request != kGetFlags && request != kSetFlags && request != kFsGetXattr && request != kFsSetXattr) return std::nullopt;
        const std::string named{k_.files().path_of_fd(static_cast<int>(r.arg[0]))};
        if (named.empty() || named.front() != '/') return std::nullopt;
        const std::string path = flags_name(named);
        const std::uint32_t kept = k_.files().meta().flags_of(path);
        const bool set = request == kSetFlags || request == kFsSetXattr;
        if (!set && !kept) return std::nullopt;
        const bool x = request == kFsGetXattr || request == kFsSetXattr;
        const int fd = fetch_guest_fd(static_cast<int>(r.arg[0]));
        if (fd < 0) return std::nullopt;
        struct Close { int fd; ~Close() { ::close(fd); } } done{fd};
        const auto host = [&](unsigned long req, void* arg) { return ::ioctl(fd, req, arg) == 0 ? Errno::ok : wire::errno_from_host(errno); };
        std::uint32_t flags = 0;
        Fsxattr a{};
        void* const buf = x ? static_cast<void*>(&a) : &flags;
        const std::span<std::byte> bytes{static_cast<std::byte*>(buf), x ? sizeof a : sizeof flags};
        if (!set) {
            if (const Errno e = host(request, buf); e != Errno::ok) return eno(e);
            if (x) a.xflags |= to_xflags(kept);
            else flags |= kept;
            return mem_.copy_out(uaddr(r.arg[2]), bytes) ? val(0) : eno(Errno::efault);
        }
        if (!mem_.copy_in(uaddr(r.arg[2]), bytes)) return eno(Errno::efault);
        const std::uint32_t now = x ? from_xflags(a.xflags) : flags & (kFlagImmutable | kFlagAppend);
        if (now == kept && !now) return std::nullopt;
        // a filesystem that has no flags has no immutable files
        std::uint32_t was = 0;
        Fsxattr was_x{};
        if (const Errno e = host(x ? kFsGetXattr : kGetFlags, x ? static_cast<void*>(&was_x) : &was); e != Errno::ok) return eno(e);
        if (const Errno e = may_set_flags(path, now); e != Errno::ok) return eno(e);
        a.xflags &= ~(kXflagImmutable | kXflagAppend);
        flags &= ~(kFlagImmutable | kFlagAppend);
        if (x ? std::memcmp(&a, &was_x, sizeof a) != 0 : flags != was)
            if (const Errno e = host(request, buf); e != Errno::ok) return eno(e);
        k_.files().meta().set_flags(path, now);
        return val(0);
    }

    // file_getattr(dirfd, path, attr, size, flags) and file_setattr
    [[nodiscard]] Outcome do_file_attr(const Regs& r, bool set) {
        constexpr std::uint64_t kNofollow = 0x100, kEmpty = 0x1000;
        struct FileAttr { std::uint64_t xflags; std::uint32_t extsize, nextents, projid, cowextsize; } fa{};
        static_assert(sizeof(FileAttr) == 24);
        const auto f = static_cast<std::uint32_t>(r.arg[4]);
        const std::uint64_t size = r.arg[3];
        if (f & ~(kNofollow | kEmpty)) return eno(Errno::einval);
        if (size > 4096) return eno(Errno::e2big);
        if (size < sizeof fa) return eno(Errno::einval);
        std::vector<std::byte> raw(static_cast<std::size_t>(size));
        if (set) {
            if (!mem_.copy_in(uaddr(r.arg[2]), raw)) return eno(Errno::efault);
            if (std::ranges::any_of(raw.begin() + sizeof fa, raw.end(), [](std::byte b) { return b != std::byte{}; }))
                return eno(Errno::e2big);
            std::memcpy(&fa, raw.data(), sizeof fa);
            if (fa.xflags >> 32) return eno(Errno::einval);
        }
        const auto named = mount_path(r, r.arg[0], r.arg[1], !(f & kNofollow), f & kEmpty);
        if (!named) return eno(named.error());
        const std::string path = flags_name(*named, false);
        const auto pc = k_.files().classify(path, /*for_write=*/set, /*follow=*/false, Wi::copy_leaf);
        if (pc.realm == kernel::Realm2::virtual_file) return eno(Errno::enotsup);
        if (pc.host_path.empty()) return eno(pc.error);
        struct ::stat st{};
        if (::lstat(pc.host_path.c_str(), &st) != 0) return eno(wire::errno_from_host(errno));
        // opening a FIFO or a device to ask would do something to it
        const int fd = S_ISREG(st.st_mode) || S_ISDIR(st.st_mode)
                           ? ::open(pc.host_path.c_str(), O_RDONLY | O_NOFOLLOW | O_NOCTTY | O_CLOEXEC | O_NONBLOCK) : -1;
        if (fd < 0) return eno(Errno::enotsup);
        struct Close { int fd; ~Close() { ::close(fd); } } done{fd};
        const auto host = [&](unsigned long req, Fsxattr& a) {
            return ::ioctl(fd, req, &a) == 0 ? Errno::ok : errno == ENOTTY || errno == EACCES /*Android's policy*/ ? Errno::enotsup : wire::errno_from_host(errno);
        };
        Fsxattr was{};
        if (const Errno e = host(kFsGetXattr, was); e != Errno::ok) return eno(e);
        if (!set) {
            fa = {was.xflags | to_xflags(k_.files().meta().flags_of(path)), was.extsize, was.nextents, was.projid, was.cowextsize};
            std::memcpy(raw.data(), &fa, sizeof fa);
            return mem_.copy_out(uaddr(r.arg[2]), raw) ? val(0) : eno(Errno::efault);
        }
        const auto xflags = static_cast<std::uint32_t>(fa.xflags);
        if (const Errno e = may_set_flags(path, from_xflags(xflags)); e != Errno::ok) return eno(e);
        Fsxattr a = was;
        a.xflags = xflags & ~(kXflagImmutable | kXflagAppend);
        a.extsize = fa.extsize;
        a.projid = fa.projid;
        a.cowextsize = fa.cowextsize;
        if (std::memcmp(&a, &was, sizeof a) != 0)
            if (const Errno e = host(kFsSetXattr, a); e != Errno::ok) return eno(e);
        k_.files().meta().set_flags(path, from_xflags(xflags));
        return val(0);
    }
#endif

    // Does an immutable or append-only file or directory forbid this call?
    // Asked only once some file has such a flag.
    [[nodiscard]] Errno flags_gate(Sysno sc, const Regs& r) {
        auto& files = k_.files();
        const auto of = [&](const std::string& p) { return p.empty() ? 0u : files.meta().flags_of(p); };
        const auto obj = [&](int arg, bool at, bool follow = true) { return flags_name(resolve_arg(r, arg, at, follow), follow); };
        const auto by_fd = [&] { return flags_name(std::string{files.path_of_fd(static_cast<int>(r.arg[0]))}); };
        const auto parent = [](const std::string& p) {
            const auto s = p.rfind('/');
            return s == 0 || s == std::string::npos ? std::string{"/"} : p.substr(0, s);
        };
        const auto no = [](bool forbidden) { return forbidden ? Errno::eperm : Errno::ok; };
        const auto change = [&](const std::string& p) { return no(of(p) != 0); };
        const auto create = [&](const std::string& p) { return no(!guest_exists(p) && (of(parent(p)) & kFlagImmutable)); };
        const auto remove = [&](const std::string& p) { return no(guest_exists(p) && (of(parent(p)) || of(p))); };
        const auto open = [&](const std::string& p, std::uint64_t flags) {
            if (wire::has_for(arch_, flags, wire::OpenFlag::path)) return Errno::ok;
            if (!guest_exists(p)) return wire::has(flags, wire::OpenFlag::creat) ? create(p) : Errno::ok;
            const std::uint32_t f = of(p);
            const bool writes = (flags & 3u) != 0, trunc = wire::has(flags, wire::OpenFlag::trunc);
            return no(((f & kFlagImmutable) && (writes || trunc)) ||
                      ((f & kFlagAppend) && ((writes && !(flags & 02000u /*O_APPEND*/)) || trunc)));
        };
        const auto move = [&](const std::string& from, const std::string& to) {
            if (const Errno e = remove(from); e != Errno::ok) return e;
            return guest_exists(to) ? remove(to) : create(to);
        };
        const auto link = [&](const std::string& from, const std::string& to) { return of(from) ? Errno::eperm : create(to); };
        switch (sc) {
            case Sysno::open: return open(obj(0, false, !wire::has_for(arch_, r.arg[1], wire::OpenFlag::nofollow)), r.arg[1]);
            case Sysno::openat: return open(obj(1, true, !wire::has_for(arch_, r.arg[2], wire::OpenFlag::nofollow)), r.arg[2]);
            case Sysno::openat2: return open(obj(1, true), u64_at(r.arg[2]));
            case Sysno::creat: return open(obj(0, false), 01101u);
            case Sysno::truncate: return change(obj(0, false));
            case Sysno::ftruncate: return no(of(by_fd()) & kFlagAppend);
            case Sysno::access: return no((r.arg[1] & 2) && (of(obj(0, false)) & kFlagImmutable));
            case Sysno::faccessat: case Sysno::faccessat2: return no((r.arg[2] & 2) && (of(obj(1, true)) & kFlagImmutable));
            case Sysno::mkdir: case Sysno::mknod: return create(obj(0, false, false));
            case Sysno::mkdirat: case Sysno::mknodat: return create(obj(1, true, false));
            case Sysno::symlink: return create(obj(1, false, false));
            case Sysno::symlinkat: {
                Regs q = r;
                q.arg[0] = r.arg[1];
                return create(flags_name(resolve_arg(q, 2, true, false), false));
            }
            case Sysno::unlink: case Sysno::rmdir: return remove(obj(0, false, false));
            case Sysno::unlinkat: return remove(obj(1, true, false));
            case Sysno::rename: return move(obj(0, false, false), obj(1, false, false));
            case Sysno::link: return link(obj(0, false, false), obj(1, false, false));
            case Sysno::renameat: case Sysno::renameat2: case Sysno::linkat: {
                Regs q = r;
                q.arg[0] = r.arg[2];
                const std::string from = obj(1, true, false), to = flags_name(resolve_arg(q, 3, true, false), false);
                return sc == Sysno::linkat ? link(from, to) : move(from, to);
            }
            case Sysno::chmod: case Sysno::chown: case Sysno::utime: case Sysno::utimes:
            case Sysno::setxattr: case Sysno::removexattr: return change(obj(0, false));
            case Sysno::lchown: case Sysno::lsetxattr: case Sysno::lremovexattr: return change(obj(0, false, false));
            case Sysno::fchmod: case Sysno::fchown: case Sysno::fsetxattr: case Sysno::fremovexattr: return change(by_fd());
            case Sysno::fchmodat: case Sysno::futimesat: return change(obj(1, true));
            case Sysno::fchmodat2: return change(obj(1, true, !(r.arg[3] & 0x100)));
            case Sysno::fchownat: return change(empty_cstr_arg(r, 1) ? by_fd() : obj(1, true, !(r.arg[4] & 0x100)));
            case Sysno::setxattrat: case Sysno::removexattrat: return change(obj(1, true, !(r.arg[2] & 0x100)));
            case Sysno::utimensat: {
                const std::string p = r.arg[1] ? obj(1, true, !(r.arg[3] & 0x100)) : by_fd();
                // setting them to now is allowed on an append-only file
                constexpr std::uint64_t kNow = (1u << 30) - 1;
                const bool now = !r.arg[2] || (u64_at(r.arg[2] + 8) == kNow && u64_at(r.arg[2] + 24) == kNow);
                return no(of(p) & (now ? kFlagImmutable : kFlagImmutable | kFlagAppend));
            }
            default: return Errno::ok;
        }
    }
