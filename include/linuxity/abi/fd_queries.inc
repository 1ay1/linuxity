// Questions asked of an fd by ioctl, whose answers are the guest's to give,
// included inside class Syscalls (abi/syscall.hpp).
#include "linuxity/host/win_posix.hpp"

#if defined(__linux__)
    // PROCMAP_QUERY on /proc/<pid>/maps: one mapping, by address. The guest's
    // fd holds the file's text, so the answer is read from that.
    [[nodiscard]] Outcome do_procmap_query(const Regs& r) {
        struct Query {
            std::uint64_t size, flags, addr, start, end, vma_flags, page_size, offset, inode;
            std::uint32_t major, minor, name_size, build_id_size;
            std::uint64_t name_addr, build_id_addr;
        } q{};
        static_assert(sizeof(Query) == 104);
        constexpr std::uint64_t readable = 1, writable = 2, executable = 4, shared = 8, or_next = 0x10, file_backed = 0x20;
        std::uint64_t size = 0;
        if (!mem_.copy_in(uaddr(r.arg[2]), std::as_writable_bytes(std::span{&size, 1}))) return eno(Errno::efault);
        if (size > 4096) return eno(Errno::e2big);
        if (size < 24) return eno(Errno::einval);
        std::vector<std::byte> raw(std::max<std::size_t>(size, sizeof q));
        if (!mem_.copy_in(uaddr(r.arg[2]), std::span{raw}.first(size))) return eno(Errno::efault);
        if (std::ranges::any_of(raw.begin() + sizeof q, raw.end(), [](std::byte b) { return b != std::byte{}; }))
            return eno(Errno::e2big);
        std::memcpy(&q, raw.data(), sizeof q);
        if ((q.flags & ~std::uint64_t{0x3f}) || !q.name_size != !q.name_addr || !q.build_id_size != !q.build_id_addr)
            return eno(Errno::einval);

        const std::string text = guest_maps();
        for (std::size_t at = 0; at < text.size();) {
            const std::size_t eol = std::min(text.find('\n', at), text.size());
            const std::string line = text.substr(at, eol - at);
            at = eol + 1;
            unsigned long long start = 0, end = 0, offset = 0, inode = 0;
            unsigned major = 0, minor = 0;
            char perms[5] = {};
            int name_at = 0;
            if (std::sscanf(line.c_str(), "%llx-%llx %4s %llx %x:%x %llu %n", &start, &end, perms, &offset, &major, &minor,
                            &inode, &name_at) < 7 || end <= q.addr)
                continue;
            if (start > q.addr && !(q.flags & or_next)) break;
            const std::uint64_t has = (perms[0] == 'r' ? readable : 0u) | (perms[1] == 'w' ? writable : 0u) |
                                      (perms[2] == 'x' ? executable : 0u) | (perms[3] == 's' ? shared : 0u);
            const std::uint64_t want = q.flags & 0xf;
            if ((has & want) != want || ((q.flags & file_backed) && !inode)) {
                if (q.flags & or_next) continue;
                break;
            }
            q.start = start;
            q.end = end;
            q.vma_flags = has;
            q.page_size = 4096;
            q.offset = offset;
            q.inode = inode;
            q.major = major;
            q.minor = minor;
            q.build_id_size = 0;
            if (q.name_size) {
                const std::string name = name_at > 0 ? line.substr(static_cast<std::size_t>(name_at)) : std::string{};
                if (!name.empty() && name.size() + 1 > q.name_size) return eno(Errno::enametoolong);
                q.name_size = name.empty() ? 0 : static_cast<std::uint32_t>(name.size() + 1);
                if (q.name_size && !mem_.copy_out(uaddr(q.name_addr), std::as_bytes(std::span{name.c_str(), name.size() + 1})))
                    return eno(Errno::efault);
            }
            const auto out = std::as_bytes(std::span{&q, 1}).first(std::min<std::size_t>(size, sizeof q));
            return mem_.copy_out(uaddr(r.arg[2]), out) ? val(0) : eno(Errno::efault);
        }
        return eno(Errno::enoent);
    }

    // PIDFD_GET_INFO: the host's answer, with the ids the guest knows.
    [[nodiscard]] Outcome do_pidfd_info(const Regs& r) {
        enum : std::uint64_t { pid = 1, creds_ = 2 };
        const std::size_t size = (r.arg[1] >> 16) & 0x3fff;
        const int fd = fetch_guest_fd(static_cast<int>(r.arg[0]));
        if (fd < 0) return fwd();
        struct Close { int fd; ~Close() { ::close(fd); } } done{fd};
        std::vector<std::byte> b(std::max<std::size_t>(size, 64));
        if (r.arg[2] && !mem_.copy_in(uaddr(r.arg[2]), std::span{b}.first(size))) return eno(Errno::efault);
        // only of a process in the caller's pid namespace or one below it,
        // its exit status included
        if constexpr (requires { mem_.gone_pid_of_pidfd(0); })
            if (const auto ns = k_.procs().reader_pid_ns(); ns && r.arg[2]) {
                std::int32_t g = mem_.pid_of_pidfd(static_cast<int>(r.arg[0]));
                if (g == 0) g = mem_.gone_pid_of_pidfd(static_cast<int>(r.arg[0]));
                if (g > 0 && k_.procs().pid_in(ns, g) <= 0) return eno(Errno::esrch);
            }
        if (::ioctl(fd, static_cast<unsigned long>(r.arg[1] & 0xffffffffu), r.arg[2] ? b.data() : nullptr) != 0)
            return eno(wire::errno_from_host(errno));
        std::uint64_t mask = 0;
        std::memcpy(&mask, b.data(), 8);
        if constexpr (requires { mem_.pid_of_pidfd(0); }) {
            const std::int32_t g = mem_.pid_of_pidfd(static_cast<int>(r.arg[0]));
            if (const auto* p = g > 0 ? k_.procs().find(g) : nullptr; p && size >= 64) {
                const auto ns = k_.procs().reader_pid_ns();
                const auto seen = [&](std::int32_t v) {
                    return static_cast<std::uint32_t>(std::max(0, v > 0 && ns ? k_.procs().view_pid(v) : v));
                };
                // pid tgid ppid, then uid and gid: real, effective, saved, fs
                std::array<std::uint32_t, 11> v{};
                std::memcpy(v.data(), b.data() + 16, sizeof v);
                if (mask & pid) { v[0] = v[1] = seen(p->pid); v[2] = seen(p->ppid); }
                if (mask & creds_)
                    for (std::size_t i = 0; i < 4; ++i) {
                        v[3 + i * 2] = ns_id(p->uids[i], false);
                        v[4 + i * 2] = ns_id(p->gids[i], true);
                    }
                std::memcpy(b.data() + 16, v.data(), sizeof v);
            }
        }
        return mem_.copy_out(uaddr(r.arg[2]), std::span{b}.first(size)) ? val(0) : eno(Errno::efault);
    }

    // Setting an interface's flags, by the guest's root. The host's aren't
    // its to change, but asking for what already is (`ip link set lo up`,
    // which every init script does) is no change. up, debug, noarp, promisc
    // and allmulti are those a caller may set.
    static constexpr std::uint32_t kSettableIff = 0x1 | 0x4 | 0x80 | 0x100 | 0x200;

    // SIOCSIFFLAGS
    [[nodiscard]] Outcome do_set_ifflags(const Regs& r) {
        struct ::ifreq want{};
        if (!creds::capable(me(), 12 /*CAP_NET_ADMIN*/) ||
            !mem_.copy_in(uaddr(r.arg[2]), std::as_writable_bytes(std::span{&want, 1})))
            return fwd();
        const int fd = fetch_guest_fd(static_cast<int>(r.arg[0]));
        if (fd < 0) return fwd();
        auto have = want;
        const bool got = ::ioctl(fd, SIOCGIFFLAGS, &have) == 0;
        ::close(fd);
        return got && !(static_cast<std::uint32_t>(want.ifr_flags ^ have.ifr_flags) & kSettableIff) ? val(0) : fwd();
    }

    // The same over netlink: an RTM_NEWLINK that names an interface and flags
    // it has. It goes out as an NLMSG_NOOP, which the kernel only acknowledges.
    [[nodiscard]] std::optional<Outcome> link_as_it_is(const Regs& r) {
        constexpr std::uint16_t kNoop = 1, kNewLink = 16;
        // msghdr: iov at 16, their number at 24
        if (!r.arg[1] || get_u64(r.arg[1] + 24) != 1) return std::nullopt;
        const std::uint64_t iov = get_u64(r.arg[1] + 16), at = iov ? get_u64(iov) : 0;
        // nlmsghdr: length, type, flags, seq, pid; ifinfomsg: family, type,
        // index, flags, change
        std::array<std::uint32_t, 8> m{};
        if (!at || get_u64(iov + 8) != sizeof m || !mem_.copy_in(uaddr(at), std::as_writable_bytes(std::span{m}))) return std::nullopt;
        if (m[0] != sizeof m || (m[1] & 0xffff) != kNewLink || (m[1] >> 16 & 0x700) || !m[5] || !m[7] || (m[7] & ~kSettableIff))
            return std::nullopt;
        if (!creds::capable(me(), 12 /*CAP_NET_ADMIN*/)) return std::nullopt;
        const int fd = fetch_guest_fd(static_cast<int>(r.arg[0]));
        if (fd < 0) return std::nullopt;
        int domain = 0, proto = -1;
        ::socklen_t len = sizeof domain;
        struct ::ifreq q{};
        q.ifr_ifindex = static_cast<int>(m[5]);
        const bool same = ::getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &domain, &len) == 0 && domain == AF_NETLINK &&
                          ::getsockopt(fd, SOL_SOCKET, SO_PROTOCOL, &proto, &len) == 0 && proto == 0 /*NETLINK_ROUTE*/ &&
                          ::ioctl(fd, SIOCGIFNAME, &q) == 0 && ::ioctl(fd, SIOCGIFFLAGS, &q) == 0 &&
                          !((static_cast<std::uint32_t>(q.ifr_flags) ^ m[6]) & m[7]);
        ::close(fd);
        const auto type = [this, at](std::uint16_t t) { return mem_.copy_out(uaddr(at + 4), std::as_bytes(std::span{&t, 1})); };
        if (!same || !type(kNoop)) return std::nullopt;
        GuestCalls gc;
        gc.steps = {{Sysno::sendmsg, {r.arg[0], r.arg[1], r.arg[2], 0, 0, 0}}};
        gc.before_resume = [type](std::int64_t) { (void)type(kNewLink); };
        return gc;
    }

    // setsockopt, for the options the filter sends here. SO_SNDBUFFORCE and
    // SO_RCVBUFFORCE: past the host's limit takes its CAP_NET_ADMIN, so the
    // guest's root gets as much as anyone may ask for. SO_ATTACH_BPF and
    // SO_DETACH_FILTER: a program of ours (abi/bpf_handlers.inc).
    [[nodiscard]] Outcome do_setsockopt(const Regs& r) {
        if (r.arg[1] == 1 && (r.arg[2] == 50 /*SO_ATTACH_BPF*/ || r.arg[2] == 27 /*SO_DETACH_FILTER*/)) return bpf_sockopt(r);
        if (r.arg[1] != 1 || (r.arg[2] != 32 && r.arg[2] != 33) || !creds::capable(me(), 12 /*CAP_NET_ADMIN*/)) return fwd();
        return ArgRewrite{2, r.arg[2] == 32 ? 7u : 8u};     // SO_SNDBUF, SO_RCVBUF
    }

    // userfaultfd(flags): one that also handles faults taken in the kernel
    // needs the host's CAP_SYS_PTRACE; the guest's root gets the kind anyone
    // may have, for faults in its own code.
    [[nodiscard]] Outcome do_userfaultfd(const Regs& r) {
        constexpr std::uint64_t kUserModeOnly = 1;
        static const bool open_to_all = [] {
            std::ifstream f{"/proc/sys/vm/unprivileged_userfaultfd"};
            char c = '0';
            return f >> c && c == '1';
        }();
        if (open_to_all || (r.arg[0] & kUserModeOnly) || !creds::capable(me(), 19 /*CAP_SYS_PTRACE*/)) return fwd();
        return ArgRewrite{0, r.arg[0] | kUserModeOnly};
    }

    // perf_event_open(attr, pid, cpu, group_fd, flags): where the host's
    // perf_event_paranoid is 2 or more, a counter that also runs in the
    // kernel takes its CAP_PERFMON. The guest's kernel is linuxity, where no
    // counter runs, so its root gets the one anyone may have: of the task's
    // own code. (pid is the host's by now, see pid_arg_of.)
    [[nodiscard]] Outcome do_perf_event_open(const Regs& r) {
        constexpr std::uint64_t kExcludeKernel = 1u << 5;
        constexpr std::size_t kBits = 40, kVer0 = 64, kMost = 4096;
        static const bool user_only = [] {
            std::ifstream f{"/proc/sys/kernel/perf_event_paranoid"};
            int level = 0;
            return f >> level && level >= 2 && ::geteuid() != 0;
        }();
        if (!user_only || !(creds::capable(me(), 38 /*CAP_PERFMON*/) || creds::capable(me(), 21 /*CAP_SYS_ADMIN*/)))
            return fwd();
        std::uint32_t head[2]{};   // type, size
        if (!mem_.copy_in(uaddr(r.arg[0]), std::as_writable_bytes(std::span{head}))) return fwd();
        const std::size_t size = head[1] ? head[1] : kVer0;
        if (size < kVer0 || size > kMost) return fwd();
        std::string attr(size, '\0');
        if (!mem_.copy_in(uaddr(r.arg[0]), std::as_writable_bytes(std::span{attr}))) return fwd();
        std::uint64_t bits = 0;
        std::memcpy(&bits, attr.data() + kBits, sizeof bits);
        if (bits & kExcludeKernel) return fwd();
        bits |= kExcludeKernel;
        std::memcpy(attr.data() + kBits, &bits, sizeof bits);
        GuestCalls gc;
        gc.strings = {std::move(attr)};
        gc.steps = {{Sysno::perf_event_open, {GuestCalls::str0, r.arg[1], r.arg[2], r.arg[3], r.arg[4], 0}}};
        return gc;
    }

    // socket(AF_PACKET, ...) for a guest with CAP_NET_RAW where the host
    // gives us none: one made by a helper on a network of its own
    // (host/packet_socket.hpp), which the task takes over. It lands in the
    // lowest free fd, as a socket() of its own would.
    [[nodiscard]] std::optional<Outcome> do_packet_socket(const Regs& r) {
        if constexpr (!requires { mem_.host_tid_of(0); }) {
            return std::nullopt;
        } else {
            constexpr std::uint64_t kCloexec = 0x80000;
            if (host::host_gives_packet_sockets() || !host::host_can_netns() || !creds::capable(me(), 13 /*CAP_NET_RAW*/))
                return std::nullopt;
            const auto lent = host::lend_packet_socket(static_cast<int>(r.arg[1]), static_cast<int>(r.arg[2]),
                                                       static_cast<::pid_t>(mem_.host_tid_of(ids().pid)));
            if (lent.pid < 0) return eno(static_cast<Errno>(lent.err));
            const std::uint64_t dupcmd = (r.arg[1] & kCloexec) ? wire::bits(wire::Fcntl::dupfd_cloexec)
                                                               : wire::bits(wire::Fcntl::dupfd);
            GuestCalls gc;
            gc.steps = {{Sysno::pidfd_open, {static_cast<std::uint64_t>(lent.pid), 0, 0, 0, 0, 0}},
                        {Sysno::pidfd_getfd, {GuestCalls::prev_of(0), static_cast<std::uint64_t>(lent.fd), 0, 0, 0, 0}},
                        {Sysno::close, {GuestCalls::prev_of(0), 0, 0, 0, 0, 0}},
                        {Sysno::fcntl, {GuestCalls::prev_of(1), dupcmd, 0, 0, 0, 0}},
                        {Sysno::close, {GuestCalls::prev_of(1), 0, 0, 0, 0, 0}}};
            gc.finish = [pid = lent.pid](const std::vector<std::int64_t>& rets) -> std::int64_t {
                host::end_packet_lender(pid);
                for (const std::size_t i : {0u, 1u, 3u})
                    if (rets.size() <= i || rets[i] < 0) return rets.size() <= i ? -static_cast<std::int64_t>(Errno::eperm) : rets[i];
                return rets[3];
            };
            return gc;
        }
    }
#endif
