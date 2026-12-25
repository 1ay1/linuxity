// bpf(2) and the socket filters made with it, linuxity's own (kernel/bpf.hpp),
// included inside class Syscalls (abi/syscall.hpp).
//
// The host keeps bpf() for its root (kernel.unprivileged_bpf_disabled), so
// the guest's root gets maps and socket-filter programs from here instead.
// A map or a program is an eventfd in the guest's hands: a real fd, which
// forks, dups and closes like any other, and whose id tells which object it
// stands for.
//
// A program attached to a socket (SO_ATTACH_BPF) has to see what is sent to
// it. The kernel runs a unix socket's filter in the sender's send call, and
// so does this: while any filter is attached every task stops at each call
// (the trap's watching mode, as for fanotify), and a send whose socket is
// connected to a filtered one is run through the program first. That covers
// connected AF_UNIX datagram and seqpacket sockets; a filter can't be
// attached to anything else, since nothing here could run it.
#include "linuxity/host/win_posix.hpp"

#if defined(__linux__)
private:
    struct BpfObject {
        std::shared_ptr<kernel::bpf::Map> map;        // one or the other
        std::shared_ptr<kernel::bpf::Program> prog;
        int hold{-1};                 // the guest's eventfd, held here too so that its id stays its own
        std::uint64_t eventfd_id{0};
    };
    struct BpfFilter {
        std::shared_ptr<kernel::bpf::Program> prog;
        std::uint8_t type{0};
    };
    static constexpr std::string_view kBpfName = "bpf:[";
    std::map<std::uint64_t, BpfObject> bpf_objs_;
    std::map<std::uint32_t, BpfFilter> bpf_filters_;   // by the inode of the socket that receives
    std::uint64_t bpf_next_{1};
    bool bpf_dirty_{false};                            // fds were closed since the last sweep
    kernel::bpf::Clock bpf_clock_{[] {
        return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count());
    }};

    // Does the host do bpf() for us after all (we are its root, or it lets
    // everyone)? Then it is the host's, verifier and all. Read, not tried:
    // a host that filters its own processes' calls (Android) may kill the
    // one that tries.
    [[nodiscard]] static bool bpf_is_hosts() {
        static const bool yes = [] {
            if (::geteuid() == 0) return true;
            std::ifstream f{"/proc/sys/kernel/unprivileged_bpf_disabled"};
            int off = 1;
            return f >> off && off == 0;
        }();
        return yes;
    }
    [[nodiscard]] static bool bpf_fd_is(int host_tid, int fd, const BpfObject& o) {
        std::ifstream f{"/proc/" + std::to_string(host_tid) + "/fdinfo/" + std::to_string(fd)};
        const std::string text{std::istreambuf_iterator<char>{f}, {}};
        return text.find("eventfd-id: " + std::to_string(o.eventfd_id) + "\n") != std::string::npos;
    }
    // The object the calling task's fd stands for, or null.
    [[nodiscard]] BpfObject* bpf_object(int fd) {
        if constexpr (!requires { mem_.host_tid(); }) {
            return nullptr;
        } else {
            const std::string_view name = k_.files().path_of_fd(fd);
            if (!name.starts_with(kBpfName)) return nullptr;
            const auto it = bpf_objs_.find(std::strtoull(name.data() + kBpfName.size(), nullptr, 10));
            return it != bpf_objs_.end() && bpf_fd_is(mem_.host_tid(), fd, it->second) ? &it->second : nullptr;
        }
    }
    // Hand the guest an fd for `o`.
    [[nodiscard]] Outcome bpf_new_fd(BpfObject o) {
        if constexpr (!requires { mem_.host_tid_of(0); }) {
            return eno(Errno::enosys);
        } else {
            GuestCalls gc;
            gc.steps = {{Sysno::eventfd2, {0, 0x80000 /*CLOEXEC, as every bpf fd is*/, 0, 0, 0, 0}}};
            gc.finish = [this, o = std::move(o)](const std::vector<std::int64_t>& rets) mutable -> std::int64_t {
                const auto fd = static_cast<int>(rets.front());
                if (fd < 0) return fd;
                const int p = static_cast<int>(::syscall(SYS_pidfd_open, mem_.host_tid_of(ids().pid), 0));
                o.hold = p < 0 ? -1 : static_cast<int>(::syscall(SYS_pidfd_getfd, p, fd, 0));
                if (p >= 0) ::close(p);
                if (o.hold < 0) return -static_cast<std::int64_t>(Errno::enosys);   // the host is older than 5.6
                std::ifstream f{"/proc/self/fdinfo/" + std::to_string(o.hold)};
                for (std::string l; std::getline(f, l);)
                    if (l.starts_with("eventfd-id: ")) o.eventfd_id = std::strtoull(l.c_str() + 12, nullptr, 10);
                const auto id = bpf_next_++;
                k_.files().bind_fd(fd, std::string{kBpfName} + std::to_string(id) + "]");
                bpf_objs_.emplace(id, std::move(o));
                return fd;
            };
            return gc;
        }
    }

public:
    [[nodiscard]] bool bpf_filters_active() const noexcept { return !bpf_filters_.empty(); }
    // Tasks ended, or fds were closed: look again at what is still held.
    void bpf_closed() noexcept { bpf_dirty_ = !bpf_objs_.empty() || !bpf_filters_.empty(); }
    // A filter goes with its socket, an object with its last fd (a program
    // some socket still has lives on with that).
    void bpf_sweep() {
        bpf_dirty_ = false;
        if constexpr (requires { mem_.host_tid_of(0); }) {
            std::erase_if(bpf_filters_, [](const auto& f) { return !host::unix_sock_by_ino(f.first).found; });
            for (auto it = bpf_objs_.begin(); it != bpf_objs_.end();) {
                const std::string name = std::string{kBpfName} + std::to_string(it->first) + "]";
                bool held = false;
                k_.files().for_each_fd([&](std::int32_t pid, int fd, const std::string& p) {
                    if (held || p != name) return;
                    const int host = mem_.host_tid_of(pid);
                    held = host > 0 && bpf_fd_is(host, fd, it->second);
                });
                if (held) { ++it; continue; }
                ::close(it->second.hold);
                it = bpf_objs_.erase(it);
            }
        }
    }

private:
    // bpf(cmd, attr, size)
    [[nodiscard]] Outcome do_bpf(const Regs& r) {
        namespace b = kernel::bpf;
        if (bpf_is_hosts()) return fwd();
        if (!creds::capable(me(), 39 /*CAP_BPF*/) && !creds::capable(me(), 21 /*CAP_SYS_ADMIN*/)) return eno(Errno::eperm);
        if (r.arg[2] > 4096) return eno(Errno::e2big);
        std::array<std::byte, 160> raw{};   // union bpf_attr, as far as the commands below read it
        const std::size_t n = std::min<std::size_t>(r.arg[2], raw.size());
        if (n && !mem_.copy_in(uaddr(r.arg[1]), std::span{raw}.first(n))) return eno(Errno::efault);
        const auto u32 = [&](std::size_t at) { std::uint32_t v; std::memcpy(&v, raw.data() + at, sizeof v); return v; };
        const auto u64 = [&](std::size_t at) { std::uint64_t v; std::memcpy(&v, raw.data() + at, sizeof v); return v; };
        if (bpf_dirty_) bpf_sweep();
        enum : std::uint64_t { map_create, map_lookup, map_update, map_delete, map_next_key, prog_load };
        switch (r.arg[0]) {
            case map_create: {   // map_type, key_size, value_size, max_entries, map_flags
                if (const auto e = b::Map::check(u32(0), u32(4), u32(8), u32(12), u32(16))) return val(e);
                BpfObject o;
                o.map = std::make_shared<b::Map>(u32(0), u32(4), u32(8), u32(12), u32(16));
                return bpf_new_fd(std::move(o));
            }
            case map_lookup: case map_update: case map_delete: case map_next_key: {   // map_fd, key, value, flags
                const auto fd = static_cast<std::int32_t>(u32(0));
                BpfObject* o = bpf_object(fd);
                if (!o || !o->map) {
                    struct ::stat st{};
                    return eno(host_fstat(fd, st) != Errno::ok ? Errno::ebadf : Errno::einval);
                }
                b::Map& m = *o->map;
                std::vector<std::byte> key(m.key_size), value(m.value_size);
                const bool from_start = r.arg[0] == map_next_key && !u64(8);
                if (!from_start && !mem_.copy_in(uaddr(u64(8)), std::span{key})) return eno(Errno::efault);
                if (r.arg[0] == map_lookup) {
                    if (u64(24)) return eno(Errno::einval);
                    const std::int64_t slot = m.find(key.data());
                    if (slot < 0) return eno(Errno::enoent);
                    const std::span<const std::byte> got{m.value(static_cast<std::size_t>(slot)), m.value_size};
                    return mem_.copy_out(uaddr(u64(16)), got) ? val(0) : eno(Errno::efault);
                }
                if (r.arg[0] == map_update) {
                    if (!mem_.copy_in(uaddr(u64(16)), std::span{value})) return eno(Errno::efault);
                    return val(m.update(key.data(), value.data(), u64(24)));
                }
                if (r.arg[0] == map_delete) return val(m.erase(key.data()));
                std::vector<std::byte> next(m.key_size);
                if (const auto e = m.next_key(from_start ? nullptr : key.data(), next.data())) return val(e);
                return mem_.copy_out(uaddr(u64(16)), std::span<const std::byte>{next}) ? val(0) : eno(Errno::efault);
            }
            case prog_load: {   // prog_type, insn_cnt, insns, license, log_level, log_size, log_buf
                const std::uint32_t count = u32(4), level = u32(24), log_size = u32(28);
                const std::uint64_t log_buf = u64(32);
                if (u32(0) != b::kProgSocketFilter) return eno(Errno::einval);   // as a kernel built without the rest
                if (!count || count > b::kMostInsns) return eno(Errno::e2big);
                if (level && (!log_buf || log_size < 128)) return eno(Errno::einval);
                std::vector<b::Insn> code(count);
                if (!mem_.copy_in(uaddr(u64(8)), std::as_writable_bytes(std::span{code}))) return eno(Errno::efault);
                b::Loaded l = b::load(code, [this](int fd) -> std::shared_ptr<b::Map> {
                    const BpfObject* o = bpf_object(fd);
                    return o ? o->map : nullptr;
                });
                if (level) {
                    const bool cut = l.log.size() + 1 > log_size;
                    if (cut) l.log.resize(log_size - 1);
                    l.log.push_back('\0');
                    if (!mem_.copy_out(uaddr(log_buf), std::as_bytes(std::span{l.log}))) return eno(Errno::efault);
                    if (cut) return eno(Errno::enospc);
                }
                if (!l.prog) return val(l.err);
                BpfObject o;
                o.prog = std::move(l.prog);
                return bpf_new_fd(std::move(o));
            }
            default: return eno(Errno::einval);
        }
    }

    // setsockopt(fd, SOL_SOCKET, SO_ATTACH_BPF | SO_DETACH_FILTER, ...)
    [[nodiscard]] Outcome bpf_sockopt(const Regs& r) {
        constexpr std::uint64_t kDetach = 27;
        if (bpf_is_hosts()) return fwd();
        const auto fd = static_cast<std::int32_t>(r.arg[0]);
        const auto ino = static_cast<std::uint32_t>(socket_inode(fd));
        if (r.arg[2] == kDetach) return ino && bpf_filters_.erase(ino) ? val(0) : fwd();   // else it is a classic one, the host's
        std::int32_t prog_fd = -1;
        // whatever is wrong with the socket or the fd, the host says it as well
        if (!ino || r.arg[4] != sizeof prog_fd || !mem_.copy_in(uaddr(r.arg[3]), std::as_writable_bytes(std::span{&prog_fd, 1})))
            return fwd();
        const BpfObject* o = bpf_object(prog_fd);
        if (!o) return fwd();
        if (!o->prog) return eno(Errno::einval);
        const host::UnixSock s = host::unix_sock_by_ino(ino);
        if (!s.found) return eno(Errno::enotsup);
        bpf_filters_[ino] = {o->prog, s.type};
        return val(0);
    }

    // Before a call, while a filter is attached: what is sent to a filtered
    // socket goes through its program, which keeps all of it (the call runs
    // as it is), none (it is answered as sent) or its first bytes.
    [[nodiscard]] std::optional<Outcome> bpf_gate(const Sysno sc, const Regs& r) {
        if (bpf_dirty_) bpf_sweep();
        constexpr std::size_t kMost = 1u << 20;
        std::vector<std::byte> packet;
        const auto gather = [&](std::uint64_t iov, std::uint64_t count) {   // struct iovec { base, len }[count]
            if (count > 1024) return false;
            std::vector<std::uint64_t> v(count * 2);
            if (count && !mem_.copy_in(uaddr(iov), std::as_writable_bytes(std::span{v}))) return false;
            for (std::size_t i = 0; i < count; ++i) {
                const std::size_t at = packet.size();
                if (v[i * 2 + 1] > kMost - at) return false;
                packet.resize(at + v[i * 2 + 1]);
                if (v[i * 2 + 1] && !mem_.copy_in(uaddr(v[i * 2]), std::span{packet}.subspan(at))) return false;
            }
            return true;
        };
        switch (sc) {
            case Sysno::close: case Sysno::close_range: case Sysno::dup2: case Sysno::dup3: case Sysno::execve: case Sysno::execveat:
                bpf_dirty_ = true;
                return std::nullopt;
            case Sysno::write: case Sysno::sendto:
                if ((sc == Sysno::sendto && r.arg[4]) || r.arg[2] > kMost) return std::nullopt;   // to an address: not followed
                break;
            case Sysno::writev: case Sysno::sendmsg: break;
            default: return std::nullopt;
        }
        const auto from = static_cast<std::uint32_t>(socket_inode(static_cast<std::int32_t>(r.arg[0])));
        if (!from) return std::nullopt;
        const host::UnixSock s = host::unix_sock_by_ino(from);
        const auto to = s.peer ? bpf_filters_.find(s.peer) : bpf_filters_.end();
        if (to == bpf_filters_.end() || to->second.type == 1 /*SOCK_STREAM: the kernel filters none of those*/) return std::nullopt;
        if (sc == Sysno::write || sc == Sysno::sendto) {
            packet.resize(r.arg[2]);
            if (r.arg[2] && !mem_.copy_in(uaddr(r.arg[1]), std::span{packet})) return std::nullopt;
        } else if (sc == Sysno::writev) {
            if (!gather(r.arg[1], r.arg[2])) return std::nullopt;
        } else {
            std::uint64_t msg[7]{};   // struct msghdr: name, namelen, iov, iovlen, control, controllen, flags
            if (!mem_.copy_in(uaddr(r.arg[1]), std::as_writable_bytes(std::span{msg})) || msg[0] || !gather(msg[2], msg[3])) return std::nullopt;
        }
        const auto keep = kernel::bpf::run(*to->second.prog, packet, bpf_clock_);
        if (keep >= packet.size()) return std::nullopt;
        const auto all = static_cast<std::int64_t>(packet.size());
        if (!keep) return val(all);
        if (sc != Sysno::write && sc != Sysno::sendto) return std::nullopt;   // gathered from pieces: sent whole
        GuestCalls gc;
        gc.steps = {{sc, {r.arg[0], r.arg[1], keep, r.arg[3], r.arg[4], r.arg[5]}}};
        gc.finish = [all](const std::vector<std::int64_t>& rets) { return rets.front() < 0 ? rets.front() : all; };
        return gc;
    }
#else
public:
    [[nodiscard]] static constexpr bool bpf_filters_active() noexcept { return false; }
    static constexpr void bpf_closed() noexcept {}
private:
#endif
