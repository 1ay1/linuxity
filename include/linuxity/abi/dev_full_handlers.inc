// /dev/full where the host has none to give (host/dev_full.hpp), included
// inside class Syscalls (abi/syscall.hpp).
//
// Android keeps its /dev/full from apps, and a guest without the node has
// `bwrap --dev` fail on it: every GTK program that loads an icon through
// glycin died at start. So the node is ours there (vfs/devfs.hpp: char 1:7),
// and this is what opening it gives.
//
// To read it is to read /dev/zero, so a reader gets that. A write has to
// fail with ENOSPC, and nothing an app can open does that by itself: a
// writer gets a file of this run's, and for as long as anyone has that open
// the dispatcher is shown every call that touches a file (set_watching, as
// for fanotify) and answers the ones on it -- writes ENOSPC, reads zeros.
// That costs every task a stop per call, which is why it ends with the last
// writer: full_sweep asks the host.
#if defined(__linux__)
    [[nodiscard]] Outcome full_open(const std::string& as, std::uint64_t flags, int path_arg) {
        pending_open_ = as;   // (a sandbox has it under a root of its own, and mounts it by the fd)
        pending_flags_ = 0;
        if ((flags & 3u) == 0 || wire::has_for(arch_, flags, wire::OpenFlag::path))
            return Redirect{PathArg{path_arg, "/dev/zero"}};
        pending_flags_ = flags & 3u;   // a writer's: note_opened_fd lets go of our hold
        if (full_.fd < 0) {
            full_.path = host::tmp_path("linuxity-full-" + std::to_string(::getpid()));
            full_.fd = host::full_standin(full_.path);
            struct ::stat st{};
            if (full_.fd < 0 || ::fstat(full_.fd, &st) != 0) {
                if (full_.fd >= 0) ::close(std::exchange(full_.fd, -1));
                return eno(Errno::enxio);
            }
            full_.dev = st.st_dev;
            full_.ino = st.st_ino;
        }
        // Held from here on, by us until the guest's own open has landed
        // (note_opened_fd): a sweep in between must not find it free.
        if (const int hold = ::open(full_.path.c_str(), O_WRONLY | O_CLOEXEC); hold >= 0)
            full_.holds.push_back({hold, std::chrono::steady_clock::now(), as});
        full_.held = true;
        return Redirect{PathArg{path_arg, full_.path}};
    }
    // Does the guest's fd name the stand-in? By what the host says it is:
    // closes and dups go by unseen, so a number proves nothing.
    [[nodiscard]] bool full_is(std::int32_t fd) {
        if constexpr (requires { mem_.host_tid(); }) {
            char link[64];
            std::snprintf(link, sizeof link, "/proc/%d/fd/%d", static_cast<int>(mem_.host_tid()), fd);
            struct ::stat st{};
            return fd >= 0 && ::stat(link, &st) == 0 && st.st_dev == full_.dev && st.st_ino == full_.ino;
        } else {
            (void)fd;
            return false;
        }
    }
    // Before a call, while the stand-in may be open.
    [[nodiscard]] std::optional<Outcome> full_gate(const Sysno sc, const Regs& r) {
        if (std::chrono::steady_clock::now() - full_.swept > std::chrono::milliseconds{2}) {
            full_sweep();
            if (!full_.held) return std::nullopt;
        }
        constexpr std::size_t kChunk = 1u << 16;
        const auto zeros = [&](std::uint64_t at, std::uint64_t len) {   // false: not all of it is the guest's to write
            static const std::array<std::byte, kChunk> z{};
            for (std::uint64_t done = 0; done < len;) {
                const std::size_t n = static_cast<std::size_t>(std::min<std::uint64_t>(len - done, kChunk));
                if (!mem_.copy_out(uaddr(at + done), std::span{z}.first(n))) return false;
                done += n;
            }
            return true;
        };
        constexpr std::uint64_t kMost = 0x7ffff000;   // what one call moves at most (MAX_RW_COUNT)
        switch (sc) {
            case Sysno::write: case Sysno::writev: case Sysno::pwrite64: case Sysno::pwritev: case Sysno::pwritev2:
            case Sysno::sendfile:
                return full_is(static_cast<std::int32_t>(r.arg[0])) ? std::optional<Outcome>{eno(Errno::enospc)} : std::nullopt;
            case Sysno::splice: case Sysno::copy_file_range:
                return full_is(static_cast<std::int32_t>(r.arg[2])) ? std::optional<Outcome>{eno(Errno::enospc)} : std::nullopt;
            case Sysno::read: case Sysno::pread64: {
                if (!full_is(static_cast<std::int32_t>(r.arg[0]))) return std::nullopt;
                const std::uint64_t len = std::min(r.arg[2], kMost);
                return zeros(r.arg[1], len) ? val(static_cast<std::int64_t>(len)) : eno(Errno::efault);
            }
            case Sysno::readv: case Sysno::preadv: case Sysno::preadv2: {
                if (!full_is(static_cast<std::int32_t>(r.arg[0]))) return std::nullopt;
                if (r.arg[2] > 1024) return eno(Errno::einval);
                std::vector<std::uint64_t> v(r.arg[2] * 2);   // struct iovec { base, len }[count]
                if (!v.empty() && !mem_.copy_in(uaddr(r.arg[1]), std::as_writable_bytes(std::span{v}))) return eno(Errno::efault);
                std::uint64_t all = 0;
                for (std::size_t i = 0; i + 1 < v.size() && all < kMost; i += 2) {
                    const std::uint64_t len = std::min(v[i + 1], kMost - all);
                    if (!zeros(v[i], len)) return all ? val(static_cast<std::int64_t>(all)) : eno(Errno::efault);
                    all += len;
                }
                return val(static_cast<std::int64_t>(all));
            }
            default: return std::nullopt;
        }
    }
    [[nodiscard]] bool full_dev_active() const noexcept { return full_.held; }
    // Has the last writer gone? The host says (host::no_writer); where it
    // can't, every write stays shown: slow and right.
    void full_sweep() {
        if (!full_.held) return;
        const auto now = std::chrono::steady_clock::now();
        full_.swept = now;
        // (an open that never came back: its task was killed in it)
        std::erase_if(full_.holds, [&](const FullDev::Hold& h) {
            if (now - h.at < std::chrono::seconds{2}) return false;
            ::close(h.fd);
            return true;
        });
        if (!full_.holds.empty()) return;
        if (host::no_writer(full_.fd)) full_.held = false;
    }
#else
    [[nodiscard]] static constexpr bool full_dev_active() noexcept { return false; }
    static constexpr void full_sweep() noexcept {}
#endif
