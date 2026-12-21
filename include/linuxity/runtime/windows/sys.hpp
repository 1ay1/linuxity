// linuxity/runtime/windows/sys.hpp
//
// The file, memory, time and terminal syscalls of a guest process, served
// against Win32. (Process lifetime -- fork, exec, wait, signals, ids -- is the
// task layer's: runtime/windows/proc.hpp. This file never creates a process.)
//
// On the Linux backend most syscalls are FORWARDED to the host kernel, which
// already implements them. Here there is no host Linux kernel, so "forward"
// means "emulate", and this file is that emulation. It is the Windows
// counterpart of the HVF backend's in-guest servicing on Darwin.
//
// WHAT IS SHARED, AND FROM WHERE. Everything that is guest ABI comes from
// abi/: syscall identities from abi::decode (Sysno -- never a raw number;
// this file used to switch on `case 0:` / SYS_* literals of its own), the
// stat/statx/dirent64/termios layouts and their encoders from abi/wire, the
// O_*/AT_*/F_*/ioctl numbers from abi/wire, path normalization from
// abi/wire/path.hpp, uname/sysinfo facts from kernel::MachineSpec. What is
// left here is only what Windows makes different.
//
// PATH RESOLUTION. Every guest path is walked component by component under
// the rootfs, following the guest's symbolic links (stored in the Cygwin/
// MSYS2 format, see host/win_symlink.hpp) the way the kernel's namei does:
// an absolute target restarts at the guest root, a relative one continues
// from the link's directory, `..` after a link climbs out of the TARGET, 40
// hops is ELOOP. The guest is stopped while we do this and we read its
// arguments ourselves, so there is no TOCTOU window to defend.
#pragma once

#if defined(_WIN32) && (defined(_M_X64) || defined(__x86_64__))

#include "linuxity/abi/sysno.hpp"
#include "linuxity/abi/wire/at_flags.hpp"
#include "linuxity/abi/wire/dirent64.hpp"
#include "linuxity/abi/wire/fcntl.hpp"
#include "linuxity/abi/wire/fd_flags.hpp"
#include "linuxity/abi/wire/iovec.hpp"
#include "linuxity/abi/wire/open_flags.hpp"
#include "linuxity/abi/wire/path.hpp"
#include "linuxity/abi/wire/signal.hpp"
#include "linuxity/abi/wire/stat.hpp"
#include "linuxity/abi/wire/statfs.hpp"
#include "linuxity/abi/wire/termios.hpp"
#include "linuxity/abi/wire/time.hpp"
#include "linuxity/host/stdio.hpp"
#include "linuxity/host/win_names.hpp"
#include "linuxity/host/win_symlink.hpp"
#include "linuxity/kernel/machine.hpp"
#include "linuxity/kernel/random_ids.hpp"
#include "linuxity/runtime/trap.hpp"
#include "linuxity/runtime/windows/fd.hpp"
#include "linuxity/runtime/windows/hostcalls.hpp"
#include "linuxity/runtime/windows/mm.hpp"
#include "linuxity/runtime/windows/net.hpp"
#include "linuxity/runtime/windows/vm.hpp"
#include "linuxity/runtime/windows/win32.hpp"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace lx::runtime {

namespace lxw = ::lx::abi::wire;

// The result of servicing one syscall: the value for rax, and a signal the
// call raises on its caller (write on a broken pipe raises SIGPIPE). Whether
// that signal kills, is ignored or is caught is the task layer's decision.
struct SysResult {
    std::int64_t ret{0};
    std::int32_t raise{0};
};

// What every process of one guest machine shares.
struct WhpSysConfig {
    std::string root;                  // host directory that is the guest's "/"
    kernel::MachineSpec machine;       // uname, CPU count, memory size
    // /etc/resolv.conf as linuxity serves it (kernel/resolver.hpp's policy),
    // or empty when the image's own is used.
    std::string resolv_conf;
};

// -- the terminal -------------------------------------------------------------
// A Windows console standing in for the guest's controlling terminal. It holds
// the termios the guest last set, and turns it into console modes: ICANON is
// ENABLE_LINE_INPUT, ECHO is ENABLE_ECHO_INPUT, ISIG is ENABLE_PROCESSED_INPUT,
// and a non-canonical terminal gets ENABLE_VIRTUAL_TERMINAL_INPUT so arrow
// keys arrive as the escape sequences readline and vim parse. Reporting a
// termios we did not apply is the bug this replaces: TCSETS answered ENOTTY,
// so readline ran with the console's line editor underneath it.
class WhpConsole {
public:
    static WhpConsole& get() {
        static WhpConsole c;
        return c;
    }

    [[nodiscard]] lxw::Termios termios() {
        std::lock_guard l{mu_};
        return t_;
    }
    void set_termios(const lxw::Termios& t) {
        std::lock_guard l{mu_};
        t_ = t;
        apply_locked();
    }
    [[nodiscard]] lxw::Winsize winsize() {
        lxw::Winsize ws{24, 80, 0, 0};
        CONSOLE_SCREEN_BUFFER_INFO csbi{};
        if (out_ != INVALID_HANDLE_VALUE && ::GetConsoleScreenBufferInfo(out_, &csbi)) {
            ws.col = std::uint16_t(csbi.srWindow.Right - csbi.srWindow.Left + 1);
            ws.row = std::uint16_t(csbi.srWindow.Bottom - csbi.srWindow.Top + 1);
        }
        return ws;
    }
    // Read from the console with the guest's line discipline on top: the
    // console hands back "\r\n" for Enter in line mode and "\r" in raw mode,
    // and the guest expects what ICRNL makes of them.
    [[nodiscard]] std::int64_t read(HANDLE h, char* buf, std::size_t n, HANDLE interrupt) {
        const lxw::Termios t = termios();
        const bool canon = (t.c_lflag & lxw::tio::kIcanon) != 0;
        if (!canon && t.c_cc[lxw::tio::kVmin] == 0) {
            // VMIN 0: return what is there within VTIME tenths of a second.
            const DWORD ms = DWORD(t.c_cc[lxw::tio::kVtime]) * 100;
            if (!wait_key(h, ms, interrupt)) return 0;
        } else if (interrupt) {
            // Block until a key, but stay killable (a ReadFile would not be).
            if (!wait_key(h, INFINITE, interrupt)) return -win32::LINTR;
        }
        DWORD got = 0;
        if (!::ReadFile(h, buf, DWORD(std::min<std::size_t>(n, 1u << 16)), &got, nullptr))
            return win32::fail();
        std::size_t k = 0;
        for (DWORD i = 0; i < got; ++i) {
            char c = buf[i];
            if (c == '\r') {
                if (canon && i + 1 < got && buf[i + 1] == '\n') continue;   // "\r\n" -> "\n"
                if (t.c_iflag & lxw::tio::kIcrnl) c = '\n';
            }
            buf[k++] = c;
        }
        return std::int64_t(k);
    }

    // Is a key press waiting? Non-key input events (focus, mouse, resize) are
    // drained, or a ReadFile after a "ready" poll would block on them.
    [[nodiscard]] static bool key_ready(HANDLE h) {
        for (;;) {
            INPUT_RECORD r{};
            DWORD n = 0;
            if (!::PeekConsoleInputW(h, &r, 1, &n) || n == 0) return false;
            if (r.EventType == KEY_EVENT && r.Event.KeyEvent.bKeyDown) return true;
            (void)::ReadConsoleInputW(h, &r, 1, &n);
        }
    }

private:
    WhpConsole() {
        in_ = ::CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        out_ = ::CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE,
                             FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        // Guest bytes are UTF-8 and its output is a VT100 stream.
        ::SetConsoleOutputCP(CP_UTF8);
        ::SetConsoleCP(CP_UTF8);
        if (DWORD m = 0; out_ != INVALID_HANDLE_VALUE && ::GetConsoleMode(out_, &m))
            ::SetConsoleMode(out_, m | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
        t_ = lxw::sane_termios();
        apply_locked();
    }

    void apply_locked() {
        DWORD m = 0;
        if (in_ == INVALID_HANDLE_VALUE || !::GetConsoleMode(in_, &m)) return;
        m &= ~DWORD(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT |
                    ENABLE_VIRTUAL_TERMINAL_INPUT);
        const bool canon = (t_.c_lflag & lxw::tio::kIcanon) != 0;
        if (canon) m |= ENABLE_LINE_INPUT;
        // The console can only echo what it line-edits.
        if (canon && (t_.c_lflag & lxw::tio::kEcho)) m |= ENABLE_ECHO_INPUT;
        if (t_.c_lflag & lxw::tio::kIsig) m |= ENABLE_PROCESSED_INPUT;
        if (!canon) m |= ENABLE_VIRTUAL_TERMINAL_INPUT;
        ::SetConsoleMode(in_, m);
    }

    [[nodiscard]] static bool wait_key(HANDLE h, DWORD ms, HANDLE interrupt) {
        const ULONGLONG until = ms == INFINITE ? 0 : ::GetTickCount64() + ms;
        for (;;) {
            if (key_ready(h)) return true;
            DWORD left = INFINITE;
            if (ms != INFINITE) {
                const ULONGLONG now = ::GetTickCount64();
                if (now >= until) return false;
                left = DWORD(until - now);
            }
            HANDLE hs[2]{h, interrupt};
            const DWORD r = ::WaitForMultipleObjects(interrupt ? 2 : 1, hs, FALSE, left);
            if (r == WAIT_OBJECT_0 + 1 || r == WAIT_FAILED) return false;
            if (r == WAIT_TIMEOUT) return false;
        }
    }

    std::mutex mu_;
    lxw::Termios t_{};
    HANDLE in_{INVALID_HANDLE_VALUE}, out_{INVALID_HANDLE_VALUE};
};

// Serves one guest process's file, memory, time and terminal syscalls.
class WhpSys {
public:
    WhpSys(WhpMm& mm, FdTable& fds, std::shared_ptr<const WhpSysConfig> cfg)
        : mm_{&mm}, fds_{&fds}, cfg_{std::move(cfg)} {
        root_ = cfg_->root;
        while (root_.size() > 1 && (root_.back() == '/' || root_.back() == '\\')) root_.pop_back();
    }
    // Test convenience: a bare rootfs, default machine.
    WhpSys(WhpMachine&, WhpMm& mm, FdTable& fds, std::string rootfs)
        : WhpSys(mm, fds, std::make_shared<const WhpSysConfig>(WhpSysConfig{std::move(rootfs), {}})) {}

    // fork(): the child's copy -- same cwd, umask and identity, its own
    // memory and descriptor table.
    WhpSys(const WhpSys& parent, WhpMm& mm, FdTable& fds)
        : mm_{&mm}, fds_{&fds}, cfg_{parent.cfg_}, root_{parent.root_}, cwd_{parent.cwd_},
          umask_{parent.umask_}, exe_{parent.exe_}, pid_{parent.pid_}, ppid_{parent.ppid_},
          argv_{parent.argv_} {}

    // execve: a new address space (and vCPU) for the same process.
    void rebind(WhpMm& mm) noexcept { mm_ = &mm; }
    void bind_cpu(WhpCpu* cpu) noexcept { cpu_ = cpu; }
    void bind_partition(WHV_PARTITION_HANDLE p) noexcept { part_ = p; }
    // A blocking call waits on this too, so kill() can interrupt it.
    void set_interrupt(HANDLE h) noexcept { interrupt_ = h; }
    // Who this is, for /proc/self.
    void set_identity(std::int32_t pid, std::int32_t ppid) noexcept { pid_ = pid; ppid_ = ppid; }
    void set_exe(std::string exe, std::vector<std::string> argv) {
        exe_ = std::move(exe);
        argv_ = std::move(argv);
    }

    [[nodiscard]] WhpMm& mm() noexcept { return *mm_; }
    [[nodiscard]] FdTable& fds() noexcept { return *fds_; }
    [[nodiscard]] const std::string& cwd() const noexcept { return cwd_; }
    [[nodiscard]] const WhpSysConfig& config() const noexcept { return *cfg_; }
    [[nodiscard]] std::uint64_t last_unimplemented() const noexcept { return last_unimplemented_; }
    // chdir(2) from outside the guest (the starting directory).
    [[nodiscard]] bool set_cwd(std::string_view guest) { return do_chdir(resolve(guest, true)) == 0; }

    // -- paths --------------------------------------------------------------

    // The host path for a guest path, LEXICALLY (`.`/`..` collapsed, clamped
    // at the guest root, links not followed). The containment rule every
    // resolution below inherits: no guest path names anything outside root.
    [[nodiscard]] std::string host_path(std::string_view guest) const {
        const std::string g = lxw::absolutize_path(guest, cwd_);
        return g == "/" ? root_ : root_ + host::winname::path_to_host(g);
    }

    // A path resolved through the guest's namespace.
    struct GPath {
        std::string guest;                 // canonical guest path
        std::string host;                  // where it lives on the host
        DWORD attrs{INVALID_FILE_ATTRIBUTES};
        Errno err{Errno::ok};              // enoent: only the LAST component is missing
        bool link{false};                  // the final component is an unfollowed link
        bool virt{false};                  // `guest` is a synthesized node (/proc, /dev): no host file
        [[nodiscard]] bool exists() const noexcept { return attrs != INVALID_FILE_ATTRIBUTES; }
        [[nodiscard]] bool is_dir() const noexcept {
            return exists() && !link && (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
        }
    };

    // Walk `path` (relative to `dirfd`, or the cwd) component by component.
    [[nodiscard]] GPath resolve(std::string_view path, bool follow_last,
                                int dirfd = lxw::kAtFdCwd) const {
        GPath out;
        std::vector<std::string> done;
        if (path.empty() || path.front() != '/') {
            const std::string base = dirfd == lxw::kAtFdCwd ? cwd_ : fds_->path(dirfd);
            split_into(base, done);
        }
        std::vector<std::string> todo;   // reversed: back() is next
        push_front(path, todo);
        const bool trailing_slash = !path.empty() && path.back() == '/';
        int hops = 0;
        DWORD attrs = ::GetFileAttributesW(win32::to_win_path(root_).c_str());
        while (!todo.empty()) {
            std::string c = std::move(todo.back());
            todo.pop_back();
            if (c.empty() || c == ".") continue;
            if (c == "..") {
                if (!done.empty()) done.pop_back();
                attrs = FILE_ATTRIBUTE_DIRECTORY;
                continue;
            }
            done.push_back(std::move(c));
            // Entering the synthesized trees (/proc, /dev) -- typically through
            // a link, like the rootfs's /etc/mtab -> ../proc/self/mounts: the
            // rest of the path names a node virt() serves, not a host file.
            // Without this, open("/etc/mtab") was ENOENT and pacman could not
            // determine its mount points.
            if (done.size() == 1 && (done[0] == "proc" || done[0] == "dev")) {
                std::string full = "/" + done[0];
                for (auto it = todo.rbegin(); it != todo.rend(); ++it)
                    if (!it->empty() && *it != ".") { full += '/'; full += *it; }
                full = lxw::normalize_path(full);
                if (virt(full).kind != Dev::none) {
                    out.guest = std::move(full);
                    out.virt = true;
                    return out;
                }
            }
            const bool last = todo.empty() ||
                std::all_of(todo.begin(), todo.end(), [](const std::string& s) { return s.empty() || s == "."; });
            const std::string host = join(done);
            const std::wstring w = win32::to_win_path(host);
            attrs = ::GetFileAttributesW(w.c_str());
            if (attrs == INVALID_FILE_ATTRIBUTES) {
                const DWORD e = ::GetLastError();
                out.guest = guest_of(done);
                out.host = host;
                out.err = last ? Errno::enoent
                        : (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND)
                            ? Errno::enoent : win32::error_to_errno(e);
                if (!last) out.attrs = INVALID_FILE_ATTRIBUTES;
                return out;
            }
            if (host::winlink::may_be_link(attrs)) {
                if (auto t = host::winlink::read(w, attrs)) {
                    if (last && !follow_last && !trailing_slash) {
                        out.guest = guest_of(done);
                        out.host = host;
                        out.attrs = attrs;
                        out.link = true;
                        return out;
                    }
                    if (++hops > 40) { out.err = Errno::eloop; return out; }
                    done.pop_back();
                    if (!t->empty() && t->front() == '/') done.clear();
                    push_front(*t, todo);
                    continue;
                }
            }
            if (!last && !(attrs & FILE_ATTRIBUTE_DIRECTORY)) {
                out.err = Errno::enotdir;
                return out;
            }
        }
        out.guest = guest_of(done);
        out.host = join(done);
        out.attrs = attrs;
        if (trailing_slash && out.exists() && !(attrs & FILE_ATTRIBUTE_DIRECTORY))
            out.err = Errno::enotdir;
        return out;
    }

    // -- the dispatcher -------------------------------------------------------
    [[nodiscard]] SysResult service(const TrapFrame& f) {
        using S = abi::Sysno;
        const auto& a = f.regs.arg;
        const S sc = abi::decode(abi::Arch::x86_64, f.regs.nr);
        auto mem = mm_->mem();
        switch (sc) {
            // -- memory ---------------------------------------------------------
            case S::brk:      return ret(std::int64_t(mm_->do_brk(a[0])));
            case S::mmap:     return ret(do_mmap(a));
            case S::munmap:   return ret(mm_->do_munmap(a[0], a[1]));
            case S::mprotect: return ret(mm_->do_mprotect(a[0], a[1], a[2]));
            case S::mremap:   return ret(mm_->do_mremap(a[0], a[1], a[2], a[3]));
            case S::madvise: case S::msync: case S::mlock: case S::munlock:
            case S::mlockall: case S::munlockall:
                return ret(0);
            case S::mincore: {
                std::vector<std::byte> vec;
                if (const std::int64_t r = mm_->do_mincore(a[0], a[1], vec); r < 0) return ret(r);
                return ret(mem.copy_out(a[2], vec) == vec.size() ? 0 : -win32::LFAULT);
            }

            // -- opening and closing ----------------------------------------------
            case S::open:   return ret(do_open(lxw::kAtFdCwd, a[0], a[1], a[2]));
            case S::openat: return ret(do_open(int(a[0]), a[1], a[2], a[3]));
            case S::creat:
                return ret(do_open(lxw::kAtFdCwd, a[0],
                                   lxw::bits(lxw::OpenFlag::creat) | lxw::bits(lxw::OpenFlag::wronly) |
                                       lxw::bits(lxw::OpenFlag::trunc),
                                   a[1]));
            case S::close:  return ret(fds_->close(int(a[0])));
            case S::close_range: {
                const std::uint64_t hi = std::min<std::uint64_t>(a[1], FdTable::kMaxFds - 1);
                for (std::uint64_t g = a[0]; g <= hi; ++g) {
                    if (a[2] & 4 /*CLOSE_RANGE_CLOEXEC*/) fds_->set_cloexec(int(g), true);
                    else (void)fds_->close(int(g));
                }
                return ret(0);
            }

            // -- reading and writing -------------------------------------------
            case S::read:   return ret(do_read(int(a[0]), a[1], a[2]));
            case S::write:  return do_write(int(a[0]), a[1], a[2]);
            case S::pread64:  return ret(do_pread(int(a[0]), a[1], a[2], std::int64_t(a[3])));
            case S::pwrite64: return ret(do_pwrite(int(a[0]), a[1], a[2], std::int64_t(a[3])));
            case S::readv: case S::preadv: case S::preadv2:
            case S::writev: case S::pwritev: case S::pwritev2:
                return do_vector(sc, a);
            case S::lseek:  return ret(do_lseek(int(a[0]), std::int64_t(a[1]), a[2]));
            case S::sendfile: return do_sendfile(int(a[0]), int(a[1]), a[2], a[3]);
            case S::copy_file_range: case S::splice: case S::tee:
                return ret(-std::int64_t(Errno::enosys));   // callers fall back to read/write
            case S::fsync: case S::fdatasync: {
                auto of = fds_->get(int(a[0]));
                if (!of) return ret(-win32::LBADF);
                if (of->kind() == FileKind::file) (void)::FlushFileBuffers(of->handle());
                return ret(0);
            }
            case S::sync: case S::syncfs: case S::sync_file_range: case S::fadvise64:
                return ret(0);
            case S::flock:
                return ret(fds_->get(int(a[0])) ? 0 : -win32::LBADF);
            case S::ftruncate: {
                auto of = fds_->get(int(a[0]));
                if (!of) return ret(-win32::LBADF);
                if (of->kind() != FileKind::file) return ret(-win32::LINVAL);
                return ret(set_size(of->handle(), a[1]));
            }
            case S::truncate: {
                const GPath p = resolve(mem.cstr(a[0]), true);
                if (p.err != Errno::ok || !p.exists()) return ret(err_of(p));
                HANDLE h = ::CreateFileW(win32::to_win_path(p.host).c_str(), GENERIC_WRITE,
                                         kShareAll, nullptr, OPEN_EXISTING, 0, nullptr);
                if (h == INVALID_HANDLE_VALUE) return ret(win32::fail());
                const std::int64_t r = set_size(h, a[1]);
                ::CloseHandle(h);
                return ret(r);
            }
            case S::fallocate:
                return ret(-std::int64_t(Errno::enotsup));

            // -- descriptors ----------------------------------------------------
            case S::dup:  return ret(fds_->dup(int(a[0]), std::nullopt, false));
            case S::dup2:
                if (!fds_->get(int(a[0]))) return ret(-win32::LBADF);
                return ret(fds_->dup(int(a[0]), int(a[1]), false));
            case S::dup3:
                if (a[0] == a[1]) return ret(-win32::LINVAL);
                return ret(fds_->dup(int(a[0]), int(a[1]), (a[2] & lxw::kOCloexec) != 0));
            case S::fcntl:  return ret(do_fcntl(int(a[0]), a[1], a[2]));
            case S::pipe:   return ret(do_pipe(a[0], 0));
            case S::pipe2:  return ret(do_pipe(a[0], a[1]));
            case S::ioctl:  return ret(do_ioctl(int(a[0]), a[1], a[2]));
            case S::memfd_create: return ret(do_memfd(a[1]));

            // -- metadata -------------------------------------------------------
            case S::fstat:      return ret(put_stat(a[1], stat_fd(int(a[0]))));
            case S::stat:       return ret(put_stat(a[1], stat_path(lxw::kAtFdCwd, mem.cstr(a[0]), true)));
            case S::lstat:      return ret(put_stat(a[1], stat_path(lxw::kAtFdCwd, mem.cstr(a[0]), false)));
            case S::newfstatat: return ret(put_stat(a[2], stat_at(int(a[0]), a[1], a[3])));
            case S::statx: {
                auto st = stat_at(int(a[0]), a[1], a[2]);
                if (!st) return ret(-std::int64_t(st.error()));
                const auto bytes = lxw::encode_statx(*st, {true, 1, false});
                return ret(mem.copy_out(a[4], bytes) == bytes.size() ? 0 : -win32::LFAULT);
            }
            case S::access:     return ret(do_access(lxw::kAtFdCwd, a[0], a[1], 0));
            case S::faccessat:  return ret(do_access(int(a[0]), a[1], a[2], 0));
            case S::faccessat2: return ret(do_access(int(a[0]), a[1], a[2], a[3]));
            case S::readlink:   return ret(do_readlink(lxw::kAtFdCwd, a[0], a[1], a[2]));
            case S::readlinkat: return ret(do_readlink(int(a[0]), a[1], a[2], a[3]));
            case S::statfs: {
                const std::string g = guest_abs(lxw::kAtFdCwd, mem.cstr(a[0]));
                if (virt(g).kind == Dev::none) {
                    const GPath p = resolve(g, true);
                    if (p.err != Errno::ok || !p.exists()) return ret(err_of(p));
                    return ret(do_statfs(p.guest, a[1]));
                }
                return ret(do_statfs(g, a[1]));
            }
            case S::fstatfs: {
                auto of = fds_->get(int(a[0]));
                if (!of) return ret(-win32::LBADF);
                return ret(do_statfs(of->path().empty() ? "/" : of->path(), a[1]));
            }
            case S::chmod: case S::fchmod: case S::fchmodat: case S::fchmodat2:
            case S::chown: case S::fchown: case S::lchown: case S::fchownat: {
                // HONEST no-op: NTFS has no POSIX owner or mode to store, so
                // there is nothing to change -- but the target must exist.
                if (sc == S::fchmod || sc == S::fchown)
                    return ret(fds_->get(int(a[0])) ? 0 : -win32::LBADF);
                const bool at = sc == S::fchmodat || sc == S::fchmodat2 || sc == S::fchownat;
                // fchmodat2/fchownat take AT_SYMLINK_NOFOLLOW (glibc's lchmod)
                const bool nofollow = sc == S::lchown ||
                    ((sc == S::fchmodat2 || sc == S::fchownat) &&
                     lxw::has_at(a[3], lxw::AtFlag::symlink_nofollow));
                const GPath p = resolve(mem.cstr(at ? a[1] : a[0]), !nofollow,
                                        at ? int(a[0]) : lxw::kAtFdCwd);
                // A link's own mode cannot change on Linux either: chmod on a
                // symlink with NOFOLLOW is EOPNOTSUPP, which libarchive takes
                // as "fine". Following the link instead failed on a dangling
                // one, and pacman printed thousands of "Can't set permissions".
                if (sc == S::fchmodat2 && nofollow && p.link) return ret(neg(Errno::enotsup));
                return ret(p.err == Errno::ok && p.exists() ? 0 : err_of(p));
            }
            case S::utimensat:  return ret(do_utimensat(int(a[0]), a[1], a[2], a[3]));
            case S::getxattr: case S::lgetxattr: case S::fgetxattr:
            case S::listxattr: case S::llistxattr: case S::flistxattr:
            case S::setxattr: case S::lsetxattr: case S::fsetxattr:
            case S::removexattr: case S::lremovexattr: case S::fremovexattr:
                return ret(-std::int64_t(Errno::enotsup));

            // -- directories ----------------------------------------------------
            case S::getdents64: return ret(do_getdents64(int(a[0]), a[1], a[2]));
            case S::getcwd: {
                if (a[1] < cwd_.size() + 1) return ret(-win32::LRANGE);
                const std::span<const std::byte> s{reinterpret_cast<const std::byte*>(cwd_.c_str()),
                                                   cwd_.size() + 1};
                return ret(mem.copy_out(a[0], s) == s.size() ? std::int64_t(s.size()) : -win32::LFAULT);
            }
            case S::chdir:  return ret(do_chdir(resolve(mem.cstr(a[0]), true)));
            case S::fchdir: {
                auto of = fds_->get(int(a[0]));
                if (!of) return ret(-win32::LBADF);
                if (of->kind() != FileKind::dir) return ret(-win32::LNOTDIR);
                cwd_ = of->path();
                return ret(0);
            }
            case S::mkdir:   return ret(do_mkdir(lxw::kAtFdCwd, a[0]));
            case S::mkdirat: return ret(do_mkdir(int(a[0]), a[1]));
            case S::rmdir:   return ret(do_unlink(lxw::kAtFdCwd, a[0], true));
            case S::unlink:  return ret(do_unlink(lxw::kAtFdCwd, a[0], false));
            case S::unlinkat:
                return ret(do_unlink(int(a[0]), a[1],
                                     lxw::has_at(a[2], lxw::AtFlag::removedir)));
            case S::rename:    return ret(do_rename(lxw::kAtFdCwd, a[0], lxw::kAtFdCwd, a[1], 0));
            case S::renameat:  return ret(do_rename(int(a[0]), a[1], int(a[2]), a[3], 0));
            case S::renameat2: return ret(do_rename(int(a[0]), a[1], int(a[2]), a[3], a[4]));
            case S::link:      return ret(do_link(lxw::kAtFdCwd, a[0], lxw::kAtFdCwd, a[1], 0));
            case S::linkat:    return ret(do_link(int(a[0]), a[1], int(a[2]), a[3], a[4]));
            case S::symlink:   return ret(do_symlink(a[0], lxw::kAtFdCwd, a[1]));
            case S::symlinkat: return ret(do_symlink(a[0], int(a[1]), a[2]));
            case S::mknod: case S::mknodat:
                return ret(-win32::LPERM);   // no device nodes on NTFS
            case S::umask: {
                const std::uint32_t old = umask_;
                umask_ = std::uint32_t(a[0]) & 0777;
                return ret(old);
            }

            // -- time -----------------------------------------------------------
            case S::clock_gettime: {
                const auto t = host().clock_now(ClockId(std::int32_t(a[0])));
                if (!t) return ret(neg(t.error()));
                return ret(mem.put(a[1], *t) ? 0 : -win32::LFAULT);
            }
            case S::clock_getres: {
                const auto t = host().clock_res(ClockId(std::int32_t(a[0])));
                if (!t) return ret(neg(t.error()));
                if (a[1] && !mem.put(a[1], *t)) return ret(-win32::LFAULT);
                return ret(0);
            }
            case S::gettimeofday: {
                const auto t = *host().clock_now(ClockId::realtime);
                struct { std::int64_t sec, usec; } tv{t.sec, t.nsec / 1000};
                if (a[0] && !mem.put(a[0], tv)) return ret(-win32::LFAULT);
                return ret(0);
            }
            case S::time: {
                const std::int64_t s = host().clock_now(ClockId::realtime)->sec;
                if (a[0] && !mem.put(a[0], s)) return ret(-win32::LFAULT);
                return ret(s);
            }
            case S::nanosleep: {
                lxw::Timespec ts{};
                if (!mem.get(a[0], ts)) return ret(-win32::LFAULT);
                return ret(sleep_for(ts));
            }
            case S::clock_nanosleep: {
                lxw::Timespec ts{};
                if (!mem.get(a[2], ts)) return ret(-win32::LFAULT);
                if (a[1] & 1 /*TIMER_ABSTIME*/) {
                    const auto now = host().clock_now(ClockId(std::int32_t(a[0])));
                    if (!now) return ret(neg(now.error()));
                    ts = lxw::normalize(lxw::Timespec{ts.sec - now->sec, ts.nsec - now->nsec});
                    if (ts.sec < 0) return ret(0);
                }
                return ret(sleep_for(ts));
            }
            case S::times: {
                const auto c = cpu_times();
                const std::int64_t tck[4]{c.user_ns / 10'000'000, c.sys_ns / 10'000'000, 0, 0};
                if (a[0] && !mem.put(a[0], tck)) return ret(-win32::LFAULT);
                return ret(std::int64_t(::GetTickCount64() / 10));
            }
            case S::getrusage: {
                // struct rusage: two timevals, then 14 longs.
                const auto c = cpu_times();
                std::int64_t ru[18]{};
                ru[0] = c.user_ns / 1'000'000'000; ru[1] = (c.user_ns / 1000) % 1'000'000;
                ru[2] = c.sys_ns / 1'000'000'000;  ru[3] = (c.sys_ns / 1000) % 1'000'000;
                return ret(mem.put(a[1], ru) ? 0 : -win32::LFAULT);
            }

            // -- the machine ----------------------------------------------------
            case S::uname:    return ret(do_uname(a[0]));
            case S::sysinfo:  return ret(do_sysinfo(a[0]));
            case S::getrandom: {
                std::vector<std::byte> buf(std::size_t(std::min<std::uint64_t>(a[1], 1u << 20)));
                if (!buf.empty() && !host().random_bytes(buf)) return ret(-win32::LIO);
                return ret(mem.copy_out(a[0], buf) == buf.size() ? std::int64_t(buf.size())
                                                                  : -win32::LFAULT);
            }
            case S::sched_getaffinity: {
                // A mask of the CPUs the machine reports, as many bytes as fit.
                const long n = std::max(1L, cfg_->machine.ncpu);
                std::vector<std::byte> mask(std::size_t(std::min<std::uint64_t>(a[1], 128)), std::byte{0});
                for (long c = 0; c < n && std::size_t(c / 8) < mask.size(); ++c)
                    mask[std::size_t(c / 8)] |= std::byte(1u << (c % 8));
                if (mask.size() < std::size_t((n + 7) / 8)) return ret(-win32::LINVAL);
                const std::size_t k = std::max<std::size_t>(8, std::size_t((n + 63) / 64 * 8));
                mask.resize(std::min(mask.size(), k));
                return ret(mem.copy_out(a[2], mask) == mask.size() ? std::int64_t(mask.size())
                                                                    : -win32::LFAULT);
            }
            case S::sched_setaffinity: case S::sched_setscheduler: case S::sched_setparam:
            case S::setpriority:
                return ret(0);
            case S::sched_getscheduler: case S::getpriority:
                return ret(sc == S::getpriority ? 20 : 0);
            case S::sched_yield:
                ::SwitchToThread();
                return ret(0);
            case S::getcpu: {
                const std::uint32_t cpu = ::GetCurrentProcessorNumber();
                if (a[0] && !mem.put(a[0], cpu)) return ret(-win32::LFAULT);
                if (a[1] && !mem.put(a[1], std::uint32_t{0})) return ret(-win32::LFAULT);
                return ret(0);
            }
            case S::getrlimit: case S::prlimit64: {
                const std::uint64_t res = sc == S::getrlimit ? a[0] : a[1];
                const std::uint64_t outp = sc == S::getrlimit ? a[1] : a[3];
                if (outp) {
                    struct { std::uint64_t cur, max; } rl{~0ull, ~0ull};
                    if (res == 7 /*NOFILE*/) rl = {FdTable::kMaxFds, FdTable::kMaxFds};
                    if (res == 3 /*STACK*/) rl = {8ull << 20, ~0ull};
                    if (!mem.put(outp, rl)) return ret(-win32::LFAULT);
                }
                return ret(0);
            }
            case S::setrlimit:
                return ret(0);
            case S::arch_prctl: return ret(do_arch_prctl(a[0], a[1]));
            case S::prctl:      return ret(do_prctl(a));

            // -- waiting for I/O ------------------------------------------------
            case S::poll:    return ret(do_poll(a[0], a[1], std::int64_t(std::int32_t(a[2]))));
            case S::ppoll:   return ret(do_poll(a[0], a[1], timeout_ms_ts(a[2])));
            case S::select:  return ret(do_select(int(a[0]), a[1], a[2], a[3], timeout_ms_tv(a[4])));
            case S::pselect6:return ret(do_select(int(a[0]), a[1], a[2], a[3], timeout_ms_ts(a[4])));

            // -- kernel features a libc probes --------------------------------
            case S::set_robust_list:
                return ret(0);
            case S::eventfd:  return ret(do_eventfd(std::uint32_t(a[0]), 0));
            case S::eventfd2: return ret(do_eventfd(std::uint32_t(a[0]), a[1]));
            case S::rseq: case S::io_uring_setup: case S::userfaultfd:
            case S::epoll_create: case S::epoll_create1:
            case S::inotify_init: case S::inotify_init1: case S::timerfd_create:
            case S::signalfd: case S::signalfd4: case S::fanotify_init:
                return ret(-std::int64_t(Errno::enosys));
            // -- sockets (runtime/windows/net.hpp) ------------------------------
            case S::socket:      return ret(do_socket(std::uint32_t(a[0]), std::uint32_t(a[1]), std::uint32_t(a[2])));
            case S::socketpair:  return ret(do_socketpair(std::uint32_t(a[0]), std::uint32_t(a[1]), std::uint32_t(a[2]), a[3]));
            case S::bind:        return ret(do_bind(int(a[0]), a[1], std::uint32_t(a[2])));
            case S::listen:      return ret(do_listen(int(a[0]), int(a[1])));
            case S::connect:     return ret(do_connect(int(a[0]), a[1], std::uint32_t(a[2])));
            case S::accept:      return ret(do_accept(int(a[0]), a[1], a[2], 0));
            case S::accept4:     return ret(do_accept(int(a[0]), a[1], a[2], std::uint32_t(a[3])));
            case S::getsockname: return ret(do_sockname(int(a[0]), a[1], a[2], false));
            case S::getpeername: return ret(do_sockname(int(a[0]), a[1], a[2], true));
            case S::setsockopt:  return ret(do_setsockopt(int(a[0]), int(a[1]), int(a[2]), a[3], std::uint32_t(a[4])));
            case S::getsockopt:  return ret(do_getsockopt(int(a[0]), int(a[1]), int(a[2]), a[3], a[4]));
            case S::shutdown:    return ret(do_shutdown(int(a[0]), int(a[1])));
            case S::sendto: {
                lxw::Iovec one{a[1], a[2]};
                return do_send(int(a[0]), std::span<const lxw::Iovec>{&one, 1}, a[4], std::uint32_t(a[5]),
                               std::uint32_t(a[3]));
            }
            case S::recvfrom: {
                lxw::Iovec one{a[1], a[2]};
                std::uint32_t got_flags = 0;
                return ret(do_recv(int(a[0]), std::span<const lxw::Iovec>{&one, 1}, a[4], a[5],
                                   std::uint32_t(a[3]), got_flags));
            }
            case S::sendmsg:     return do_sendmsg(int(a[0]), a[1], std::uint32_t(a[2]));
            case S::recvmsg:     return ret(do_recvmsg(int(a[0]), a[1], std::uint32_t(a[2])));
            case S::sendmmsg: case S::recvmmsg: {
                // One message at a time, as the kernel's loop does; the count
                // of the ones that went through, or the first one's error.
                constexpr std::uint64_t kStride = sizeof(lxw::MmsgHdr);
                const bool send = sc == S::sendmmsg;
                std::int64_t n = 0;
                for (std::uint64_t i = 0; i < std::min<std::uint64_t>(a[2], 1024); ++i) {
                    const std::uint64_t at = a[1] + i * kStride;
                    const std::uint32_t fl = std::uint32_t(a[3]) | (i ? lxw::kMsgDontwait : 0);
                    const std::int64_t r = send ? do_sendmsg(int(a[0]), at, fl).ret : do_recvmsg(int(a[0]), at, fl);
                    if (r < 0) return ret(n ? n : r);
                    (void)mem.put(at + offsetof(lxw::MmsgHdr, len), std::uint32_t(r));
                    ++n;
                }
                return ret(n);
            }

            default:
                last_unimplemented_ = f.regs.nr;
                return ret(-std::int64_t(Errno::enosys));
        }
    }

    // -- for the task layer -------------------------------------------------

    // The host file an execve names, following links: the program, and the
    // guest path it was found at. Errno for anything not a runnable file.
    [[nodiscard]] Result<GPath> exec_target(std::string_view guest) const {
        const GPath p = resolve(guest, true);
        if (p.err != Errno::ok) return err<GPath>(p.err);
        if (!p.exists()) return err<GPath>(Errno::enoent);
        if (p.attrs & FILE_ATTRIBUTE_DIRECTORY) return err<GPath>(Errno::eacces);
        return ok(p);
    }

private:
    static constexpr DWORD kShareAll = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

    static SysResult ret(std::int64_t v) { return SysResult{v, 0}; }
    [[nodiscard]] static std::int64_t neg(Errno e) noexcept { return -std::int64_t(e); }
    [[nodiscard]] static std::int64_t err_of(const GPath& p) noexcept {
        return neg(p.err != Errno::ok ? p.err : Errno::enoent);
    }

    // -- path helpers -------------------------------------------------------
    static void split_into(std::string_view p, std::vector<std::string>& out) {
        std::size_t i = 0;
        while (i < p.size()) {
            while (i < p.size() && p[i] == '/') ++i;
            std::size_t j = i;
            while (j < p.size() && p[j] != '/') ++j;
            if (j > i) {
                const std::string_view c = p.substr(i, j - i);
                if (c == "..") { if (!out.empty()) out.pop_back(); }
                else if (c != ".") out.emplace_back(c);
            }
            i = j;
        }
    }
    // Queue `p`'s components to be walked next (todo is reversed).
    static void push_front(std::string_view p, std::vector<std::string>& todo) {
        std::vector<std::string> parts;
        std::size_t i = 0;
        while (i < p.size()) {
            while (i < p.size() && p[i] == '/') ++i;
            std::size_t j = i;
            while (j < p.size() && p[j] != '/') ++j;
            if (j > i) parts.emplace_back(p.substr(i, j - i));
            i = j;
        }
        for (auto it = parts.rbegin(); it != parts.rend(); ++it) todo.push_back(std::move(*it));
    }
    [[nodiscard]] std::string join(const std::vector<std::string>& parts) const {
        std::string out = root_;
        for (const auto& s : parts) { out += '/'; out += host::winname::to_host(s); }
        return out;
    }
    [[nodiscard]] static std::string guest_of(const std::vector<std::string>& parts) {
        if (parts.empty()) return "/";
        std::string out;
        for (const auto& s : parts) { out += '/'; out += s; }
        return out;
    }
    // The absolute guest path an *at() call names, lexically (for the
    // synthesized /dev and /proc nodes, which have no host file to walk).
    [[nodiscard]] std::string guest_abs(int dirfd, std::string_view p) const {
        if (!p.empty() && p.front() == '/') return lxw::normalize_path(p);
        return lxw::absolutize_path(p, dirfd == lxw::kAtFdCwd ? cwd_ : fds_->path(dirfd));
    }

    // -- synthesized nodes ----------------------------------------------------
    // The handful of /dev and /proc entries every program assumes. The rootfs
    // has an empty /dev and no /proc; these are what a minimal devtmpfs and
    // procfs would hold, answered without a host file.
    enum class Dev { none, null, zero, random, tty, fd, proc_file, proc_link };
    struct Virt {
        Dev kind{Dev::none};
        int fd{-1};                 // /dev/fd/N, /dev/stdin..., /proc/self/fd/N
        std::string text;           // proc_file contents, proc_link target
        std::uint64_t rdev{0};
    };
    [[nodiscard]] static constexpr std::uint64_t makedev(std::uint32_t ma, std::uint32_t mi) noexcept {
        return (std::uint64_t(ma & 0xfffu) << 8) | (mi & 0xffu) | (std::uint64_t(mi & ~0xffu) << 12);
    }
    [[nodiscard]] Virt virt(const std::string& g) const {
        Virt v;
        auto fd_num = [](std::string_view s) -> int {
            if (s.empty() || s.size() > 6) return -1;
            int n = 0;
            for (char c : s) { if (c < '0' || c > '9') return -1; n = n * 10 + (c - '0'); }
            return n;
        };
        if (g == "/dev/null")    { v.kind = Dev::null;   v.rdev = makedev(1, 3); return v; }
        if (g == "/dev/zero")    { v.kind = Dev::zero;   v.rdev = makedev(1, 5); return v; }
        if (g == "/dev/full")    { v.kind = Dev::zero;   v.rdev = makedev(1, 7); return v; }
        if (g == "/dev/random" || g == "/dev/urandom") {
            v.kind = Dev::random; v.rdev = makedev(1, g == "/dev/random" ? 8 : 9); return v;
        }
        if (g == "/dev/tty" || g == "/dev/console" || g == "/dev/pts/0") {
            v.kind = Dev::tty; v.rdev = g == "/dev/tty" ? makedev(5, 0) : makedev(136, 0); return v;
        }
        if (g == "/dev/stdin")  { v.kind = Dev::fd; v.fd = 0; return v; }
        if (g == "/etc/resolv.conf" && !cfg_->resolv_conf.empty()) {
            v.kind = Dev::proc_file;
            v.text = cfg_->resolv_conf;
            return v;
        }
        if (g == "/dev/stdout") { v.kind = Dev::fd; v.fd = 1; return v; }
        if (g == "/dev/stderr") { v.kind = Dev::fd; v.fd = 2; return v; }
        for (const std::string_view pre : {"/dev/fd/", "/proc/self/fd/", "/proc/thread-self/fd/"}) {
            if (g.starts_with(pre)) {
                if ((v.fd = fd_num(std::string_view{g}.substr(pre.size()))) >= 0) {
                    v.kind = Dev::fd;
                    v.text = fd_target(v.fd);
                }
                return v;
            }
        }
        const std::string self = "/proc/" + std::to_string(pid_);
        std::string p = g;
        if (p.starts_with(self + "/") || p == self) p = "/proc/self" + p.substr(self.size());
        if (p == "/proc/self/exe") { v.kind = Dev::proc_link; v.text = exe_; return v; }
        if (p == "/proc/self/cwd") { v.kind = Dev::proc_link; v.text = cwd_; return v; }
        if (p == "/proc/self/root") { v.kind = Dev::proc_link; v.text = "/"; return v; }
        if (p == "/proc/self") { v.kind = Dev::proc_link; v.text = std::to_string(pid_); return v; }
        if (auto t = proc_text(p)) { v.kind = Dev::proc_file; v.text = std::move(*t); return v; }
        return v;
    }
    [[nodiscard]] std::string fd_target(int fd) const {
        auto of = fds_->get(fd);
        if (!of) return {};
        switch (of->kind()) {
            case FileKind::console: return "/dev/pts/0";
            case FileKind::null:    return "/dev/null";
            case FileKind::zero:    return "/dev/zero";
            case FileKind::random:  return "/dev/urandom";
            case FileKind::pipe:
                return "pipe:[" + std::to_string(reinterpret_cast<std::uintptr_t>(of.get()) & 0xffffff) + "]";
            case FileKind::socket:
                return "socket:[" + std::to_string(reinterpret_cast<std::uintptr_t>(of->handle()) & 0xffffff) + "]";
            case FileKind::eventfd:
                return "anon_inode:[eventfd]";
            default: return of->path();
        }
    }
    [[nodiscard]] std::optional<std::string> proc_text(const std::string& p) const {
        const auto& m = cfg_->machine;
        if (p == "/proc/sys/kernel/random/uuid" || p == "/proc/sys/kernel/random/boot_id")
            return kernel::random_uuid_text(p.ends_with("boot_id"));
        if (p == "/proc/cpuinfo") {
            std::string s;
            for (long c = 0; c < std::max(1L, m.ncpu); ++c)
                s += "processor\t: " + std::to_string(c) + "\nvendor_id\t: GenuineIntel\n"
                     "model name\t: " + m.cpu_model + "\nflags\t\t: fpu sse sse2\n\n";
            return s;
        }
        if (p == "/proc/meminfo") {
            const std::uint64_t total = m.mem_total >> 10;
            const std::uint64_t free = std::min(total, mm_->free_bytes() >> 10);
            return "MemTotal:       " + std::to_string(total) + " kB\nMemFree:        " +
                   std::to_string(free) + " kB\nMemAvailable:   " + std::to_string(free) +
                   " kB\nSwapTotal:             0 kB\nSwapFree:              0 kB\n";
        }
        if (p == "/proc/version")
            return "Linux version " + m.release + " (linuxity) #1 SMP PREEMPT_DYNAMIC\n";
        // The mounts statfs reports (abi/wire/statfs.hpp's synthetic_fs_type).
        // /etc/mtab is the rootfs's own link to /proc/self/mounts: serving it
        // here as a file hid that link from systemd-tmpfiles' check.
        if (p == "/proc/mounts" || p == "/proc/self/mounts")
            return std::string{"/dev/root / ext4 rw,relatime 0 0\n"
                               "proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n"
                               "sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0\n"
                               "devtmpfs /dev devtmpfs rw,nosuid,mode=755 0 0\n"
                               "devpts /dev/pts devpts rw,nosuid,noexec,relatime,gid=5,mode=620 0 0\n"};
        if (p == "/proc/uptime") {
            const double up = double(::GetTickCount64()) / 1000.0;
            char b[64];
            std::snprintf(b, sizeof b, "%.2f %.2f\n", up, up);
            return std::string{b};
        }
        if (p == "/proc/loadavg") return std::string{"0.00 0.00 0.00 1/1 1\n"};
        if (p == "/proc/self/cmdline") {
            std::string s;
            for (const auto& a : argv_) { s += a; s += '\0'; }
            return s;
        }
        if (p == "/proc/self/comm") {
            const std::string& e = exe_;
            return e.substr(e.rfind('/') + 1).substr(0, 15) + "\n";
        }
        if (p == "/proc/sys/kernel/hostname") return m.nodename + "\n";
        if (p == "/proc/sys/kernel/osrelease") return m.release + "\n";
        if (p == "/proc/filesystems") return std::string{"nodev\tproc\n\text4\n"};
        return std::nullopt;
    }

    // -- stat -----------------------------------------------------------------
    [[nodiscard]] static std::int64_t ns_of(FILETIME ft) noexcept {
        const auto t = win32::from_filetime(ft);
        return t.sec * lxw::kNsecPerSec + t.nsec;
    }
    // Does a regular file look executable? NTFS keeps no x bit, so the one
    // honest signal is what exec would accept: an ELF or a #! script. Mode
    // 0644 for everything made bash's PATH search skip every command.
    [[nodiscard]] static bool looks_executable(HANDLE h) noexcept {
        // An OVERLAPPED read on a synchronous handle still MOVES its file
        // pointer, and `h` may be the guest's own descriptor (fstat): the
        // first 4 bytes of every file cat'd after an fstat went missing.
        LARGE_INTEGER here{};
        if (!::SetFilePointerEx(h, LARGE_INTEGER{}, &here, FILE_CURRENT)) return false;
        char m[4]{};
        DWORD got = 0;
        OVERLAPPED ov{};
        const BOOL read_ok = ::ReadFile(h, m, sizeof m, &got, &ov);
        ::SetFilePointerEx(h, here, nullptr, FILE_BEGIN);
        if (!read_ok) return false;
        return (got >= 4 && std::memcmp(m, "\x7f" "ELF", 4) == 0) ||
               (got >= 2 && m[0] == '#' && m[1] == '!');
    }
    [[nodiscard]] static lxw::StatFields fields_of(const BY_HANDLE_FILE_INFORMATION& bi,
                                                   std::uint32_t type_perm) noexcept {
        lxw::StatFields s = win32::stat_from_win(bi);   // the one Win32 -> StatFields
        s.mode = type_perm;
        return s;
    }
    [[nodiscard]] static lxw::StatFields device_fields(std::uint32_t mode, std::uint64_t rdev) noexcept {
        lxw::StatFields s;
        s.mode = mode;
        s.rdev = rdev;
        s.dev = 5;
        s.ino = rdev + 1;
        s.blksize = 1024;
        FILETIME ft{};
        ::GetSystemTimeAsFileTime(&ft);
        s.atime_ns = s.mtime_ns = s.ctime_ns = ns_of(ft);
        return s;
    }
    [[nodiscard]] static std::uint32_t type_bits(lxw::FileType t) noexcept { return lxw::bits(t); }

    [[nodiscard]] Result<lxw::StatFields> stat_handle(HANDLE h, FileKind kind) const {
        switch (kind) {
            case FileKind::console:
                return ok(device_fields(type_bits(lxw::FileType::chr) | 0620, makedev(136, 0)));
            case FileKind::null:
                return ok(device_fields(type_bits(lxw::FileType::chr) | 0666, makedev(1, 3)));
            case FileKind::zero:
                return ok(device_fields(type_bits(lxw::FileType::chr) | 0666, makedev(1, 5)));
            case FileKind::random:
                return ok(device_fields(type_bits(lxw::FileType::chr) | 0666, makedev(1, 9)));
            case FileKind::pipe: {
                auto s = device_fields(type_bits(lxw::FileType::fifo) | 0600, 0);
                s.ino = reinterpret_cast<std::uintptr_t>(h) & 0xffffff;
                s.blksize = 4096;
                return ok(s);
            }
            case FileKind::memory: {
                auto s = device_fields(type_bits(lxw::FileType::regular) | 0444, 0);
                s.dev = 4;
                return ok(s);
            }
            case FileKind::socket: {
                auto s = device_fields(type_bits(lxw::FileType::sock) | 0777, 0);
                s.ino = reinterpret_cast<std::uintptr_t>(h) & 0xffffff;
                s.dev = 8;
                s.blksize = 4096;
                return ok(s);
            }
            case FileKind::eventfd: {
                // An anonymous inode, as Linux reports it (mode 0600, no type).
                auto s = device_fields(0600, 0);
                s.dev = 14;
                s.blksize = 4096;
                return ok(s);
            }
            case FileKind::dir:
            case FileKind::file:
                break;
        }
        BY_HANDLE_FILE_INFORMATION bi{};
        if (!::GetFileInformationByHandle(h, &bi)) return err<lxw::StatFields>(win32::error_to_errno(::GetLastError()));
        if (bi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            auto s = fields_of(bi, type_bits(lxw::FileType::dir) | 0755);
            s.nlink = 2;
            s.size = 4096;
            s.blocks = 8;
            return ok(s);
        }
        std::uint32_t perm = looks_executable(h) ? 0755 : 0644;
        if (bi.dwFileAttributes & FILE_ATTRIBUTE_READONLY) perm &= ~0222u;
        return ok(fields_of(bi, type_bits(lxw::FileType::regular) | perm));
    }

    [[nodiscard]] Result<lxw::StatFields> stat_fd(int fd) const {
        auto of = fds_->get(fd);
        if (!of) return err<lxw::StatFields>(Errno::ebadf);
        if (of->kind() == FileKind::link) return stat_path(lxw::kAtFdCwd, of->path(), false);
        if (of->kind() == FileKind::memory) {
            auto s = *stat_handle(nullptr, FileKind::memory);
            s.size = of->mem.size();
            return ok(s);
        }
        return stat_handle(of->handle(), of->kind());
    }

    [[nodiscard]] Result<lxw::StatFields> stat_resolved(const GPath& p) const {
        if (p.virt) {
            const Virt v = virt(p.guest);
            if (v.kind == Dev::proc_link) return stat_path(lxw::kAtFdCwd, v.text, true);
            return stat_virtual(v);
        }
        if (p.err != Errno::ok) return err<lxw::StatFields>(p.err);
        if (!p.exists()) return err<lxw::StatFields>(Errno::enoent);
        const std::wstring w = win32::to_win_path(p.host);
        if (p.link) {
            HANDLE h = ::CreateFileW(w.c_str(), FILE_READ_ATTRIBUTES, kShareAll, nullptr,
                                     OPEN_EXISTING, 0, nullptr);
            BY_HANDLE_FILE_INFORMATION bi{};
            const bool got = h != INVALID_HANDLE_VALUE && ::GetFileInformationByHandle(h, &bi);
            if (h != INVALID_HANDLE_VALUE) ::CloseHandle(h);
            if (!got) return err<lxw::StatFields>(win32::error_to_errno(::GetLastError()));
            auto s = fields_of(bi, type_bits(lxw::FileType::symlink) | 0777);
            const auto t = host::winlink::read(w, p.attrs);
            s.size = t ? t->size() : 0;
            s.blocks = 0;
            return ok(s);
        }
        HANDLE h = ::CreateFileW(w.c_str(), GENERIC_READ, kShareAll, nullptr, OPEN_EXISTING,
                                 FILE_FLAG_BACKUP_SEMANTICS, nullptr);
        if (h == INVALID_HANDLE_VALUE)
            h = ::CreateFileW(w.c_str(), FILE_READ_ATTRIBUTES, kShareAll, nullptr, OPEN_EXISTING,
                              FILE_FLAG_BACKUP_SEMANTICS, nullptr);
        if (h == INVALID_HANDLE_VALUE) return err<lxw::StatFields>(win32::error_to_errno(::GetLastError()));
        auto r = stat_handle(h, (p.attrs & FILE_ATTRIBUTE_DIRECTORY) ? FileKind::dir : FileKind::file);
        ::CloseHandle(h);
        return r;
    }

    [[nodiscard]] Result<lxw::StatFields> stat_virtual(const Virt& v) const {
        switch (v.kind) {
            case Dev::null:   return stat_handle(nullptr, FileKind::null);
            case Dev::zero:   return stat_handle(nullptr, FileKind::zero);
            case Dev::random: return stat_handle(nullptr, FileKind::random);
            case Dev::tty:
                return ok(device_fields(type_bits(lxw::FileType::chr) | 0620, v.rdev));
            case Dev::fd:     return stat_fd(v.fd);
            case Dev::proc_link:
                return ok(device_fields(type_bits(lxw::FileType::symlink) | 0777, 0));
            case Dev::proc_file: {
                auto s = *stat_handle(nullptr, FileKind::memory);
                s.size = 0;   // procfs reports 0 and is read to EOF
                return ok(s);
            }
            case Dev::none: break;
        }
        return err<lxw::StatFields>(Errno::enoent);
    }

    [[nodiscard]] Result<lxw::StatFields> stat_path(int dirfd, const std::string& path, bool follow) const {
        if (path.empty()) return err<lxw::StatFields>(Errno::enoent);
        if (const Virt v = virt(guest_abs(dirfd, path)); v.kind != Dev::none) {
            if (v.kind == Dev::proc_link && follow) return stat_path(lxw::kAtFdCwd, v.text, true);
            return stat_virtual(v);
        }
        return stat_resolved(resolve(path, follow, dirfd));
    }

    [[nodiscard]] Result<lxw::StatFields> stat_at(int dirfd, std::uint64_t pathp, std::uint64_t flags) const {
        const std::string path = mm_->mem().cstr(pathp);
        if (path.empty() && lxw::has_at(flags, lxw::AtFlag::empty_path)) {
            if (dirfd == lxw::kAtFdCwd) return stat_path(lxw::kAtFdCwd, ".", true);
            return stat_fd(dirfd);
        }
        return stat_path(dirfd, path, !lxw::has_at(flags, lxw::AtFlag::symlink_nofollow));
    }

    [[nodiscard]] std::int64_t put_stat(std::uint64_t buf, const Result<lxw::StatFields>& st) {
        if (!st) return neg(st.error());
        const auto bytes = lxw::encode_stat(abi::Arch::x86_64, *st);
        return mm_->mem().copy_out(buf, bytes) == bytes.size() ? 0 : -win32::LFAULT;
    }

    // -- open -----------------------------------------------------------------
    [[nodiscard]] std::int64_t install(std::shared_ptr<OpenFile> f, std::uint64_t flags) {
        return fds_->install(std::move(f), (flags & lxw::kOCloexec) != 0);
    }

    [[nodiscard]] std::int64_t open_virtual(const Virt& v, std::uint64_t flags) {
        const std::uint64_t acc = flags & lxw::kAccessMask;
        auto nul = [] {
            return ::CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 nullptr, OPEN_EXISTING, 0, nullptr);
        };
        switch (v.kind) {
            case Dev::null:   return install(std::make_shared<OpenFile>(nul(), FileKind::null, acc), flags);
            case Dev::zero:   return install(std::make_shared<OpenFile>(nul(), FileKind::zero, acc), flags);
            case Dev::random: return install(std::make_shared<OpenFile>(nul(), FileKind::random, acc), flags);
            case Dev::tty: {
                // The controlling terminal: the console, in the direction asked.
                HANDLE h = ::CreateFileW(acc == 0 ? L"CONIN$" : L"CONOUT$", GENERIC_READ | GENERIC_WRITE,
                                         FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
                if (h == INVALID_HANDLE_VALUE) return neg(Errno::enxio);
                return install(std::make_shared<OpenFile>(h, FileKind::console, acc), flags);
            }
            case Dev::fd: {
                // Linux reopens the file; for a pipe or terminal that is the
                // same object, which is what sharing the description gives.
                auto of = fds_->get(v.fd);
                if (!of) return neg(Errno::enoent);
                if (of->kind() == FileKind::file || of->kind() == FileKind::dir)
                    return do_open_guest(lxw::kAtFdCwd, of->path(), flags, 0666);
                return fds_->install(std::move(of), (flags & lxw::kOCloexec) != 0);
            }
            case Dev::proc_link:
                return do_open_guest(lxw::kAtFdCwd, v.text, flags, 0);
            case Dev::proc_file: {
                if (acc != 0) return neg(Errno::eacces);
                auto of = std::make_shared<OpenFile>(nullptr, FileKind::memory, acc);
                of->mem = v.text;
                return install(std::move(of), flags);
            }
            case Dev::none: break;
        }
        return neg(Errno::enoent);
    }

    [[nodiscard]] std::int64_t do_open(int dirfd, std::uint64_t pathp, std::uint64_t flags,
                                       std::uint64_t mode) {
        const std::string path = mm_->mem().cstr(pathp);
        if (path.empty()) return neg(Errno::enoent);
        return do_open_guest(dirfd, path, flags, mode);
    }

    [[nodiscard]] std::int64_t do_open_guest(int dirfd, const std::string& path, std::uint64_t flags,
                                             std::uint64_t mode) {
        using O = lxw::OpenFlag;
        if (dirfd != lxw::kAtFdCwd && path.front() != '/') {
            auto base = fds_->get(dirfd);
            if (!base) return neg(Errno::ebadf);
            if (base->kind() != FileKind::dir) return neg(Errno::enotdir);
        }
        if (const Virt v = virt(guest_abs(dirfd, path)); v.kind != Dev::none)
            return open_virtual(v, flags);
        if ((flags & lxw::bits(O::tmpfile)) == lxw::bits(O::tmpfile))
            return neg(Errno::enotsup);   // callers fall back to mkstemp

        const bool creat = lxw::has(flags, O::creat);
        const bool excl = creat && lxw::has(flags, O::excl);
        const GPath p = resolve(path, !(lxw::has(flags, O::nofollow) || excl), dirfd);
        if (p.virt) return open_virtual(virt(p.guest), flags);
        if (p.err != Errno::ok && !(p.err == Errno::enoent && creat && !p.host.empty()))
            return err_of(p);
        if (p.link) {
            // O_PATH|O_NOFOLLOW opens the LINK itself: an fd that fstat,
            // readlinkat(fd, "") and *at(fd, "", AT_EMPTY_PATH) answer for
            // the link. systemd-tmpfiles verifies each symlink it makes this
            // way; ELOOP here made it report "Too many levels of symbolic
            // links" for links it had just created.
            if (!excl && lxw::has(flags, O::path))
                return install(std::make_shared<OpenFile>(INVALID_HANDLE_VALUE, FileKind::link, flags, p.guest),
                               flags);
            return neg(excl ? Errno::eexist : Errno::eloop);
        }
        if (excl && p.exists()) return neg(Errno::eexist);
        if (!p.exists() && !creat) return neg(Errno::enoent);

        const std::uint64_t acc = flags & lxw::kAccessMask;
        const std::wstring w = win32::to_win_path(p.host);
        if (p.is_dir()) {
            if (acc != 0 || creat) return neg(Errno::eisdir);
            HANDLE h = ::CreateFileW(w.c_str(), FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                                     kShareAll, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
            if (h == INVALID_HANDLE_VALUE) return win32::fail();
            return install(std::make_shared<OpenFile>(h, FileKind::dir, flags, p.guest), flags);
        }
        if (lxw::has(flags, O::directory)) return neg(p.exists() ? Errno::enotdir : Errno::enoent);

        const auto t = win32::translate_open(flags);
        DWORD attrs = FILE_ATTRIBUTE_NORMAL;
        if (!p.exists() && ((mode & ~umask_) & 0222) == 0) attrs = FILE_ATTRIBUTE_READONLY;
        HANDLE h = ::CreateFileW(w.c_str(), t.access, kShareAll, nullptr, t.disposition,
                                 attrs | (t.attrs & ~DWORD(FILE_ATTRIBUTE_NORMAL)), nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            const DWORD e = ::GetLastError();
            if (e == ERROR_FILE_EXISTS) return neg(Errno::eexist);
            return win32::fail(e);
        }
        return install(std::make_shared<OpenFile>(h, FileKind::file,
                                                  flags & (lxw::kAccessMask | lxw::bits(O::append) |
                                                           lxw::bits(O::nonblock)),
                                                  p.guest),
                       flags);
    }

    [[nodiscard]] std::int64_t do_memfd(std::uint64_t flags) {
        // An anonymous file: a temp file the system deletes on last close.
        wchar_t dir[MAX_PATH + 1]{}, name[MAX_PATH + 1]{};
        if (!::GetTempPathW(MAX_PATH, dir) || !::GetTempFileNameW(dir, L"lxm", 0, name))
            return win32::fail();
        HANDLE h = ::CreateFileW(name, GENERIC_READ | GENERIC_WRITE, kShareAll, nullptr, CREATE_ALWAYS,
                                 FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, nullptr);
        if (h == INVALID_HANDLE_VALUE) return win32::fail();
        return fds_->install(std::make_shared<OpenFile>(h, FileKind::file, 2, "/memfd:anon"),
                             (flags & lxw::kMfdCloexec) != 0);
    }

    // -- I/O ------------------------------------------------------------------
    static constexpr std::size_t kIoChunk = 1u << 20;

    [[nodiscard]] std::int64_t read_into(OpenFile& of, char* buf, std::size_t n) {
        switch (of.kind()) {
            case FileKind::null:   return 0;
            case FileKind::zero:   std::memset(buf, 0, n); return std::int64_t(n);
            case FileKind::random:
                return whp_random_bytes(reinterpret_cast<std::byte*>(buf), unsigned(n))
                           ? std::int64_t(n) : -win32::LIO;
            case FileKind::memory: {
                if (of.mem_pos >= of.mem.size()) return 0;
                const std::size_t k = std::min<std::size_t>(n, of.mem.size() - of.mem_pos);
                std::memcpy(buf, of.mem.data() + of.mem_pos, k);
                of.mem_pos += k;
                return std::int64_t(k);
            }
            case FileKind::dir:     return neg(Errno::eisdir);
            case FileKind::console: return WhpConsole::get().read(of.handle(), buf, n, interrupt_);
            case FileKind::eventfd: return eventfd_read(of, buf, n);
            case FileKind::socket: {
                std::uint32_t got_flags = 0;
                return recv_bytes(of, buf, n, 0, nullptr, nullptr, got_flags);
            }
            case FileKind::pipe:
                if (!wait_readable(of)) return of.nonblock() ? neg(Errno::eagain) : -win32::LINTR;
                [[fallthrough]];
            case FileKind::file: {
                DWORD got = 0;
                if (!::ReadFile(of.handle(), buf, DWORD(n), &got, nullptr)) {
                    const DWORD e = ::GetLastError();
                    // The write end is gone: that is end-of-file on a pipe.
                    if (e == ERROR_BROKEN_PIPE || e == ERROR_HANDLE_EOF) return 0;
                    return win32::fail(e);
                }
                return std::int64_t(got);
            }
        }
        return neg(Errno::ebadf);
    }

    // Block until a pipe has data or no writer (true), or until interrupted /
    // non-blocking with nothing there (false). Polled with PeekNamedPipe so a
    // kill() can end the wait; a bare ReadFile on a pipe cannot be woken.
    [[nodiscard]] bool wait_readable(const OpenFile& of) {
        for (DWORD sleep = 0;; sleep = std::min<DWORD>(sleep + 1, 10)) {
            DWORD avail = 0;
            if (!::PeekNamedPipe(of.handle(), nullptr, 0, nullptr, &avail, nullptr)) return true;
            if (avail > 0) return true;
            if (of.nonblock()) return false;
            if (interrupt_ && ::WaitForSingleObject(interrupt_, sleep) == WAIT_OBJECT_0) return false;
            if (!interrupt_) ::Sleep(sleep);
        }
    }

    [[nodiscard]] std::int64_t do_read(int fd, std::uint64_t buf, std::uint64_t n) {
        auto of = fds_->get(fd);
        if (!of) return neg(Errno::ebadf);
        if ((of->flags() & lxw::kAccessMask) == 1 /*O_WRONLY*/ && of->kind() == FileKind::file)
            return neg(Errno::ebadf);
        if (n == 0) return 0;
        std::vector<char> tmp(std::size_t(std::min<std::uint64_t>(n, kIoChunk)));
        const std::int64_t got = read_into(*of, tmp.data(), tmp.size());
        if (got <= 0) return got;
        const std::span<const std::byte> s{reinterpret_cast<const std::byte*>(tmp.data()), std::size_t(got)};
        return mm_->mem().copy_out(buf, s) == s.size() ? got : -win32::LFAULT;
    }

    [[nodiscard]] std::int64_t write_from(OpenFile& of, const char* p, std::size_t n) {
        switch (of.kind()) {
            case FileKind::null: case FileKind::zero: case FileKind::random:
                return std::int64_t(n);
            case FileKind::memory: case FileKind::dir:
                return neg(Errno::ebadf);
            case FileKind::socket:
                return send_bytes(of, p, n, 0, nullptr);
            case FileKind::eventfd:
                return eventfd_write(of, p, n);
            default: break;
        }
        if (of.append() && of.kind() == FileKind::file) {
            LARGE_INTEGER zero{};
            ::SetFilePointerEx(of.handle(), zero, nullptr, FILE_END);
        }
        DWORD put = 0;
        if (!::WriteFile(of.handle(), p, DWORD(n), &put, nullptr)) {
            const DWORD e = ::GetLastError();
            if (e == ERROR_NO_DATA || e == ERROR_BROKEN_PIPE) return neg(Errno::epipe);
            return win32::fail(e);
        }
        return std::int64_t(put);
    }

    [[nodiscard]] SysResult do_write(int fd, std::uint64_t buf, std::uint64_t n) {
        auto of = fds_->get(fd);
        if (!of) return ret(neg(Errno::ebadf));
        if (n == 0) return ret(0);
        std::vector<char> tmp(std::size_t(std::min<std::uint64_t>(n, kIoChunk)));
        const std::size_t k = mm_->mem().copy_in(
            buf, std::span<std::byte>{reinterpret_cast<std::byte*>(tmp.data()), tmp.size()});
        if (k == 0) return ret(-win32::LFAULT);
        const std::int64_t r = write_from(*of, tmp.data(), k);
        return SysResult{r, r == neg(Errno::epipe) ? lxw::kSigPipe : 0};
    }

    // A positional transfer moves no file pointer (POSIX), but a synchronous
    // Win32 handle's ReadFile/WriteFile with an OVERLAPPED offset does, so it
    // is saved and put back.
    template <class Xfer>
    [[nodiscard]] std::int64_t positional(int fd, std::int64_t off, Xfer&& xfer) {
        auto of = fds_->get(fd);
        if (!of) return neg(Errno::ebadf);
        if (off < 0) return neg(Errno::einval);
        if (of->kind() != FileKind::file) return neg(of->kind() == FileKind::dir ? Errno::eisdir : Errno::espipe);
        LARGE_INTEGER here{};
        if (!::SetFilePointerEx(of->handle(), LARGE_INTEGER{}, &here, FILE_CURRENT)) return win32::fail();
        OVERLAPPED ov{};
        ov.Offset = DWORD(std::uint64_t(off) & 0xffffffffu);
        ov.OffsetHigh = DWORD(std::uint64_t(off) >> 32);
        const std::int64_t r = xfer(of->handle(), &ov);
        ::SetFilePointerEx(of->handle(), here, nullptr, FILE_BEGIN);
        return r;
    }
    [[nodiscard]] std::int64_t do_pread(int fd, std::uint64_t buf, std::uint64_t n, std::int64_t off) {
        std::vector<char> tmp(std::size_t(std::min<std::uint64_t>(n, kIoChunk)));
        const std::int64_t got = positional(fd, off, [&](HANDLE h, OVERLAPPED* ov) -> std::int64_t {
            DWORD k = 0;
            if (!::ReadFile(h, tmp.data(), DWORD(tmp.size()), &k, ov))
                return ::GetLastError() == ERROR_HANDLE_EOF ? 0 : win32::fail();
            return k;
        });
        if (got <= 0) return got;
        const std::span<const std::byte> s{reinterpret_cast<const std::byte*>(tmp.data()), std::size_t(got)};
        return mm_->mem().copy_out(buf, s) == s.size() ? got : -win32::LFAULT;
    }
    [[nodiscard]] std::int64_t do_pwrite(int fd, std::uint64_t buf, std::uint64_t n, std::int64_t off) {
        std::vector<char> tmp(std::size_t(std::min<std::uint64_t>(n, kIoChunk)));
        const std::size_t k = mm_->mem().copy_in(
            buf, std::span<std::byte>{reinterpret_cast<std::byte*>(tmp.data()), tmp.size()});
        if (k == 0 && n != 0) return -win32::LFAULT;
        return positional(fd, off, [&](HANDLE h, OVERLAPPED* ov) -> std::int64_t {
            DWORD put = 0;
            if (!::WriteFile(h, tmp.data(), DWORD(k), &put, ov)) return win32::fail();
            return put;
        });
    }

    // readv/writev and their positional forms: one transfer per segment,
    // stopping at the first short one, as the kernel's loop does.
    [[nodiscard]] SysResult do_vector(abi::Sysno sc, const std::array<std::uint64_t, 6>& a) {
        using S = abi::Sysno;
        const bool write = sc == S::writev || sc == S::pwritev || sc == S::pwritev2;
        const bool pos = sc != S::readv && sc != S::writev;
        std::int64_t off = pos ? std::int64_t(a[3]) : 0;
        if (pos && off == -1) {
            // preadv2/pwritev2 with offset -1: the current position.
        }
        const bool use_pos = pos && off != -1;
        if (a[2] > lxw::kIovMax) return ret(neg(Errno::einval));
        auto mem = mm_->mem();
        std::int64_t total = 0;
        for (std::uint64_t k = 0; k < a[2]; ++k) {
            lxw::Iovec iov{};
            if (!mem.get(a[1] + k * sizeof(lxw::Iovec), iov)) return ret(total ? total : -win32::LFAULT);
            if (iov.len == 0) continue;
            SysResult r;
            if (write) r = use_pos ? ret(do_pwrite(int(a[0]), iov.base, iov.len, off))
                                   : do_write(int(a[0]), iov.base, iov.len);
            else r = ret(use_pos ? do_pread(int(a[0]), iov.base, iov.len, off)
                                 : do_read(int(a[0]), iov.base, iov.len));
            if (r.ret < 0) return total ? ret(total) : r;
            total += r.ret;
            off += r.ret;
            if (std::uint64_t(r.ret) < iov.len) break;
        }
        return ret(total);
    }

    [[nodiscard]] std::int64_t do_lseek(int fd, std::int64_t off, std::uint64_t whence) {
        auto of = fds_->get(fd);
        if (!of) return neg(Errno::ebadf);
        switch (of->kind()) {
            case FileKind::pipe: case FileKind::console: return neg(Errno::espipe);
            case FileKind::null: case FileKind::zero: case FileKind::random: return 0;
            case FileKind::memory: {
                std::int64_t at = whence == 0 ? off : whence == 1 ? std::int64_t(of->mem_pos) + off
                                                     : std::int64_t(of->mem.size()) + off;
                if (whence > 2 || at < 0) return neg(Errno::einval);
                of->mem_pos = std::uint64_t(at);
                return at;
            }
            case FileKind::dir: {
                // Only a rewind is meaningful: it restarts the enumeration.
                std::lock_guard l{of->dir_mu};
                if (whence == 0 && off == 0) of->dir = DirCursor{};
                else if (whence == 0 && off >= 0 && of->dir.loaded &&
                         std::uint64_t(off) <= of->dir.entries.size()) of->dir.pos = std::size_t(off);
                return of->dir.loaded ? std::int64_t(of->dir.pos) : 0;
            }
            case FileKind::file: break;
        }
        DWORD from = FILE_BEGIN;
        if (whence == 1) from = FILE_CURRENT;
        else if (whence == 2) from = FILE_END;
        else if (whence != 0) return neg(Errno::einval);   // SEEK_DATA/HOLE: unsupported
        LARGE_INTEGER to{}, now{};
        to.QuadPart = off;
        if (!::SetFilePointerEx(of->handle(), to, &now, from)) return win32::fail();
        return now.QuadPart;
    }

    [[nodiscard]] SysResult do_sendfile(int out, int in, std::uint64_t offp, std::uint64_t count) {
        auto mem = mm_->mem();
        auto src = fds_->get(in);
        auto dst = fds_->get(out);
        if (!src || !dst) return ret(neg(Errno::ebadf));
        std::int64_t off = -1;
        if (offp && !mem.get(offp, off)) return ret(-win32::LFAULT);
        std::vector<char> tmp(std::size_t(std::min<std::uint64_t>(count, kIoChunk)));
        std::int64_t got;
        if (offp) {
            got = positional(in, off, [&](HANDLE h, OVERLAPPED* ov) -> std::int64_t {
                DWORD k = 0;
                if (!::ReadFile(h, tmp.data(), DWORD(tmp.size()), &k, ov))
                    return ::GetLastError() == ERROR_HANDLE_EOF ? 0 : win32::fail();
                return k;
            });
        } else {
            got = read_into(*src, tmp.data(), tmp.size());
        }
        if (got <= 0) return ret(got);
        const std::int64_t put = write_from(*dst, tmp.data(), std::size_t(got));
        if (put < 0) return SysResult{put, put == neg(Errno::epipe) ? lxw::kSigPipe : 0};
        if (offp) {
            off += put;
            (void)mem.put(offp, off);
        }
        return ret(put);
    }

    [[nodiscard]] static std::int64_t set_size(HANDLE h, std::uint64_t size) {
        FILE_END_OF_FILE_INFO e{};
        e.EndOfFile.QuadPart = LONGLONG(size);
        return ::SetFileInformationByHandle(h, FileEndOfFileInfo, &e, sizeof e) ? 0 : win32::fail();
    }

    [[nodiscard]] std::int64_t do_mmap(const std::array<std::uint64_t, 6>& a) {
        HANDLE h = nullptr;
        if (!(a[3] & kMapAnonymous)) {
            auto of = fds_->get(int(a[4]));
            if (!of) return neg(Errno::ebadf);
            if (of->kind() == FileKind::null || of->kind() == FileKind::zero)
                return mm_->do_mmap(a[0], a[1], a[2], a[3] | kMapAnonymous, nullptr, 0);
            if (of->kind() != FileKind::file) return neg(Errno::enodev);
            h = of->handle();
        }
        return mm_->do_mmap(a[0], a[1], a[2], a[3], h, a[5]);
    }

    // -- descriptors ----------------------------------------------------------
    [[nodiscard]] std::int64_t do_fcntl(int fd, std::uint64_t cmd, std::uint64_t arg) {
        using F = lxw::Fcntl;
        auto of = fds_->get(fd);
        if (!of) return neg(Errno::ebadf);
        switch (static_cast<F>(cmd)) {
            case F::dupfd:         return fds_->dup(fd, std::nullopt, false, int(arg));
            case F::dupfd_cloexec: return fds_->dup(fd, std::nullopt, true, int(arg));
            case F::getfd:         return fds_->cloexec(fd) ? lxw::kFdCloexec : 0;
            case F::setfd:         fds_->set_cloexec(fd, (arg & lxw::kFdCloexec) != 0); return 0;
            case F::getfl:         return std::int64_t(of->flags());
            case F::setfl:         of->set_status_flags(arg); return 0;
            case F::getlk: {
                // struct flock: l_type first; F_UNLCK (2) = "nothing in the way".
                const std::int16_t unlck = 2;
                return mm_->mem().put(arg, unlck) ? 0 : -win32::LFAULT;
            }
            case F::setlk: case F::setlkw: case F::ofd_setlk: case F::ofd_setlkw:
                return 0;   // one host process holds every lock it asks for
            case F::ofd_getlk: {
                const std::int16_t unlck = 2;
                return mm_->mem().put(arg, unlck) ? 0 : -win32::LFAULT;
            }
            case F::getpipe_sz:    return 65536;
            case F::setpipe_sz:    return std::int64_t(std::max<std::uint64_t>(arg, 4096));
            case F::get_seals:     return 0;
            case F::add_seals:     return 0;
        }
        return neg(Errno::einval);
    }

    [[nodiscard]] std::int64_t do_pipe(std::uint64_t outp, std::uint64_t flags) {
        HANDLE r = nullptr, w = nullptr;
        if (!::CreatePipe(&r, &w, nullptr, 1u << 16)) return win32::fail();
        const std::uint64_t nb = flags & lxw::kONonblock;
        const bool cx = (flags & lxw::kOCloexec) != 0;
        const int fr = fds_->install(std::make_shared<OpenFile>(r, FileKind::pipe, 0 | nb), cx);
        if (fr < 0) { ::CloseHandle(w); return fr; }
        const int fw = fds_->install(std::make_shared<OpenFile>(w, FileKind::pipe, 1 | nb), cx);
        if (fw < 0) { (void)fds_->close(fr); return fw; }
        const std::int32_t pair[2]{fr, fw};
        if (!mm_->mem().put(outp, pair)) {
            (void)fds_->close(fr);
            (void)fds_->close(fw);
            return -win32::LFAULT;
        }
        return 0;
    }

    [[nodiscard]] std::int64_t do_ioctl(int fd, std::uint64_t req, std::uint64_t arg) {
        using I = lxw::Ioctl;
        auto of = fds_->get(fd);
        if (!of) return neg(Errno::ebadf);
        auto mem = mm_->mem();
        switch (static_cast<I>(req & 0xffffffffu)) {
            case I::fioclex:  fds_->set_cloexec(fd, true);  return 0;
            case I::fionclex: fds_->set_cloexec(fd, false); return 0;
            case I::fionbio: {
                std::int32_t on = 0;
                if (!mem.get(arg, on)) return -win32::LFAULT;
                of->set_status_flags(on ? (of->flags() | lxw::kONonblock) : (of->flags() & ~lxw::kONonblock));
                return 0;
            }
            case I::fionread: {
                std::int32_t n = 0;
                if (of->kind() == FileKind::pipe) {
                    DWORD avail = 0;
                    if (::PeekNamedPipe(of->handle(), nullptr, 0, nullptr, &avail, nullptr)) n = std::int32_t(avail);
                } else if (of->kind() == FileKind::console) {
                    n = WhpConsole::key_ready(of->handle()) ? 1 : 0;
                } else if (of->kind() == FileKind::socket) {
                    u_long avail = 0;
                    if (::ioctlsocket(of->sock(), FIONREAD, &avail) == 0) n = std::int32_t(avail);
                } else if (of->kind() == FileKind::file) {
                    LARGE_INTEGER here{}, size{};
                    if (::SetFilePointerEx(of->handle(), LARGE_INTEGER{}, &here, FILE_CURRENT) &&
                        ::GetFileSizeEx(of->handle(), &size))
                        n = std::int32_t(std::max<LONGLONG>(0, size.QuadPart - here.QuadPart));
                }
                return mem.put(arg, n) ? 0 : -win32::LFAULT;
            }
            default: break;
        }
        // Everything below is a terminal request, and on anything but a
        // terminal it is ENOTTY -- the answer libc decides line- versus
        // block-buffering by, so a blanket 0 would reorder all output.
        if (!of->is_tty()) return neg(Errno::enotty);
        auto& con = WhpConsole::get();
        switch (static_cast<I>(req & 0xffffffffu)) {
            case I::tcgets:
                return mem.put(arg, con.termios()) ? 0 : -win32::LFAULT;
            case I::tcgets2: {
                lxw::Termios2 t2{con.termios(), 38400, 38400};
                return mem.put(arg, t2) ? 0 : -win32::LFAULT;
            }
            case I::tcsets: case I::tcsetsw: case I::tcsetsf: {
                lxw::Termios t{};
                if (!mem.get(arg, t)) return -win32::LFAULT;
                if (static_cast<I>(req) == I::tcsetsf) (void)::FlushConsoleInputBuffer(of->handle());
                con.set_termios(t);
                return 0;
            }
            case I::tcsets2: case I::tcsetsw2: case I::tcsetsf2: {
                lxw::Termios2 t{};
                if (!mem.get(arg, t)) return -win32::LFAULT;
                con.set_termios(t.base);
                return 0;
            }
            case I::tiocgwinsz:
                return mem.put(arg, con.winsize()) ? 0 : -win32::LFAULT;
            case I::tiocswinsz:
                return 0;
            // TIOCGPGRP/TIOCSPGRP/TIOCGSID/TIOCSCTTY/TIOCNOTTY are the task
            // layer's (WhpProcess::job_control_ioctl): they need the process
            // table, and live in one model shared with every host.
            case I::tcflsh: case I::tcxonc: case I::tcsbrk:
                if (static_cast<I>(req) == I::tcflsh) (void)::FlushConsoleInputBuffer(of->handle());
                return 0;
            default:
                return neg(Errno::enotty);
        }
    }

    // -- metadata ---------------------------------------------------------------
    [[nodiscard]] std::int64_t do_access(int dirfd, std::uint64_t pathp, std::uint64_t mode,
                                         std::uint64_t flags) {
        const std::string path = mm_->mem().cstr(pathp);
        auto st = stat_path(dirfd, path, !lxw::has_at(flags, lxw::AtFlag::symlink_nofollow));
        if (!st) return neg(st.error());
        // The guest is root: R and W always pass, X needs some x bit on a
        // non-directory (exactly the kernel's rule for CAP_DAC_OVERRIDE).
        constexpr std::uint64_t kXOk = 1;
        const bool dir = (st->mode & lxw::kFileTypeMask) == lxw::bits(lxw::FileType::dir);
        if ((mode & kXOk) && !dir && (st->mode & 0111) == 0) return neg(Errno::eacces);
        return 0;
    }

    [[nodiscard]] std::int64_t do_readlink(int dirfd, std::uint64_t pathp, std::uint64_t buf,
                                           std::uint64_t size) {
        const std::string path = mm_->mem().cstr(pathp);
        if (static_cast<std::int64_t>(size) <= 0) return neg(Errno::einval);
        std::string target;
        if (path.empty()) {
            // readlinkat(fd, ""): the link an O_PATH|O_NOFOLLOW fd names
            auto of = fds_->get(dirfd);
            if (!of) return neg(Errno::ebadf);
            if (of->kind() != FileKind::link) return neg(Errno::enoent);
            const GPath p = resolve(of->path(), false);
            if (!p.link) return neg(Errno::einval);
            const auto t = host::winlink::read(win32::to_win_path(p.host), p.attrs);
            if (!t) return neg(Errno::einval);
            target = *t;
        } else if (const Virt v = virt(guest_abs(dirfd, path)); v.kind != Dev::none) {
            if (v.kind == Dev::proc_link || (v.kind == Dev::fd && !v.text.empty())) target = v.text;
            else return neg(Errno::einval);
        } else {
            const GPath p = resolve(path, false, dirfd);
            if (p.err != Errno::ok) return err_of(p);
            if (p.virt) {
                const Virt v = virt(p.guest);
                if (v.kind != Dev::proc_link && !(v.kind == Dev::fd && !v.text.empty())) return neg(Errno::einval);
                target = v.text;
            } else {
            if (!p.exists()) return neg(Errno::enoent);
            if (!p.link) return neg(Errno::einval);
            const auto t = host::winlink::read(win32::to_win_path(p.host), p.attrs);
            if (!t) return neg(Errno::einval);
            target = *t;
            }
        }
        const std::size_t k = std::min<std::size_t>(target.size(), std::size_t(size));
        const std::span<const std::byte> s{reinterpret_cast<const std::byte*>(target.data()), k};
        return mm_->mem().copy_out(buf, s) == k ? std::int64_t(k) : -win32::LFAULT;
    }

    // The mount a guest path is on decides f_type (abi/wire/statfs.hpp):
    // /proc, /sys and /dev are synthesized; everything else is the root
    // volume, reported as what a Linux root usually is (NTFS has no Linux
    // magic of its own).
    [[nodiscard]] std::int64_t do_statfs(std::string_view guest, std::uint64_t buf) {
        lxw::Statfs s{};
        s.type = static_cast<std::int64_t>(lxw::synthetic_fs_type(guest, lxw::FsMagic::ext4));
        ULARGE_INTEGER avail{}, total{}, free{};
        (void)::GetDiskFreeSpaceExW(win32::to_win_path(root_ + "/").c_str(), &avail, &total, &free);
        s.bsize = s.frsize = 4096;
        s.blocks = total.QuadPart / 4096;
        s.bfree = free.QuadPart / 4096;
        s.bavail = avail.QuadPart / 4096;
        s.files = 1u << 24;
        s.ffree = 1u << 23;
        s.namelen = 255;
        return mm_->mem().put(buf, s) ? 0 : -win32::LFAULT;
    }

    [[nodiscard]] std::int64_t do_utimensat(int dirfd, std::uint64_t pathp, std::uint64_t timesp,
                                            std::uint64_t flags) {
        constexpr std::int64_t kNow = (1l << 30) - 1, kOmit = (1l << 30) - 2;
        lxw::Timespec ts[2]{};
        FILETIME now{};
        ::GetSystemTimeAsFileTime(&now);
        const lxw::Timespec tnow = win32::from_filetime(now);
        if (timesp) {
            if (!mm_->mem().get(timesp, ts)) return -win32::LFAULT;
        } else {
            ts[0] = ts[1] = lxw::Timespec{0, kNow};
        }
        HANDLE h = INVALID_HANDLE_VALUE;
        bool own = false;
        const std::string path = pathp ? mm_->mem().cstr(pathp) : std::string{};
        if (path.empty()) {
            auto of = fds_->get(dirfd);
            if (!of) return neg(Errno::ebadf);
            if (of->kind() != FileKind::file && of->kind() != FileKind::dir) return 0;
            h = of->handle();
        } else {
            const GPath p = resolve(path, !lxw::has_at(flags, lxw::AtFlag::symlink_nofollow), dirfd);
            if (p.err != Errno::ok || !p.exists()) return err_of(p);
            h = ::CreateFileW(win32::to_win_path(p.host).c_str(), FILE_WRITE_ATTRIBUTES, kShareAll,
                              nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
            if (h == INVALID_HANDLE_VALUE) return win32::fail();
            own = true;
        }
        FILETIME ft[2]{};
        const FILETIME* use[2]{};
        for (int i = 0; i < 2; ++i) {
            if (ts[i].nsec == kOmit) continue;
            ft[i] = win32::to_filetime(ts[i].nsec == kNow ? tnow : ts[i]);
            use[i] = &ft[i];
        }
        const BOOL okset = ::SetFileTime(h, nullptr, use[0], use[1]);
        DWORD e = ::GetLastError();
        // futimens on an fd opened for reading: Linux needs only ownership,
        // NTFS needs FILE_WRITE_ATTRIBUTES on the handle. Reopen the same file
        // with that right rather than fail EACCES (libarchive restores times
        // through the fd it extracted with).
        if (!okset && !own && e == ERROR_ACCESS_DENIED) {
            HANDLE w = ::ReOpenFile(h, FILE_WRITE_ATTRIBUTES, kShareAll, FILE_FLAG_BACKUP_SEMANTICS);
            if (w != INVALID_HANDLE_VALUE) {
                const BOOL ok2 = ::SetFileTime(w, nullptr, use[0], use[1]);
                e = ::GetLastError();
                ::CloseHandle(w);
                if (ok2) return 0;
            }
        }
        if (own) ::CloseHandle(h);
        return okset ? 0 : win32::fail(e);
    }

    // -- directories ------------------------------------------------------------
    // getdents64 from FileIdBothDirectoryInfo: one enumeration that carries
    // each entry's NTFS file id, so d_ino is the same number a later stat()
    // reports (libalpm cross-checks them; a positional d_ino made `pacman -Q`
    // see an empty database). A link file is reported as DT_LNK.
    void load_dir(OpenFile& of) {
        DirCursor& dc = of.dir;
        dc.entries.clear();
        std::vector<std::byte> buf(64 * 1024);
        FILE_INFO_BY_HANDLE_CLASS cls = FileIdBothDirectoryRestartInfo;
        while (::GetFileInformationByHandleEx(of.handle(), cls, buf.data(), DWORD(buf.size()))) {
            cls = FileIdBothDirectoryInfo;
            for (std::size_t at = 0;;) {
                const auto* e = reinterpret_cast<const FILE_ID_BOTH_DIR_INFO*>(buf.data() + at);
                DirEntry d;
                d.name = host::winname::to_guest(
                    win32::from_win_path(std::wstring_view{e->FileName, e->FileNameLength / sizeof(wchar_t)}));
                d.ino = std::uint64_t(e->FileId.QuadPart);
                if (e->FileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                    d.type = lxw::DType::dir;
                } else if (host::winlink::may_be_link(e->FileAttributes) &&
                           host::winlink::read(win32::to_win_path(host_path(of.path() == "/" ? "/" + d.name
                                                                            : of.path() + "/" + d.name)),
                                               e->FileAttributes)) {
                    d.type = lxw::DType::symlink;
                } else {
                    d.type = lxw::DType::regular;
                }
                dc.entries.push_back(std::move(d));
                if (e->NextEntryOffset == 0) break;
                at += e->NextEntryOffset;
            }
        }
        dc.loaded = true;
        dc.pos = 0;
    }

    [[nodiscard]] std::int64_t do_getdents64(int fd, std::uint64_t outp, std::uint64_t cap) {
        auto of = fds_->get(fd);
        if (!of) return neg(Errno::ebadf);
        if (of->kind() != FileKind::dir) return neg(Errno::enotdir);
        std::lock_guard l{of->dir_mu};
        if (!of->dir.loaded) load_dir(*of);
        DirCursor& dc = of->dir;
        std::vector<std::byte> out;
        while (dc.pos < dc.entries.size()) {
            const DirEntry& e = dc.entries[dc.pos];
            const std::size_t reclen = lxw::dirent_reclen(e.name.size());
            if (out.size() + reclen > cap) break;
            const std::size_t base = out.size();
            out.resize(base + reclen);
            const lxw::Dirent de{e.ino ? e.ino : dc.pos + 1, std::int64_t(dc.pos + 1), e.type, e.name};
            if (lxw::encode_dirent64(std::span{out}.subspan(base), de) == 0) { out.resize(base); break; }
            ++dc.pos;
        }
        if (out.empty() && dc.pos < dc.entries.size()) return neg(Errno::einval);   // buffer too small
        return mm_->mem().copy_out(outp, out) == out.size() ? std::int64_t(out.size()) : -win32::LFAULT;
    }

    [[nodiscard]] std::int64_t do_chdir(const GPath& p) {
        if (p.err != Errno::ok) return err_of(p);
        if (!p.exists()) return neg(Errno::enoent);
        if (!(p.attrs & FILE_ATTRIBUTE_DIRECTORY)) return neg(Errno::enotdir);
        cwd_ = p.guest;
        return 0;
    }

    // The parent of a path that is about to be created: it must resolve and
    // be a directory; the leaf itself must not be followed.
    [[nodiscard]] GPath creatable(int dirfd, const std::string& path) const {
        GPath p = resolve(path, false, dirfd);
        if (p.err == Errno::enoent && !p.host.empty()) p.err = Errno::ok;
        return p;
    }

    [[nodiscard]] std::int64_t do_mkdir(int dirfd, std::uint64_t pathp) {
        const std::string path = mm_->mem().cstr(pathp);
        if (path.empty()) return neg(Errno::enoent);
        const GPath p = creatable(dirfd, path);
        if (p.err != Errno::ok) return err_of(p);
        if (p.exists()) return neg(Errno::eexist);
        return ::CreateDirectoryW(win32::to_win_path(p.host).c_str(), nullptr) ? 0 : win32::fail();
    }

    [[nodiscard]] std::int64_t do_unlink(int dirfd, std::uint64_t pathp, bool dir) {
        const std::string path = mm_->mem().cstr(pathp);
        if (path.empty()) return neg(Errno::enoent);
        const GPath p = resolve(path, false, dirfd);
        if (p.err != Errno::ok || !p.exists()) return err_of(p);
        const std::wstring w = win32::to_win_path(p.host);
        if (dir) {
            if (!p.is_dir()) return neg(Errno::enotdir);
            if (p.guest == "/") return neg(Errno::ebusy);
            return ::RemoveDirectoryW(w.c_str()) ? 0 : win32::fail();
        }
        if (p.is_dir()) return neg(Errno::eisdir);
        // A link file carries the SYSTEM attribute, and a read-only file
        // refuses deletion; POSIX unlink cares about neither.
        if (p.attrs & (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_SYSTEM))
            (void)::SetFileAttributesW(w.c_str(), FILE_ATTRIBUTE_NORMAL);
        // POSIX semantics: the name goes now, an open file lives on.
        HANDLE h = ::CreateFileW(w.c_str(), DELETE, kShareAll, nullptr, OPEN_EXISTING,
                                 FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            FILE_DISPOSITION_INFO_EX dx{};
            dx.Flags = FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS |
                       FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE;
            const BOOL done = ::SetFileInformationByHandle(h, FileDispositionInfoEx, &dx, sizeof dx);
            ::CloseHandle(h);
            if (done) return 0;
        }
        return ::DeleteFileW(w.c_str()) ? 0 : win32::fail();
    }

    [[nodiscard]] std::int64_t do_rename(int ofd, std::uint64_t oldp, int nfd, std::uint64_t newp,
                                         std::uint64_t flags) {
        constexpr std::uint64_t kNoReplace = 1, kExchange = 2;
        if (flags & kExchange) return neg(Errno::einval);
        auto mem = mm_->mem();
        const GPath from = resolve(mem.cstr(oldp), false, ofd);
        if (from.err != Errno::ok || !from.exists()) return err_of(from);
        const GPath to = creatable(nfd, mem.cstr(newp));
        if (to.err != Errno::ok) return err_of(to);
        if (to.exists() && (flags & kNoReplace)) return neg(Errno::eexist);
        if (to.exists() && to.is_dir() && !from.is_dir()) return neg(Errno::eisdir);
        if (to.exists() && !to.is_dir() && from.is_dir()) return neg(Errno::enotdir);
        // The one rename seam (host/stdio.hpp): POSIX replace-in-place over
        // an existing target, open or read-only, on wide paths so mapped
        // names (host/win_names.hpp) survive.
        const unsigned long e = host::win::rename_wide(win32::to_win_path(from.host), win32::to_win_path(to.host));
        return e == 0 ? 0 : win32::fail(DWORD(e));
    }

    [[nodiscard]] std::int64_t do_link(int ofd, std::uint64_t oldp, int nfd, std::uint64_t newp,
                                       std::uint64_t flags) {
        auto mem = mm_->mem();
        const GPath from = resolve(mem.cstr(oldp), lxw::has_at(flags, lxw::AtFlag::symlink_follow), ofd);
        if (from.err != Errno::ok || !from.exists()) return err_of(from);
        if (from.is_dir()) return neg(Errno::eperm);
        const GPath to = creatable(nfd, mem.cstr(newp));
        if (to.err != Errno::ok) return err_of(to);
        if (to.exists()) return neg(Errno::eexist);
        return ::CreateHardLinkW(win32::to_win_path(to.host).c_str(),
                                 win32::to_win_path(from.host).c_str(), nullptr)
                   ? 0 : win32::fail();
    }

    [[nodiscard]] std::int64_t do_symlink(std::uint64_t targetp, int nfd, std::uint64_t linkp) {
        auto mem = mm_->mem();
        const std::string target = mem.cstr(targetp);
        if (target.empty()) return neg(Errno::enoent);
        const GPath at = creatable(nfd, mem.cstr(linkp));
        if (at.err != Errno::ok) return err_of(at);
        if (at.exists()) return neg(Errno::eexist);
        return host::winlink::create(target, win32::to_win_path(at.host)) ? 0 : win32::fail();
    }

    // -- time ---------------------------------------------------------------------
    // The host facilities (clocks, entropy) are WhpHostCalls' -- the one
    // Win32 implementation of runtime::HostCalls -- not a second copy here.
    [[nodiscard]] WhpHostCalls host() const noexcept { return WhpHostCalls{*fds_}; }

    struct CpuTimes { std::int64_t user_ns{0}, sys_ns{0}; };
    [[nodiscard]] static CpuTimes cpu_times() {
        FILETIME c{}, e{}, k{}, u{};
        if (!::GetThreadTimes(::GetCurrentThread(), &c, &e, &k, &u)) return {};
        auto ns = [](FILETIME f) {
            return std::int64_t(((std::uint64_t(f.dwHighDateTime) << 32) | f.dwLowDateTime) * 100);
        };
        return {ns(u), ns(k)};
    }
    [[nodiscard]] std::int64_t sleep_for(lxw::Timespec ts) {
        if (ts.sec < 0 || ts.nsec < 0 || ts.nsec >= lxw::kNsecPerSec) return neg(Errno::einval);
        const std::uint64_t ms = std::uint64_t(lxw::to_millis_ceil(ts));
        const DWORD w = ms >= INFINITE ? INFINITE - 1 : DWORD(ms);
        // Interruptible, unlike HostCalls::sleep_for: a kill() must end it.
        if (interrupt_) return ::WaitForSingleObject(interrupt_, w) == WAIT_OBJECT_0 ? -win32::LINTR : 0;
        ::Sleep(w);
        return 0;
    }

    // -- the machine ----------------------------------------------------------
    [[nodiscard]] std::int64_t do_uname(std::uint64_t outp) {
        struct Uts { char s[6][65]; } u{};
        auto set = [](char* d, const std::string& v) {
            std::strncpy(d, v.c_str(), 64);
            d[64] = '\0';
        };
        const auto& m = cfg_->machine;
        set(u.s[0], "Linux");
        set(u.s[1], m.nodename);
        set(u.s[2], m.release);
        set(u.s[3], "#1 SMP PREEMPT_DYNAMIC linuxity");
        set(u.s[4], "x86_64");
        set(u.s[5], "(none)");
        return mm_->mem().put(outp, u) ? 0 : -win32::LFAULT;
    }

    [[nodiscard]] std::int64_t do_sysinfo(std::uint64_t outp) {
        struct {
            std::int64_t uptime;
            std::uint64_t loads[3];
            std::uint64_t totalram, freeram, sharedram, bufferram, totalswap, freeswap;
            std::uint16_t procs, pad;
            std::uint32_t pad2;
            std::uint64_t totalhigh, freehigh;
            std::uint32_t mem_unit;
            char f[4];
        } si{};
        static_assert(sizeof si == 112);
        si.uptime = std::int64_t(::GetTickCount64() / 1000);
        si.totalram = cfg_->machine.mem_total;
        si.freeram = std::min<std::uint64_t>(si.totalram, mm_->free_bytes());
        si.procs = 1;
        si.mem_unit = 1;
        return mm_->mem().put(outp, si) ? 0 : -win32::LFAULT;
    }

    // ARCH_SET_FS writes the FS segment BASE, glibc's thread pointer; every
    // TLS access (errno included) goes through it. The segment register is
    // read-modify-written: a zeroed Present bit faults the next TLS access.
    [[nodiscard]] std::int64_t do_arch_prctl(std::uint64_t code, std::uint64_t addr) {
        constexpr std::uint64_t kSetFs = 0x1002, kGetFs = 0x1003, kSetGs = 0x1001, kGetGs = 0x1004;
        if (!cpu_ || !part_) return neg(Errno::einval);
        const bool fs = code == kSetFs || code == kGetFs;
        if (!fs && code != kSetGs && code != kGetGs) return neg(Errno::einval);
        const WHV_REGISTER_NAME n[1]{fs ? WHvX64RegisterFs : WHvX64RegisterGs};
        WHV_REGISTER_VALUE v[1]{};
        if (FAILED(whp().GetVirtualProcessorRegisters(part_, cpu_->index(), n, 1, v)))
            return neg(Errno::einval);
        if (code == kGetFs || code == kGetGs)
            return mm_->mem().put(addr, std::uint64_t(v[0].Segment.Base)) ? 0 : -win32::LFAULT;
        v[0].Segment.Base = addr;
        return SUCCEEDED(whp().SetVirtualProcessorRegisters(part_, cpu_->index(), n, 1, v))
                   ? 0 : neg(Errno::einval);
    }

    [[nodiscard]] std::int64_t do_prctl(const std::array<std::uint64_t, 6>& a) {
        constexpr std::uint64_t kSetPdeathsig = 1, kGetPdeathsig = 2, kGetDumpable = 3,
                                kSetDumpable = 4, kSetName = 15, kGetName = 16,
                                kSetNoNewPrivs = 38, kGetNoNewPrivs = 39, kCapbsetRead = 23,
                                kSetChildSubreaper = 36, kGetChildSubreaper = 37;
        auto mem = mm_->mem();
        switch (a[0]) {
            case kSetName: name_ = mem.cstr(a[1], 16); return 0;
            case kGetName: {
                char buf[16]{};
                std::strncpy(buf, name_.empty() ? exe_.substr(exe_.rfind('/') + 1).c_str() : name_.c_str(), 15);
                return mem.put(a[1], buf) ? 0 : -win32::LFAULT;
            }
            case kSetPdeathsig: case kSetDumpable: case kSetNoNewPrivs: case kSetChildSubreaper:
                return 0;
            case kGetPdeathsig: return mem.put(a[1], std::int32_t{0}) ? 0 : -win32::LFAULT;
            case kGetChildSubreaper: return mem.put(a[1], std::int32_t{0}) ? 0 : -win32::LFAULT;
            case kGetDumpable: return 1;
            case kGetNoNewPrivs: return 0;
            case kCapbsetRead: return a[1] <= 40 ? 1 : neg(Errno::einval);
            default: return neg(Errno::einval);
        }
    }

    // -- eventfd --------------------------------------------------------------------
    // A 64-bit counter: write adds, read takes it all (or 1, EFD_SEMAPHORE)
    // and blocks at zero. libcurl wakes its poll loop with one, which is how
    // `curl` -- and pacman's downloader -- failed at once with "Out of
    // memory" (its catch-all for any setup failure) while it was ENOSYS.
    static constexpr std::uint64_t kEfdMax = ~std::uint64_t{0} - 1;

    [[nodiscard]] std::int64_t do_eventfd(std::uint32_t initval, std::uint64_t flags) {
        if (flags & ~(lxw::kEfdCloexec | lxw::kEfdNonblock | lxw::kEfdSemaphore)) return neg(Errno::einval);
        auto of = std::make_shared<OpenFile>(INVALID_HANDLE_VALUE, FileKind::eventfd,
                                             2 | (flags & lxw::kEfdNonblock), "anon_inode:[eventfd]");
        of->efd_count = initval;
        of->efd_semaphore = (flags & lxw::kEfdSemaphore) != 0;
        return fds_->install(std::move(of), (flags & lxw::kEfdCloexec) != 0);
    }
    [[nodiscard]] std::int64_t eventfd_read(OpenFile& of, char* buf, std::size_t n) {
        if (n < 8) return neg(Errno::einval);
        for (DWORD nap = 0;; nap = std::min<DWORD>(nap + 1, 10)) {
            {
                std::lock_guard l{of.efd_mu};
                if (of.efd_count > 0) {
                    const std::uint64_t v = of.efd_semaphore ? 1 : of.efd_count;
                    of.efd_count -= v;
                    std::memcpy(buf, &v, 8);
                    return 8;
                }
            }
            if (of.nonblock()) return neg(Errno::eagain);
            if (interrupt_ && ::WaitForSingleObject(interrupt_, nap) == WAIT_OBJECT_0) return -win32::LINTR;
            if (!interrupt_) ::Sleep(nap);
        }
    }
    [[nodiscard]] std::int64_t eventfd_write(OpenFile& of, const char* p, std::size_t n) {
        if (n < 8) return neg(Errno::einval);
        std::uint64_t v = 0;
        std::memcpy(&v, p, 8);
        if (v == ~std::uint64_t{0}) return neg(Errno::einval);
        for (DWORD nap = 0;; nap = std::min<DWORD>(nap + 1, 10)) {
            {
                std::lock_guard l{of.efd_mu};
                if (kEfdMax - of.efd_count >= v) {
                    of.efd_count += v;
                    return 8;
                }
            }
            if (of.nonblock()) return neg(Errno::eagain);
            if (interrupt_ && ::WaitForSingleObject(interrupt_, nap) == WAIT_OBJECT_0) return -win32::LINTR;
            if (!interrupt_) ::Sleep(nap);
        }
    }

    // -- sockets ------------------------------------------------------------------
    // The Linux socket calls over Winsock (runtime/windows/net.hpp has the
    // translation and the why). A socket is an OpenFile of kind socket, so
    // dup, fork, close-on-exec and poll treat it like any other descriptor.

    // The socket behind `fd`: EBADF for no fd, ENOTSOCK for another kind --
    // a distinction bash depends on (it asks getpeername(0) whether sshd
    // started it, and reads any other failure as "yes").
    [[nodiscard]] std::shared_ptr<OpenFile> sock_of(int fd, std::int64_t& e) const {
        auto of = fds_->get(fd);
        if (!of) { e = neg(Errno::ebadf); return nullptr; }
        if (of->kind() != FileKind::socket) { e = neg(Errno::enotsock); return nullptr; }
        return of;
    }

    // Where a guest AF_UNIX name lives on the host (wnet::short_unix_path
    // for abstract names and paths too long for Windows' sun_path).
    [[nodiscard]] std::string unix_host(std::string_view name) const {
        if (!name.empty() && name.front() == '\0') return wnet::short_unix_path(name);
        const std::string guest = lxw::absolutize_path(name, cwd_);
        const GPath p = resolve(guest, false);
        std::string h = p.host.empty() ? host_path(guest) : p.host;
        std::replace(h.begin(), h.end(), '/', '\\');
        if (h.size() >= sizeof(sockaddr_un::sun_path)) return wnet::short_unix_path(guest);
        return h;
    }

    [[nodiscard]] std::int64_t install_socket(SOCKET s, std::uint16_t family, std::uint32_t type,
                                              std::uint32_t proto, std::uint32_t flags) {
        u_long on = 1;
        (void)::ioctlsocket(s, FIONBIO, &on);   // always: waits are ours (net.hpp)
        auto of = std::make_shared<OpenFile>(reinterpret_cast<HANDLE>(s), FileKind::socket,
                                             2 | (flags & lxw::kSockNonblock));
        of->si.family = family;
        of->si.type = type;
        of->si.protocol = proto;
        const int fd = fds_->install(std::move(of), (flags & lxw::kSockCloexec) != 0);
        return fd;
    }

    // A guest sockaddr, read and translated.
    [[nodiscard]] Result<wnet::HostAddr> guest_addr(std::uint64_t p, std::uint32_t len) const {
        if (len > 128 || len < 2) return err<wnet::HostAddr>(Errno::einval);
        std::vector<std::byte> g(len);
        if (mm_->mem().copy_in(p, g) != g.size()) return err<wnet::HostAddr>(Errno::efault);
        return wnet::addr_to_host(std::span<const std::byte>{g}, [&](std::string_view n) { return unix_host(n); });
    }
    // Store an address for the guest: as much as its buffer holds, and the
    // full length in *lenp (accept, getsockname, recvfrom).
    [[nodiscard]] std::int64_t put_addr(std::uint64_t addrp, std::uint64_t lenp, const std::vector<std::byte>& a) {
        if (!addrp || !lenp) return 0;
        auto mem = mm_->mem();
        std::uint32_t cap = 0;
        if (!mem.get(lenp, cap)) return -win32::LFAULT;
        const std::size_t n = std::min<std::size_t>(cap, a.size());
        if (n && mem.copy_out(addrp, std::span<const std::byte>{a.data(), n}) != n) return -win32::LFAULT;
        return mem.put(lenp, std::uint32_t(a.size())) ? 0 : -win32::LFAULT;
    }

    [[nodiscard]] std::int64_t do_socket(std::uint32_t domain, std::uint32_t type, std::uint32_t proto) {
        if (!wnet::startup()) return neg(Errno::enetdown);
        const std::uint32_t t = type & lxw::kSockTypeMask;
        const auto fam = wnet::af_to_host(std::uint16_t(domain));
        if (!fam || domain == lxw::kAfUnspec) return neg(Errno::eafnosupport);
        if (t != lxw::kSockStream && t != lxw::kSockDgram && t != lxw::kSockRaw && t != lxw::kSockSeqpacket)
            return neg(Errno::einval);
        // Windows' AF_UNIX is stream-only.
        if (domain == lxw::kAfUnix && t != lxw::kSockStream) return neg(Errno::esocktnosupport);
        if (t == lxw::kSockSeqpacket) return neg(Errno::esocktnosupport);
        const SOCKET s = ::WSASocketW(*fam, int(t), domain == lxw::kAfUnix ? 0 : int(proto), nullptr, 0,
                                      WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
        if (s == INVALID_SOCKET) return wnet::fail();
        // Linux's AF_INET6 sockets are dual-stack by default; Windows' are not.
        if (domain == lxw::kAfInet6) {
            DWORD off = 0;
            (void)::setsockopt(s, IPPROTO_IPV6, wnet::kWinIpv6V6only, reinterpret_cast<const char*>(&off), sizeof off);
        }
        const std::int64_t fd = install_socket(s, std::uint16_t(domain), t, proto, type);
        return fd;
    }

    // socketpair(AF_UNIX): Windows has none, so build it: a stream pair is a
    // listener on a throwaway unix path, connected and accepted; a datagram
    // pair is two loopback UDP sockets connected to each other (message
    // edges kept, which is the datagram contract).
    [[nodiscard]] std::int64_t do_socketpair(std::uint32_t domain, std::uint32_t type, std::uint32_t proto,
                                             std::uint64_t svp) {
        if (!wnet::startup()) return neg(Errno::enetdown);
        if (domain != lxw::kAfUnix) return neg(Errno::enotsup);
        const std::uint32_t t = type & lxw::kSockTypeMask;
        SOCKET a = INVALID_SOCKET, b = INVALID_SOCKET;
        auto bail = [&](std::int64_t e) {
            if (a != INVALID_SOCKET) ::closesocket(a);
            if (b != INVALID_SOCKET) ::closesocket(b);
            return e;
        };
        if (t == lxw::kSockStream || t == lxw::kSockSeqpacket) {
            static std::atomic<std::uint64_t> seq{0};
            const std::string path = wnet::short_unix_path("pair-" + std::to_string(::GetCurrentProcessId()) + "-" +
                                                           std::to_string(seq++));
            ::DeleteFileA(path.c_str());
            SOCKET l = ::WSASocketW(AF_UNIX, SOCK_STREAM, 0, nullptr, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
            if (l == INVALID_SOCKET) return wnet::fail();
            sockaddr_un sa{};
            sa.sun_family = AF_UNIX;
            std::memcpy(sa.sun_path, path.data(), std::min(path.size(), sizeof sa.sun_path - 1));
            const int sl = int(offsetof(sockaddr_un, sun_path) + path.size() + 1);
            std::int64_t e = 0;
            if (::bind(l, reinterpret_cast<sockaddr*>(&sa), sl) != 0 || ::listen(l, 1) != 0) e = wnet::fail();
            if (!e) {
                a = ::WSASocketW(AF_UNIX, SOCK_STREAM, 0, nullptr, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
                if (a == INVALID_SOCKET || ::connect(a, reinterpret_cast<sockaddr*>(&sa), sl) != 0) e = wnet::fail();
            }
            if (!e && (b = ::accept(l, nullptr, nullptr)) == INVALID_SOCKET) e = wnet::fail();
            ::closesocket(l);
            ::DeleteFileA(path.c_str());
            if (e) return bail(e);
        } else if (t == lxw::kSockDgram) {
            sockaddr_in lo{};
            lo.sin_family = AF_INET;
            lo.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            a = ::WSASocketW(AF_INET, SOCK_DGRAM, 0, nullptr, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
            b = ::WSASocketW(AF_INET, SOCK_DGRAM, 0, nullptr, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
            if (a == INVALID_SOCKET || b == INVALID_SOCKET) return bail(wnet::fail());
            sockaddr_in na{}, nb{};
            int la = sizeof na, lb = sizeof nb;
            if (::bind(a, reinterpret_cast<sockaddr*>(&lo), sizeof lo) != 0 ||
                ::bind(b, reinterpret_cast<sockaddr*>(&lo), sizeof lo) != 0 ||
                ::getsockname(a, reinterpret_cast<sockaddr*>(&na), &la) != 0 ||
                ::getsockname(b, reinterpret_cast<sockaddr*>(&nb), &lb) != 0 ||
                ::connect(a, reinterpret_cast<sockaddr*>(&nb), lb) != 0 ||
                ::connect(b, reinterpret_cast<sockaddr*>(&na), la) != 0)
                return bail(wnet::fail());
        } else {
            return neg(Errno::eprotonosupport);
        }
        const std::int64_t fa = install_socket(a, lxw::kAfUnix, t, proto, type);
        if (fa < 0) return bail(fa);
        a = INVALID_SOCKET;   // owned by the table now
        const std::int64_t fb = install_socket(b, lxw::kAfUnix, t, proto, type);
        if (fb < 0) { (void)fds_->close(int(fa)); return bail(fb); }
        b = INVALID_SOCKET;
        const std::int32_t sv[2]{std::int32_t(fa), std::int32_t(fb)};
        if (!mm_->mem().put(svp, sv)) {
            (void)fds_->close(int(fa));
            (void)fds_->close(int(fb));
            return -win32::LFAULT;
        }
        return 0;
    }

    [[nodiscard]] std::int64_t do_bind(int fd, std::uint64_t addrp, std::uint32_t len) {
        std::int64_t e = 0;
        auto of = sock_of(fd, e);
        if (!of) return e;
        auto ha = guest_addr(addrp, len);
        if (!ha) return neg(ha.error());
        if (::bind(of->sock(), reinterpret_cast<const sockaddr*>(&ha->ss), ha->len) != 0) return wnet::fail();
        if (!ha->unix_guest.empty()) of->si.unix_name = ha->unix_guest;
        return 0;
    }

    [[nodiscard]] std::int64_t do_listen(int fd, int backlog) {
        std::int64_t e = 0;
        auto of = sock_of(fd, e);
        if (!of) return e;
        return ::listen(of->sock(), backlog < 0 ? SOMAXCONN : backlog) == 0 ? 0 : wnet::fail();
    }

    [[nodiscard]] std::int64_t do_connect(int fd, std::uint64_t addrp, std::uint32_t len) {
        std::int64_t e = 0;
        auto of = sock_of(fd, e);
        if (!of) return e;
        auto ha = guest_addr(addrp, len);
        if (!ha) return neg(ha.error());
        const SOCKET s = of->sock();
        if (::connect(s, reinterpret_cast<const sockaddr*>(&ha->ss), ha->len) == 0) {
            of->si.unix_peer = ha->unix_guest;
            return 0;
        }
        const int w = ::WSAGetLastError();
        if (w != WSAEWOULDBLOCK) return -std::int64_t(wnet::from_wsa(w));
        // In progress: a non-blocking guest learns that; a blocking one waits
        // for the outcome, which SO_ERROR reports.
        if (of->nonblock()) {
            of->si.unix_peer = ha->unix_guest;
            return neg(Errno::einprogress);
        }
        switch (wnet::wait(s, true, false, interrupt_)) {
            case wnet::Wait::intr: return -win32::LINTR;
            default: break;
        }
        int soerr = 0, sl = sizeof soerr;
        if (::getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soerr), &sl) != 0) return wnet::fail();
        if (soerr) return -std::int64_t(wnet::from_wsa(soerr));
        of->si.unix_peer = ha->unix_guest;
        return 0;
    }

    [[nodiscard]] std::int64_t do_accept(int fd, std::uint64_t addrp, std::uint64_t lenp, std::uint32_t flags) {
        std::int64_t e = 0;
        auto of = sock_of(fd, e);
        if (!of) return e;
        if (flags & ~(lxw::kSockNonblock | lxw::kSockCloexec)) return neg(Errno::einval);
        for (;;) {
            sockaddr_storage ss{};
            int sl = sizeof ss;
            const SOCKET c = ::accept(of->sock(), reinterpret_cast<sockaddr*>(&ss), &sl);
            if (c != INVALID_SOCKET) {
                const std::int64_t nfd = install_socket(c, of->si.family, of->si.type, of->si.protocol, flags);
                if (nfd < 0) { ::closesocket(c); return nfd; }
                if (auto nf = fds_->get(int(nfd))) nf->si.unix_name = of->si.unix_name;
                if (const std::int64_t r = put_addr(addrp, lenp, wnet::addr_to_guest(reinterpret_cast<sockaddr*>(&ss), sl));
                    r < 0) {
                    (void)fds_->close(int(nfd));
                    return r;
                }
                return nfd;
            }
            const int w = ::WSAGetLastError();
            if (w != WSAEWOULDBLOCK) return -std::int64_t(wnet::from_wsa(w));
            switch (wnet::wait(of->sock(), false, of->nonblock(), interrupt_)) {
                case wnet::Wait::again: return neg(Errno::eagain);
                case wnet::Wait::intr:  return -win32::LINTR;
                default: break;
            }
        }
    }

    [[nodiscard]] std::int64_t do_sockname(int fd, std::uint64_t addrp, std::uint64_t lenp, bool peer) {
        std::int64_t e = 0;
        auto of = sock_of(fd, e);
        if (!of) return e;
        sockaddr_storage ss{};
        int sl = sizeof ss;
        const int r = peer ? ::getpeername(of->sock(), reinterpret_cast<sockaddr*>(&ss), &sl)
                           : ::getsockname(of->sock(), reinterpret_cast<sockaddr*>(&ss), &sl);
        if (of->si.family == lxw::kAfUnix) {
            // A unix socket's names are the guest's, not the host paths.
            if (r != 0 && peer) return wnet::fail();
            ss.ss_family = AF_UNIX;
            return put_addr(addrp, lenp, wnet::addr_to_guest(reinterpret_cast<sockaddr*>(&ss), int(sizeof(sockaddr_un)),
                                                              peer ? of->si.unix_peer : of->si.unix_name));
        }
        if (r != 0) return wnet::fail();
        return put_addr(addrp, lenp, wnet::addr_to_guest(reinterpret_cast<sockaddr*>(&ss), sl));
    }

    [[nodiscard]] std::int64_t do_shutdown(int fd, int how) {
        std::int64_t e = 0;
        auto of = sock_of(fd, e);
        if (!of) return e;
        if (how < 0 || how > 2) return neg(Errno::einval);
        if (::shutdown(of->sock(), how) != 0) return wnet::fail();
        if (how != 0) of->si.shut_wr = true;
        return 0;
    }

    [[nodiscard]] std::int64_t do_setsockopt(int fd, int level, int name, std::uint64_t valp, std::uint32_t len) {
        std::int64_t e = 0;
        auto of = sock_of(fd, e);
        if (!of) return e;
        auto mem = mm_->mem();
        using S = lxw::SockOpt;
        if (level == lxw::kSolSocket) {
            switch (static_cast<S>(name)) {
                // Accepted as Linux does, no host counterpart needed: SO_PASSCRED
                // only matters with SCM_CREDENTIALS, SO_REUSEPORT's balancing
                // has no Winsock equivalent (and SO_REUSEADDR already lets a
                // server rebind).
                case S::passcred: case S::reuseport: case S::debug: case S::rcvlowat: case S::sndlowat:
                    return 0;
                case S::rcvtimeo: case S::sndtimeo: {
                    lxw::SockTimeval tv{};
                    if (len < sizeof tv || !mem.get(valp, tv)) return len < sizeof tv ? neg(Errno::einval) : -win32::LFAULT;
                    const std::int64_t ms = tv.sec || tv.usec ? tv.sec * 1000 + (tv.usec + 999) / 1000 : -1;
                    (static_cast<S>(name) == S::rcvtimeo ? of->si.rcvtimeo_ms : of->si.sndtimeo_ms) = ms;
                    return 0;
                }
                default: break;
            }
        }
        // IP(V6)_RECVERR: glibc's resolver asks for it and carries on
        // without; Winsock has no error queue to turn on.
        if ((level == int(lxw::kIpprotoIp) && name == int(lxw::IpOpt::recverr)) ||
            (level == int(lxw::kIpprotoIpv6) && name == int(lxw::Ipv6Opt::recverr)))
            return 0;
        const auto ho = wnet::opt_to_host(level, name);
        if (!ho) return neg(Errno::enoprotoopt);
        if (ho->shape == wnet::HostOpt::Shape::linger) {
            lxw::Linger l{};
            if (len < sizeof l || !mem.get(valp, l)) return neg(Errno::einval);
            LINGER hl{u_short(l.onoff ? 1 : 0), u_short(std::clamp(l.linger, 0, 65535))};
            return ::setsockopt(of->sock(), ho->level, ho->name, reinterpret_cast<const char*>(&hl), sizeof hl) == 0
                       ? 0 : wnet::fail();
        }
        std::int32_t v = 0;
        if (len < 1 || !mem.copy_in(valp, std::span<std::byte>{reinterpret_cast<std::byte*>(&v), std::min<std::size_t>(len, 4)}))
            return neg(Errno::einval);
        DWORD hv = DWORD(v);
        return ::setsockopt(of->sock(), ho->level, ho->name, reinterpret_cast<const char*>(&hv), sizeof hv) == 0
                   ? 0 : wnet::fail();
    }

    [[nodiscard]] std::int64_t do_getsockopt(int fd, int level, int name, std::uint64_t valp, std::uint64_t lenp) {
        std::int64_t e = 0;
        auto of = sock_of(fd, e);
        if (!of) return e;
        auto mem = mm_->mem();
        std::uint32_t cap = 0;
        if (!mem.get(lenp, cap)) return -win32::LFAULT;
        if (std::int32_t(cap) < 0) return neg(Errno::einval);
        auto give = [&](const void* p, std::uint32_t n) -> std::int64_t {
            const std::uint32_t k = std::min(cap, n);
            if (k && mem.copy_out(valp, std::span<const std::byte>{static_cast<const std::byte*>(p), k}) != k)
                return -win32::LFAULT;
            return mem.put(lenp, k) ? 0 : -win32::LFAULT;
        };
        using S = lxw::SockOpt;
        if (level == lxw::kSolSocket) {
            switch (static_cast<S>(name)) {
                case S::type:     { const std::int32_t v = std::int32_t(of->si.type); return give(&v, 4); }
                case S::domain:   { const std::int32_t v = of->si.family; return give(&v, 4); }
                case S::protocol: { const std::int32_t v = std::int32_t(of->si.protocol); return give(&v, 4); }
                case S::peercred: {
                    // The peer is a guest process of this machine: the guest
                    // world is root's, and the pid is the closest we know.
                    const lxw::Ucred c{pid_, 0, 0};
                    return give(&c, sizeof c);
                }
                case S::passcred: case S::reuseport: { const std::int32_t v = 0; return give(&v, 4); }
                case S::rcvtimeo: case S::sndtimeo: {
                    const std::int64_t ms = static_cast<S>(name) == S::rcvtimeo ? of->si.rcvtimeo_ms : of->si.sndtimeo_ms;
                    const lxw::SockTimeval tv{ms > 0 ? ms / 1000 : 0, ms > 0 ? (ms % 1000) * 1000 : 0};
                    return give(&tv, sizeof tv);
                }
                default: break;
            }
        }
        const auto ho = wnet::opt_to_host(level, name);
        if (!ho) return neg(Errno::enoprotoopt);
        if (ho->shape == wnet::HostOpt::Shape::linger) {
            LINGER hl{};
            int hn = sizeof hl;
            if (::getsockopt(of->sock(), ho->level, ho->name, reinterpret_cast<char*>(&hl), &hn) != 0) return wnet::fail();
            const lxw::Linger l{hl.l_onoff, hl.l_linger};
            return give(&l, sizeof l);
        }
        DWORD hv = 0;
        int hn = sizeof hv;
        if (::getsockopt(of->sock(), ho->level, ho->name, reinterpret_cast<char*>(&hv), &hn) != 0) return wnet::fail();
        std::int32_t v = std::int32_t(hv);
        if (level == lxw::kSolSocket && static_cast<S>(name) == S::error) v = std::int32_t(wnet::from_wsa(int(hv)));
        if (level == lxw::kSolSocket && static_cast<S>(name) == S::error && hv == 0) v = 0;
        return give(&v, 4);
    }

    // Send the bytes of `iov` (to `addrp` when given). Blocks like Linux
    // unless the socket or MSG_DONTWAIT says not to; a broken connection is
    // EPIPE and SIGPIPE, unless MSG_NOSIGNAL.
    [[nodiscard]] SysResult do_send(int fd, std::span<const lxw::Iovec> iov, std::uint64_t addrp,
                                    std::uint32_t addrlen, std::uint32_t flags) {
        std::int64_t e = 0;
        auto of = sock_of(fd, e);
        if (!of) return ret(e);
        std::vector<char> buf;
        auto mem = mm_->mem();
        for (const auto& v : iov) {
            if (buf.size() + v.len > kIoChunk * 4) break;
            const std::size_t at = buf.size();
            buf.resize(at + std::size_t(v.len));
            if (v.len && mem.copy_in(v.base, std::span<std::byte>{reinterpret_cast<std::byte*>(buf.data() + at), std::size_t(v.len)}) != v.len)
                return ret(-win32::LFAULT);
        }
        std::optional<wnet::HostAddr> to;
        if (addrp) {
            auto ha = guest_addr(addrp, addrlen);
            if (!ha) return ret(neg(ha.error()));
            to = std::move(*ha);
        }
        const std::int64_t r = send_bytes(*of, buf.data(), buf.size(), flags, to ? &*to : nullptr);
        const bool sigpipe = r == neg(Errno::epipe) && !(flags & lxw::kMsgNosignal);
        return SysResult{r, sigpipe ? lxw::kSigPipe : 0};
    }
    [[nodiscard]] std::int64_t send_bytes(OpenFile& of, const char* p, std::size_t n, std::uint32_t flags,
                                          const wnet::HostAddr* to) {
        const int hflags = (flags & lxw::kMsgOob) ? MSG_OOB : 0;
        const bool nonblock = of.nonblock() || (flags & lxw::kMsgDontwait);
        for (;;) {
            const int k = to ? ::sendto(of.sock(), p, int(std::min<std::size_t>(n, INT32_MAX)), hflags,
                                        reinterpret_cast<const sockaddr*>(&to->ss), to->len)
                             : ::send(of.sock(), p, int(std::min<std::size_t>(n, INT32_MAX)), hflags);
            if (k >= 0) return k;
            const int w = ::WSAGetLastError();
            if (w == WSAECONNRESET || w == WSAECONNABORTED || w == WSAESHUTDOWN) {
                // A stream whose peer is gone is EPIPE on Linux.
                if (of.si.type == lxw::kSockStream) return neg(Errno::epipe);
            }
            if (w != WSAEWOULDBLOCK) return -std::int64_t(wnet::from_wsa(w));
            switch (wnet::wait(of.sock(), true, nonblock, interrupt_, of.si.sndtimeo_ms)) {
                case wnet::Wait::again: case wnet::Wait::timeout: return neg(Errno::eagain);
                case wnet::Wait::intr: return -win32::LINTR;
                default: break;
            }
        }
    }

    // Receive into `iov`; the sender's address to `addrp`/`lenp`, and
    // MSG_TRUNC in `got_flags` when a datagram did not fit.
    [[nodiscard]] std::int64_t do_recv(int fd, std::span<const lxw::Iovec> iov, std::uint64_t addrp,
                                       std::uint64_t lenp, std::uint32_t flags, std::uint32_t& got_flags) {
        std::int64_t e = 0;
        auto of = sock_of(fd, e);
        if (!of) return e;
        std::size_t total = 0;
        for (const auto& v : iov) total += std::size_t(v.len);
        std::vector<char> buf(std::min<std::size_t>(total, kIoChunk * 4));
        sockaddr_storage ss{};
        int sl = sizeof ss;
        const std::int64_t k = recv_bytes(*of, buf.data(), buf.size(), flags, addrp ? &ss : nullptr, &sl, got_flags);
        if (k < 0) return k;
        auto mem = mm_->mem();
        std::size_t done = 0;
        for (const auto& v : iov) {
            if (done >= std::size_t(k)) break;
            const std::size_t n = std::min<std::size_t>(std::size_t(v.len), std::size_t(k) - done);
            if (mem.copy_out(v.base, std::span<const std::byte>{reinterpret_cast<const std::byte*>(buf.data() + done), n}) != n)
                return -win32::LFAULT;
            done += n;
        }
        if (addrp) {
            std::vector<std::byte> a = of->si.family == lxw::kAfUnix
                                           ? std::vector<std::byte>{}
                                           : wnet::addr_to_guest(reinterpret_cast<sockaddr*>(&ss), sl);
            if (const std::int64_t r = put_addr(addrp, lenp, a); r < 0) return r;
        }
        return k;
    }
    [[nodiscard]] std::int64_t recv_bytes(OpenFile& of, char* p, std::size_t n, std::uint32_t flags,
                                          sockaddr_storage* from, int* fromlen, std::uint32_t& got_flags) {
        int hflags = 0;
        if (flags & lxw::kMsgPeek) hflags |= MSG_PEEK;
        if (flags & lxw::kMsgOob) hflags |= MSG_OOB;
        // MSG_WAITALL is looped here: Winsock refuses it on a non-blocking
        // socket, and every host socket is non-blocking (net.hpp).
        const bool waitall = (flags & lxw::kMsgWaitall) && of.si.type == lxw::kSockStream && !(flags & lxw::kMsgPeek);
        const bool nonblock = of.nonblock() || (flags & lxw::kMsgDontwait);
        std::size_t have = 0;
        for (;;) {
            const int k = from ? ::recvfrom(of.sock(), p + have, int(std::min<std::size_t>(n - have, INT32_MAX)), hflags,
                                            reinterpret_cast<sockaddr*>(from), fromlen)
                               : ::recv(of.sock(), p + have, int(std::min<std::size_t>(n - have, INT32_MAX)), hflags);
            if (k > 0 && waitall && have + std::size_t(k) < n) { have += std::size_t(k); continue; }
            if (k >= 0) return std::int64_t(have) + k;
            const int w = ::WSAGetLastError();
            if (w == WSAEMSGSIZE) {   // a datagram cut to fit: Linux returns the part, flags it
                got_flags |= lxw::kMsgTrunc;
                return std::int64_t(n);
            }
            // A reset stream reads as ECONNRESET, a shut-down one as EOF.
            if (w == WSAESHUTDOWN) return std::int64_t(have);
            if (w != WSAEWOULDBLOCK) return have ? std::int64_t(have) : -std::int64_t(wnet::from_wsa(w));
            switch (wnet::wait(of.sock(), false, nonblock, interrupt_, of.si.rcvtimeo_ms)) {
                case wnet::Wait::again: case wnet::Wait::timeout: return have ? std::int64_t(have) : neg(Errno::eagain);
                case wnet::Wait::intr: return have ? std::int64_t(have) : -win32::LINTR;
                default: break;
            }
        }
    }

    [[nodiscard]] SysResult do_sendmsg(int fd, std::uint64_t msgp, std::uint32_t flags) {
        auto mem = mm_->mem();
        lxw::MsgHdr m{};
        if (!mem.get(msgp, m)) return ret(-win32::LFAULT);
        if (m.iovlen > lxw::kIovMax) return ret(neg(Errno::emsgsize));
        // Ancillary data (SCM_RIGHTS, SCM_CREDENTIALS) has no Winsock
        // carrier; refusing beats silently dropping a passed descriptor.
        if (m.controllen) return ret(neg(Errno::enotsup));
        std::vector<lxw::Iovec> iov(static_cast<std::size_t>(m.iovlen));
        for (std::size_t i = 0; i < iov.size(); ++i)
            if (!mem.get(m.iov + i * sizeof(lxw::Iovec), iov[i])) return ret(-win32::LFAULT);
        return do_send(fd, iov, m.name, m.namelen, flags);
    }

    [[nodiscard]] std::int64_t do_recvmsg(int fd, std::uint64_t msgp, std::uint32_t flags) {
        auto mem = mm_->mem();
        lxw::MsgHdr m{};
        if (!mem.get(msgp, m)) return -win32::LFAULT;
        if (m.iovlen > lxw::kIovMax) return neg(Errno::emsgsize);
        std::vector<lxw::Iovec> iov(static_cast<std::size_t>(m.iovlen));
        for (std::size_t i = 0; i < iov.size(); ++i)
            if (!mem.get(m.iov + i * sizeof(lxw::Iovec), iov[i])) return -win32::LFAULT;
        std::uint32_t got_flags = 0;
        const std::uint64_t lenp = msgp + offsetof(lxw::MsgHdr, namelen);
        const std::int64_t r = do_recv(fd, iov, m.name, m.name ? lenp : 0, flags, got_flags);
        if (r < 0) return r;
        // No ancillary data comes back; the flags say what happened.
        (void)mem.put(msgp + offsetof(lxw::MsgHdr, controllen), std::uint64_t{0});
        (void)mem.put(msgp + offsetof(lxw::MsgHdr, flags), std::int32_t(got_flags));
        return r;
    }

    // -- waiting for I/O ----------------------------------------------------------
    static constexpr std::int16_t kPollIn = 0x1, kPollPri = 0x2, kPollOut = 0x4, kPollErr = 0x8,
                                  kPollHup = 0x10, kPollNval = 0x20, kPollRdNorm = 0x40,
                                  kPollWrNorm = 0x100;

    [[nodiscard]] std::int16_t ready(int fd, std::int16_t want) const {
        auto of = fds_->get(fd);
        if (!of) return kPollNval;
        const bool reader = (of->flags() & lxw::kAccessMask) != 1;
        const std::int16_t in = want & (kPollIn | kPollRdNorm);
        const std::int16_t out = want & (kPollOut | kPollWrNorm);
        switch (of->kind()) {
            case FileKind::pipe: {
                if (!reader) return out;
                DWORD avail = 0;
                if (!::PeekNamedPipe(of->handle(), nullptr, 0, nullptr, &avail, nullptr))
                    return std::int16_t(kPollHup | in);   // no writer left: EOF is readable
                return avail ? in : 0;
            }
            case FileKind::console:
                return std::int16_t(out | (reader && WhpConsole::key_ready(of->handle()) ? in : 0));
            case FileKind::socket:
                return wnet::ready(of->sock(), want);
            case FileKind::eventfd: {
                std::lock_guard l{of->efd_mu};
                return std::int16_t((of->efd_count > 0 ? in : 0) | (of->efd_count < kEfdMax ? out : 0));
            }
            default:
                return std::int16_t(in | out);
        }
    }

    // Wait until `scan` reports something or `timeout_ms` passes (-1: never),
    // waking for kill() through the interrupt event.
    template <class Scan>
    [[nodiscard]] std::int64_t poll_until(std::int64_t timeout_ms, Scan&& scan) {
        const ULONGLONG start = ::GetTickCount64();
        for (DWORD nap = 0;; nap = std::min<DWORD>(nap + 1, 10)) {
            const std::int64_t n = scan();
            if (n != 0) return n;
            if (timeout_ms == 0) return 0;
            DWORD w = nap;
            if (timeout_ms > 0) {
                const ULONGLONG gone = ::GetTickCount64() - start;
                if (gone >= ULONGLONG(timeout_ms)) return 0;
                w = std::min<DWORD>(nap, DWORD(ULONGLONG(timeout_ms) - gone));
            }
            if (interrupt_) {
                if (::WaitForSingleObject(interrupt_, w) == WAIT_OBJECT_0) return -win32::LINTR;
            } else {
                ::Sleep(w);
            }
        }
    }

    [[nodiscard]] std::int64_t do_poll(std::uint64_t fdsp, std::uint64_t nfds, std::int64_t timeout_ms) {
        struct PollFd { std::int32_t fd; std::int16_t events, revents; };
        if (nfds > FdTable::kMaxFds) return neg(Errno::einval);
        std::vector<PollFd> pf(static_cast<std::size_t>(nfds));
        auto mem = mm_->mem();
        const std::span<std::byte> raw{reinterpret_cast<std::byte*>(pf.data()), pf.size() * sizeof(PollFd)};
        if (mem.copy_in(fdsp, raw) != raw.size()) return -win32::LFAULT;
        const std::int64_t n = poll_until(timeout_ms, [&] {
            std::int64_t k = 0;
            for (auto& p : pf) {
                p.revents = p.fd < 0 ? 0 : ready(p.fd, p.events);
                if (p.revents) ++k;
            }
            return k;
        });
        if (n < 0) return n;
        return mem.copy_out(fdsp, raw) == raw.size() ? n : -win32::LFAULT;
    }

    [[nodiscard]] std::int64_t do_select(int nfds, std::uint64_t rp, std::uint64_t wp, std::uint64_t ep,
                                         std::int64_t timeout_ms) {
        if (nfds < 0 || nfds > FdTable::kMaxFds) return neg(Errno::einval);
        const std::size_t words = std::size_t((nfds + 63) / 64);
        auto mem = mm_->mem();
        std::vector<std::uint64_t> in[3];
        const std::uint64_t ptr[3]{rp, wp, ep};
        for (int i = 0; i < 3; ++i) {
            in[i].assign(words, 0);
            if (ptr[i] && words) {
                const std::span<std::byte> s{reinterpret_cast<std::byte*>(in[i].data()), words * 8};
                if (mem.copy_in(ptr[i], s) != s.size()) return -win32::LFAULT;
            }
        }
        for (int fd = 0; fd < nfds; ++fd)
            if ((((in[0][std::size_t(fd / 64)] | in[1][std::size_t(fd / 64)]) >> (fd % 64)) & 1) &&
                !fds_->get(fd))
                return neg(Errno::ebadf);
        std::vector<std::uint64_t> out[3];
        const std::int64_t n = poll_until(timeout_ms, [&] {
            std::int64_t k = 0;
            for (int i = 0; i < 3; ++i) out[i].assign(words, 0);
            for (int fd = 0; fd < nfds; ++fd) {
                const std::size_t w = std::size_t(fd / 64);
                const std::uint64_t bit = 1ull << (fd % 64);
                const bool r = in[0][w] & bit, wr = in[1][w] & bit;
                if (!r && !wr) continue;
                const std::int16_t ev = ready(fd, std::int16_t((r ? kPollIn : 0) | (wr ? kPollOut : 0)));
                if (r && (ev & (kPollIn | kPollHup))) { out[0][w] |= bit; ++k; }
                if (wr && (ev & kPollOut)) { out[1][w] |= bit; ++k; }
            }
            return k;
        });
        if (n < 0) return n;
        for (int i = 0; i < 3; ++i)
            if (ptr[i] && words) {
                const std::span<const std::byte> s{reinterpret_cast<const std::byte*>(out[i].data()), words * 8};
                if (mem.copy_out(ptr[i], s) != s.size()) return -win32::LFAULT;
            }
        return n;
    }

    [[nodiscard]] std::int64_t timeout_ms_ts(std::uint64_t tsp) {
        if (!tsp) return -1;
        lxw::Timespec ts{};
        if (!mm_->mem().get(tsp, ts)) return 0;
        return ts.sec * 1000 + (ts.nsec + 999'999) / 1'000'000;
    }
    [[nodiscard]] std::int64_t timeout_ms_tv(std::uint64_t tvp) {
        if (!tvp) return -1;
        struct { std::int64_t sec, usec; } tv{};
        if (!mm_->mem().get(tvp, tv)) return 0;
        return tv.sec * 1000 + (tv.usec + 999) / 1000;
    }

    WhpMm* mm_;
    FdTable* fds_;
    std::shared_ptr<const WhpSysConfig> cfg_;
    std::string root_;
    std::string cwd_{"/"};
    std::uint32_t umask_{022};
    std::string exe_;
    std::string name_;
    std::int32_t pid_{1}, ppid_{0};
    std::vector<std::string> argv_;
    WhpCpu* cpu_{nullptr};
    WHV_PARTITION_HANDLE part_{nullptr};
    HANDLE interrupt_{nullptr};
    std::uint64_t last_unimplemented_{0};
};

} // namespace lx::runtime

#endif // _WIN32 && x86-64
