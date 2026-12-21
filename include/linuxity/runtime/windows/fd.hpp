// linuxity/runtime/windows/fd.hpp
//
// The guest file-descriptor table, over Win32 HANDLEs.
//
// On the ptrace backend the guest is a separate host process, so its fd table
// IS a host fd table and nothing can leak. Here the guest runs inside
// linuxity's own process, and the naive design (guest fd == host handle) is
// wrong in a way that only shows up late: coreutils closes stdout at exit,
// and with a shared table that closes LINUXITY'S stdout -- every later line
// the host prints silently vanishes. So the guest gets its own table:
// guest fd -> refcounted open file, with stdio DUPLICATED at construction.
//
// THE TWO LEVELS, as Linux has them. An fd names an OPEN FILE DESCRIPTION;
// dup() and fork() make more fds naming the SAME description. What lives
// where is not a detail:
//
//   description (OpenFile, shared)   the handle and so the file position,
//                                    O_APPEND / O_NONBLOCK, the directory
//                                    read position, the path it was opened as
//   descriptor  (Slot, per fd)       FD_CLOEXEC, and nothing else
//
// Getting this wrong is observable: `(echo a; echo b) >> log` relies on the
// two children sharing one O_APPEND description, and a shell's `read` after
// a subshell consumed part of a file relies on the shared position.
//
// guest fds 3..8 are RESERVED, so the guest's own descriptors begin at 9,
// exactly like a program launched from a real login session -- see
// reserve_low_fds() below for the corruption that prevents.
#pragma once

#if defined(_WIN32)

#include "linuxity/abi/wire/dirent64.hpp"
#include "linuxity/abi/wire/open_flags.hpp"
#include "linuxity/runtime/shared/fd_slots.hpp"
#include "linuxity/kernel/landlock.hpp"
#include "linuxity/runtime/windows/win32.hpp"

#include <winsock2.h>

#include <algorithm>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace lx::runtime {

// One directory's entries, snapshotted at the first getdents64 so a guest
// reading across several calls sees a stable sequence. Keeps TYPE and INODE:
// a positional d_ino breaks any guest that cross-checks it against a later
// stat() -- libalpm does, which made `pacman -Q` report zero packages.
struct DirEntry {
    std::string   name;
    std::uint64_t ino{0};             // 0 => unknown, caller substitutes
    abi::wire::DType type{abi::wire::DType::unknown};
};
struct DirCursor {
    std::vector<DirEntry> entries;    // snapshot taken at first getdents
    std::size_t pos{0};
    bool loaded{false};
};

// What an fd is open ON. Decides what read/write/stat/poll mean for it.
enum class FileKind : std::uint8_t {
    file,      // a regular file on the rootfs volume
    dir,       // a directory handle (getdents64, fchdir, *at bases)
    pipe,      // an anonymous pipe end
    console,   // a Windows console: the guest's terminal
    null,      // /dev/null
    zero,      // /dev/zero
    random,    // /dev/random, /dev/urandom
    memory,    // a synthesized read-only file (/proc/cpuinfo, ...)
    socket,    // a Winsock socket (net.hpp); the handle slot holds its SOCKET
    eventfd,   // an eventfd counter (no host object)
    landlock,  // a Landlock ruleset being built (kernel/landlock.hpp)
    link,      // O_PATH|O_NOFOLLOW on a symlink: names the link itself, no handle
};

// What a socket was created as, which Winsock cannot always say back (an
// AF_UNIX socket's guest name, the guest's view of its family).
struct SockInfo {
    std::uint16_t family{0};          // guest AF_*
    std::uint32_t type{0};            // guest SOCK_* (without flags)
    std::uint32_t protocol{0};
    std::string unix_name;            // AF_UNIX: the guest name it is bound to
    std::string unix_peer;            // AF_UNIX: the guest name it connected to
    std::int64_t rcvtimeo_ms{-1}, sndtimeo_ms{-1};   // SO_RCVTIMEO/SO_SNDTIMEO (-1: none)
    bool shut_wr{false};
};

// The open file description.
class OpenFile {
public:
    OpenFile(HANDLE h, FileKind kind, std::uint64_t flags = 0, std::string path = {}) noexcept
        : h_{h}, kind_{kind}, flags_{flags}, path_{std::move(path)} {}
    OpenFile(const OpenFile&) = delete;
    OpenFile& operator=(const OpenFile&) = delete;
    ~OpenFile() {
        if (kind_ == FileKind::socket) ::closesocket(sock());
        else if (h_ != INVALID_HANDLE_VALUE && h_ != nullptr) ::CloseHandle(h_);
    }

    [[nodiscard]] HANDLE handle() const noexcept { return h_; }
    [[nodiscard]] SOCKET sock() const noexcept { return reinterpret_cast<SOCKET>(h_); }
    [[nodiscard]] FileKind kind() const noexcept { return kind_; }
    [[nodiscard]] const std::string& path() const noexcept { return path_; }

    // The O_* status flags F_GETFL reports: the access mode as opened, plus
    // O_APPEND / O_NONBLOCK, which F_SETFL may change.
    [[nodiscard]] std::uint64_t flags() const noexcept { return flags_; }
    void set_status_flags(std::uint64_t f) noexcept {
        const std::uint64_t mut = abi::wire::bits(abi::wire::OpenFlag::append) |
                                  abi::wire::bits(abi::wire::OpenFlag::nonblock);
        flags_ = (flags_ & ~mut) | (f & mut);
    }
    [[nodiscard]] bool append() const noexcept {
        return (flags_ & abi::wire::bits(abi::wire::OpenFlag::append)) != 0;
    }
    [[nodiscard]] bool nonblock() const noexcept {
        return (flags_ & abi::wire::bits(abi::wire::OpenFlag::nonblock)) != 0;
    }
    [[nodiscard]] bool is_tty() const noexcept { return kind_ == FileKind::console; }

    // getdents64's position is the description's file offset on Linux, so
    // it is shared by dup and fork like any other offset.
    std::mutex dir_mu;
    DirCursor dir;

    // FileKind::memory: the bytes, and the description's offset into them.
    std::string mem;
    std::uint64_t mem_pos{0};

    // FileKind::socket.
    SockInfo si;

    // FileKind::eventfd: the 64-bit counter, shared by every fd on it.
    std::mutex efd_mu;
    std::uint64_t efd_count{0};
    bool efd_semaphore{false};

    // FileKind::landlock: the rules added so far.
    kernel::landlock::Ruleset ll;

private:
    HANDLE h_;
    FileKind kind_;
    std::uint64_t flags_;
    std::string path_;
};

// The kind of an inherited host handle (the guest's stdio).
[[nodiscard]] inline FileKind kind_of_handle(HANDLE h) noexcept {
    DWORD mode = 0;
    switch (::GetFileType(h)) {
        // NUL is FILE_TYPE_CHAR too; only a console has a console mode.
        case FILE_TYPE_CHAR: return ::GetConsoleMode(h, &mode) ? FileKind::console : FileKind::null;
        case FILE_TYPE_PIPE: return FileKind::pipe;
        default:             return FileKind::file;
    }
}

class FdTable {
    struct NoExtra {};   // every per-fd fact but FD_CLOEXEC is the description's
    using Slots = FdSlots<OpenFile, NoExtra>;

public:
    static constexpr int kMaxFds = Slots::kMaxFds;

    // Seed 0/1/2 from DUPLICATES of the host's standard handles, so the guest
    // owns its copies and can close or redirect them freely.
    FdTable() {
        const DWORD std_ids[3]{STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE};
        const std::uint64_t modes[3]{0, 1, 1};   // O_RDONLY, O_WRONLY, O_WRONLY
        for (int fd = 0; fd < 3; ++fd) {
            HANDLE src = ::GetStdHandle(std_ids[fd]);
            HANDLE dup = INVALID_HANDLE_VALUE;
            if (src && src != INVALID_HANDLE_VALUE &&
                ::DuplicateHandle(::GetCurrentProcess(), src, ::GetCurrentProcess(), &dup, 0,
                                  FALSE, DUPLICATE_SAME_ACCESS)) {
                install_at(fd, std::make_shared<OpenFile>(dup, kind_of_handle(dup), modes[fd]),
                           false);
            } else {
                // No console (a GUI parent, a closed handle). Leave the slot
                // EMPTY: the guest gets EBADF, which is truthful, instead of
                // writes that silently vanish.
                install_at(fd, nullptr, false);
            }
        }
    }

    // Occupy guest fds 3..8 with harmless NUL handles, so the guest's own
    // descriptors begin at 9 -- exactly like a program launched from a real
    // login session, which always inherits a few (terminal, journal, dbus).
    //
    // Load-bearing, not cosmetic. pacman's download worker closes a low
    // descriptor and immediately reopens that SAME number for core.db, while
    // sibling threads still believe the number is the old libcurl wakeup
    // channel and keep writing 8-byte wakeups to it. In a bare 0,1,2-only
    // process the two collide on fd 3 and the wakeups land INSIDE the
    // database (learned on the macOS backend).
    void reserve_low_fds() {
        std::lock_guard l{mu_};
        for (int want = 3; want <= 8; ++want) {
            HANDLE h = ::CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE,
                                     FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                     OPEN_EXISTING, 0, nullptr);
            if (h == INVALID_HANDLE_VALUE) return;
            if (install(std::make_shared<OpenFile>(h, FileKind::null, 2), false) != want) return;
        }
    }

    // The description behind guest fd `g`, or null (EBADF).
    [[nodiscard]] std::shared_ptr<OpenFile> get(int g) const noexcept {
        std::lock_guard l{mu_};
        const auto* s = slots_.at(g);
        return s ? s->file : nullptr;
    }
    // The handle behind guest fd `g`, or nullopt (EBADF).
    [[nodiscard]] std::optional<HANDLE> host(int g) const noexcept {
        const auto f = get(g);
        if (!f) return std::nullopt;
        return f->handle();
    }

    // Install under the lowest free fd >= `min`. -EMFILE when full.
    [[nodiscard]] int install(std::shared_ptr<OpenFile> file, bool cloexec, int min = 0) {
        std::lock_guard l{mu_};
        return slots_.install(std::move(file), cloexec, {}, min);
    }
    // A raw handle of a regular file (tests, and callers without a path).
    [[nodiscard]] int install(HANDLE h, bool cloexec) {
        return install(std::make_shared<OpenFile>(h, kind_of_handle(h)), cloexec);
    }

    [[nodiscard]] int close(int g) {
        // The description is released outside the lock: closing a handle
        // can block (a pipe's last writer), and must not stall every thread.
        std::shared_ptr<OpenFile> keep = get(g);
        std::lock_guard l{mu_};
        return slots_.close(g);
    }

    // dup(g) -> lowest free >= min; dup2/dup3(g, to) -> exactly `to`.
    [[nodiscard]] int dup(int g, std::optional<int> to, bool cloexec, int min = 0) {
        std::lock_guard l{mu_};
        return to ? slots_.dup_to(g, *to, cloexec) : slots_.dup(g, cloexec, {}, min);
    }

    [[nodiscard]] bool cloexec(int g) const noexcept {
        std::lock_guard l{mu_};
        return slots_.cloexec(g);
    }
    void set_cloexec(int g, bool on) noexcept {
        std::lock_guard l{mu_};
        slots_.set_cloexec(g, on);
    }

    [[nodiscard]] bool is_tty(int g) const noexcept {
        const auto f = get(g);
        return f && f->is_tty();
    }

    // The guest path this fd was opened with ("" for pipes and stdio).
    // openat(dirfd, relative) resolves against it.
    [[nodiscard]] std::string path(int g) const {
        const auto f = get(g);
        return f ? f->path() : std::string{};
    }

    // execve: drop every FD_CLOEXEC descriptor.
    void on_exec() {
        std::lock_guard l{mu_};
        slots_.on_exec();
    }

    [[nodiscard]] int count() const noexcept {
        std::lock_guard l{mu_};
        int n = 0;
        for (const auto& s : slots_.raw()) if (s.occupied()) ++n;
        return n;
    }

    // fork(): the child's own table naming the same descriptions.
    FdTable(const FdTable& o) {
        std::lock_guard l{o.mu_};
        slots_ = o.slots_;
    }
    FdTable& operator=(const FdTable&) = delete;

private:
    void install_at(int g, std::shared_ptr<OpenFile> file, bool cloexec) {
        slots_.install_at(g, std::move(file), cloexec);
    }

    // Threads (CLONE_FILES) share one table and call into it at once.
    mutable std::recursive_mutex mu_;
    Slots slots_;
};

} // namespace lx::runtime

#endif // _WIN32
