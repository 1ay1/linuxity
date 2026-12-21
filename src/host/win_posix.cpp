// src/host/win_posix.cpp
//
// The Win32 side of include/linuxity/host/win_posix.hpp: the POSIX calls the
// UCRT does not provide, implemented on the native API. Each function's
// contract (EXACT / HONEST) is documented at its declaration; this file only
// says HOW, and why the non-obvious steps are there.
//
// Compiled only on Windows, as part of the static library linuxity_win_host
// that linuxity_core links (see the top-level CMakeLists.txt). Keeping it out of
// line is what keeps <windows.h> -- and its `near`/`far` macros -- out of
// every portable header.
#if defined(_WIN32)

#include "linuxity/host/win_posix.hpp"
#include "linuxity/host/stdio.hpp"
#include "linuxity/host/win_symlink.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN 1
#endif
#include <windows.h>
#include <winternl.h>

#include <cstdarg>
#include <climits>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace {

// -- errno from a Win32 error ------------------------------------------------
// The UCRT's own table (_dosmaperr) is not exported, so this is the subset
// the calls below can actually produce, each mapped to what the matching
// POSIX call documents. Anything unforeseen is EIO, not EINVAL: an
// unexplained host failure is an I/O error, not the caller's mistake.
[[nodiscard]] int errno_of(DWORD e) noexcept {
    switch (e) {
        case ERROR_FILE_NOT_FOUND:
        case ERROR_PATH_NOT_FOUND:
        case ERROR_INVALID_NAME:
        case ERROR_BAD_PATHNAME:
        case ERROR_INVALID_DRIVE:       return ENOENT;
        case ERROR_ACCESS_DENIED:
        case ERROR_SHARING_VIOLATION:
        case ERROR_LOCK_VIOLATION:      return EACCES;
        case ERROR_ALREADY_EXISTS:
        case ERROR_FILE_EXISTS:         return EEXIST;
        case ERROR_NOT_SAME_DEVICE:     return EXDEV;
        case ERROR_INVALID_HANDLE:      return EBADF;
        case ERROR_INVALID_FUNCTION:
        case ERROR_NOT_SUPPORTED:       return EPERM;
        case ERROR_TOO_MANY_LINKS:      return EMLINK;
        case ERROR_DISK_FULL:
        case ERROR_HANDLE_DISK_FULL:    return ENOSPC;
        case ERROR_FILENAME_EXCED_RANGE: return ENAMETOOLONG;
        case ERROR_DIRECTORY:           return ENOTDIR;
        case ERROR_DIR_NOT_EMPTY:       return ENOTEMPTY;
        case ERROR_BROKEN_PIPE:
        case ERROR_NO_DATA:             return EPIPE;
        case ERROR_NEGATIVE_SEEK:
        case ERROR_INVALID_PARAMETER:   return EINVAL;
        case ERROR_NOT_ENOUGH_MEMORY:
        case ERROR_OUTOFMEMORY:         return ENOMEM;
        case ERROR_WRITE_PROTECT:       return EROFS;
        default:                        return EIO;
    }
}

int fail(int e) noexcept {
    errno = e;
    return -1;
}
int fail_win32() noexcept { return fail(errno_of(::GetLastError())); }

// The Win32 handle behind a CRT fd, or null with errno = EBADF.
[[nodiscard]] HANDLE handle_of(int fd) noexcept {
    const intptr_t h = ::_get_osfhandle(fd);   // sets EBADF itself on a bad fd
    if (h == -1 || h == -2) {                  // -2: a console-less std stream
        errno = EBADF;
        return nullptr;
    }
    return reinterpret_cast<HANDLE>(h);
}

// Absolute on Win32: a drive ("C:\", "C:/"), a UNC or rooted path.
[[nodiscard]] bool is_absolute(const char* p) noexcept {
    if (p[0] == '/' || p[0] == '\\') return true;
    return ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) &&
           p[1] == ':' && (p[2] == '/' || p[2] == '\\');
}

// The *at() dirfd rule shared by fstatat and readlinkat: 0 to proceed with
// `path` as given, or an errno. (See the header: no CRT fd is a directory.)
[[nodiscard]] int at_rule(int dirfd, const char* path) noexcept {
    if (path == nullptr) return EFAULT;
    if (dirfd == AT_FDCWD || is_absolute(path)) return 0;
    if (handle_of(dirfd) == nullptr) return EBADF;
    return ENOTDIR;
}

// One positional transfer. A SYNCHRONOUS handle's ReadFile/WriteFile with an
// OVERLAPPED offset still moves the file pointer to the end of the transfer
// (documented Win32 behaviour), which pread/pwrite must not do: the guest
// still holds this fd. So the pointer is read first and put back after.
template <class Xfer>
ssize_t positional(int fd, std::size_t n, std::int64_t off, Xfer&& xfer) noexcept {
    if (off < 0) return fail(EINVAL);
    HANDLE h = handle_of(fd);
    if (h == nullptr) return -1;
    LARGE_INTEGER here{};
    if (!::SetFilePointerEx(h, LARGE_INTEGER{}, &here, FILE_CURRENT))
        return fail(ESPIPE);                       // a pipe or console: no offset
    OVERLAPPED ov{};
    ov.Offset     = static_cast<DWORD>(static_cast<std::uint64_t>(off) & 0xffffffffu);
    ov.OffsetHigh = static_cast<DWORD>(static_cast<std::uint64_t>(off) >> 32);
    // One call moves at most a DWORD's worth; POSIX permits a short count.
    const DWORD want = n > 0x7fff'f000u ? 0x7fff'f000u : static_cast<DWORD>(n);
    DWORD done = 0;
    const BOOL ok = xfer(h, want, &done, &ov);
    const DWORD err = ok ? ERROR_SUCCESS : ::GetLastError();
    (void)::SetFilePointerEx(h, here, nullptr, FILE_BEGIN);
    if (!ok) {
        if (err == ERROR_HANDLE_EOF) return 0;     // read at/after EOF
        return fail(errno_of(err));
    }
    return static_cast<ssize_t>(done);
}

}  // namespace

ssize_t pread(int fd, void* buf, std::size_t n, std::int64_t off) noexcept {
    return positional(fd, n, off, [&](HANDLE h, DWORD want, DWORD* done, OVERLAPPED* ov) {
        return ::ReadFile(h, buf, want, done, ov);
    });
}

ssize_t pwrite(int fd, const void* buf, std::size_t n, std::int64_t off) noexcept {
    return positional(fd, n, off, [&](HANDLE h, DWORD want, DWORD* done, OVERLAPPED* ov) {
        return ::WriteFile(h, buf, want, done, ov);
    });
}

int fstatat(int dirfd, const char* path, struct ::stat* st, int flags) noexcept {
    if (path != nullptr && path[0] == '\0' && (flags & AT_EMPTY_PATH))
        return ::fstat(dirfd, st);
    if (const int e = at_rule(dirfd, path)) return fail(e);
    return (flags & AT_SYMLINK_NOFOLLOW) ? ::lstat(path, st) : ::stat(path, st);
}

int lstat(const char* path, struct ::stat* st) noexcept {
    if (path == nullptr) return fail(EFAULT);
    const std::wstring w = lx::host::winlink::wide_of(path, CP_ACP);
    if (const auto t = lx::host::winlink::read(w)) {
        if (::stat(path, st) != 0) *st = {};   // a link file always stats
        st->st_mode = static_cast<unsigned short>(S_IFLNK | 0777);
        st->st_size = static_cast<decltype(st->st_size)>(t->size());
        return 0;
    }
    return ::stat(path, st);
}

ssize_t readlink(const char* path, char* buf, std::size_t n) noexcept {
    if (path == nullptr || buf == nullptr) return fail(EFAULT);
    const std::wstring w = lx::host::winlink::wide_of(path, CP_ACP);
    const DWORD attrs = ::GetFileAttributesW(w.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) return fail_win32();
    const auto t = lx::host::winlink::read(w, attrs);
    if (!t) return fail(EINVAL);                 // exists, is not a link
    const std::size_t k = t->size() < n ? t->size() : n;   // truncates, as POSIX
    std::memcpy(buf, t->data(), k);
    return static_cast<ssize_t>(k);
}

int symlink(const char* target, const char* linkpath) noexcept {
    if (target == nullptr || linkpath == nullptr) return fail(EFAULT);
    if (!lx::host::winlink::create(target, lx::host::winlink::wide_of(linkpath, CP_ACP)))
        return fail_win32();
    return 0;
}

ssize_t readlinkat(int dirfd, const char* path, char* buf, std::size_t n) noexcept {
    if (const int e = at_rule(dirfd, path)) return fail(e);
    return ::readlink(path, buf, n);
}

char* realpath(const char* path, char* resolved) noexcept {
    if (path == nullptr) { errno = EINVAL; return nullptr; }
    if (path[0] == '\0') { errno = ENOENT; return nullptr; }
    // _fullpath normalizes (".", "..", separators) but, unlike realpath,
    // does not require the file to exist -- so ask that separately.
    char* full = ::_fullpath(nullptr, path, 0);
    if (full == nullptr) { errno = ENAMETOOLONG; return nullptr; }
    if (::GetFileAttributesA(full) == INVALID_FILE_ATTRIBUTES) {
        const int e = errno_of(::GetLastError());
        std::free(full);
        errno = e;
        return nullptr;
    }
    if (resolved == nullptr) return full;
    const std::size_t len = std::strlen(full);
    if (len >= PATH_MAX) {
        std::free(full);
        errno = ENAMETOOLONG;
        return nullptr;
    }
    std::memcpy(resolved, full, len + 1);
    std::free(full);
    return resolved;
}

int kill(pid_t pid, int sig) noexcept {
    if (sig != 0 && sig != SIGKILL && sig != SIGTERM) return fail(EINVAL);
    if (pid <= 0) return fail(ESRCH);
    const DWORD access = PROCESS_QUERY_LIMITED_INFORMATION | (sig ? PROCESS_TERMINATE : 0);
    HANDLE p = ::OpenProcess(access, FALSE, static_cast<DWORD>(pid));
    if (p == nullptr) {
        const DWORD e = ::GetLastError();
        return fail(e == ERROR_ACCESS_DENIED ? EPERM : ESRCH);
    }
    // An exited process whose handle someone still holds is openable; Linux
    // would have reaped it (or called it a zombie the caller can't signal
    // usefully). Either way it is not a live process, which is the question
    // a sig-0 probe asks.
    DWORD code = 0;
    const bool live = ::GetExitCodeProcess(p, &code) && code == STILL_ACTIVE;
    int rc = 0;
    if (!live) rc = fail(ESRCH);
    else if (sig != 0 && !::TerminateProcess(p, static_cast<UINT>(128 + sig))) rc = fail_win32();
    ::CloseHandle(p);
    return rc;
}

int fchmod(int fd, unsigned mode) noexcept {
    HANDLE h = handle_of(fd);
    if (h == nullptr) return -1;
    FILE_BASIC_INFO bi{};
    if (!::GetFileInformationByHandleEx(h, FileBasicInfo, &bi, sizeof bi)) return fail_win32();
    DWORD attrs = bi.FileAttributes;
    if (mode & S_IWUSR) attrs &= ~static_cast<DWORD>(FILE_ATTRIBUTE_READONLY);
    else                attrs |= FILE_ATTRIBUTE_READONLY;
    if (attrs == bi.FileAttributes) return 0;
    // 0 means "leave unchanged" to SetFileInformationByHandle; a file with no
    // attribute left is FILE_ATTRIBUTE_NORMAL.
    bi.FileAttributes = attrs ? attrs : FILE_ATTRIBUTE_NORMAL;
    // Times of 0 are likewise left unchanged, so only the attributes move.
    bi.CreationTime.QuadPart = bi.LastAccessTime.QuadPart = 0;
    bi.LastWriteTime.QuadPart = bi.ChangeTime.QuadPart = 0;
    if (!::SetFileInformationByHandle(h, FileBasicInfo, &bi, sizeof bi)) return fail_win32();
    return 0;
}

namespace {

// F_GETFL: the access the handle was GRANTED, which is what O_ACCMODE
// reports -- not what the CRT was asked for. NtQueryInformationFile is the
// only interface that answers it for any handle (file, pipe, console);
// resolved at run time like the rest of ntdll's undocumented-in-headers
// surface, and cached.
[[nodiscard]] int access_flags(HANDLE h) noexcept {
    struct AccessInformation { ACCESS_MASK flags; };
    constexpr int kFileAccessInformation = 8;
    using QueryFn = NTSTATUS(NTAPI*)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, int);
    static const QueryFn query = [] {
        HMODULE nt = ::GetModuleHandleW(L"ntdll.dll");
        return nt ? reinterpret_cast<QueryFn>(reinterpret_cast<void*>(
                        ::GetProcAddress(nt, "NtQueryInformationFile")))
                  : nullptr;
    }();
    if (query == nullptr) return fail(EINVAL);
    IO_STATUS_BLOCK io{};
    AccessInformation ai{};
    if (query(h, &io, &ai, sizeof ai, kFileAccessInformation) < 0) return fail(EBADF);
    const bool rd = ai.flags & (FILE_READ_DATA | GENERIC_READ);
    const bool wr = ai.flags & (FILE_WRITE_DATA | GENERIC_WRITE);
    const bool ap = ai.flags & FILE_APPEND_DATA;
    if (rd && wr) return O_RDWR;
    if (wr) return O_WRONLY;
    if (ap) return O_WRONLY | O_APPEND;           // append-only grant
    return O_RDONLY;
}

// F_DUPFD(_CLOEXEC): the lowest free fd >= min. _dup gives the lowest free
// fd overall, so dup until one lands high enough and release the rest.
[[nodiscard]] int dup_at_least(int fd, int min, bool cloexec) noexcept {
    if (min < 0) return fail(EINVAL);
    std::vector<int> spare;
    int got = -1;
    for (;;) {
        got = ::_dup(fd);
        if (got < 0 || got >= min) break;
        spare.push_back(got);
    }
    const int e = errno;
    for (const int s : spare) ::_close(s);
    if (got < 0) return fail(e);
    if (HANDLE h = handle_of(got))
        (void)::SetHandleInformation(h, HANDLE_FLAG_INHERIT, cloexec ? 0 : HANDLE_FLAG_INHERIT);
    return got;
}

}  // namespace

int fcntl(int fd, int cmd, ...) noexcept {
    long arg = 0;
    {
        std::va_list ap;
        va_start(ap, cmd);
        if (cmd == F_SETFD || cmd == F_DUPFD || cmd == F_DUPFD_CLOEXEC) arg = va_arg(ap, long);
        va_end(ap);
    }
    switch (cmd) {
        case F_DUPFD:         return dup_at_least(fd, static_cast<int>(arg), false);
        case F_DUPFD_CLOEXEC: return dup_at_least(fd, static_cast<int>(arg), true);
        case F_GETFD: {
            HANDLE h = handle_of(fd);
            DWORD f = 0;
            if (h == nullptr) return -1;
            if (!::GetHandleInformation(h, &f)) return fail_win32();
            return (f & HANDLE_FLAG_INHERIT) ? 0 : FD_CLOEXEC;
        }
        case F_SETFD: {
            HANDLE h = handle_of(fd);
            if (h == nullptr) return -1;
            const DWORD inherit = (arg & FD_CLOEXEC) ? 0 : HANDLE_FLAG_INHERIT;
            if (!::SetHandleInformation(h, HANDLE_FLAG_INHERIT, inherit)) return fail_win32();
            return 0;
        }
        case F_GETFL: {
            HANDLE h = handle_of(fd);
            return h == nullptr ? -1 : access_flags(h);
        }
        default:
            return fail(EINVAL);
    }
}

int link(const char* target, const char* linkpath) noexcept {
    if (target == nullptr || linkpath == nullptr) return fail(EFAULT);
    const DWORD a = ::GetFileAttributesA(target);
    if (a == INVALID_FILE_ATTRIBUTES) return fail_win32();
    if (a & FILE_ATTRIBUTE_DIRECTORY) return fail(EPERM);   // link(2) on a directory
    if (!::CreateHardLinkA(linkpath, target, nullptr)) return fail_win32();
    return 0;
}

long sysconf(int name) noexcept {
    switch (name) {
        case _SC_NPROCESSORS_ONLN:
            return static_cast<long>(::GetActiveProcessorCount(ALL_PROCESSOR_GROUPS));
        case _SC_NPROCESSORS_CONF:
            return static_cast<long>(::GetMaximumProcessorCount(ALL_PROCESSOR_GROUPS));
        case _SC_PAGESIZE: {
            SYSTEM_INFO si{};
            ::GetSystemInfo(&si);
            return static_cast<long>(si.dwPageSize);
        }
        default:
            return fail(EINVAL);
    }
}

bool lx::host::win::use_binary_file_io() noexcept {
    return ::_set_fmode(_O_BINARY) == 0;
}

// -- rename(2) ---------------------------------------------------------------
namespace {

// A narrow path in the CRT's code page (see win_posix.hpp), widened.
[[nodiscard]] std::wstring wide(const char* s) {
    const int n = ::MultiByteToWideChar(CP_ACP, 0, s, -1, nullptr, 0);
    if (n <= 0) return {};
    std::wstring w(static_cast<std::size_t>(n), L'\0');
    ::MultiByteToWideChar(CP_ACP, 0, s, -1, w.data(), n);
    w.resize(static_cast<std::size_t>(n - 1));
    return w;
}

// The absolute, \\?\-prefixed form: a rename target named by full path, and
// not bound by MAX_PATH (an overlay layer's paths are long).
[[nodiscard]] std::wstring verbatim(const std::wstring& p) {
    const DWORD n = ::GetFullPathNameW(p.c_str(), 0, nullptr, nullptr);
    if (n == 0) return p;
    std::wstring full(n, L'\0');
    const DWORD got = ::GetFullPathNameW(p.c_str(), n, full.data(), nullptr);
    full.resize(got);
    if (full.starts_with(L"\\\\?\\")) return full;
    if (full.starts_with(L"\\\\")) return L"\\\\?\\UNC\\" + full.substr(2);
    return L"\\\\?\\" + full;
}

}  // namespace

int lx::host::win::rename(const char* from, const char* to) noexcept {
    if (from == nullptr || to == nullptr) return fail(EFAULT);
    const std::wstring src = verbatim(wide(from)), dst = verbatim(wide(to));
    const DWORD sa = ::GetFileAttributesW(src.c_str());
    if (sa == INVALID_FILE_ATTRIBUTES) return fail_win32();
    if (const DWORD da = ::GetFileAttributesW(dst.c_str()); da != INVALID_FILE_ATTRIBUTES && src != dst) {
        const bool sdir = sa & FILE_ATTRIBUTE_DIRECTORY, ddir = da & FILE_ATTRIBUTE_DIRECTORY;
        if (sdir && !ddir) return fail(ENOTDIR);
        if (!sdir && ddir) return fail(EISDIR);
    }
    const unsigned long e = rename_wide(src, dst);
    return e == 0 ? 0 : fail(errno_of(DWORD(e)));
}

unsigned long lx::host::win::rename_wide(const std::wstring& from, const std::wstring& to) noexcept {
    const std::wstring src = verbatim(from), dst = verbatim(to);
    const DWORD sa = ::GetFileAttributesW(src.c_str());
    if (sa == INVALID_FILE_ATTRIBUTES) return ::GetLastError();
    if (src == dst) return 0;   // POSIX: renaming a file onto itself does nothing
    if (const DWORD da = ::GetFileAttributesW(dst.c_str()); da != INVALID_FILE_ATTRIBUTES) {
        // Directory over directory: POSIX replaces an EMPTY one. No Win32
        // rename replaces a directory, so remove it first -- which fails
        // ENOTEMPTY exactly when POSIX would.
        if ((sa & FILE_ATTRIBUTE_DIRECTORY) && (da & FILE_ATTRIBUTE_DIRECTORY) && !::RemoveDirectoryW(dst.c_str()))
            return ::GetLastError();
    }
    // POSIX semantics (Windows 10 1709+, NTFS/ReFS): replaces a target that
    // is still open and unlinks the old name at once -- what a guest's
    // rename(2) over an open log or a running binary expects. Verified
    // limit: only when the target's open handles share DELETE. Every guest
    // file the WHP backend opens does (runtime/windows/win32.hpp,
    // translate_open); a CRT open() never does, and such a target still
    // fails EACCES, as it would with MoveFileEx.
    HANDLE h = ::CreateFileW(src.c_str(), DELETE | SYNCHRONIZE,
                             FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                             OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                             nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        // FILE_RENAME_INFO, with the union read as its Flags member.
        struct RenameInfo {
            DWORD  flags;
            HANDLE root;
            DWORD  name_bytes;
            WCHAR  name[1];
        };
        constexpr DWORD kReplaceIfExists = 0x1, kPosixSemantics = 0x2, kIgnoreReadonly = 0x40;
        constexpr auto kFileRenameInfoEx = static_cast<FILE_INFO_BY_HANDLE_CLASS>(22);
        const std::size_t bytes = dst.size() * sizeof(WCHAR);
        std::vector<unsigned char> buf(sizeof(RenameInfo) + bytes);
        auto* ri = reinterpret_cast<RenameInfo*>(buf.data());
        // POSIX rename ignores the target's mode; NTFS refuses a read-only
        // target unless told not to (p11-kit's 0444 CA bundle: EACCES).
        ri->flags = kReplaceIfExists | kPosixSemantics | kIgnoreReadonly;
        ri->root = nullptr;
        ri->name_bytes = static_cast<DWORD>(bytes);
        std::memcpy(ri->name, dst.c_str(), bytes + sizeof(WCHAR));
        const BOOL ok = ::SetFileInformationByHandle(h, kFileRenameInfoEx, buf.data(),
                                                     static_cast<DWORD>(buf.size()));
        const DWORD err = ok ? ERROR_SUCCESS : ::GetLastError();
        ::CloseHandle(h);
        if (ok) return 0;
        // Anything but "this filesystem/OS can't do that" is the answer.
        if (err != ERROR_INVALID_PARAMETER && err != ERROR_NOT_SUPPORTED &&
            err != ERROR_INVALID_FUNCTION)
            return err;
    }
    // FAT/exFAT or an older Windows: the classic replacing move. Atomic on
    // NTFS, but refused (EACCES) while the target is open elsewhere.
    if (!::MoveFileExW(src.c_str(), dst.c_str(), MOVEFILE_REPLACE_EXISTING)) return ::GetLastError();
    return 0;
}

#endif  // _WIN32
