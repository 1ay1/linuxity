// linuxity/runtime/windows/win32.hpp
//
// The Linux/Win32 ABI boundary: flags, structs, errno, time.
//
// This layer is the Windows counterpart of hvf_darwin.hpp, and it is MORE
// dangerous than the Darwin one for a reason worth stating plainly: Darwin is
// a POSIX kernel, so most of its semantics line up and the mistakes are
// numeric. Windows is not. Here the mismatches are structural:
//
//   * O_DIRECTORY, O_NOFOLLOW, O_NONBLOCK, O_PATH have NO Win32 equivalent.
//     Silently dropping them is how "open a directory" starts returning a
//     file handle and the guest's readdir goes insane.
//   * Windows has no single `mode_t`; permission bits are an ACL. We
//     synthesize a plausible st_mode rather than pretend.
//   * Windows paths are UTF-16, backslash-separated, case-insensitive, with
//     reserved names (CON, NUL, AUX) and a 260-char default limit. A Linux
//     path is bytes. The conversion is lossy in both directions and is done
//     in ONE place (`to_win_path`) so the lossiness is auditable.
//   * Windows epoch is 1601, Linux's is 1970. The offset is a constant that
//     is easy to transpose and impossible to notice until timestamps are
//     wrong by 369 years.
//
// So every value that crosses the boundary is translated EXPLICITLY here, the
// Linux-side structs are declared with static_asserts on their field offsets,
// and nothing in this file touches the hypervisor -- it is pure data
// translation and is unit-tested as such.
#pragma once

#if defined(_WIN32)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN 1
#endif
#include <windows.h>

#include "linuxity/abi/result.hpp"
#include "linuxity/abi/wire/mmap.hpp"
#include "linuxity/abi/wire/open_flags.hpp"
#include "linuxity/abi/wire/stat.hpp"
#include "linuxity/abi/wire/time.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string>
#include <string_view>

namespace lx::runtime::win32 {

// -- open(2) flags ---------------------------------------------------------
// The guest's open(2) flags. Defined ONCE in abi/wire/open_flags.hpp -- these
// are the numbers the guest's libc puts in a register. Win32 has no O_* bits
// at all, which is why WinOpen below translates them into CreateFileW's four
// orthogonal arguments.
using LinuxOpen = abi::wire::OpenFlag;
using abi::wire::has;

// The access mode is the low two bits, not a flag -- testing it with `has`
// is a classic bug (O_RDONLY is 0, so `has(flags, rdonly)` is always false).
[[nodiscard]] constexpr std::uint64_t access_mode(std::uint64_t flags) noexcept {
    return flags & abi::wire::kAccessMask;
}

// How a Linux open() maps onto CreateFileW's four orthogonal arguments.
struct WinOpen {
    DWORD access = 0;
    DWORD share = 0;
    DWORD disposition = 0;
    DWORD attrs = 0;
    // Flags the guest asked for that Win32 cannot express. The caller decides
    // whether to emulate (O_APPEND via a seek, O_DIRECTORY via a type check)
    // or to fail -- but it is never silently ignored.
    bool want_directory = false;
    bool want_nofollow = false;
    bool want_append = false;
    bool want_nonblock = false;
};

[[nodiscard]] inline WinOpen translate_open(std::uint64_t flags) noexcept {
    WinOpen w{};
    switch (access_mode(flags)) {
        case std::uint64_t(LinuxOpen::wronly): w.access = GENERIC_WRITE; break;
        case std::uint64_t(LinuxOpen::rdwr):
            w.access = GENERIC_READ | GENERIC_WRITE; break;
        default: w.access = GENERIC_READ; break;
    }
    // O_PATH wants a handle usable only for *naming* -- no data access. That
    // is exactly FILE_READ_ATTRIBUTES, and it is also the only way to open a
    // directory handle on Windows without backup semantics.
    if (has(flags, LinuxOpen::path)) w.access = FILE_READ_ATTRIBUTES;

    // Linux lets other processes unlink and rename an open file; Windows by
    // default locks it. Sharing everything, including DELETE, is what makes
    // guest behavior match -- without FILE_SHARE_DELETE, a guest that unlinks
    // its own open temp file (the standard POSIX idiom) gets EACCES.
    w.share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

    const bool creat = has(flags, LinuxOpen::creat);
    const bool excl  = has(flags, LinuxOpen::excl);
    const bool trunc = has(flags, LinuxOpen::trunc);
    if (creat && excl)      w.disposition = CREATE_NEW;
    else if (creat && trunc) w.disposition = CREATE_ALWAYS;
    else if (creat)          w.disposition = OPEN_ALWAYS;
    else if (trunc)          w.disposition = TRUNCATE_EXISTING;
    else                     w.disposition = OPEN_EXISTING;

    w.attrs = FILE_ATTRIBUTE_NORMAL;
    // A directory handle REQUIRES this flag; without it CreateFileW fails
    // with ERROR_ACCESS_DENIED on any directory.
    if (has(flags, LinuxOpen::directory) || has(flags, LinuxOpen::path))
        w.attrs |= FILE_FLAG_BACKUP_SEMANTICS;
    // O_NOFOLLOW: refuse to traverse the final symlink. Windows reparse
    // points are the nearest thing; opening with this flag returns a handle
    // to the link itself.
    if (has(flags, LinuxOpen::nofollow))
        w.attrs |= FILE_FLAG_OPEN_REPARSE_POINT;
    // O_CLOEXEC is about handle inheritance, which on Windows is a property
    // of the SECURITY_ATTRIBUTES at creation; default is non-inheritable,
    // which matches O_CLOEXEC. (So the DEFAULT here is the opposite of
    // POSIX's: a handle WITHOUT O_CLOEXEC must be explicitly made
    // inheritable. The fd layer handles that; recorded here so the asymmetry
    // is not rediscovered.)

    w.want_directory = has(flags, LinuxOpen::directory);
    w.want_nofollow  = has(flags, LinuxOpen::nofollow);
    w.want_append    = has(flags, LinuxOpen::append);
    w.want_nonblock  = has(flags, LinuxOpen::nonblock);
    return w;
}

// -- struct stat -----------------------------------------------------------
// There is no Windows-side `struct stat` layout any more: this file used to
// carry a third copy (LinuxStat, x86-64) beside abi/wire/stat.hpp's
// encoders. A backend now produces abi::wire::StatFields -- values, no
// offsets -- and abi::wire::encode_stat/encode_statx turn them into bytes,
// the same encoders the portable dispatcher uses.
// -- time ------------------------------------------------------------------
// Windows FILETIME counts 100ns ticks since 1601-01-01; Linux counts seconds
// since 1970-01-01. The gap is 11644473600 seconds, and getting it wrong is
// a 369-year error that no test notices unless it checks a real timestamp.
inline constexpr std::int64_t kFiletimeEpochDeltaSec = 11'644'473'600ll;
inline constexpr std::int64_t kFiletimeTicksPerSec   = 10'000'000ll;

// The guest's timespec. Defined ONCE in abi/wire/time.hpp -- it had three
// identical declarations across the tree, and the duplication bred a second
// FILETIME conversion (in WhpHostCalls) that clamped pre-epoch times
// differently from the from_filetime below. One struct, one conversion.
using LinuxTimespec = abi::wire::Timespec;

[[nodiscard]] inline LinuxTimespec from_filetime(FILETIME ft) noexcept {
    const std::uint64_t ticks =
        (std::uint64_t(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
    LinuxTimespec t{};
    t.sec = std::int64_t(ticks / std::uint64_t(kFiletimeTicksPerSec)) -
            kFiletimeEpochDeltaSec;
    t.nsec = std::int64_t(ticks % std::uint64_t(kFiletimeTicksPerSec)) * 100;
    return t;
}

[[nodiscard]] inline FILETIME to_filetime(LinuxTimespec t) noexcept {
    const std::uint64_t ticks =
        std::uint64_t((t.sec + kFiletimeEpochDeltaSec) * kFiletimeTicksPerSec +
                      t.nsec / 100);
    FILETIME ft{};
    ft.dwLowDateTime = DWORD(ticks & 0xffff'ffffull);
    ft.dwHighDateTime = DWORD(ticks >> 32);
    return ft;
}

// Win32 metadata -> the shared StatFields.
//
// st_mode: Windows has no POSIX permission bits, so inventing them is
// unavoidable. We report 0755 for directories, 0644 otherwise (the syscall
// layer raises a file to 0755 when it is something exec would run), and
// honor FILE_ATTRIBUTE_READONLY by clearing the write bits -- the one
// permission signal Win32 actually carries. 0777 for everything would make
// the guest's `test -w` lie.
[[nodiscard]] inline abi::wire::StatFields stat_from_win(const BY_HANDLE_FILE_INFORMATION& bhfi) noexcept {
    using abi::wire::FileType;
    abi::wire::StatFields s;
    const bool dir = (bhfi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    const bool link = (bhfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    std::uint32_t perm = dir ? 0755u : 0644u;
    if (bhfi.dwFileAttributes & FILE_ATTRIBUTE_READONLY) perm &= ~0222u;
    s.mode = abi::wire::bits(link ? FileType::symlink : dir ? FileType::dir : FileType::regular) | perm;
    s.dev = bhfi.dwVolumeSerialNumber;
    s.ino = (std::uint64_t(bhfi.nFileIndexHigh) << 32) | bhfi.nFileIndexLow;
    s.nlink = bhfi.nNumberOfLinks ? bhfi.nNumberOfLinks : 1;
    s.size = (std::uint64_t(bhfi.nFileSizeHigh) << 32) | bhfi.nFileSizeLow;
    s.blksize = 4096;
    s.blocks = std::int64_t((s.size + 511) / 512);   // 512-byte units, whatever blksize says
    auto ns = [](FILETIME ft) {
        const auto t = from_filetime(ft);
        return t.sec * abi::wire::kNsecPerSec + t.nsec;
    };
    s.atime_ns = ns(bhfi.ftLastAccessTime);
    s.mtime_ns = ns(bhfi.ftLastWriteTime);
    // NTFS has no inode-change time; ftCreationTime is a BIRTH time. mtime
    // is the lesser lie -- `make` compares mtimes, a birth time breaks it.
    s.ctime_ns = s.mtime_ns;
    return s;
}

// -- errno -----------------------------------------------------------------
// Linux errno values (x86-64), as Win32 code needs them.
//
// These are ALIASES of lx::Errno, not a second table: the numbers are ABI and
// duplicating them is how two spellings of EACCES drift apart. The names stay
// because this backend's call sites read as `-win32::LBADF`, and a negative
// errno is what a Linux syscall returns.
//
// error_to_linux() below is the part that genuinely belongs here -- mapping a
// DWORD from GetLastError() is irreducibly Win32 -- but it now yields the one
// shared Errno type so the value can cross into the portable dispatcher.
enum : std::int32_t {
    LPERM  = static_cast<std::int32_t>(lx::Errno::eperm),
    LNOENT = static_cast<std::int32_t>(lx::Errno::enoent),
    LSRCH  = static_cast<std::int32_t>(lx::Errno::esrch),
    LINTR  = static_cast<std::int32_t>(lx::Errno::eintr),
    LIO    = static_cast<std::int32_t>(lx::Errno::eio),
    LNXIO  = static_cast<std::int32_t>(lx::Errno::enxio),
    L2BIG  = static_cast<std::int32_t>(lx::Errno::e2big),
    LNOEXEC = static_cast<std::int32_t>(lx::Errno::enoexec),
    LBADF  = static_cast<std::int32_t>(lx::Errno::ebadf),
    LCHILD = static_cast<std::int32_t>(lx::Errno::echild),
    LAGAIN = static_cast<std::int32_t>(lx::Errno::eagain),
    LNOMEM = static_cast<std::int32_t>(lx::Errno::enomem),
    LACCES = static_cast<std::int32_t>(lx::Errno::eacces),
    LFAULT = static_cast<std::int32_t>(lx::Errno::efault),
    LBUSY  = static_cast<std::int32_t>(lx::Errno::ebusy),
    LEXIST = static_cast<std::int32_t>(lx::Errno::eexist),
    LXDEV  = static_cast<std::int32_t>(lx::Errno::exdev),
    LNODEV = static_cast<std::int32_t>(lx::Errno::enodev),
    LNOTDIR = static_cast<std::int32_t>(lx::Errno::enotdir),
    LISDIR = static_cast<std::int32_t>(lx::Errno::eisdir),
    LINVAL = static_cast<std::int32_t>(lx::Errno::einval),
    LNFILE = static_cast<std::int32_t>(lx::Errno::enfile),
    LMFILE = static_cast<std::int32_t>(lx::Errno::emfile),
    LNOTTY = static_cast<std::int32_t>(lx::Errno::enotty),
    LFBIG  = static_cast<std::int32_t>(lx::Errno::efbig),
    LNOSPC = static_cast<std::int32_t>(lx::Errno::enospc),
    LSPIPE = static_cast<std::int32_t>(lx::Errno::espipe),
    LROFS  = static_cast<std::int32_t>(lx::Errno::erofs),
    LMLINK = static_cast<std::int32_t>(lx::Errno::emlink),
    LPIPE  = static_cast<std::int32_t>(lx::Errno::epipe),
    LRANGE = static_cast<std::int32_t>(lx::Errno::erange),
    LNAMETOOLONG = static_cast<std::int32_t>(lx::Errno::enametoolong),
    LNOSYS = static_cast<std::int32_t>(lx::Errno::enosys),
    LNOTEMPTY = static_cast<std::int32_t>(lx::Errno::enotempty),
    LLOOP  = static_cast<std::int32_t>(lx::Errno::eloop),
    LTIMEDOUT = static_cast<std::int32_t>(lx::Errno::etimedout),
    LCONNREFUSED = static_cast<std::int32_t>(lx::Errno::econnrefused),
    // No lx::Errno spelling yet; these are socket-only and unused by the
    // file paths, so they keep their literal values until a socket layer
    // needs them in the shared enum.
    LNOTSOCK = 88, LCONNRESET = 104,
};

// The one place a Win32 DWORD becomes a guest errno. Returns the shared
// lx::Errno so the result can travel into the portable dispatcher.
[[nodiscard]] inline lx::Errno error_to_errno(DWORD e) noexcept {
    switch (e) {
        case ERROR_SUCCESS:             return lx::Errno::ok;
        case ERROR_FILE_NOT_FOUND:
        case ERROR_PATH_NOT_FOUND:
        case ERROR_INVALID_DRIVE:
        case ERROR_BAD_NETPATH:         return lx::Errno::enoent;
        case ERROR_TOO_MANY_OPEN_FILES: return lx::Errno::emfile;
        case ERROR_ACCESS_DENIED:
        case ERROR_SHARING_VIOLATION:
        case ERROR_LOCK_VIOLATION:      return lx::Errno::eacces;
        case ERROR_INVALID_HANDLE:      return lx::Errno::ebadf;
        case ERROR_NOT_ENOUGH_MEMORY:
        case ERROR_OUTOFMEMORY:         return lx::Errno::enomem;
        case ERROR_NO_MORE_FILES:       return lx::Errno::ok;  // end of dir
        case ERROR_WRITE_PROTECT:       return lx::Errno::erofs;
        case ERROR_NOT_READY:           return lx::Errno::enxio;
        case ERROR_CRC:
        case ERROR_SEEK:
        case ERROR_WRITE_FAULT:
        case ERROR_READ_FAULT:
        case ERROR_GEN_FAILURE:         return lx::Errno::eio;
        case ERROR_HANDLE_DISK_FULL:
        case ERROR_DISK_FULL:           return lx::Errno::enospc;
        case ERROR_NOT_SUPPORTED:       return lx::Errno::enosys;
        case ERROR_FILE_EXISTS:
        case ERROR_ALREADY_EXISTS:      return lx::Errno::eexist;
        case ERROR_INVALID_PARAMETER:
        case ERROR_INVALID_FUNCTION:    return lx::Errno::einval;
        case ERROR_BROKEN_PIPE:
        case ERROR_NO_DATA:             return lx::Errno::epipe;
        case ERROR_DIR_NOT_EMPTY:       return lx::Errno::enotempty;
        case ERROR_DIRECTORY:           return lx::Errno::enotdir;
        case ERROR_BUFFER_OVERFLOW:
        case ERROR_FILENAME_EXCED_RANGE:return lx::Errno::enametoolong;
        case ERROR_NOT_SAME_DEVICE:     return lx::Errno::exdev;
        case ERROR_OPERATION_ABORTED:   return lx::Errno::eintr;
        case ERROR_BAD_EXE_FORMAT:      return lx::Errno::enoexec;
        case ERROR_CANT_RESOLVE_FILENAME: return lx::Errno::eloop;
        case WAIT_TIMEOUT:              return lx::Errno::etimedout;
        default:                        return lx::Errno::eio;
    }
}

[[nodiscard]] inline std::int32_t error_to_linux(DWORD e) noexcept {
    return static_cast<std::int32_t>(error_to_errno(e));
}

// The negative-errno a Linux syscall returns on failure.
[[nodiscard]] inline std::int64_t fail(DWORD e = ::GetLastError()) noexcept {
    return -static_cast<std::int64_t>(error_to_linux(e));
}

// -- paths -----------------------------------------------------------------
// A guest path is Linux bytes; Win32 wants UTF-16. Converting in one place
// keeps the lossiness auditable.
//
// The \\?\ prefix is added for absolute paths because it lifts the 260-char
// MAX_PATH limit AND disables the reserved-name rewriting that would
// otherwise make a guest file literally named "nul" or "aux" unopenable --
// both of which are real filenames in a Linux rootfs tarball.
[[nodiscard]] inline std::wstring to_win_path(std::string_view linux_path) {
    std::string s{linux_path};
    for (auto& c : s) if (c == '/') c = '\\';

    const int n = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), int(s.size()),
                                        nullptr, 0);
    std::wstring w;
    if (n > 0) {
        w.resize(std::size_t(n));
        ::MultiByteToWideChar(CP_UTF8, 0, s.data(), int(s.size()), w.data(), n);
    }
    // Absolute DOS path (X:\...) -> prefix. A relative path cannot take it.
    const bool absolute = w.size() >= 3 && w[1] == L':' && w[2] == L'\\';
    if (absolute && w.compare(0, 4, L"\\\\?\\") != 0) w.insert(0, L"\\\\?\\");
    return w;
}

[[nodiscard]] inline std::string from_win_path(std::wstring_view w) {
    std::wstring in{w};
    if (in.compare(0, 4, L"\\\\?\\") == 0) in.erase(0, 4);
    const int n = ::WideCharToMultiByte(CP_UTF8, 0, in.data(), int(in.size()),
                                        nullptr, 0, nullptr, nullptr);
    std::string s;
    if (n > 0) {
        s.resize(std::size_t(n));
        ::WideCharToMultiByte(CP_UTF8, 0, in.data(), int(in.size()), s.data(),
                              n, nullptr, nullptr);
    }
    for (auto& c : s) if (c == '\\') c = '/';
    return s;
}

// -- mmap protection -------------------------------------------------------
// Guest PROT_* bits. Defined ONCE in abi/wire/mmap.hpp.
inline constexpr std::uint64_t kProtRead  = abi::wire::bits(abi::wire::Prot::read);
inline constexpr std::uint64_t kProtWrite = abi::wire::bits(abi::wire::Prot::write);
inline constexpr std::uint64_t kProtExec  = abi::wire::bits(abi::wire::Prot::exec);


} // namespace lx::runtime::win32

#endif // _WIN32
