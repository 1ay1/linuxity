// linuxity/host/stdio.hpp
//
// The two stdio calls whose semantics differ on Win32: fopen with
// close-on-exec, and rename(2).
//
// glibc, musl, the BSDs and Darwin spell "close-on-exec" as an `e` in the
// fopen mode ("re"). The UCRT does not know `e`: it rejects the mode with
// EINVAL and returns NULL -- no crash, no message, just a file that never
// opens. On Windows that silently disabled inotify (kernel/fsnotify.hpp could
// never read a watcher's spec) and every host-file read in procfs/sysfs.
// The UCRT's spelling of the same thing is `N` ("non-inheritable").
//
// One function, so the mode letter is chosen once; tools/check_layout.sh
// keeps the raw "re" out of portable code.
//
// And rename(2) with POSIX semantics. POSIX rename REPLACES an existing
// target atomically -- the write-temp-then-rename idiom every journal here
// (meta store, whiteouts, fsnotify specs) and every package manager relies
// on. The UCRT's rename() refuses with EEXIST when the target exists, so on
// Windows each of those silently stopped updating after its first write.
#pragma once

#include <cstddef>
#include <cstdio>
#if !defined(_WIN32)
#include <unistd.h>
#endif
#include <cstring>
#include <string>

namespace lx::host {

#if defined(_WIN32)
namespace win {
// src/host/win_posix.cpp: SetFileInformationByHandle(FileRenameInfoEx,
// REPLACE_IF_EXISTS | POSIX_SEMANTICS | IGNORE_READONLY_ATTRIBUTE), falling
// back to MoveFileEx.
int rename(const char* from, const char* to) noexcept;
// The same, on wide paths: 0, or the Win32 error. For callers whose names
// are not representable in the ANSI code page -- the WHP backend's guest
// names (host/win_names.hpp maps ':' to U+F03A), which the narrow form
// mangled into '?'.
unsigned long rename_wide(const std::wstring& from, const std::wstring& to) noexcept;
}  // namespace win
#endif

// rename(2): replaces `to` if it exists. 0, or -1 with errno.
inline int rename(const char* from, const char* to) noexcept {
#if defined(_WIN32)
    return win::rename(from, to);
#else
    return ::rename(from, to);
#endif
}

#if defined(_WIN32)
inline constexpr char kFopenCloexec = 'N';
#else
inline constexpr char kFopenCloexec = 'e';
#endif

// std::fopen(path, mode + close-on-exec). `mode` is a plain stdio mode
// ("r", "w", "a+", ...).
[[nodiscard]] inline std::FILE* fopen_cloexec(const char* path, const char* mode) noexcept {
    char m[8];
    const std::size_t n = std::strlen(mode);
    if (n + 2 > sizeof m) return std::fopen(path, mode);
    std::memcpy(m, mode, n);
    m[n] = kFopenCloexec;
    m[n + 1] = '\0';
    return std::fopen(path, m);
}

// Close `f` with its bytes on the disk, not just handed to the kernel: what is
// then renamed over an older file must not come back empty after a power cut.
[[nodiscard]] inline bool close_synced(std::FILE* f) {
#if defined(_WIN32)
    const bool ok = std::fflush(f) == 0;
#else
    const bool ok = std::fflush(f) == 0 && ::fsync(::fileno(f)) == 0;
#endif
    return std::fclose(f) == 0 && ok;
}

} // namespace lx::host
