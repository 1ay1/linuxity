// linuxity/host/pipe.hpp
//
// A host pipe whose ends are close-on-exec from birth.
//
// pipe2(2) is Linux (and the BSDs); Darwin never had it. cli.cpp and
// env/archive.hpp called ::pipe2 directly, which is correct on Linux and a
// hard compile error on macOS -- the macOS build was red for every commit
// after the image importer landed. Code that runs on more than one POSIX
// host asks here instead.
//
// On Darwin the fallback is pipe() + fcntl, which leaves a window in which a
// concurrent fork+exec in another thread can inherit the ends. linuxity's
// macOS host spawns helpers (decompressors, curl) only from the CLI thread,
// so the window is not reachable there; the Linux path stays atomic.
//
// Linux-only code (runtime/linux, supervisor) may keep calling ::pipe2 with
// flags this seam does not model (O_DIRECT for packet-mode pipes).
#pragma once

#include <cerrno>

#if !defined(_WIN32)
#include <fcntl.h>
#include <unistd.h>
#endif

namespace lx::host {

struct PipeFlags {
    bool nonblock{false};   // O_NONBLOCK on both ends
};

// pipe(fds) with FD_CLOEXEC set on both ends (and O_NONBLOCK if asked).
// 0 on success, -1 with errno set, like pipe(2). On failure fds is untouched
// and nothing leaks.
[[nodiscard]] inline int pipe_cloexec(int (&fds)[2], PipeFlags f = {}) noexcept {
#if defined(_WIN32)
    (void)fds; (void)f;
    errno = ENOSYS;   // no core path spawns a host process on Win32
    return -1;
#elif defined(__APPLE__)
    int p[2];
    if (::pipe(p) != 0) return -1;
    for (const int e : p) {
        if (::fcntl(e, F_SETFD, FD_CLOEXEC) != 0 ||
            (f.nonblock && ::fcntl(e, F_SETFL, ::fcntl(e, F_GETFL) | O_NONBLOCK) != 0)) {
            const int saved = errno;
            ::close(p[0]);
            ::close(p[1]);
            errno = saved;
            return -1;
        }
    }
    fds[0] = p[0];
    fds[1] = p[1];
    return 0;
#else
    return ::pipe2(fds, O_CLOEXEC | (f.nonblock ? O_NONBLOCK : 0));
#endif
}

} // namespace lx::host
