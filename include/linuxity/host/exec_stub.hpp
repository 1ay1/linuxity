// linuxity/host/exec_stub.hpp
//
// Starting guest programs where the host forbids it. An Android app that
// targets API 29 or later may map a file of its own as code but not execve()
// it, so the kernel is given linuxity-exec (src/guest/linuxity-exec.c)
// instead, which ships in the APK and maps the program itself.
//
// In use when $LINUXITY_EXEC_STUB names it, or when it was installed next to
// linuxity under the name an APK gives it (liblinuxity_exec.so).
#pragma once

#include "linuxity/host/self_exe.hpp"
#include "linuxity/host/win_posix.hpp"

#include <cstdlib>
#include <string>
#include <string_view>

#include <fcntl.h>
#include <sys/types.h>
#include <unistd.h>

namespace lx::host {

// Its path with symlinks resolved, as /proc/<pid>/exe shows it. Empty: the
// host lets us exec what we like.
[[nodiscard]] inline const std::string& exec_stub() {
    static const std::string stub = [] {
        std::string p;
        if (const char* e = std::getenv("LINUXITY_EXEC_STUB")) {
            p = e;
        } else {
            const std::string self = self_exe();
            p = self.substr(0, self.rfind('/') + 1) + "liblinuxity_exec.so";
        }
        char real[4096];
        if (p.empty() || ::access(p.c_str(), X_OK) != 0 || !::realpath(p.c_str(), real)) return std::string{};
        return std::string{real};
    }();
    return stub;
}

// Must `path` go through it? Android's own programs need not.
[[nodiscard]] inline bool needs_exec_stub(std::string_view path) {
    if (exec_stub().empty()) return false;
    for (const std::string_view sys : {"/system/", "/apex/", "/vendor/", "/product/", "/system_ext/"})
        if (path.starts_with(sys)) return false;
    return true;
}

// Is the stub what the kernel started task `tid` from? The kernel's word:
// a guest can put anything in its argv.
[[nodiscard]] inline bool started_by_stub(::pid_t tid) {
    if (exec_stub().empty()) return false;
    char exe[4096];
    const ::ssize_t n = ::readlink(("/proc/" + std::to_string(tid) + "/exe").c_str(), exe, sizeof exe);
    return n > 0 && std::string_view{exe, static_cast<std::size_t>(n)} == exec_stub();
}

// The file the kernel would have started `tid` from: /proc/<tid>/exe, or
// what the stub was given in its place. Empty when it can't be told.
[[nodiscard]] inline std::string started_from(::pid_t tid) {
    const std::string dir = "/proc/" + std::to_string(tid);
    char buf[4096];
    if (!started_by_stub(tid)) {
        const ::ssize_t n = ::readlink((dir + "/exe").c_str(), buf, sizeof buf);
        return n > 0 ? std::string(buf, static_cast<std::size_t>(n)) : std::string{};
    }
    const int fd = ::open((dir + "/cmdline").c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return {};
    const ::ssize_t n = ::read(fd, buf, sizeof buf - 1);
    ::close(fd);
    if (n <= 0) return {};
    buf[n] = '\0';
    return buf;
}

}  // namespace lx::host
