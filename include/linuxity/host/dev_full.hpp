// linuxity/host/dev_full.hpp
//
// Is the host's /dev/full ours to give a guest? Not everywhere: Android keeps
// it from apps (SELinux labels it a plain `device`, which an app may not even
// stat), and a container may come without one. A guest without it has `bwrap
// --dev` fail on the node it can't bind -- which is how every GTK program
// that loads an icon through glycin died at start.
//
// Where it isn't, the dispatcher makes the device itself (abi/syscall.hpp,
// full_open): reads are /dev/zero's, writes are ENOSPC.
#pragma once

#include <cstdlib>
#include <string>

#if defined(__linux__)
#include <csignal>
#include <fcntl.h>
#include <unistd.h>
#endif

namespace lx::host {

[[nodiscard]] inline bool has_dev_full() noexcept {
#if defined(__linux__)
    // LINUXITY_NO_DEV_FULL: as on a host without one, for the tests
    static const bool has = !std::getenv("LINUXITY_NO_DEV_FULL") && ::access("/dev/full", R_OK | W_OK) == 0;
    return has;
#else
    return true;   // these runtimes have their own stand-in for it
#endif
}

#if defined(__linux__)
// The file a writer of our /dev/full has instead: made if need be, and ours
// read-only. -1 if it can't be had.
[[nodiscard]] inline int full_standin(const std::string& path) noexcept {
    const int fd = ::open(path.c_str(), O_RDONLY | O_CREAT | O_CLOEXEC, 0600);
    // what a broken lease (no_writer) sends us: a signal nobody dies of
    if (fd >= 0) (void)::fcntl(fd, F_SETSIG, SIGURG);
    return fd;
}
// Has nobody `fd`'s file open for writing? A read lease is what the kernel
// grants on such a file and refuses (EAGAIN) on any other; it is given back
// at once. A filesystem without leases says no forever.
[[nodiscard]] inline bool no_writer(int fd) noexcept {
    if (::fcntl(fd, F_SETLEASE, F_RDLCK) != 0) return false;
    (void)::fcntl(fd, F_SETLEASE, F_UNLCK);
    return true;
}
#endif

}  // namespace lx::host
