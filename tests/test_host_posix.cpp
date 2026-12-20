// tests/test_host_posix.cpp
//
// The host POSIX contract the core is written against, checked on EVERY host.
//
// The core calls pread, rename, readlink, link, fcntl, kill, sysconf... and
// assumes POSIX answers. On Linux and macOS that is libc; on Windows it is
// host/win_posix.hpp + src/host/win_posix.cpp. Running the same assertions on
// all three is the point: a Win32 shim that drifts from what libc does is a
// failure HERE, with the call named, instead of a guest that misbehaves three
// layers up. Every case below is one the core actually depends on, and says
// where.
#include "linuxity/host/stdio.hpp"
#include "linuxity/host/tmpdir.hpp"
#include "linuxity/host/win_posix.hpp"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>

static int fails = 0;
#define CHECK(c, m) do { if (!(c)) { std::printf("host_posix: FAIL %s (errno %d)\n", m, errno); ++fails; } } while (0)

static std::string slurp(const std::string& p) {
    std::string out;
    const int fd = ::open(p.c_str(), O_RDONLY);
    if (fd < 0) return "<unopenable>";
    char buf[64];
    for (;;) {
        const auto n = ::read(fd, buf, sizeof buf);
        if (n <= 0) break;
        out.append(buf, static_cast<std::size_t>(n));
    }
    ::close(fd);
    return out;
}
static void spit(const std::string& p, const char* s) {
    const int fd = ::open(p.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return;
    (void)!::write(fd, s, static_cast<unsigned>(std::strlen(s)));
    ::close(fd);
}

int main() {
    const std::string dir = lx::host::tmp_path("lx-host-posix-" + std::to_string(::getpid()));
    CHECK(::mkdir(dir.c_str(), 0700) == 0, "mkdir scratch");
    const std::string a = dir + "/a", b = dir + "/b", c = dir + "/c", missing = dir + "/missing";

    // Bytes are bytes: no "\n" -> "\r\n" (the CRT's default text mode would
    // corrupt every copied-up file and journal).
    spit(a, "x\ny\n");
    {
        struct ::stat st{};
        CHECK(::stat(a.c_str(), &st) == 0 && st.st_size == 4, "binary file I/O: 4 bytes stay 4");
    }

    // pread/pwrite at an offset leave the fd's own position alone
    // (FileNamespace::copy_fd_to reads a guest's live fd this way).
    {
        const int fd = ::open(a.c_str(), O_RDWR);
        CHECK(fd >= 0, "open rw");
        (void)::lseek(fd, 1, SEEK_SET);
        char buf[3] = {};
        CHECK(::pread(fd, buf, 2, 2) == 2 && std::memcmp(buf, "y\n", 2) == 0, "pread at an offset");
        CHECK(::lseek(fd, 0, SEEK_CUR) == 1, "pread leaves the offset");
        CHECK(::pwrite(fd, "Z", 1, 0) == 1, "pwrite at an offset");
        CHECK(::lseek(fd, 0, SEEK_CUR) == 1, "pwrite leaves the offset");
        CHECK(::pread(fd, buf, 2, 100) == 0, "pread past EOF is 0");
        ::close(fd);
        CHECK(slurp(a) == "Z\ny\n", "pwrite landed");
    }

    // rename replaces an existing target (every write-temp-then-rename
    // journal, and the guest's own rename(2)).
    spit(b, "new");
    CHECK(lx::host::rename(b.c_str(), a.c_str()) == 0, "rename over an existing file");
    CHECK(slurp(a) == "new", "rename: target replaced");
    CHECK(::access(b.c_str(), F_OK) != 0 && errno == ENOENT, "rename: old name gone");
    CHECK(lx::host::rename(a.c_str(), a.c_str()) == 0, "rename onto itself");
    CHECK(lx::host::rename(missing.c_str(), b.c_str()) == -1 && errno == ENOENT, "rename of a missing file");

    // readlink: EINVAL means "exists, not a link"; a missing path is ENOENT.
    // The overlay's layer probe reads exactly that distinction.
    {
        char buf[64];
        errno = 0;
        CHECK(::readlink(a.c_str(), buf, sizeof buf) == -1 && errno == EINVAL, "readlink of a file: EINVAL");
        errno = 0;
        CHECK(::readlink(missing.c_str(), buf, sizeof buf) == -1 && errno == ENOENT, "readlink of nothing: ENOENT");
    }

    // fstatat against the cwd (FileNamespace's long-path walks).
    {
        struct ::stat st{};
        CHECK(::fstatat(AT_FDCWD, a.c_str(), &st, 0) == 0 && st.st_size == 3, "fstatat AT_FDCWD");
        CHECK(::fstatat(AT_FDCWD, missing.c_str(), &st, AT_SYMLINK_NOFOLLOW) == -1 && errno == ENOENT,
              "fstatat of nothing: ENOENT");
    }

    // link: a second name for the same bytes; EEXIST onto a taken name
    // (host_links_work, and link emulation where links fail).
    CHECK(::link(a.c_str(), c.c_str()) == 0, "link");
    CHECK(slurp(c) == "new", "link: same bytes");
    CHECK(::link(a.c_str(), c.c_str()) == -1 && errno == EEXIST, "link onto a taken name: EEXIST");

    // fcntl: the access mode an fd was opened with, and close-on-exec dups
    // (fd_access_mode, open_tracee_fd).
    {
        const int r = ::open(a.c_str(), O_RDONLY), w = ::open(a.c_str(), O_WRONLY),
                  rw = ::open(a.c_str(), O_RDWR);
        CHECK((::fcntl(r, F_GETFL) & O_ACCMODE) == O_RDONLY, "F_GETFL read-only");
        CHECK((::fcntl(w, F_GETFL) & O_ACCMODE) == O_WRONLY, "F_GETFL write-only");
        CHECK((::fcntl(rw, F_GETFL) & O_ACCMODE) == O_RDWR, "F_GETFL read-write");
        const int d = ::fcntl(r, F_DUPFD_CLOEXEC, 20);
        CHECK(d >= 20, "F_DUPFD_CLOEXEC: lowest fd >= the minimum");
        CHECK((::fcntl(d, F_GETFD) & FD_CLOEXEC) != 0, "F_DUPFD_CLOEXEC sets close-on-exec");
        CHECK(::fcntl(d, F_SETFD, 0) == 0 && (::fcntl(d, F_GETFD) & FD_CLOEXEC) == 0, "F_SETFD clears it");
        ::close(d);
        ::close(r);
        ::close(w);
        ::close(rw);
    }

    // sysconf: the CPU count procfs/sysfs compare ncpu against.
    CHECK(::sysconf(_SC_NPROCESSORS_ONLN) >= 1, "online CPUs");
    CHECK(::sysconf(_SC_PAGESIZE) >= 4096, "page size");

    // kill(pid, 0): a live process is there, a dead one is ESRCH (the
    // fsnotify hub sweeps a dead watcher's files on exactly that).
    CHECK(::kill(::getpid(), 0) == 0, "kill(self, 0)");
    CHECK(::kill(static_cast<pid_t>(0x7ffffff0), 0) == -1 && errno == ESRCH, "kill(nobody, 0): ESRCH");

    // realpath resolves what exists and refuses what doesn't.
    if (char* r = ::realpath(a.c_str(), nullptr)) {
        std::free(r);
    } else {
        CHECK(false, "realpath of a file");
    }
    CHECK(::realpath(missing.c_str(), nullptr) == nullptr && errno == ENOENT, "realpath of nothing: ENOENT");

    // fopen with close-on-exec opens at all (the UCRT refuses glibc's "re").
    if (std::FILE* f = lx::host::fopen_cloexec(a.c_str(), "r")) {
        std::fclose(f);
    } else {
        CHECK(false, "fopen_cloexec");
    }

    ::unlink(a.c_str());
    ::unlink(c.c_str());
    CHECK(::rmdir(dir.c_str()) == 0, "scratch removed");
    if (!fails)
        std::puts("host_posix: binary I/O, pread/pwrite, rename, readlink, fstatat, link, "
                  "fcntl, sysconf, kill, realpath and fopen_cloexec keep the POSIX contract");
    return fails ? 1 : 0;
}
