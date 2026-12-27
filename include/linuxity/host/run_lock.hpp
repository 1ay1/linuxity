// linuxity/host/run_lock.hpp
//
// What a run keeps in the temporary directory goes when it ends: its /tmp,
// its overlay, the in-guest handler's table, a tmpfs the guest mounted. A
// run that is killed can't clean up, and where /tmp is memory its files
// stay until a reboot (16 GB of them here, after a week of killed tests).
//
// So each run holds a lock on a file named after its pid, in
// <tmp>/linuxity-runs, and the next run to start removes what the runs whose
// lock is free have left. A lock, not "is the pid alive": the directory may
// be shared with another pid namespace, where a live run's pid is nobody's.
#pragma once

#include <cerrno>
#include <cstdlib>
#include <ctime>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "linuxity/host/tmpdir.hpp"

#if defined(__linux__)
#include <dirent.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace lx::host {

#if defined(__linux__)
namespace run_lock_detail {

[[nodiscard]] inline std::string dir() { return tmp_path("linuxity-runs"); }
[[nodiscard]] inline std::string& held() { static std::string path; return path; }

// rm -rf, through directories the guest left unreadable.
inline void remove_tree(int at, const char* name) {
    struct ::stat st{};
    if (::fstatat(at, name, &st, AT_SYMLINK_NOFOLLOW) != 0) return;
    if (!S_ISDIR(st.st_mode)) { (void)::unlinkat(at, name, 0); return; }
    (void)::fchmodat(at, name, 0700, 0);
    const int fd = ::openat(at, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return;
    if (DIR* d = ::fdopendir(fd)) {
        while (const dirent* e = ::readdir(d)) {
            const std::string_view n{e->d_name};
            if (n != "." && n != "..") remove_tree(fd, e->d_name);
        }
        ::closedir(d);
    } else {
        ::close(fd);
    }
    (void)::unlinkat(at, name, AT_REMOVEDIR);
}

// Is this name something run `pid` made in the temporary directory?
[[nodiscard]] inline bool of_run(std::string_view name, std::string_view pid) {
    for (const std::string_view exact : {"linuxity-tmp-", "linuxity-upper-", "linuxity-sysvipc-", "linuxity-shm-"})
        if (name.starts_with(exact) && name.substr(exact.size()) == pid) return true;
    for (const std::string_view more : {"linuxity-fp-", "linuxity-tmpfs-", "linuxity-vfile-", "linuxity-vdir-"})
        if (name.starts_with(more) && name.substr(more.size()).starts_with(pid) &&
            name.size() > more.size() + pid.size() && name[more.size() + pid.size()] == '-')
            return true;
    return false;
}

// The names in `dir` that start with `prefix`.
[[nodiscard]] inline std::vector<std::string> names_in(const std::string& dir, std::string_view prefix) {
    std::vector<std::string> out;
    if (DIR* d = ::opendir(dir.c_str())) {
        while (const dirent* e = ::readdir(d))
            if (std::string_view{e->d_name}.starts_with(prefix)) out.emplace_back(e->d_name);
        ::closedir(d);
    }
    return out;
}

// The process that removes dead runs' things: nobody's child, with nothing
// of its maker's open but the locks in `dead`. (With the maker's stdout it
// kept `linuxity ... | tail` waiting for as long as it took; with the maker's
// own lock, the maker was never seen to end.)
[[noreturn]] inline void reap(const std::string& runs, const std::vector<std::pair<std::string, int>>& dead) {
    (void)::setsid();
    if (const int null = ::open("/dev/null", O_RDWR); null >= 0) {
        for (int fd = 0; fd < 3; ++fd) (void)::dup2(null, fd);
        if (null > 2) ::close(null);
    }
    for (const std::string& n : names_in("/proc/self/fd", "")) {
        const int fd = std::atoi(n.c_str());
        bool keep = fd < 3;
        for (const auto& [pid, lock] : dead) keep = keep || fd == lock;
        if (!keep) ::close(fd);   // (the listing's own goes too: it is done with)
    }
    const std::string base = tmp_base();
    const int bfd = ::open(base.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (bfd < 0) ::_exit(0);
    // Out of the way first, which is quick, and the lock let go: whoever
    // gets a dead run's pid next finds its names free. Then the removing,
    // which may take as long as it likes.
    const std::string tag = "." + std::to_string(::getpid());
    const std::vector<std::string> names = names_in(base, "linuxity-");
    for (const auto& [pid, lock] : dead) {
        for (const std::string& n : names)
            if (of_run(n, pid)) (void)::renameat(bfd, n.c_str(), bfd, ("linuxity-dead-" + n + tag).c_str());
        (void)::unlink((runs + "/" + pid).c_str());
        ::close(lock);
    }
    // (an earlier reaper's too, if it was killed over them)
    for (const std::string& n : names_in(base, "linuxity-dead-")) remove_tree(bfd, n.c_str());
    ::_exit(0);
}

}  // namespace run_lock_detail
#endif

// This run is alive until the process ends. Call once, before it makes
// anything; then remove what dead runs left (in a process of its own: a
// killed run's /tmp can be gigabytes).
inline void hold_run_lock() {
#if defined(__linux__)
    using namespace run_lock_detail;
    const std::string runs = dir();
    if (::mkdir(runs.c_str(), 0700) != 0 && errno != EEXIST) return;
    const std::string mine = std::to_string(::getpid());
    const std::string path = runs + "/" + mine;
    for (int tries = 0; tries < 200 && held().empty(); ++tries) {
        const int fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        if (fd < 0) return;
        struct ::stat a{}, b{};
        // (a reaper may hold it for a moment, over an earlier run with this
        // pid, and remove the file when it is done: then take the next one.
        // Not for ever: a start is worth more than this run's leftovers)
        if (::flock(fd, LOCK_EX | LOCK_NB) == 0 && ::fstat(fd, &a) == 0 && ::stat(path.c_str(), &b) == 0 &&
            a.st_ino == b.st_ino && a.st_dev == b.st_dev) {
            held() = path;   // the descriptor stays open for the life of the process
            break;
        }
        ::close(fd);
        const struct ::timespec nap{0, 5'000'000};
        (void)::nanosleep(&nap, nullptr);
    }
    std::vector<std::string> others;
    for (std::string& n : names_in(runs, ""))
        if (n != mine && n.find_first_not_of("0123456789") == std::string::npos) others.push_back(std::move(n));
    std::vector<std::pair<std::string, int>> dead;
    for (const std::string& pid : others) {
        const int fd = ::open((runs + "/" + pid).c_str(), O_RDWR | O_CLOEXEC);
        if (fd < 0) continue;
        if (::flock(fd, LOCK_EX | LOCK_NB) == 0) dead.emplace_back(pid, fd);
        else ::close(fd);
    }
    if (dead.empty()) return;
    // twice, so that nobody has to wait for it
    const ::pid_t child = ::fork();
    if (child == 0) {
        if (::fork() != 0) ::_exit(0);
        reap(runs, dead);
    }
    for (const auto& [pid, fd] : dead) ::close(fd);   // the reaper has its own
    if (child > 0) {
        int st = 0;
        while (::waitpid(child, &st, 0) < 0 && errno == EINTR) {}
    }
#endif
}

// The run ends in good order: nothing of it is left to remove.
inline void drop_run_lock() {
#if defined(__linux__)
    std::string& path = run_lock_detail::held();
    if (!path.empty()) (void)::unlink(path.c_str());
    path.clear();
#endif
}

}  // namespace lx::host
