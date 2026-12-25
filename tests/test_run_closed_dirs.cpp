// What isn't there, and what an ordinary user may not reach.
//
// A name that doesn't exist is ENOENT from open and access alike (answered
// at the trap, with no second stop for the host's word on it), but not every
// failure is that one: "file/" is ENOTDIR, a link to nothing is ENOENT only
// when followed, and behind a directory the caller may not search everything
// is EACCES, whether it exists or not. The last has to hold on the tenth
// asking as on the first: calls made often are answered inside the guest
// (src/inguest), which knows nothing of the caller's rights and so leaves an
// ordinary user's paths to the supervisor. Each line as Linux has it; the
// first that differs is the guest's exit code.
#include "guest_harness.hpp"

#include <cstdio>

static const char* kSrc = R"lx(
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

static int o(const char* p, int fl) { int f = open(p, fl, 0644); if (f < 0) return -errno; close(f); return 0; }
static int a(const char* p, int m) { return access(p, m) ? -errno : 0; }
static int s(const char* p) { struct stat st; return stat(p, &st) ? -errno : 0; }
static int l(const char* p) { struct stat st; return lstat(p, &st) ? -errno : 0; }
static int rl(const char* p) { char b[64]; return readlink(p, b, sizeof b) < 0 ? -errno : 0; }
#define CK(n, c) do { if (!(c)) return n; } while (0)

int main(void) {
    mkdir("/tmp", 0777);
    chmod("/tmp", 01777);
    CK(1, mkdir("/tmp/d", 0755) == 0 && o("/tmp/d/file", O_CREAT | O_WRONLY) == 0);
    CK(2, symlink("nowhere", "/tmp/d/dangling") == 0 && symlink("file", "/tmp/d/link") == 0);
    CK(3, mkdir("/tmp/d/closed", 0755) == 0 && mkdir("/tmp/d/closed/sub", 0755) == 0);
    CK(4, o("/tmp/d/closed/x", O_CREAT | O_WRONLY) == 0 && chmod("/tmp/d/closed/x", 0644) == 0);
    CK(5, symlink("x", "/tmp/d/closed/lnk") == 0 && chmod("/tmp/d/closed", 0700) == 0 && chmod("/tmp/d/file", 0644) == 0);

    /* as root, many times over: the answers don't change once they come from inside */
    for (int i = 0; i < 40; ++i) {
        CK(10, o("/tmp/d/none", O_RDONLY) == -ENOENT && a("/tmp/d/none", F_OK) == -ENOENT);
        CK(11, o("/tmp/d/none/deeper", O_RDONLY) == -ENOENT && a("/tmp/d/none/deeper", R_OK) == -ENOENT);
        CK(12, o("/tmp/d/file/under", O_RDONLY) == -ENOTDIR && a("/tmp/d/file/under", F_OK) == -ENOTDIR);
        CK(13, o("/tmp/d/file/", O_RDONLY) == -ENOTDIR && a("/tmp/d/file/", F_OK) == -ENOTDIR);
        CK(14, o("/tmp/d/dangling", O_RDONLY) == -ENOENT && o("/tmp/d/dangling", O_RDONLY | O_NOFOLLOW) == -ELOOP);
        CK(15, a("/tmp/d/dangling", F_OK) == -ENOENT && a("/tmp/d/dangling", W_OK) == -ENOENT && l("/tmp/d/dangling") == 0);
        CK(16, o("/tmp/d/link", O_RDONLY) == 0 && a("/tmp/d/link", R_OK | W_OK) == 0);
        CK(17, o("/tmp/d/closed/x", O_RDONLY) == 0 && s("/tmp/d/closed/x") == 0 && a("/tmp/d/closed/none", F_OK) == -ENOENT);
        CK(18, o("/tmp/d/", O_RDONLY) == 0 && o(".", O_RDONLY) == 0 && o("", O_RDONLY) == -ENOENT && a("", F_OK) == -ENOENT);
    }

    /* an ordinary user: the same names, and nothing behind the closed directory */
    CK(20, setgid(1000) == 0 && setuid(1000) == 0);
    for (int i = 0; i < 40; ++i) {
        CK(21, o("/tmp/d/none", O_RDONLY) == -ENOENT && a("/tmp/d/none", F_OK) == -ENOENT && s("/tmp/d/none") == -ENOENT);
        CK(22, a("/tmp/d/dangling", W_OK) == -ENOENT && a("/tmp/d/file/", F_OK) == -ENOTDIR);
        CK(23, o("/tmp/d/file", O_RDONLY) == 0 && o("/tmp/d/file", O_WRONLY) == -EACCES && a("/tmp/d/file", W_OK) == -EACCES);
        CK(24, s("/tmp/d/closed") == 0 && a("/tmp/d/closed", F_OK) == 0 && a("/tmp/d/closed", X_OK) == -EACCES);
        CK(25, o("/tmp/d/closed", O_RDONLY | O_DIRECTORY) == -EACCES && o("/tmp/d/closed", O_PATH) == 0);
        CK(26, s("/tmp/d/closed/x") == -EACCES && l("/tmp/d/closed/x") == -EACCES && rl("/tmp/d/closed/x") == -EACCES);
        CK(27, a("/tmp/d/closed/x", F_OK) == -EACCES && o("/tmp/d/closed/x", O_PATH) == -EACCES &&
               o("/tmp/d/closed/x", O_RDONLY) == -EACCES);
        CK(28, s("/tmp/d/closed/none") == -EACCES && a("/tmp/d/closed/none", F_OK) == -EACCES &&
               o("/tmp/d/closed/none", O_RDONLY) == -EACCES);
        CK(29, s("/tmp/d/closed/sub") == -EACCES && l("/tmp/d/closed/lnk") == -EACCES && rl("/tmp/d/closed/lnk") == -EACCES);
    }
    return 77;
}
)lx";

int main() {
#if !defined(__linux__) || !defined(__x86_64__)
    std::puts("run_closed_dirs: skipped (needs Linux/x86-64 host)");
    return 0;
#else
    const auto tree = lxtest::make_tree("closed_dirs", /*overlay=*/true);
    if (!lxtest::compile_guest("run_closed_dirs", tree, kSrc)) return 0;
    const auto r = lxtest::run_guest(tree);
    lxtest::remove_tree(tree);

    if (!r) { std::puts("run_closed_dirs: skipped (ptrace unavailable)"); return 0; }
    if (*r == 77) {
        std::puts("run_closed_dirs: absent names and closed directories answer as Linux does, every time, exit=77");
        return 0;
    }
    std::printf("run_closed_dirs: FAIL guest exit=%d (the check with that number)\n", *r);
    return 1;
#endif
}
