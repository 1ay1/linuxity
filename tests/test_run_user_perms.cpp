// What an ORDINARY guest user may do to files the image or root owns.
//
// The host can't judge this: every file belongs to the one host user linuxity
// runs as, so a check linuxity forgets is a check nobody makes. Two were:
//
// 1. Removing a file that exists only in the read-only image recorded a
//    whiteout and reported success before any permission check, so any user
//    could `rm /etc/passwd`.
//
// 2. Search permission on the directories a path passes through was asked by
//    some handlers and not others: behind a 0700 directory, stat was EACCES
//    but readlink, access and chmod went through.
//
// The rule has another side, checked too: a relative path starts at the cwd,
// so a closed directory ABOVE the cwd doesn't matter.
//
// 3. An O_TMPFILE's fd was bound to the directory it was opened in, so fchmod
//    and fchown on it changed the DIRECTORY. systemd-hwdb left /usr/lib/udev
//    0444 that way, and ordinary users locked out of it.
//
// 4. Calls that need privilege and never asked: setgroups (any user could join
//    any group), chroot, clone(CLONE_NEWPID), and fchown/fchmod through an fd
//    on a file someone else owns.
//
// 5. Path arguments: an unreadable pointer is EFAULT and a closed dirfd EBADF.
//    They read as an empty path and as the cwd.
#include "guest_harness.hpp"

#include <cstdio>

using namespace lx;

static const char* kSrc =
    "#define _GNU_SOURCE\n"
    "#include <errno.h>\n"
    "#include <fcntl.h>\n"
    "#include <grp.h>\n"
    "#include <sched.h>\n"
    "#include <signal.h>\n"
    "#include <stdio.h>\n"
    "#include <sys/mman.h>\n"
    "#include <sys/stat.h>\n"
    "#include <sys/syscall.h>\n"
    "#include <unistd.h>\n"
    "#define FAILS(call, want, code) do { errno = 0; if ((call) != -1 || errno != (want)) return code; } while (0)\n"
    "int main(void){\n"
    "  struct stat st; char b[64];\n"
    "  umask(0);\n"
    "  if (mkdir(\"/priv\", 0755) || mkdir(\"/priv/in\", 0777) || symlink(\"x\", \"/priv/in/l\")) return 1;\n"
    "  if (chdir(\"/priv/in\") || chmod(\"/priv\", 0700)) return 2;\n"
    "  if (chmod(\"/tmp\", 01777)) return 3;\n"
    // an O_TMPFILE's mode and owner are its own, and survive naming it
    "  mkdir(\"/tf\", 0755);\n"
    "  int t = open(\"/tf\", O_TMPFILE | O_RDWR, 0600);\n"
    "  if (t < 0) return 41;\n"
    "  if (fchmod(t, 0444) || fchown(t, 7, 8)) return 42;\n"
    "  if (stat(\"/tf\", &st) || (st.st_mode & 07777) != 0755 || st.st_uid != 0) return 43;\n"
    "  if (fstat(t, &st) || !S_ISREG(st.st_mode) || (st.st_mode & 07777) != 0444 || st.st_uid != 7) return 44;\n"
    "  snprintf(b, sizeof b, \"/proc/self/fd/%d\", t);\n"
    "  if (linkat(AT_FDCWD, b, AT_FDCWD, \"/tf/named\", AT_SYMLINK_FOLLOW)) return 45;\n"
    "  if (stat(\"/tf/named\", &st) || (st.st_mode & 07777) != 0444 || st.st_uid != 7 || st.st_gid != 8) return 46;\n"
    "  if (fstat(t, &st) || (st.st_mode & 07777) != 0444 || st.st_uid != 7) return 47;\n"
    "  if (setgid(1000) || setuid(1000)) return 4;\n"
    // the image's files
    "  FAILS(unlink(\"/etc/issue\"), EACCES, 11);\n"
    "  if (stat(\"/etc/issue\", &st)) return 12;\n"
    "  FAILS(rename(\"/etc/issue\", \"/tmp/issue\"), EACCES, 13);\n"
    "  FAILS(rmdir(\"/etc/empty\"), EACCES, 14);\n"
    // lookup before permission
    "  FAILS(unlink(\"/tmp/none\"), ENOENT, 15);\n"
    "  FAILS(open(\"/etc\", O_WRONLY), EISDIR, 16);\n"
    "  FAILS(open(\"/etc\", O_TMPFILE | O_RDWR, 0600), EACCES, 17);\n"
    "  if (open(\"/tmp\", O_TMPFILE | O_RDWR, 0600) < 0) return 18;\n"
    // behind a closed directory
    "  FAILS(stat(\"/priv/in\", &st), EACCES, 21);\n"
    "  FAILS(readlink(\"/priv/in/l\", b, sizeof b), EACCES, 22);\n"
    "  FAILS(access(\"/priv/in\", F_OK), EACCES, 23);\n"
    "  FAILS(chmod(\"/priv/in\", 0700), EACCES, 24);\n"
    "  FAILS(chdir(\"/priv/in\"), EACCES, 25);\n"
    "  FAILS(symlink(\"x\", \"/priv/in/l\"), EACCES, 26);\n"
    "  FAILS(link(\"/etc/issue\", \"/priv/in/i\"), EACCES, 27);\n"
    "  FAILS(link(\"/etc/none\", \"/priv/in/i\"), ENOENT, 28);\n"
    "  FAILS(stat(\"../in\", &st), EACCES, 29);\n"
    // but the cwd itself is open, whatever is above it
    "  if (readlink(\"l\", b, sizeof b) != 1) return 31;\n"
    "  if (stat(\".\", &st)) return 32;\n"
    "  int fd = open(\"new\", O_WRONLY | O_CREAT | O_EXCL, 0644);\n"
    "  if (fd < 0 || close(fd) || stat(\"./new\", &st)) return 33;\n"
    "  if (unlink(\"new\")) return 34;\n"
    // privilege
    "  gid_t g = 0;\n"
    "  FAILS(setgroups(1, &g), EPERM, 51);\n"
    "  FAILS(chroot(\"/tmp\"), EPERM, 52);\n"
    "  FAILS(syscall(SYS_clone, CLONE_NEWPID | SIGCHLD, 0, 0, 0, 0), EPERM, 53);\n"
    "  int is = open(\"/etc/issue\", O_RDONLY);\n"
    "  if (is < 0) return 54;\n"
    "  FAILS(fchown(is, 1000, 1000), EPERM, 55);\n"
    "  FAILS(fchmod(is, 0666), EPERM, 56);\n"
    // arguments
    "  const char* bad = mmap(0, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);\n"
    "  FAILS(stat(bad, &st), EFAULT, 61);\n"
    "  FAILS(unlink(bad), EFAULT, 62);\n"
    "  FAILS(symlink(bad, \"/tmp/s\"), EFAULT, 63);\n"
    "  FAILS(openat(999, \"x\", O_RDONLY), EBADF, 64);\n"
    "  FAILS(mkdirat(999, \"x\", 0755), EBADF, 65);\n"
    "  FAILS(fstatat(is, \"x\", &st, 0), ENOTDIR, 66);\n"
    "  if (fstatat(999, \"/etc\", &st, 0)) return 67;\n"
    "  return 77;\n"
    "}\n";

int main() {
#if !defined(__linux__) || !defined(__x86_64__)
    std::puts("run_user_perms: skipped (needs Linux/x86-64 host)");
    return 0;
#else
    const std::string root = "/tmp/lx_user_perms_root";
    const auto tree = lxtest::make_tree("user_perms", true,
                                        "mkdir -p " + root + "/etc/empty " + root + "/tmp && chmod 755 " + root + "/etc && "
                                        "echo image > " + root + "/etc/issue");
    if (!lxtest::compile_guest("run_user_perms", tree, kSrc)) return 0;
    const auto r = lxtest::run_guest(tree);
    lxtest::remove_tree(tree);

    if (!r) { std::puts("run_user_perms: skipped (ptrace unavailable)"); return 0; }
    if (*r == 77) {
        std::puts("run_user_perms: an ordinary user can't remove image files or reach "
                  "behind a closed directory, and can work below one, exit=77");
        return 0;
    }
    std::printf("run_user_perms: FAIL guest exit=%d (see the return codes in kSrc)\n", *r);
    return 1;
#endif
}
