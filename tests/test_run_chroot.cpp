// chroot(2) and mount(2) by guest root.
//
// chroot used to check its arguments and change nothing: `chroot /jail sh` ran
// the image's own sh, and a program that jailed itself could still open
// everything. mount(2) outside a mount namespace was accepted and remembered,
// and the directory stayed empty.
#include "guest_harness.hpp"

#include <cstdio>

static const char* kSrc =
    "#define _GNU_SOURCE\n"
    "#include <errno.h>\n"
    "#include <fcntl.h>\n"
    "#include <stdio.h>\n"
    "#include <string.h>\n"
    "#include <sys/mount.h>\n"
    "#include <sys/socket.h>\n"
    "#include <sys/stat.h>\n"
    "#include <sys/syscall.h>\n"
    "#include <sys/un.h>\n"
    "#include <sys/wait.h>\n"
    "#include <unistd.h>\n"
    "#define FAILS(call, want, code) do { errno = 0; if ((call) != -1 || errno != (want)) return code; } while (0)\n"
    "static int put(const char* p, const char* s) {\n"
    "  int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);\n"
    "  if (fd < 0) return -1;\n"
    "  int ok = write(fd, s, strlen(s)) == (ssize_t)strlen(s);\n"
    "  close(fd); return ok ? 0 : -1;\n"
    "}\n"
    "static int has(const char* p, const char* s) {\n"
    "  char b[64] = {0}; int fd = open(p, O_RDONLY);\n"
    "  if (fd < 0) return 0;\n"
    "  ssize_t n = read(fd, b, sizeof b - 1); close(fd);\n"
    "  return n >= 0 && strcmp(b, s) == 0;\n"
    "}\n"
    "static int jailed(void) {\n"
    "  char b[256]; struct stat st;\n"
    "  int out = open(\"/\", O_RDONLY | O_DIRECTORY);\n"
    "  if (chroot(\"/jail\")) return 20;\n"
    // the cwd stays outside until chdir, and has no name in here
    "  long n = syscall(SYS_getcwd, b, sizeof b);\n"
    "  if (n < 0 || strncmp(b, \"(unreachable)\", 13)) return 21;\n"
    "  if (chdir(\"/\") || !getcwd(b, sizeof b) || strcmp(b, \"/\")) return 22;\n"
    "  if (!has(\"/who\", \"jail\")) return 23;\n"
    "  FAILS(open(\"/outside\", O_RDONLY), ENOENT, 24);\n"
    "  if (!has(\"../../../who\", \"jail\")) return 25;\n"
    "  if (chdir(\"/d\") || !getcwd(b, sizeof b) || strcmp(b, \"/d\")) return 26;\n"
    "  if (!has(\"../../who\", \"jail\")) return 27;\n"
    // absolute links start over at the new root, and read as they were written
    "  if (!has(\"/abs\", \"jail\") || !has(\"/dabs/f\", \"f\")) return 28;\n"
    "  if ((n = readlink(\"/abs\", b, sizeof b)) != 4 || memcmp(b, \"/who\", 4)) return 29;\n"
    "  if (!has(\"/up\", \"jail\")) return 30;\n"
    "  if (put(\"/new\", \"n\") || rename(\"/new\", \"/d/new\") || !has(\"new\", \"n\")) return 31;\n"
    // a mount made before, a proc that knows us, and its links in our terms
    "  snprintf(b, sizeof b, \"/proc/%d\", getpid());\n"
    "  if (stat(b, &st) || stat(\"/proc/self/status\", &st)) return 32;\n"
    "  if ((n = readlink(\"/proc/self/cwd\", b, sizeof b)) != 2 || memcmp(b, \"/d\", 2)) return 33;\n"
    "  if ((n = readlink(\"/proc/self/root\", b, sizeof b)) != 1 || b[0] != '/') return 34;\n"
    "  int fd = open(\"/who\", O_RDONLY);\n"
    "  snprintf(b, sizeof b, \"/proc/self/fd/%d\", fd);\n"
    "  char t[64] = {0};\n"
    "  if (readlink(b, t, sizeof t) != 4 || strcmp(t, \"/who\")) return 35;\n"
    "  if (chdir(\"/proc/self\") || chdir(\"../..\") || !has(\"who\", \"jail\")) return 36;\n"
    "  if (!has(\"/bound/f\", \"f\")) return 37;\n"
    // sockets
    "  struct sockaddr_un a = { AF_UNIX, \"/s\" };\n"
    "  int s = socket(AF_UNIX, SOCK_STREAM, 0), c = socket(AF_UNIX, SOCK_STREAM, 0);\n"
    "  if (bind(s, (void*)&a, sizeof a) || listen(s, 1) || connect(c, (void*)&a, sizeof a)) return 38;\n"
    "  if (stat(\"/s\", &st) || !S_ISSOCK(st.st_mode)) return 39;\n"
    // a child is in the same jail, across exec too
    "  pid_t p = fork(); int w;\n"
    "  if (p == 0) { execl(\"/prog\", \"prog\", \"inside\", (char*)0); _exit(99); }\n"
    "  if (waitpid(p, &w, 0) != p || !WIFEXITED(w) || WEXITSTATUS(w) != 55) return 40;\n"
    // a directory opened before is still a way out, as on Linux
    "  if (faccessat(out, \"outside\", F_OK, 0)) return 41;\n"
    "  if (fchdir(out) || !has(\"outside\", \"out\")) return 42;\n"
    "  return 0;\n"
    "}\n"
    "int main(int argc, char** argv) {\n"
    "  if (argc > 1) return has(\"/who\", \"jail\") && access(\"/outside\", F_OK) ? 55 : 56;\n"
    "  umask(022);\n"
    "  if (mkdir(\"/jail\", 0755) || mkdir(\"/jail/d\", 0755) || mkdir(\"/jail/proc\", 0755) ||\n"
    "      mkdir(\"/jail/bound\", 0755) || mkdir(\"/mnt1\", 0755)) return 1;\n"
    "  if (put(\"/outside\", \"out\") || put(\"/jail/who\", \"jail\") || put(\"/jail/d/f\", \"f\")) return 2;\n"
    "  if (symlink(\"/who\", \"/jail/abs\") || symlink(\"/d\", \"/jail/dabs\") || symlink(\"../../who\", \"/jail/up\")) return 3;\n"
    "  if (link(\"/proc/self/exe\", \"/jail/prog\") && link(argv[0], \"/jail/prog\")) return 4;\n"
    // tmpfs: empty, writable, and what was there is back after
    "  if (put(\"/mnt1/under\", \"u\") || mount(\"t\", \"/mnt1\", \"tmpfs\", 0, 0)) return 5;\n"
    "  FAILS(open(\"/mnt1/under\", O_RDONLY), ENOENT, 6);\n"
    "  if (put(\"/mnt1/x\", \"x\") || !has(\"/mnt1/x\", \"x\")) return 7;\n"
    "  if (umount(\"/mnt1\") || !has(\"/mnt1/under\", \"u\") || !access(\"/mnt1/x\", F_OK)) return 8;\n"
    "  FAILS(umount(\"/mnt1\"), EINVAL, 9);\n"
    "  if (mount(\"p\", \"/jail/proc\", \"proc\", 0, 0)) return 10;\n"
    "  if (mount(\"/jail/d\", \"/jail/bound\", 0, MS_BIND, 0)) return 11;\n"
    "  if (chdir(\"/mnt1\")) return 12;\n"
    "  pid_t p = fork(); int w;\n"
    "  if (p == 0) _exit(jailed());\n"
    "  if (waitpid(p, &w, 0) != p || !WIFEXITED(w)) return 13;\n"
    "  if (WEXITSTATUS(w)) return WEXITSTATUS(w);\n"
    // the parent never moved
    "  if (!has(\"/outside\", \"out\") || access(\"/jail/d/new\", F_OK)) return 14;\n"
    "  if (umount(\"/jail/bound\") || umount(\"/jail/proc\") || !access(\"/jail/bound/f\", F_OK)) return 15;\n"
    "  if (setuid(1000)) return 16;\n"
    "  FAILS(mount(\"t\", \"/mnt1\", \"tmpfs\", 0, 0), EPERM, 17);\n"
    "  FAILS(umount(\"/mnt1\"), EPERM, 18);\n"
    "  return 77;\n"
    "}\n";

int main(int argc, char** argv) {
    // --source: the guest program alone, to hold it against a real kernel
    if (argc > 1 && std::string_view{argv[1]} == "--source") { std::fputs(kSrc, stdout); return 0; }
#if !defined(__linux__) || !defined(__x86_64__)
    std::puts("run_chroot: skipped (needs Linux/x86-64 host)");
    return 0;
#else
    const auto tree = lxtest::make_tree("chroot", true, "true");
    if (!lxtest::compile_guest("run_chroot", tree, kSrc)) return 0;
    const auto r = lxtest::run_guest(tree);
    lxtest::remove_tree(tree);

    if (!r) { std::puts("run_chroot: skipped (ptrace unavailable)"); return 0; }
    if (*r == 77) {
        std::puts("run_chroot: a chroot moves the root and mounts are mounted, exit=77");
        return 0;
    }
    std::printf("run_chroot: FAIL guest exit=%d (see the return codes in kSrc)\n", *r);
    return 1;
#endif
}
