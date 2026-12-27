#!/bin/bash
# memexec.sh LINUXITY ROOT: a program with no name, only an fd that leads to it
# (a memfd, as apk runs a package's scripts; an unlinked file), runs with the
# guest's interpreter and loader. The host's kernel picks the host's.
set -u
L=$1; R=$2
d=$(mktemp -d)
cat > "$d/t.c" <<'EOF'
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
static int fails;
static int in_memory(const void* what, size_t n, unsigned flags) {
    int fd = memfd_create("a/name/with/slashes", flags);
    if (write(fd, what, n) != (ssize_t)n) exit(2);
    return fd;
}
/* what it prints, or "error N" when it can't be run */
static const char* run(int how, int fd) {
    static char out[4096];
    int p[2], n = 0, k;
    if (pipe(p)) exit(2);
    pid_t c = how == 3 ? vfork() : fork();
    if (!c) {
        char name[64], *a[] = {"zero", "one", "two words", 0}, *e[] = {"V=set", "PATH=/usr/bin:/bin", 0};
        dup2(p[1], 1);
        snprintf(name, sizeof name, how == 1 ? "/dev/fd/%d" : "/proc/self/fd/%d", fd);
        if (how == 2) syscall(SYS_execveat, fd, "", a, e, AT_EMPTY_PATH);
        else execve(name, a, e);
        dprintf(1, "error %d", errno);
        _exit(1);
    }
    close(p[1]);
    while (n < (int)sizeof out - 1 && (k = read(p[0], out + n, sizeof out - 1 - n)) > 0) n += k;
    out[n] = 0;
    close(p[0]);
    waitpid(c, 0, 0);
    return out;
}
#define SAME(got, want, ...) do { const char* g_ = got; if (strcmp(g_, want)) { \
    fails++; printf("FAIL " __VA_ARGS__); printf(": '%s', not '%s'\n", g_, want); } } while (0)
int main(int c, char** v) {
    if (c == 3) {   /* the program itself, run from memory */
        FILE* f = fopen("/only-here", "r");
        printf("%s|%s|%s|%s", v[0], v[1], v[2], f ? "the guest" : "elsewhere");
        return 0;
    }
    fclose(fopen("/only-here", "w"));
    const char* s = "#!/bin/sh\necho \"$1,$2,$V,$([ -e /only-here ] && echo the guest)\"\n";
    int script = in_memory(s, strlen(s), 0);
    static char me[1 << 20];
    int f = open("/proc/self/exe", O_RDONLY);
    size_t n = read(f, me, sizeof me);
    int prog = in_memory(me, n, 0);
    for (int how = 0; how < 4; how++) {
        SAME(run(how, script), "one,two words,set,the guest\n", "script, way %d", how);
        SAME(run(how, prog), "zero|one|two words|the guest", "program, way %d", how);
    }
    const char* m = "#!/no/such/interpreter\n";
    SAME(run(0, in_memory(m, strlen(m), 0)), "error 2", "no such interpreter");
    int un = open("/gone", O_CREAT | O_RDWR, 0755);
    if (write(un, s, strlen(s)) < 0) return 2;
    int ro = open("/gone", O_RDONLY);
    close(un);
    unlink("/gone");
    SAME(run(0, ro), "one,two words,set,the guest\n", "an unlinked script");
    fchmod(script, 0644);
    SAME(run(0, script), "error 13", "not executable");
    puts(fails ? "memexec: failed" : "memexec: all good");
    return fails != 0;
}
EOF
cc -O1 -o "$d/t" "$d/t.c" || exit 2
u=$(mktemp -d)
"$L" --quiet --root "$R" --persist "$u" --bind "$d:/fps" /fps/t; rc=$?
rm -rf "$d" "$u"
exit $rc
