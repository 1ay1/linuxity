#!/bin/bash
# made.sh LINUXITY ROOT: files made and removed in the guest. What a program
# sees of them -- owner, mode, errors, who may remove what, before and after
# the environment is started again -- is what it sees when every call traps.
set -u
L=$1; R=$2
d=$(mktemp -d)
cat > "$d/m.c" <<'C'
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>
static const char* D; static char pb[4][512];
static const char* P(int k, const char* n) { snprintf(pb[k], 512, "%s/%s", D, n); return pb[k]; }
static void ids(int u) { if (setgroups(0, 0) || setresgid(u, u, u) || setresuid(u, u, 0)) exit(9); }
static void back(void) { if (setresuid(-1, 0, -1) || setresuid(0, 0, 0) || setresgid(0, 0, 0)) exit(8); }
static void st(const char* w, const char* n) {
    struct stat s;
    if (lstat(P(0, n), &s)) printf("%s %s: errno %d\n", w, n, errno);
    else printf("%s %s: %o %u:%u size %ld links %lu\n", w, n, s.st_mode, s.st_uid, s.st_gid,
                S_ISREG(s.st_mode) ? (long)s.st_size : -1L, S_ISREG(s.st_mode) ? (unsigned long)s.st_nlink : 0UL);
}
static void rc(const char* w, long r) { printf("%s: %s %d\n", w, r < 0 ? "errno" : "ok", r < 0 ? errno : 0); }
static int mk(const char* n, int fl, int mode) {
    int f = open(P(1, n), O_WRONLY | O_CREAT | fl, mode);
    if (f >= 0) { if (write(f, "x", 1) != 1) printf("write %d\n", errno); close(f); }
    return f < 0 ? -1 : 0;
}
/* the same few sites over and over, so that they are answered in the guest */
static void warm(void) {
    char n[32];
    for (int i = 0; i < 12; i++) {
        snprintf(n, sizeof n, "w%d", i); mk(n, 0, 0644); unlink(P(0, n)); mkdir(P(0, n), 0755); rmdir(P(0, n));
    }
}
static void run(int u) {
    printf("-- as %d\n", u);
    if (u) ids(u);
    warm();
    char n[64], m[64];
    snprintf(n, 64, "f%d", u); rc("make", mk(n, 0, 0644)); st("made", n);
    rc("excl on it", mk(n, O_EXCL, 0644)); rc("again", mk(n, O_TRUNC, 0600)); st("after", n);
    snprintf(n, 64, "g%d", u); rc("0600", mk(n, O_EXCL, 0600)); st("0600", n);
    snprintf(n, 64, "h%d", u); rc("0444", mk(n, O_EXCL, 0444)); st("0444", n);
    snprintf(n, 64, "s%d", u); rc("4755", mk(n, O_EXCL, 04755)); st("4755", n);
    umask(077); snprintf(n, 64, "u%d", u); mk(n, 0, 0666); st("umask 077", n);
    umask(0277); snprintf(n, 64, "v%d", u); mk(n, 0, 0666); st("umask 0277", n); umask(022);
    snprintf(n, 64, "d%d", u); rc("mkdir", mkdir(P(0, n), 0755)); st("dir", n); rc("mkdir again", mkdir(P(0, n), 0755));
    snprintf(m, 64, "%s/in", n); rc("in it", mk(m, 0, 0644)); st("in it", m);
    rc("unlink a dir", unlink(P(0, n)));
    rc("no such dir", mk("nodir/x", 0, 0644)); rc("mkdir under none", mkdir(P(0, "nodir/x"), 0755));
    rc("under a file", mk("rootfile/x", 0, 0644));
    rc("unlink none", unlink(P(0, "none")));
    rc("trailing slash", open(P(0, "slash/"), O_WRONLY | O_CREAT, 0644)); st("slash", "slash");
    /* a link that leads nowhere is where the file goes; not with O_EXCL */
    snprintf(n, 64, "l%d", u); snprintf(m, 64, "t%d", u);
    rc("symlink", symlink(m, P(0, n))); rc("excl through it", mk(n, O_EXCL, 0644)); rc("through it", mk(n, 0, 0644));
    st("link", n); st("target", m); rc("unlink link", unlink(P(0, n))); st("target stays", m);
    /* others' things: a sticky directory, a closed one, one with a group */
    rc("root's in sticky", unlink(P(0, "sticky/root"))); rc("mine in sticky", unlink(P(0, u ? "sticky/one" : "sticky/root2")));
    rc("in closed", mk("closed/x", 0, 0644)); rc("mkdir in closed", mkdir(P(0, "closed/y"), 0755)); rc("rm in closed", unlink(P(0, "closed/f")));
    snprintf(n, 64, "group/x%d", u); rc("in setgid dir", mk(n, 0, 0644)); st("in setgid dir", n);
    snprintf(n, 64, "group/d%d", u); rc("mkdir there", mkdir(P(0, n), 0755)); st("mkdir there", n);
    /* the name again, and the inode again, somebody else's now */
    for (int i = 0; i < 90; i++) {
        snprintf(n, 64, "r%d.%d", u, i); mk(n, 0, 0644);
        struct stat s; if (stat(P(0, n), &s) || (int)s.st_uid != u) { printf("round %d: owner\n", i); break; }
        if (i % 3 == 0) { chmod(P(0, n), 0400); if (stat(P(0, n), &s) || (s.st_mode & 07777) != 0400) printf("round %d: 0400\n", i); }
        if (i % 2) unlink(P(0, n));
    }
    /* open, written, removed, still there for whoever has it */
    int f = open(P(0, "gone"), O_RDWR | O_CREAT, 0644); char b[600] = ""; struct stat s;
    unlink(P(0, "gone")); rc("write to a removed one", write(f, "abc", 3)); fstat(f, &s); printf("links %lu size %ld\n", (unsigned long)s.st_nlink, (long)s.st_size);
    snprintf(m, 64, "/proc/self/fd/%d", f); ssize_t k = readlink(m, b, 599); printf("fd is ..%s\n", k > 14 ? b + k - 14 : b); close(f);
    f = open(P(0, "c"), O_RDWR | O_CREAT | O_CLOEXEC, 0644);
    printf("cloexec %d\n", fcntl(f, F_GETFD));
    rc("fchmod", fchmod(f, 0755)); fstat(f, &s); printf("%o %u\n", s.st_mode, s.st_uid);
    rc("fchmod 0", fchmod(f, 0)); fstat(f, &s); printf("%o\n", s.st_mode); rc("fchmod back", fchmod(f, 0640)); st("chmodded", "c");
    rc("fsetxattr", fsetxattr(f, "user.a", "b", 1, 0)); k = fgetxattr(f, "user.a", b, 10); printf("xattr %zd\n", k);
    printf("none: %zd %d\n", fgetxattr(f, "user.none", b, 10), errno); k = fgetxattr(f, "security.capability", b, 100); printf("cap %zd %d\n", k, errno);
    struct timespec ts[2] = {{5, 0}, {7, 0}}; rc("futimens", futimens(f, ts)); fstat(f, &s); printf("mtime %ld\n", (long)s.st_mtime);
    close(f); rc("fchmod closed", fchmod(f, 0644)); rc("futimens closed", futimens(f, ts)); unlink(P(0, "c"));
    int r = open(P(0, "rootfile"), O_RDONLY); rc("fchmod root's", fchmod(r, 0644)); close(r);
    /* made by a child, seen by the parent; and in a directory by its fd */
    fflush(stdout); pid_t c = fork(); if (!c) { mk("child", 0, 0644); fflush(stdout); _exit(0); } waitpid(c, 0, 0); st("child's", "child"); unlink(P(0, "child")); st("child's", "child");
    int df = open(D, O_RDONLY | O_DIRECTORY); for (int i = 0; i < 6; i++) { f = openat(df, "at", O_CREAT | O_EXCL | O_WRONLY, 0644); close(f); if (f < 0) printf("at %d\n", errno); fstatat(df, "at", &s, 0); if ((int)s.st_uid != u) printf("at: %u\n", s.st_uid); if (unlinkat(df, "at", 0)) printf("unlinkat %d\n", errno); }
    /* names further down than the directory the fd has, which moves meanwhile */
    snprintf(n, 64, "deep%d", u); mkdir(P(0, n), 0755); int dd = open(P(0, n), O_PATH | O_DIRECTORY);
    mkdirat(dd, "a", 0755); mkdirat(dd, "a/b", 0755); symlinkat("a/b", dd, "l"); symlinkat("..", dd, "a/up");
    static const char* const at[] = {"a/b/f", "l/g", "a/up/h", "a/../i", "a/b/f", "none/x", "a/b/f/x"};
    for (int round = 0; round < 6; round++) {
        for (unsigned i = 0; i < 7; i++) {
            f = openat(dd, at[i], O_WRONLY | O_CREAT | (round & 1 ? O_TRUNC : 0), 0644); int er = f < 0 ? errno : 0;
            if (f >= 0) { snprintf(b, 40, "/proc/self/fd/%d", f); char t[600]; k = readlink(b, t, 599); t[k > 0 ? k : 0] = 0; printf("deep %s -> %s\n", at[i], t + strlen(D)); close(f); }
            printf("deep %d %s %d stat %d", round, at[i], er, fstatat(dd, at[i], &s, 0) ? errno : (int)s.st_uid);
            printf(" rm %d\n", round & 2 ? (unlinkat(dd, at[i], 0) ? errno : 0) : -1);
        }
        if (round == 2) { snprintf(m, 64, "moved%d", u); rename(P(0, n), P(1, m)); mkdir(P(0, n), 0755); mkdir(P(0, (snprintf(m, 64, "deep%d/a", u), m)), 0755); }
        if (round == 4) { renameat(dd, "a", dd, "a2"); symlinkat("a2", dd, "a"); }
    }
    close(dd);
    rc("mkdirat", mkdirat(df, "atd", 0700)); st("mkdirat", "atd"); rc("rmdir", unlinkat(df, "atd", AT_REMOVEDIR)); close(df);
    if (u) back();
}
int main(int argc, char** argv) {
    D = argv[1];
    umask(022);
    if (argc > 2) { char c[600]; snprintf(c, 600, "cd %s && find . -printf '%%p %%m %%U:%%G\\n' | sort", D); return system(c); }
    char c[2400]; snprintf(c, sizeof c, "mkdir -p %s && cd %s && chmod 777 . && mkdir sticky closed group && chmod 1777 sticky && chmod 755 closed && "
        "chown 0:7 group && chmod 2777 group && touch rootfile closed/f sticky/root sticky/root2 sticky/one sticky/two && chown 1000:1000 sticky/one && chown 1001 sticky/two", D, D);
    if (system(c)) return 7;
    run(0); run(1000); run(1001);
    /* many at once: each its maker's, none lost */
    fflush(stdout);
    for (int p = 0; p < 6; p++) if (!fork()) {
        ids(2000 + p); char n[32]; int bad = 0; struct stat s;
        for (int i = 0; i < 150; i++) { snprintf(n, 32, "p%d.%d", p, i); if (mk(n, O_EXCL, 0644) || stat(P(0, n), &s) || (int)s.st_uid != 2000 + p) bad++; if (i % 5 == 4 && unlink(P(0, n))) bad++; }
        if (bad) printf("worker %d: %d wrong\n", p, bad);
        fflush(stdout); _exit(0);
    }
    while (wait(0) > 0) {}
    fflush(stdout);
    return 0;
}
C
cc -O1 -w -o "$d/m" "$d/m.c" || exit 2
bad=0
for where in /var/made /tmp/made /usr/share/made; do
    for how in fast trap; do
        u=$(mktemp -d); chmod 755 "$u"
        if [ $how = trap ]; then export LINUXITY_TEST_ALL_TRAP=1; else unset LINUXITY_TEST_ALL_TRAP; fi
        "$L" --quiet --root "$R" --persist "$u" --bind "$d:/fpc" /bin/sh -c "/fpc/m $where; /fpc/m $where list" > "$d/$how" 2>&1
        # as the next run finds it (a tmpfs is gone by then)
        [ $where = /tmp/made ] || "$L" --quiet --root "$R" --persist "$u" --bind "$d:/fpc" /fpc/m $where list > "$d/$how.again" 2>&1
        rm -rf "$u"
    done
    unset LINUXITY_TEST_ALL_TRAP
    cmp -s "$d/fast" "$d/trap" || { echo "FAIL $where"; diff "$d/trap" "$d/fast" | head -20; bad=1; }
    grep -E 'wrong|round|^at' "$d/fast" && bad=1
    [ "$(wc -l < "$d/fast")" -gt 650 ] || { echo "FAIL $where: cut short"; tail -3 "$d/fast"; bad=1; }
    [ $where = /tmp/made ] && continue
    cmp -s "$d/fast.again" "$d/trap.again" || { echo "FAIL $where, started again"; diff "$d/trap.again" "$d/fast.again" | head; bad=1; }
    tail -n "$(wc -l < "$d/fast.again")" "$d/fast" | cmp -s - "$d/fast.again" || { echo "FAIL $where: not kept"; bad=1; }
done
rm -rf "$d"
exit $bad
