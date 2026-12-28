/* Names: rename, link, unlink, rmdir, and the modes and owners that go with
   them, by what Linux says of each. Passes on a real kernel as root of its own
   mounts; moved.sh runs it in linuxity with the handler's part on and off. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
static int fails;
#define OK(c) do { if (!(c)) { fails++; printf("FAIL line %d: %s (%s)\n", __LINE__, #c, strerror(errno)); } } while (0)
#define ERR(c, e) do { errno = 0; const long r_ = (long)(c); if (r_ != -1 || errno != (e)) { fails++; printf("FAIL line %d: %s: %ld %s, not %s\n", __LINE__, #c, r_, strerror(errno), strerror(e)); } } while (0)
static int file(const char* p, const char* t, int m) { int f = open(p, O_CREAT | O_EXCL | O_RDWR, m); if (f >= 0 && write(f, t, strlen(t)) < 0) return -1; return f; }
static int has(const char* p, const char* t) { char b[64] = {0}; int f = open(p, O_RDONLY); if (f < 0) return 0; long n = read(f, b, 63); close(f); return n == (long)strlen(t) && !memcmp(b, t, n); }
static int mode(const char* p) { struct stat s; return lstat(p, &s) ? -1 : (int)(s.st_mode & 07777); }
static int uid(const char* p) { struct stat s; return lstat(p, &s) ? -1 : (int)s.st_uid; }
static int nlink(const char* p) { struct stat s; return lstat(p, &s) ? -1 : (int)s.st_nlink; }
static int fd_is(int f, const char* w) { char p[64], b[256]; snprintf(p, 64, "/proc/self/fd/%d", f); long n = readlink(p, b, 255); if (n < 0) return 0; b[n] = 0; return !strcmp(b, w); }
static void* spins(void* a) { for (int i = 0; i < 300; i++) { char x[32], y[32]; snprintf(x, 32, "t%ld", (long)a); snprintf(y, 32, "u%ld", (long)a); int f = file(x, y, 0444); if (f < 0 || rename(x, y) || !has(y, y) || mode(y) != 0444 || mode(x) != -1) { __atomic_fetch_add(&fails, 1, 0); perror("spin"); } close(f); } return 0; }
int main(void) {
    struct stat s, t; int f, g, w; char b[256];
    setvbuf(stdout, 0, _IONBF, 0); umask(022);
    OK(!mkdir("/tmp/rn", 0755) && !chdir("/tmp/rn"));
    /* onto nothing, onto a file; what an open fd is called after */
    f = file("a", "one", 0644);
    OK(!rename("a", "b") && has("b", "one") && mode("a") == -1 && fd_is(f, "/tmp/rn/b"));
    g = file("a", "two", 0600);
    OK(!rename("a", "b") && has("b", "two") && mode("b") == 0600 && fd_is(g, "/tmp/rn/b") && !fstat(f, &s) && s.st_nlink == 0);
    int h = file("a", "three", 0644);
    OK(fd_is(h, "/tmp/rn/a") && fd_is(g, "/tmp/rn/b"));
    OK(!fchmod(g, 0640) && mode("b") == 0640 && mode("a") == 0644);
    close(f); close(g); close(h);
    ERR(rename("none", "b"), ENOENT); ERR(rename("b", "no/b"), ENOENT); ERR(rename("b", "a/b"), ENOTDIR);
    OK(!mkdir("d", 0755)); ERR(rename("b", "d"), EISDIR); ERR(rename("d", "b"), ENOTDIR);
    OK(!rename("b", "d/b") && has("d/b", "two") && !rename("d/b", "./b") && !rename("b", "b") && has("b", "two"));
    ERR(syscall(SYS_renameat2, AT_FDCWD, "b", AT_FDCWD, "a", 1), EEXIST);
    OK(!syscall(SYS_renameat2, AT_FDCWD, "b", AT_FDCWD, "c", 1) && has("c", "two") && mode("b") == -1);
    ERR(syscall(SYS_renameat2, AT_FDCWD, "none", AT_FDCWD, "a", 1), ENOENT);
    ERR(syscall(SYS_renameat2, AT_FDCWD, "c", AT_FDCWD, "a", 8), EINVAL);
    OK(!syscall(SYS_renameat2, AT_FDCWD, "c", AT_FDCWD, "a", 2) && has("a", "two") && has("c", "three"));
    /* modes the owner can't use, kept through it all */
    f = file("m", "kept", 0444);
    OK(f >= 0 && mode("m") == 0444 && !fstat(f, &s) && (s.st_mode & 07777) == 0444 && access("m", R_OK) == 0);
    OK(!link("m", "n") && mode("n") == 0444 && nlink("m") == 2 && !unlink("m") && mode("n") == 0444 && nlink("n") == 1 && has("n", "kept"));
    OK(fd_is(f, "/tmp/rn/m (deleted)") || fd_is(f, "/tmp/rn/n"));
    OK(!rename("n", "o") && mode("o") == 0444 && !fchmod(f, 0644) && mode("o") == 0644 && !chmod("o", 0400) && mode("o") == 0400);
    close(f);
    f = file("m", "x", 0); OK(mode("m") == 0 && !unlink("m") && !close(f));
    umask(077); f = file("m", "x", 0444); OK(mode("m") == 0400); umask(022); close(f); f = file("m2", "y", 0644);
    OK(!rename("m2", "m") && mode("m") == 0644 && has("m", "y")); close(f);
    ERR(link("m", "o"), EEXIST); ERR(link("none", "p"), ENOENT); ERR(link("d", "p"), EPERM);
    /* links by turns, and what each is then */
    OK(!link("m", "l1") && !link("l1", "l2") && nlink("m") == 3 && !chmod("l2", 0604) && mode("m") == 0604 && mode("l1") == 0604);
    OK(!rename("l1", "l2") && nlink("m") == 3 && mode("l1") == 0604 && !unlink("l1") && nlink("m") == 2);
    OK(!linkat(AT_FDCWD, "m", AT_FDCWD, "l3", 0) && nlink("l3") == 3 && !symlink("m", "sy") && !linkat(AT_FDCWD, "sy", AT_FDCWD, "l4", AT_SYMLINK_FOLLOW) && nlink("m") == 4);
    OK(!rename("sy", "sz") && readlink("sz", b, 9) == 1 && has("sz", "y"));
    /* over a file of the image, and of the image away */
    if (!stat("/etc/debian_version", &s)) {
        f = file("v", "mine", 0644); close(f);
        OK(!rename("v", "/etc/v") && !rename("/etc/v", "/etc/debian_version") && has("/etc/debian_version", "mine") && mode("/etc/v") == -1);
        OK(!rename("/etc/debian_version", "/etc/dv") && mode("/etc/debian_version") == -1 && has("/etc/dv", "mine"));
    }
    /* whose it is */
    pid_t k = fork();
    if (!k) {
        fails = 0;
        if (chdir("/tmp") || setgid(1000) || setuid(1000)) _exit(9);
        f = file("ua", "u", 0444);
        OK(uid("ua") == 1000 && mode("ua") == 0444 && !rename("ua", "ub") && uid("ub") == 1000 && mode("ub") == 0444 && !link("ub", "uc") && uid("uc") == 1000 && !unlink("ub") && uid("uc") == 1000 && mode("uc") == 0444);
        ERR(rename("/tmp/rn/m", "/tmp/um"), EACCES); ERR(rename("uc", "/tmp/rn/uc"), EACCES); ERR(link("uc", "/tmp/rn/uc"), EACCES); ERR(unlink("/tmp/rn/m"), EACCES);
        _exit(fails != 0);
    }
    OK(waitpid(k, &w, 0) == k && w == 0 && uid("/tmp/uc") == 1000);
    f = file("/tmp/ro", "r", 0644); close(f);
    k = fork(); if (!k) { fails = 0; if (chdir("/tmp") || setgid(1000) || setuid(1000)) _exit(9); ERR(rename("ro", "ro2"), EPERM); ERR(rename("uc", "ro"), EPERM); _exit(fails != 0); }
    OK(waitpid(k, &w, 0) == k && w == 0);
    OK(!rename("/tmp/uc", "/tmp/rn/uc") && uid("uc") == 1000 && mode("uc") == 0444);
    f = file("r2", "root", 0644); close(f); OK(!rename("r2", "uc") && uid("uc") == 0 && mode("uc") == 0644);
    /* seen from another process at once, and after many */
    for (int i = 0; i < 500; i++) { f = file("p.tmp", "abc", 0644); close(f); if (rename("p.tmp", "p") || stat("p", &s) || s.st_uid || !has("p", "abc") || !stat("p.tmp", &t)) { OK(!"over and over"); break; } }
    k = fork(); if (!k) { _exit(!has("p", "abc") || mode("p") != 0644); } OK(waitpid(k, &w, 0) == k && w == 0);
    pthread_t th[6]; for (long i = 0; i < 6; i++) pthread_create(&th[i], 0, spins, (void*)i); for (int i = 0; i < 6; i++) pthread_join(th[i], 0);
    /* a program put in another's place runs */
    f = file("s1", "#!/bin/sh\nexit 3\n", 0755); close(f); f = file("s2", "#!/bin/sh\nexit 4\n", 0755); close(f);
    OK(WEXITSTATUS(system("./s1")) == 3 && !rename("s2", "s1") && WEXITSTATUS(system("./s1")) == 4);
    /* shared memory, and what it says in maps */
    for (int i = 0; i < 100; i++) { int* q = mmap(0, 65536, 3, MAP_SHARED | MAP_ANONYMOUS, -1, 0); if (q == MAP_FAILED || *q) { OK(!"map"); break; } *q = 7; k = i ? 1 : fork(); if (!k) { *q = 9; _exit(0); } if (!i) { waitpid(k, 0, 0); OK(*q == 9); } munmap(q, 65536); }
    f = open("p", O_RDWR); char* q = mmap(0, 4096, 3, MAP_SHARED, f, 0); OK(q != MAP_FAILED && (q[0] = 'Z') && has("p", "Zbc"));
    ERR((long)mmap(0, 4096, 3, MAP_SHARED, 999, 0), EBADF); ERR((long)mmap(0, 0, 3, MAP_SHARED | MAP_ANONYMOUS, -1, 0), EINVAL);
    /* directories: removed, made again, and other things in their place */
    OK(!mkdir("e", 0755) && !mkdir("e/f", 0755) && !close(file("e/f/x", "x", 0644)));
    ERR(rmdir("e/f"), ENOTEMPTY); ERR(rmdir("e/f/x"), ENOTDIR); ERR(rmdir("e/none"), ENOENT); ERR(unlink("e/f"), EISDIR); ERR(rmdir("/proc"), EBUSY); ERR(rmdir("e/f/."), EINVAL);
    for (int i = 0; i < 200; i++) if (mkdir("e/g", 0755) || stat("e/g", &s) || !S_ISDIR(s.st_mode) || rmdir("e/g") || !stat("e/g", &s)) { OK(!"dirs over and over"); break; }
    OK(!unlink("e/f/x") && !stat("e/f", &s) && !rmdir("e/f") && stat("e/f", &s) && stat("e/f/x", &s) && errno == ENOENT);
    OK(!close(file("e/f", "now a file", 0644))); ERR(stat("e/f/x", &s), ENOTDIR); ERR(open("e/f/x", O_CREAT | O_RDWR, 0644), ENOTDIR);
    OK(!unlink("e/f") && !mkdir("e/t", 0755) && !close(file("e/t/x", "there", 0644)) && !mkdir("e/f", 0755) && !rmdir("e/f") && !symlink("t", "e/f") && has("e/f/x", "there") && !lstat("e/f", &s) && S_ISLNK(s.st_mode));
    /* closed when it is made again: to others from then on */
    int go[2], ok[2]; char c; OK(!pipe(go) && !pipe(ok) && !mkdir("/tmp/sh", 0755) && !close(file("/tmp/sh/x", "x", 0644)));
    k = fork(); if (!k) { if (setgid(1000) || setuid(1000)) _exit(9); for (int i = 0; i < 9; i++) if (stat("/tmp/sh/x", &s)) _exit(1); if (write(ok[1], "x", 1) != 1 || read(go[0], &c, 1) != 1) _exit(2); _exit(!stat("/tmp/sh/x", &s) || errno != EACCES); }
    OK(read(ok[0], &c, 1) == 1 && !unlink("/tmp/sh/x") && !rmdir("/tmp/sh") && !mkdir("/tmp/sh", 0700) && !close(file("/tmp/sh/x", "x", 0644)) && write(go[1], "x", 1) == 1);
    OK(waitpid(k, &w, 0) == k && w == 0);
    /* an owner goes with its directory */
    OK(!mkdir("ow", 0755) && !chown("ow", 5, 6) && uid("ow") == 5 && !rmdir("ow") && !mkdir("ow", 0755) && uid("ow") == 0);
    /* a program's own, removed under its feet */
    OK(!mkdir("feet", 0755) && !chdir("feet") && !rmdir("../feet") && !getcwd(b, 256) && errno == ENOENT); ERR(open("x", O_CREAT | O_RDWR, 0644), ENOENT); OK(!chdir("/tmp/rn"));
    if (!stat("/usr/share/doc", &s)) { ERR(rmdir("/usr/share/doc"), ENOTEMPTY); }
    puts(fails ? "names: failed" : "names: all good");
    return fails != 0;
}
