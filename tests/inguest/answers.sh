#!/bin/bash
# answers.sh LINUXITY ROOT: what sandboxes ask the kernel, and go by the answer
# of: Chromium's and Electron's (threads counted by the links of /proc/self/task,
# a chroot made by a helper with CLONE_FS, /proc/1/exe in a pid namespace,
# dumpable), bwrap's (names that are there on a read-only mount) and polkit's
# (whose a pidfd is).
set -u
L=$1; R=$2
d=$(mktemp -d)
cat > "$d/t.c" <<'EOF'
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/ucontext.h>
#include <sys/un.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/wait.h>
#include <unistd.h>
static int fails;
#define OK(c) do { if (!(c)) { fails++; printf("FAIL line %d: %s (%s)\n", __LINE__, #c, strerror(errno)); } } while (0)
#define ERR(c, e) do { errno = 0; const long r_ = (long)(c); if (r_ != -1 || errno != (e)) { fails++; \
    printf("FAIL line %d: %s: %ld %s, not %s\n", __LINE__, #c, r_, strerror(errno), strerror(e)); } } while (0)
static void* rest(void* a) { pause(); return a; }
static long links(const char* p) { struct stat s = {0}; return stat(p, &s) ? -1 : (long)s.st_nlink; }
static int jail(void* a) { (void)a; _exit(chroot("/proc/self/fdinfo/") || chdir("/")); }
static void in_child(void (*f)(void)) {
    int w;
    fflush(stdout);
    pid_t p = fork();
    if (!p) { fails = 0; f(); fflush(stdout); _exit(fails != 0); }
    OK(waitpid(p, &w, 0) == p && w == 0);
}
static void chroots(void) {
    char* s = malloc(65536);
    int w = -1;
    pid_t c = clone(jail, s + 65536, CLONE_VM | CLONE_VFORK | CLONE_FS | SIGCHLD, 0);
    OK(c > 0 && waitpid(c, &w, 0) == c && w == 0);
    OK(open("/etc/passwd", O_RDONLY) < 0);
}
static void in_a_pid_namespace(void) {
    char me[256] = {0}, one[256] = {0};
    int w;
    OK(readlink("/proc/self/exe", me, 255) > 0);
    pid_t p = syscall(SYS_clone, CLONE_NEWUSER | CLONE_NEWPID | SIGCHLD, 0, 0, 0, 0);
    if (!p) _exit(getpid() != 1 || readlink("/proc/1/exe", one, 255) <= 0 || strcmp(me, one));
    OK(p > 0 && waitpid(p, &w, 0) == p && w == 0);
}
static void read_only(void) {
    OK(!unshare(CLONE_NEWNS) && !mount(0, "/", 0, MS_REC | MS_PRIVATE, 0) && !mount("t", "/tmp", "tmpfs", 0, 0));
    OK(!mkdir("/tmp/usr", 0755) && !mount("/usr", "/tmp/usr", 0, MS_BIND | MS_REC, 0));
    OK(!mount("none", "/tmp/usr", 0, MS_REMOUNT | MS_BIND | MS_RDONLY, 0));
    ERR(mkdir("/tmp/usr/share", 0755), EEXIST);
    ERR(mkdir("/tmp/usr", 0755), EEXIST);
    ERR(mkdir("/tmp/usr/new", 0755), EROFS);
    ERR(mkdir("/tmp/usr/no/new", 0755), ENOENT);
    OK(open("/tmp/usr/bin/env", O_CREAT | O_RDONLY, 0644) >= 0);
    ERR(open("/tmp/usr/bin/env", O_CREAT | O_EXCL, 0644), EEXIST);
    ERR(open("/tmp/usr/new", O_CREAT, 0644), EROFS);
    ERR(open("/tmp/usr/bin/env", O_WRONLY), EROFS);
    ERR(symlink("a", "/tmp/usr/bin/env"), EEXIST);
    ERR(link("/tmp/usr/bin/env", "/tmp/usr/bin/sh"), EEXIST);
    ERR(mknod("/tmp/usr/bin/env", S_IFREG, 0), EEXIST);
    ERR(rename("/tmp/usr/bin/env", "/tmp/usr/moved"), EROFS);
    ERR(rename("/tmp/usr/no", "/tmp/usr/moved"), EROFS);
    ERR(unlink("/tmp/usr/no"), EROFS);
    ERR(rmdir("/tmp/usr/no"), EROFS);
    OK(!access("/usr/bin/env", X_OK));
    OK(!mount("/etc/passwd", "/tmp/usr/bin/env", 0, MS_BIND, 0));
}
/* what a program was run as (AT_EXECFN), wherever on a page its stack begins */
static void own_name(void) {
    char pad[4200] = "PAD=";
    for (int i = 0; i < 300; i++) {
        int w;
        memset(pad + 4, 'x', i * 14);
        pad[4 + i * 14] = 0;
        fflush(stdout);
        pid_t p = vfork();
        if (!p) { execle("/fps/t", "another", "name", (char*)0, (char*[]){pad, 0}); _exit(9); }
        if (waitpid(p, &w, 0) != p || w != 0) { OK(!"a program's own name"); return; }
    }
}
/* a file by a descriptor of it: the caller's, and no other file */
static void by_fd(void) {
    char p[64];
    struct stat s, n;
    OK(!mkdir("/tmp/dir", 0755) || errno == EEXIST);
    for (int i = 0; i < 6; i++) {
        const int fd = open("/tmp/dir", i & 1 ? O_PATH : O_RDONLY);
        snprintf(p, sizeof p, i & 2 ? "/dev/fd/%d" : "/proc/self/fd/%d", fd);
        OK(!chmod(p, 0700 + i) && !fstat(fd, &s) && (s.st_mode & 07777) == 0700 + i);
        OK(!chown(p, 40 + i, 50) && !fstat(fd, &s) && s.st_uid == 40 + (uid_t)i);
        OK(!access(p, R_OK) && !stat("/dev/null", &n) && (n.st_mode & 07777) == 0666 && n.st_uid == 0);
        snprintf(p, sizeof p, "/proc/self/fd/%d/below", fd);
        OK(!mkdir(p, 0755) && !chmod(p, 0711) && !rename(p, "/tmp/dir/moved") && !stat("/tmp/dir/moved", &s) && (s.st_mode & 0777) == 0711 && !rmdir("/tmp/dir/moved"));
    }
    const int gone = open("/tmp/twin", O_CREAT | O_RDWR, 0644);
    unlink("/tmp/twin");
    close(open("/tmp/twin", O_CREAT | O_RDWR, 0600));
    snprintf(p, sizeof p, "/proc/self/fd/%d", gone);
    OK(!chmod(p, 0755) && !stat("/tmp/twin", &s) && (s.st_mode & 0777) == 0600 && !fstat(gone, &s) && (s.st_mode & 0777) == 0755);
}
/* one file, three names: its mode and owner are one, set through any of them */
static void linked(void) {
    struct stat s;
    OK(!mkdir("/tmp/ln", 0755));
    const int f = open("/tmp/ln/a;1", O_CREAT | O_EXCL | O_WRONLY, 0200);
    OK(f >= 0 && !link("/tmp/ln/a;1", "/tmp/ln/b;1") && !link("/tmp/ln/a;1", "/tmp/ln/c"));
    OK(!rename("/tmp/ln/a;1", "/tmp/ln/a") && !fchown(f, 7, 8) && !fchmod(f, 0640) && !rename("/tmp/ln/b;1", "/tmp/ln/b"));
    for (const char* n = "abc"; *n; n++) {
        char p[16];
        snprintf(p, sizeof p, "/tmp/ln/%c", *n);
        OK(!stat(p, &s) && (s.st_mode & 07777) == 0640 && s.st_uid == 7 && s.st_gid == 8);
    }
    OK(!chmod("/tmp/ln/b", 0444) && !stat("/tmp/ln/c", &s) && (s.st_mode & 07777) == 0444);
    OK(!unlink("/tmp/ln/c") && close(open("/tmp/ln/c", O_CREAT | O_WRONLY, 0600)) == 0 && !chmod("/tmp/ln/a", 0755));
    OK(!stat("/tmp/ln/c", &s) && (s.st_mode & 07777) == 0600);
}
/* a program started through a link has its own directory for $ORIGIN */
static void origin(void) {
    int w;
    pid_t p = fork();
    if (!p) { execl("/fps/link/o", "a name", (char*)0); _exit(9); }
    OK(waitpid(p, &w, 0) == p && w == 0);
}
/* a file mounted and then removed is still there where it is mounted (bwrap --ro-bind-data) */
static void removed_source(void) {
    char b[16] = {0};
    struct stat s;
    OK(!unshare(CLONE_NEWNS) && !mount(0, "/", 0, MS_REC | MS_PRIVATE, 0) && !mount("t", "/tmp", "tmpfs", 0, 0));
    for (int i = 0; i < 2; i++) {
        int f = open("/tmp/data", O_CREAT | O_EXCL | O_RDWR, 0600);
        OK(f >= 0 && write(f, i ? "second" : "first!", 6) == 6 && !fchmod(f, 0444) && !close(f));
        const char* at = i ? "/tmp/b" : "/tmp/a";
        close(open(at, O_CREAT | O_RDWR, 0644));
        OK(!mount("/tmp/data", at, 0, MS_BIND, 0) && !mount("none", at, 0, MS_REMOUNT | MS_BIND | MS_RDONLY, 0));
        OK(!unlink("/tmp/data"));
        ERR(stat("/tmp/data", &s), ENOENT);
    }
    int f = open("/tmp/a", O_RDONLY);
    OK(f >= 0 && read(f, b, 6) == 6 && !strcmp(b, "first!") && !fstat(f, &s) && (s.st_mode & 07777) == 0444);
    f = open("/tmp/b", O_RDONLY);
    OK(f >= 0 && read(f, b, 6) == 6 && !strcmp(b, "second"));
    OK(!umount2("/tmp/a", MNT_DETACH) && !stat("/tmp/a", &s) && s.st_size == 0);
    /* the same by a user, for whom it has an owner */
    int w;
    pid_t p = fork();
    if (!p) {
        if (setgid(1000) || setuid(1000)) _exit(1);
        f = open("/tmp/mine", O_CREAT | O_EXCL | O_RDWR, 0600);
        if (f < 0 || write(f, "mine", 4) != 4) _exit(2);
        _exit(0);
    }
    OK(waitpid(p, &w, 0) == p && w == 0);
    close(open("/tmp/c", O_CREAT | O_RDWR, 0644));
    OK(!mount("/tmp/mine", "/tmp/c", 0, MS_BIND, 0) && !unlink("/tmp/mine"));
    p = fork();
    if (!p) {
        if (setgid(1000) || setuid(1000)) _exit(1);
        memset(b, 0, sizeof b);
        f = open("/tmp/c", O_RDONLY);
        _exit(f < 0 || read(f, b, 4) != 4 || strcmp(b, "mine") || fstat(f, &s) || s.st_uid != 1000);
    }
    OK(waitpid(p, &w, 0) == p && w == 0);
}
/* the same where the root is a tmpfs by then, as bwrap's is */
static void removed_below_a_new_root(void) {
    struct stat s;
    int w;
    OK(!unshare(CLONE_NEWNS) && !mount(0, "/", 0, MS_REC | MS_PRIVATE, 0) && !mount("t", "/tmp", "tmpfs", 0, 0));
    OK(!mkdir("/tmp/old", 0755) && !syscall(SYS_pivot_root, "/tmp", "/tmp/old") && !chdir("/"));
    pid_t p = fork();
    if (!p) {
        if (setgid(1000) || setuid(1000)) _exit(1);
        const int f = open("/mine", O_CREAT | O_EXCL | O_RDWR, 0600);
        _exit(f < 0 || write(f, "mine", 4) != 4);
    }
    OK(waitpid(p, &w, 0) == p && w == 0);
    close(open("/c", O_CREAT | O_RDWR, 0644));
    OK(!mount("/mine", "/c", 0, MS_BIND, 0) && !unlink("/mine") && !stat("/c", &s) && s.st_uid == 1000 && s.st_size == 4);
    p = fork();
    if (!p) _exit(setgid(1000) || setuid(1000) || open("/c", O_RDONLY) < 0);
    OK(waitpid(p, &w, 0) == p && w == 0);
}
/* a filter of the program's own that answers a call with a signal, for its
   handler to do the call: how Firefox's sandbox opens files */
static volatile int trapped, told;
static void on_sys(int sig, siginfo_t* si, void* ctx) {
    ucontext_t* const u = ctx;
    (void)sig;
    trapped++;
    told = si->si_errno;
    const long say = si->si_syscall == SYS_openat ? 4242 : -EXDEV;
#if defined(__x86_64__)
    u->uc_mcontext.gregs[REG_RAX] = say;
#else
    u->uc_mcontext.regs[0] = say;
#endif
}
static void* asks(void* a) { return (void*)(syscall(SYS_openat, AT_FDCWD, "/etc/passwd", O_RDONLY) == 4242 ? 0L : 1L); }
static void own_filter(void) {
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_openat, 3, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getppid, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_mkdirat, 2, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP | 7),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOTBLK),
    };
    struct sock_fprog p = {sizeof f / sizeof *f, f};
    struct sigaction sa = {.sa_sigaction = on_sys, .sa_flags = SA_SIGINFO | SA_NODEFER};
    pthread_t t;
    void* bad = (void*)1;
    int w;
    alarm(20);      /* (made again for ever, before) */
    OK(!sigaction(SIGSYS, &sa, 0) && !prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) && !prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &p));
    OK(syscall(SYS_openat, AT_FDCWD, "/etc/passwd", O_RDONLY) == 4242 && trapped == 1 && told == 7);
    ERR(syscall(SYS_getppid), EXDEV);
    ERR(syscall(SYS_mkdirat, AT_FDCWD, "/tmp/never", 0755), ENOTBLK);
    OK(getpid() > 0 && trapped == 2);
    OK(!pthread_create(&t, 0, asks, 0) && !pthread_join(t, &bad) && !bad && trapped == 3);
    const pid_t k = fork();
    if (!k) _exit(asks(0) != 0 || trapped != 4);
    OK(waitpid(k, &w, 0) == k && w == 0);
}
/* the handler for that signal is still there after a call the host refuses
   (LINUXITY_TEST_HOST_REFUSES), made with everything blocked, as glibc starts
   its threads: the kernel takes it away then */
static void keeps_handler(void) {
#if defined(__x86_64__)
    static const long calls[] = {SYS_access, SYS_getpgrp, SYS_dup2};
#else
    static const long calls[] = {SYS_set_robust_list, SYS_rseq, SYS_setfsuid};
#endif
    struct sigaction sa = {.sa_sigaction = on_sys, .sa_flags = SA_SIGINFO}, now;
    sigset_t all, m;
    sigfillset(&all);
    for (int i = 0; i < 3; i++) {
        OK(!sigaction(SIGSYS, &sa, 0) && !sigprocmask(SIG_SETMASK, &all, 0));
        syscall(calls[i], 0L, 0L, 0L, 0L);
        OK(!sigaction(SIGSYS, 0, &now) && now.sa_sigaction == on_sys);
        OK(!sigprocmask(SIG_SETMASK, 0, &m) && sigismember(&m, SIGSYS));
    }
}
/* /proc/<pid>/root: what that process has mounted, not the caller; and from
   a user namespace there is no looking into one outside */
static void other_root(void) {
    int up[2], hold[2], w;
    char p[64], b[8] = {0};
    struct stat s;
    OK(!pipe(up) && !pipe(hold));
    const pid_t k = fork();
    if (!k) {
        close(hold[1]);
        if (unshare(CLONE_NEWNS) || mount(0, "/", 0, MS_REC | MS_PRIVATE, 0) || mount("t", "/tmp", "tmpfs", 0, 0) || mkdir("/tmp/in", 0755)) _exit(1);
        const int f = open("/tmp/in/there", O_CREAT | O_RDWR, 0644);
        if (write(f, "seen", 4) != 4 || chdir("/tmp/in")) _exit(2);
        write(up[1], "x", 1);
        _exit(read(hold[0], b, 1) != 0);
    }
    close(hold[0]);
    OK(read(up[0], b, 1) == 1);
    snprintf(p, sizeof p, "/proc/%d/root", k);
    const int r = open(p, O_RDONLY | O_DIRECTORY);
    const int f = openat(r, "tmp/in/there", O_RDONLY);
    OK(r >= 0 && f >= 0 && read(f, b, 4) == 4 && !strcmp(b, "seen"));
    ERR(stat("/tmp/in/there", &s), ENOENT);
    snprintf(p, sizeof p, "/proc/%d/cwd/there", k);
    OK(!stat(p, &s) && s.st_size == 4);
    snprintf(p, sizeof p, "/proc/%d/root/tmp/in/there", k);
    OK(!stat(p, &s) && s.st_size == 4);
    const pid_t o = fork();
    if (!o) _exit(unshare(CLONE_NEWUSER) || open(p, O_RDONLY) >= 0);
    OK(waitpid(o, &w, 0) == o && w == 0);
    close(hold[1]);
    OK(waitpid(k, &w, 0) == k && w == 0);
}
/* a namespace's file: what it is, and mounted, by this /proc or another */
static void ns_files(void) {
    struct stat n, s;
    char l[64] = {0};
    OK(!unshare(CLONE_NEWNS | CLONE_NEWUTS) && !mount(0, "/", 0, MS_REC | MS_PRIVATE, 0) && !mount("t", "/tmp", "tmpfs", 0, 0));
    OK(!mkdir("/tmp/old", 0755) && !mount("/", "/tmp/old", 0, MS_BIND | MS_REC, 0));
    close(open("/tmp/a", O_CREAT | O_RDWR, 0644));
    close(open("/tmp/b", O_CREAT | O_RDWR, 0644));
    OK(readlink("/proc/self/ns/uts", l, 63) > 0 && !stat("/proc/self/ns/uts", &n) && n.st_ino == strtoul(l + 5, 0, 10));
    OK(!mount("/proc/self/ns/uts", "/tmp/a", 0, MS_BIND, 0) && !stat("/tmp/a", &s) && s.st_ino == n.st_ino && S_ISREG(s.st_mode));
    OK(!mount("/tmp/old/proc/self/ns/uts", "/tmp/b", 0, MS_BIND, 0) && !stat("/tmp/b", &s) && s.st_ino == n.st_ino);
    OK(!sethostname("inner", 5) && !unshare(CLONE_NEWUTS) && !sethostname("other", 5));
    const int f = open("/tmp/a", O_RDONLY);
    OK(f >= 0 && !setns(f, CLONE_NEWUTS) && !gethostname(l, 63) && !strcmp(l, "inner"));
    OK(!umount2("/tmp/a", 0) && !stat("/tmp/a", &s) && s.st_ino != n.st_ino);
}
/* a link, opened without following it */
static void not_followed(void) {
    OK(!mkdir("/tmp/nf", 0755) && !chdir("/tmp/nf") && !mkdir("dir", 0755) && !symlink("dir", "todir") && !symlink("none", "dangling"));
    ERR(open("todir", O_NOFOLLOW), ELOOP);
    ERR(open("todir", O_NOFOLLOW | O_DIRECTORY), ENOTDIR);
    ERR(open("dangling", O_NOFOLLOW | O_DIRECTORY), ENOTDIR);
    ERR(open("todir", O_NOFOLLOW | O_DIRECTORY | O_PATH), ENOTDIR);
    OK(open("todir", O_NOFOLLOW | O_PATH) >= 0 && open("dir", O_NOFOLLOW | O_DIRECTORY) >= 0);
}
/* a call site that can't be patched while another thread runs (its five bytes
   lie across two words): each call is answered all the same */
static void crooked_site(void) {
#if defined(__x86_64__)
    char b[256];
    pthread_t t;
    long first = 0;
    OK(!pthread_create(&t, 0, rest, 0));
    for (int i = 0; i < 80; i++) {
        long r = SYS_readlink;
        __asm__ volatile(".balign 8\n nop\n nop\n nop\n nop\n nop\n movl $255, %%edx\n syscall"
                         : "+a"(r) : "D"("/proc/self/exe"), "S"(b) : "rdx", "rcx", "r11", "memory");
        if (!i) first = r;
        if (r <= 0 || r != first) { errno = -r; OK(!"a call from a crooked site"); return; }
    }
#endif
}
/* what the in-guest handler says by itself, where it must still say what the
   kernel would */
static void* number(void* seen) {
    char p[64];
    struct stat s;
    const int t = (int)syscall(SYS_gettid);
    snprintf(p, sizeof p, "/proc/self/task/%d", t);
    if (t == getpid() || stat(p, &s)) __atomic_fetch_add((int*)seen, 1, __ATOMIC_RELAXED);
    return 0;
}
static void answered_here(void) {
    struct stat s;
    char b[256], c[256];
    int wrong = 0, p[2];
    pthread_t t;
    /* threads by their numbers, more of them than are kept */
    for (int i = 0; i < 600; i++) if (!pthread_create(&t, 0, number, &wrong)) pthread_join(t, 0);
    OK(!wrong && syscall(SYS_gettid) == getpid());
    ERR(syscall(SYS_statfs, "/sys/fs/selinux", b), ENOENT);
    ERR(syscall(SYS_statfs, "/etc/passwd/no", b), ENOTDIR);
    OK(!syscall(SYS_statfs, "/", b));
    /* an owner given, and given again */
    int f = open("/fps/own", O_CREAT | O_EXCL | O_RDWR, 0644);
    OK(f >= 0 && !fchown(f, 0, 0) && !fchown(f, 5, 6) && !fchown(f, -1, -1) && !fstat(f, &s) && s.st_uid == 5 && s.st_gid == 6);
    OK(!fchmod(f, 04755) && !fchown(f, 5, 6) && !fstat(f, &s) && (s.st_mode & 07777) == 0755);
    ERR(fchown(open("/fps/own", O_PATH), 5, 6), EBADF);
    /* a file whose name has gone to a link, then to nobody */
    OK(write(f, "abc", 3) == 3 && !unlink("/fps/own") && !symlink("/etc/passwd", "/fps/own"));
    OK(!fstat(f, &s) && S_ISREG(s.st_mode) && s.st_size == 3 && !unlink("/fps/own"));
    OK(!mkfifo("/fps/own", 0600) && !fstat(f, &s) && S_ISREG(s.st_mode) && s.st_size == 3 && !unlink("/fps/own"));
    /* in a mount's own root, and the root itself */
    OK(!chdir("/fps") && getcwd(b, sizeof b) && !strcmp(b, "/fps") && !stat("/fps", &s) && S_ISDIR(s.st_mode));
    f = open("/proc/filesystems", O_RDONLY);
    OK(f >= 0 && read(f, b, 64) == 64 && !lseek(f, 0, SEEK_SET) && read(f, c, 64) == 64 && !memcmp(b, c, 64));
    OK(!fstat(f, &s) && S_ISREG(s.st_mode) && !s.st_uid && open("/proc/filesystems", O_WRONLY) < 0);
    OK(!pipe(p) && !fstat(p[0], &s) && S_ISFIFO(s.st_mode) && !s.st_uid && !s.st_gid);
    /* a file that is mounted somewhere is not to be removed */
    close(open("/fps/kept", O_CREAT | O_RDWR, 0644));
    close(open("/tmp/on", O_CREAT | O_RDWR, 0644));
    OK(!mount("/fps/kept", "/tmp/on", 0, MS_BIND, 0));
    ERR(unlink("/tmp/on"), EBUSY);
    OK(!umount2("/tmp/on", 0) && !unlink("/tmp/on") && !unlink("/fps/kept"));
}
/* a socket through a link to where it is mounted, as in Flatpak's sandbox */
static void linked_socket(void) {
    struct sockaddr_un a = {.sun_family = AF_UNIX, .sun_path = "/tmp/real"}, l = {.sun_family = AF_UNIX, .sun_path = "/tmp/run/user/s"};
    OK(!unshare(CLONE_NEWNS) && !mount(0, "/", 0, MS_REC | MS_PRIVATE, 0) && !mount("t", "/tmp", "tmpfs", 0, 0));
    OK(!mkdir("/tmp/run", 0755) && !mkdir("/tmp/run/user", 0755) && !mkdir("/tmp/run/other", 0755));
    const int s = socket(AF_UNIX, SOCK_STREAM, 0), c = socket(AF_UNIX, SOCK_STREAM, 0), d = socket(AF_UNIX, SOCK_STREAM, 0);
    OK(!bind(s, (struct sockaddr*)&a, sizeof a) && !listen(s, 4));
    close(open("/tmp/run/other/s", O_CREAT | O_RDWR, 0644));
    OK(!mount("/tmp/real", "/tmp/run/other/s", 0, MS_BIND, 0) && !symlink("../other/s", "/tmp/run/user/s"));
    OK(!connect(c, (struct sockaddr*)&l, sizeof l));
    OK(!unlink("/tmp/run/user/s") && !symlink("../other/none", "/tmp/run/user/s"));
    ERR(connect(d, (struct sockaddr*)&l, sizeof l), ENOENT);
}
/* shared memory opened again by its fd, to read: Firefox's processes hand it
   to each other so (also where the host lets nobody open one again) */
static void memory_again(void) {
    char p[64];
    const int m = memfd_create("shared", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    OK(m >= 0 && !ftruncate(m, 4096) && pwrite(m, "seen", 5, 0) == 5);
    snprintf(p, sizeof p, "/proc/self/fd/%d", m);
    const int r = open(p, O_RDONLY | O_CLOEXEC), k = open(p, O_RDONLY);
    OK(r >= 0 && r != m && k >= 0 && k != r);
    OK((fcntl(r, F_GETFD) & FD_CLOEXEC) && !(fcntl(k, F_GETFD) & FD_CLOEXEC));
    OK(!fcntl(m, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW) && (fcntl(r, F_GET_SEALS) & F_SEAL_SHRINK));
    const char* at = mmap(0, 4096, PROT_READ, MAP_SHARED, r, 0);
    OK(at != MAP_FAILED && !strcmp(at, "seen"));
    close(m);
    OK(!strcmp(at, "seen") && lseek(r, 0, SEEK_END) == 4096);
}
static void proc_elsewhere(void) {
    char p[64], l[256] = {0};
    OK(!unshare(CLONE_NEWNS) && !mount(0, "/", 0, MS_REC | MS_PRIVATE, 0) && !mount("t", "/tmp", "tmpfs", 0, 0));
    OK(!mkdir("/tmp/old", 0755) && !mkdir("/tmp/usr", 0755));
    OK(!mount("/", "/tmp/old", 0, MS_BIND | MS_REC, 0) && !mount("/usr", "/tmp/usr", 0, MS_BIND | MS_REC, 0));
    snprintf(p, sizeof p, "/tmp/old/proc/self/fd/%d", open("/tmp/usr", O_PATH));
    OK(readlink(p, l, 255) > 0 && !strcmp(l, "/tmp/usr"));
    /* a limit of a user namespace's own, set through there: bwrap --disable-userns */
    pid_t k = fork();
    if (!k) {
        if (unshare(CLONE_NEWUSER)) _exit(1);
        const int f = open("/tmp/old/proc/sys/user/max_user_namespaces", O_RDWR);
        if (f < 0 || write(f, "1", 1) != 1 || close(f)) _exit(2);
        if (unshare(CLONE_NEWUSER)) _exit(3);
        const pid_t n = fork();
        if (!n) _exit(unshare(CLONE_NEWUSER) == 0 || errno != ENOSPC);
        int w;
        _exit(waitpid(n, &w, 0) == n && w == 0 ? 0 : 4);
    }
    int w;
    OK(waitpid(k, &w, 0) == k && w == 0);
}
/* where a process is, and names with dots and slashes in them */
static int same(const char* a, const char* b);
static int goes(void* to) { _exit(chdir(to) != 0); }
static int goes_alone(void* to) { _exit(unshare(CLONE_FS) || chdir(to) || !same("w", "/tmp/w")); }
static void* goes_too(void* to) { return (void*)(long)chdir(to); }
static int is_at(const char* p) { char b[256]; return getcwd(b, sizeof b) && !strcmp(b, p); }
static int same(const char* a, const char* b) {
    struct stat s, t;
    return !stat(a, &s) && !stat(b, &t) && s.st_ino == t.st_ino && s.st_dev == t.st_dev;
}
static void moves_about(void) {
    struct stat s;
    char b[256], p[64];
    int w, f, go[2], ok[2];
    void* r;
    pthread_t t;
    umask(022);
    OK(!mkdir("/tmp/w", 0755) && !mkdir("/tmp/w/a", 0755) && !mkdir("/tmp/w/a/b", 0755) && !symlink("a/b", "/tmp/w/l"));
    close(open("/tmp/w/f", O_CREAT | O_RDWR, 0644));
    /* the directory, not the link to it; ".." from there */
    OK(!chdir("/tmp/w/l") && is_at("/tmp/w/a/b") && same("..", "/tmp/w/a") && same(".", "/tmp/w/a/b") && same("../../f", "/tmp/w/f"));
    OK(!chdir("..") && is_at("/tmp/w/a") && !chdir("./b/.") && is_at("/tmp/w/a/b") && !chdir("../..//") && is_at("/tmp/w"));
    OK(same("l/..", "a") && same("l/../b", "a/b") && same("a//b/", "a/b") && same("/tmp/w/l/../../f", "f") && same("/../../tmp/./w", "."));
    OK(!lstat("l", &s) && S_ISLNK(s.st_mode) && !lstat("l/", &s) && S_ISDIR(s.st_mode) && !lstat("l/.", &s) && S_ISDIR(s.st_mode));
    ERR(stat("f/", &s), ENOTDIR);
    ERR(stat("f/.", &s), ENOTDIR);
    ERR(stat("f/..", &s), ENOTDIR);
    ERR(stat("none/.", &s), ENOENT);
    ERR(stat("none/../f", &s), ENOENT);
    ERR(open("none/", O_CREAT | O_RDWR, 0644), EISDIR);
    ERR(unlink("f/"), ENOTDIR);
    ERR(unlink("l/"), ENOTDIR);
    ERR(unlink("a/"), EISDIR);
    ERR(unlink("none/"), ENOENT);
    ERR(rename("f/", "g"), ENOTDIR);
    ERR(rename("f", "g/"), ENOTDIR);
    OK(!mkdir("n/", 0755) && !stat("n", &s));
    ERR(mkdir("n/.", 0755), EEXIST);
    ERR(rmdir("n/."), EINVAL);
    ERR(readlink("l/", b, sizeof b), EINVAL);
    ERR(readlink("l/.", b, sizeof b), EINVAL);
    ERR(readlink("f/", b, sizeof b), ENOTDIR);
    ERR(readlink("none/", b, sizeof b), ENOENT);
    ERR(readlink("/proc/self/", b, sizeof b), EINVAL);
    OK(readlink("a/../l", b, sizeof b) == 3 && !rmdir("n/"));
    ERR(chdir("none"), ENOENT);
    ERR(chdir("f"), ENOTDIR);
    OK(is_at("/tmp/w"));
    f = open("l", O_RDONLY | O_DIRECTORY);
    OK(!fchdir(f) && is_at("/tmp/w/a/b") && readlink("/proc/self/cwd", b, sizeof b) == 10 && !memcmp(b, "/tmp/w/a/b", 10));
    ERR(fchdir(open("/tmp/w/f", O_RDONLY)), ENOTDIR);
    for (int i = 0; i < 300; i++) if (chdir("..") || !is_at("/tmp/w/a") || chdir("b")) { OK(!"back and forth"); break; }
    OK(is_at("/tmp/w/a/b"));
    /* a child is where its parent was, and goes its own way */
    OK(!pipe(go) && !pipe(ok) && !chdir("../b/.."));
    pid_t k = fork();
    if (!k) {
        if (!is_at("/tmp/w/a") || chdir("b")) _exit(1);
        if (write(ok[1], "x", 1) != 1 || read(go[0], b, 1) != 1) _exit(2);
        /* its directory has another name by now */
        close(open("new", O_CREAT | O_RDWR, 0644));
        _exit(!is_at("/tmp/w/z/b") || !same("new", "/tmp/w/z/b/new") || !same("../..", "/tmp/w"));
    }
    snprintf(p, sizeof p, "/proc/%d/cwd", k);
    OK(read(ok[0], b, 1) == 1 && is_at("/tmp/w/a") && readlink(p, b, sizeof b) == 10 && !memcmp(b, "/tmp/w/a/b", 10));
    OK(!rename("/tmp/w/a", "/tmp/w/z") && is_at("/tmp/w/z") && same("b", "/tmp/w/z/b") && write(go[1], "x", 1) == 1);
    OK(waitpid(k, &w, 0) == k && w == 0);
    /* one cwd between two: a thread, and a process */
    OK(!pthread_create(&t, 0, goes_too, "b") && !pthread_join(t, &r) && !r && is_at("/tmp/w/z/b"));
    char* st = malloc(65536);
    k = clone(goes, st + 65536, CLONE_FS | SIGCHLD, "/tmp/w");
    OK(k > 0 && waitpid(k, &w, 0) == k && w == 0 && is_at("/tmp/w") && same("z", "/tmp/w/z") && !chdir("z") && is_at("/tmp/w/z"));
    /* gone from under it */
    k = clone(goes_alone, st + 65536, CLONE_FS | SIGCHLD, "/tmp");
    OK(k > 0 && waitpid(k, &w, 0) == k && w == 0 && is_at("/tmp/w/z") && same("b", "/tmp/w/z/b"));
    OK(!mkdir("/tmp/w/g", 0755) && !chdir("/tmp/w/g") && !rmdir("/tmp/w/g"));
    OK(!getcwd(b, sizeof b) && errno == ENOENT);
    OK(!chdir("..") && is_at("/tmp/w"));
    /* closed to who asks */
    OK(!mkdir("shut", 0700) && !mkdir("shut/in", 0755));
    k = fork();
    if (!k) {
        if (setuid(1000)) _exit(1);
        if (!chdir("shut") || errno != EACCES || !is_at("/tmp/w")) _exit(2);
        if (!stat("shut/..", &s) || errno != EACCES) _exit(3);
        if (!stat("shut/in/..", &s) || errno != EACCES) _exit(4);
        _exit(chdir("z/b") || !is_at("/tmp/w/z/b") || !same("../../f", "/tmp/w/f"));
    }
    OK(waitpid(k, &w, 0) == k && w == 0);
}
/* a process that signals itself: at once, from itself, and to the thread meant */
static volatile int got, from, code, whose, by;
static void take(int s, siginfo_t* i, void* c) { got = s; from = i->si_pid; code = i->si_code; whose = i->si_uid; by = (int)syscall(SYS_gettid); }
static volatile int stay = 1;
static void* waits(void* id) { __atomic_store_n((int*)id, (int)syscall(SYS_gettid), __ATOMIC_RELEASE); while (stay) sched_yield(); return 0; }
static sigjmp_buf out;
static void leaves(int s) { siglongjmp(out, s); }
static void to_itself(void) {
    struct sigaction a = {.sa_sigaction = take, .sa_flags = SA_SIGINFO};
    const int me = getpid();
    int w, id = 0;
    pthread_t t;
    OK(!sigaction(SIGUSR1, &a, 0) && !sigaction(SIGRTMAX, &a, 0));
    OK(!kill(me, SIGUSR1) && got == SIGUSR1 && from == me && code == SI_USER && whose == (int)getuid());
    got = 0;
    OK(!raise(SIGRTMAX) && got == SIGRTMAX && from == me && code == SI_TKILL && whose == (int)getuid());
    OK(!kill(me, 0) && !syscall(SYS_tkill, me, 0) && !syscall(SYS_tgkill, me, me, 0));
    ERR(kill(me, 65), EINVAL);
    ERR(syscall(SYS_tgkill, me, 1 << 21, SIGUSR1), ESRCH);
    ERR(syscall(SYS_tgkill, me, getppid(), 0), ESRCH);
    OK(!pthread_create(&t, 0, waits, &id));
    while (!__atomic_load_n(&id, __ATOMIC_ACQUIRE)) sched_yield();
    by = 0;
    OK(!syscall(SYS_tgkill, me, id, SIGUSR1));
    for (int i = 0; i < 100000 && !by; i++) sched_yield();
    OK(by == id && from == me);
    stay = 0;
    pthread_join(t, 0);
    /* blocked, it waits; and a handler may never come back */
    sigset_t s, p;
    sigemptyset(&s);
    sigaddset(&s, SIGUSR1);
    got = 0;
    OK(!sigprocmask(SIG_BLOCK, &s, 0) && !raise(SIGUSR1) && !got && !sigpending(&p) && sigismember(&p, SIGUSR1));
    OK(!sigprocmask(SIG_UNBLOCK, &s, 0) && got == SIGUSR1);
    signal(SIGUSR2, leaves);
    for (volatile int i = 0; i < 50; i++) { if (!sigsetjmp(out, 1)) { raise(SIGUSR2); OK(!"came back"); } }
    /* what ends it, ends it as it should */
    const int with[] = {SIGTERM, SIGKILL, SIGABRT, SIGUSR1};
    for (int i = 0; i < 4; i++) {
        signal(SIGUSR1, SIG_DFL);
        const pid_t k = fork();
        if (!k) { if (i & 1) kill(getpid(), with[i]); else raise(with[i]); _exit(0); }
        OK(waitpid(k, &w, 0) == k && WIFSIGNALED(w) && WTERMSIG(w) == with[i]);
    }
    const pid_t k = fork();
    if (!k) { raise(SIGSTOP); _exit(7); }
    OK(waitpid(k, &w, WUNTRACED) == k && WIFSTOPPED(w) && WSTOPSIG(w) == SIGSTOP && !kill(k, SIGCONT));
    OK(waitpid(k, &w, 0) == k && WIFEXITED(w) && WEXITSTATUS(w) == 7);
}
/* a thread's tid word is cleared when it ends, and not if it took it back */
static int word[2];
static int ends(void* keep) {
    const int me = (int)syscall(SYS_gettid);
    word[!!keep] = me;
    if (syscall(SYS_set_tid_address, keep ? 0 : &word[0]) != me) _exit(9);
    syscall(SYS_exit, 0);
    return 0;
}
static void tid_words(void) {
    static char st[2][65536] __attribute__((aligned(16)));
    char p[64];
    struct stat s;
    OK(syscall(SYS_set_tid_address, &word[0]) == getpid());
    for (long k = 0; k < 2; k++) {
        const int t = clone(ends, st[k] + 65536, CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | (k ? CLONE_CHILD_CLEARTID : 0), (void*)k, 0, 0, &word[1]);
        snprintf(p, sizeof p, "/proc/self/task/%d", t);
        for (int i = 0; i < 100000 && !stat(p, &s); i++) sched_yield();
        OK(t > 0 && word[k] == (k ? t : 0));
    }
}
/* threads made while others end and signals come in, by the first process: each
   has ended when it is joined, and is known by one number from the start */
static void on_tick(int s) { }
static void* is_itself(void* bad) {
    pthread_mutex_t m = PTHREAD_ERRORCHECK_MUTEX_INITIALIZER_NP;
    if (pthread_mutex_lock(&m) || pthread_mutex_unlock(&m)) __atomic_fetch_add((int*)bad, 1, __ATOMIC_RELAXED);
    return bad;
}
static void* makes(void* bad) {
    for (int i = 0; i < 200; i++) {
        pthread_t t;
        void* r = 0;
        if (pthread_create(&t, 0, is_itself, bad) || pthread_join(t, &r) || r != bad) __atomic_fetch_add((int*)bad, 1, __ATOMIC_RELAXED);
    }
    return 0;
}
static void many_threads(void) {
    struct sigaction a = {.sa_handler = on_tick, .sa_flags = SA_RESTART};
    struct itimerval it = {{0, 300}, {0, 300}};
    pthread_t t[8];
    int bad = 0;
    OK(!sigaction(SIGALRM, &a, 0) && !setitimer(ITIMER_REAL, &it, 0));
    for (int n = 0; n < 6; n++) {
        for (int i = 0; i < 8; i++) pthread_create(&t[i], 0, makes, &bad);
        for (int i = 0; i < 8; i++) pthread_join(t[i], 0);
    }
    memset(&it, 0, sizeof it);
    OK(!setitimer(ITIMER_REAL, &it, 0) && !bad);
}
int main(int argc, char** argv) {
    if (argc > 1 && !strcmp(argv[1], "moves")) { in_child(moves_about); in_child(to_itself); in_child(tid_words); return fails != 0; }
    if (argc > 1 && !strcmp(argv[1], "threads")) { many_threads(); return fails != 0; }
    if (argc > 1) return strcmp((char*)getauxval(AT_EXECFN), "/fps/t") != 0;
    OK(links("/proc/self/task") == 3);
    pthread_t t;
    pthread_create(&t, 0, rest, 0);
    pthread_create(&t, 0, rest, 0);
    OK(links("/proc/self/task") == 5);
    OK(prctl(PR_GET_DUMPABLE) == 1 && !prctl(PR_SET_DUMPABLE, 0) && prctl(PR_GET_DUMPABLE) == 0);
    char p[64], l[128];
    int whose = 0;
    snprintf(p, sizeof p, "/proc/self/fdinfo/%d", (int)syscall(SYS_pidfd_open, getpid(), 0));
    FILE* f = fopen(p, "r");
    while (f && fgets(l, sizeof l, f)) if (!strncmp(l, "Pid:", 4)) whose = atoi(l + 4);
    OK(whose == getpid());
    in_child(chroots);
    in_child(in_a_pid_namespace);
    in_child(read_only);
    in_child(proc_elsewhere);
    in_child(own_name);
    in_child(by_fd);
    in_child(memory_again);
    in_child(removed_source);
    in_child(removed_below_a_new_root);
    in_child(linked_socket);
    in_child(own_filter);
    in_child(keeps_handler);
    in_child(other_root);
    in_child(ns_files);
    in_child(not_followed);
    in_child(crooked_site);
    in_child(answered_here);
    in_child(moves_about);
    in_child(to_itself);
    in_child(tid_words);
    in_child(linked);
    in_child(origin);
    puts(fails ? "answers: failed" : "answers: all good");
    return fails != 0;
}
EOF
cc -O1 -w -pthread -o "$d/t" "$d/t.c" || exit 2
mkdir -p "$d/o/bin" "$d/o/lib" "$d/link"
echo 'int f(void) { return 0; }' > "$d/f.c"
printf '%s\n' '#include <string.h>' 'int f(void);' \
    'int main(int c, char** v) { return f() || strcmp(v[0], "a name"); }' > "$d/m.c"
cc -shared -fPIC -o "$d/o/lib/libf.so" "$d/f.c" && cc -o "$d/o/bin/o" "$d/m.c" -L"$d/o/lib" -lf -Wl,-rpath,'$ORIGIN/../lib' &&
    ln -s ../o/bin/o "$d/link/o" || exit 2
u=$(mktemp -d)
"$L" --quiet --root "$R" --persist "$u" --bind "$d:/fps" /fps/t; rc=$?
LINUXITY_TEST_HOST_REFUSES=1 LINUXITY_NO_DSO_PATCH=1 "$L" --quiet --root "$R" --persist "$u" --bind "$d:/fps" /fps/t || rc=1
LINUXITY_TEST_NO_MEMFD_REOPEN=1 "$L" --quiet --root "$R" --persist "$u" --bind "$d:/fps" /fps/t || rc=1
for i in 1 2 3 4 5; do timeout 20 "$L" --quiet --root "$R" --bind "$d:/fps" /fps/t threads || { echo "FAIL threads: $?"; rc=1; break; }; done
rm -rf "$d" "$u"
exit $rc
