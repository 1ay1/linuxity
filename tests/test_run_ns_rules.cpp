// Rules that hold between namespaces and users, each as the kernel has it.
//
// Found by running LTP's containers and fs_perms lists against a real kernel:
// who may execute a file is the guest's question (the host's one user owns
// every file, and would be asked about the owner's bits only); a new user
// namespace's first process holds every capability, but none over a file
// whose owner that namespace has no name for; a map is written once and
// setgroups isn't allowed again; a process may enter only a user namespace
// below its own; user.max_user_namespaces is a limit; an IPC namespace has
// its own message queues; a time namespace's clocks are its children's; and
// a notification pipe says what happens to the keys it watches. The first
// that differs is the guest's exit code.
#include "guest_harness.hpp"

#include <cstdio>

static const char* kSrc = R"lx(
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CK(n, c) do { if (!(c)) _exit(n); } while (0)
static int* shared;
static int end_of(pid_t k) {
    int st = 0;
    pid_t w;
    while ((w = waitpid(k, &st, 0)) < 0 && errno == EINTR) {}
    if (w != k) return 99;
    return WIFEXITED(st) ? WEXITSTATUS(st) : 100 + WTERMSIG(st);
}
static void until(volatile int* flag) { while (!*flag) usleep(1000); }
static pid_t newuser(void) { return (pid_t)syscall(SYS_clone, CLONE_NEWUSER | SIGCHLD, 0, 0, 0, 0); }
/* 0, or -errno of the open or the write */
static int put(const char* path, const char* text) {
    const int fd = open(path, O_WRONLY);
    if (fd < 0) return -errno;
    const ssize_t n = write(fd, text, strlen(text));
    const int e = errno;
    close(fd);
    return n < 0 ? -e : 0;
}
static int put_pid(pid_t p, const char* leaf, const char* text) {
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/%s", (int)p, leaf);
    return put(path, text);
}
struct caps { unsigned eff, prm, inh; };
static void capget2(struct caps c[2]) {
    struct { unsigned v; int pid; } h = {0x20080522, 0};
    syscall(SYS_capget, &h, c);
}
/* run `file` as uid:gid; its exit code, or 50 + errno of the exec */
static int run_as(const char* file, unsigned uid, unsigned gid) {
    const pid_t k = fork();
    if (!k) {
        if (setgid(gid) || setuid(uid)) _exit(98);
        const int can = access(file, X_OK) == 0;
        execl(file, file, "ok", (char*)0);
        _exit(can ? 97 : 50 + errno);   /* access and exec must agree */
    }
    return end_of(k);
}

int main(int argc, char** argv) {
    (void)argv;
    if (argc > 1) return 0;   /* run by run_as */
    alarm(60);
    shared = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    pid_t k;
    int e;
    mkdir("/tmp", 0777);
    chmod("/tmp", 01777);

    /* -- who may execute: the class's own bits, nobody else's ------------ */
    {
        char buf[65536];
        const int in = open("/proc/self/exe", O_RDONLY), out = open("/tmp/x", O_WRONLY | O_CREAT | O_TRUNC, 0700);
        CK(10, in >= 0 && out >= 0);
        for (ssize_t n; (n = read(in, buf, sizeof buf)) > 0;) CK(11, write(out, buf, (size_t)n) == n);
        close(in);
        close(out);
        CK(12, chown("/tmp/x", 99, 99) == 0);
        CK(13, chmod("/tmp/x", 0005) == 0 && run_as("/tmp/x", 12, 100) == 0);           /* other */
        CK(14, chmod("/tmp/x", 0050) == 0 && run_as("/tmp/x", 200, 99) == 0);           /* group */
        CK(15, chmod("/tmp/x", 0500) == 0 && run_as("/tmp/x", 99, 500) == 0);           /* owner */
        CK(16, chmod("/tmp/x", 0010) == 0 && run_as("/tmp/x", 99, 100) == 50 + EACCES); /* the owner isn't the group */
        CK(17, chmod("/tmp/x", 0004) == 0 && run_as("/tmp/x", 12, 100) == 50 + EACCES);
        CK(18, chmod("/tmp/x", 0001) == 0 && run_as("/tmp/x", 0, 0) == 0);              /* root, with any x at all */
        CK(19, chmod("/tmp/x", 0666) == 0 && run_as("/tmp/x", 0, 0) == 50 + EACCES);
        unlink("/tmp/x");
    }

    /* -- a new user namespace: every capability, the overflow id, maps once */
    shared[0] = shared[1] = 0;
    if (!(k = fork())) {
        struct caps c[2];
        capget2(c);
        c[0].eff &= ~(1u << 13);   /* CAP_NET_RAW, dropped: the namespace gives it back */
        c[0].prm &= ~(1u << 13);
        struct { unsigned v; int pid; } h = {0x20080522, 0};
        CK(20, syscall(SYS_capset, &h, c) == 0);
        const pid_t u = newuser();
        if (!u) {
            capget2(c);
            CK(21, c[0].eff == 0xffffffffu && c[0].prm == 0xffffffffu && (c[1].eff & 0x1ff) == 0x1ff);
            CK(22, geteuid() == 65534 && getegid() == 65534);
            shared[0] = 1;
            until(&shared[1]);
            CK(23, geteuid() == 0);
            _exit(0);
        }
        until(&shared[0]);
        CK(24, put_pid(u, "setgroups", "deny") == 0);
        CK(25, put_pid(u, "setgroups", "allow") == -EPERM);
        CK(26, put_pid(u, "uid_map", "0 0 1") == 0);
        CK(27, put_pid(u, "uid_map", "0 0 1") == -EPERM);
        shared[1] = 1;
        _exit(end_of(u));
    }
    if ((e = end_of(k))) return e;

    /* -- setns: into one below, not into a sibling's ---------------------- */
    shared[0] = shared[1] = 0;
    {
        const pid_t a = newuser();
        if (!a) { until(&shared[1]); _exit(0); }
        char path[64];
        snprintf(path, sizeof path, "/proc/%d/ns/user", (int)a);
        const int fd = open(path, O_RDONLY);
        if (fd < 0) return 30;
        const pid_t b = newuser();
        if (!b) _exit(setns(fd, CLONE_NEWUSER) == -1 && errno == EPERM ? 0 : 31);
        const pid_t c = fork();
        if (!c) _exit(setns(fd, CLONE_NEWUSER) == 0 ? 0 : 32);
        e = end_of(b);
        if (!e) e = end_of(c);
        shared[1] = 1;
        if (!e) e = end_of(a);
        close(fd);
        if (e) return e;
    }

    /* -- root in a namespace is not root over what was never mapped into it */
    shared[0] = shared[1] = 0;
    {
        int fd = open("/tmp/r", O_CREAT | O_WRONLY, 0700);
        if (fd < 0) return 40;
        close(fd);
        if (setegid(100000) || seteuid(100000)) return 41;
        k = newuser();
        if (!k) {
            until(&shared[1]);
            CK(42, setgid(0) == 0 && setuid(0) == 0 && geteuid() == 0);
            CK(43, open("/tmp/r", O_WRONLY) == -1 && errno == EACCES);
            _exit(0);
        }
        if (seteuid(0) || setegid(0)) return 44;
        if (put_pid(k, "setgroups", "deny") || put_pid(k, "uid_map", "0 100000 1000") ||
            put_pid(k, "gid_map", "0 100000 1000"))
            return 45;
        shared[1] = 1;
        if ((e = end_of(k))) return e;
        unlink("/tmp/r");
    }

    /* -- user.max_user_namespaces counts --------------------------------- */
#ifndef ON_A_REAL_KERNEL   /* there it is the machine's own limit: not this test's to zero */
    if (put("/proc/sys/user/max_user_namespaces", "0")) return 50;
    k = newuser();
    if (k == 0) _exit(0);
    if (k != -1 || errno != ENOSPC) return 51;
    if (put("/proc/sys/user/max_user_namespaces", "63203")) return 52;
    k = newuser();
    if (k == 0) _exit(0);
    if (k < 0 || end_of(k)) return 53;
#endif

    /* -- an IPC namespace's queues are its own ---------------------------- */
    {
        char name[32];
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        snprintf(name, sizeof name, "lxns%lx", (unsigned long)(ts.tv_nsec ^ ts.tv_sec));
        const int q = (int)syscall(SYS_mq_open, name, O_CREAT | O_EXCL | O_RDWR, 0600, 0);
        if (q >= 0) {
            if (!(k = fork())) {
                CK(60, unshare(CLONE_NEWIPC) == 0);
                CK(61, syscall(SYS_mq_open, name, O_RDONLY, 0, 0) == -1 && errno == ENOENT);
                const int mine = (int)syscall(SYS_mq_open, name, O_CREAT | O_EXCL | O_RDWR, 0600, 0);
                CK(62, mine >= 0);
                CK(63, syscall(SYS_mq_open, name, O_RDONLY, 0, 0) >= 0);
                CK(64, syscall(SYS_mq_unlink, name) == 0);
                CK(65, syscall(SYS_mq_open, name, O_RDONLY, 0, 0) == -1 && errno == ENOENT);
                _exit(0);
            }
            e = end_of(k);
            /* the first one is still there, untouched */
            if (!e && syscall(SYS_mq_open, name, O_RDONLY, 0, 0) < 0) e = 66;
            syscall(SYS_mq_unlink, name);
            if (e) return e;
        } else if (errno != ENOSYS) {
            return 67;
        }
    }

    /* -- a time namespace moves its children's clocks, not its maker's ----- */
    if (!(k = fork())) {
        struct timespec a, b;
        struct sysinfo s0, s1;
        clock_gettime(CLOCK_MONOTONIC, &a);
        sysinfo(&s0);
        const int first = open("/proc/self/ns/time_for_children", O_RDONLY);
        CK(80, unshare(0x80 /* CLONE_NEWTIME */) == 0);
        /* no namespace of the host's behind it (it allows none): nothing to see */
        if (put("/proc/self/timens_offsets", "1 1000 0")) _exit(0);
        CK(81, put("/proc/self/timens_offsets", "7 2000 0") == 0);
        CK(82, put("/proc/self/timens_offsets", "0 10 0") == -EINVAL);   /* not the wall clock */
        const int made = open("/proc/self/ns/time_for_children", O_RDONLY);
        const pid_t c = fork();
        if (!c) {
            clock_gettime(CLOCK_MONOTONIC, &b);
            sysinfo(&s1);
            const long m = b.tv_sec - a.tv_sec, u = s1.uptime - s0.uptime;
            if (!(m >= 1000 && m < 1010 && u >= 2000 && u < 2010)) _exit(83);
            /* back to the first one and its time, and here again */
            if (first < 0 || made < 0 || setns(first, 0x80)) _exit(86);
            clock_gettime(CLOCK_MONOTONIC, &b);
            if (b.tv_sec - a.tv_sec > 10) _exit(87);
            if (setns(made, 0x80)) _exit(88);
            clock_gettime(CLOCK_MONOTONIC, &b);
            _exit(b.tv_sec - a.tv_sec >= 1000 && b.tv_sec - a.tv_sec < 1010 ? 0 : 89);
        }
        if ((e = end_of(c))) _exit(e);
        close(first);
        close(made);
        clock_gettime(CLOCK_MONOTONIC, &b);
        CK(85, b.tv_sec - a.tv_sec < 10);
        _exit(0);
    }
    if ((e = end_of(k))) return e;

    /* -- a notification pipe says what happens to the keys it watches ------ */
    {
        int p[2];
        if (pipe2(p, O_EXCL /* O_NOTIFICATION_PIPE */ | O_CLOEXEC) != 0) return 70;
        if (ioctl(p[0], 0x5760 /* IOC_WATCH_QUEUE_SET_SIZE */, 1) != 0) return 71;
        const long ring = syscall(SYS_keyctl, 1 /* JOIN_SESSION_KEYRING */, 0);
        const long key = syscall(SYS_add_key, "user", "lx-watched", "a", 1, -3 /* the session keyring */);
        if (ring <= 0 || key <= 0) return 72;
        if (syscall(SYS_keyctl, 32 /* WATCH_KEY */, key, p[0], 7) != 0) return 73;
        if (syscall(SYS_keyctl, 32, key, p[0], 7) != -1 || errno != EBUSY) return 74;
        if (syscall(SYS_keyctl, 32, key, 0 /* no such pipe */, 8) != -1 || errno != EINVAL) return 75;
        if (syscall(SYS_keyctl, 32, -3, p[0], 9) != 0) return 76;
        unsigned rec[4];
        /* {type:24 subtype:8, length | id << 8, the key, the other key} */
        if (syscall(SYS_keyctl, 2 /* UPDATE */, key, "b", 1) != 0) return 78;
        if (read(p[0], rec, sizeof rec) != 16 || rec[0] != (1u | 1u << 24) || rec[1] != (16u | 7u << 8) ||
            rec[2] != (unsigned)key)
            return 79;
        if (syscall(SYS_keyctl, 9 /* UNLINK */, key, -3) != 0) return 90;
        if (read(p[0], rec, sizeof rec) != 16 || rec[0] != (1u | 3u << 24) || rec[1] != (16u | 9u << 8) ||
            rec[2] != (unsigned)ring || rec[3] != (unsigned)key)
            return 91;
        /* nothing leads to the key any more: its watch is over, and says so */
        if (read(p[0], rec, sizeof rec) != 16 || rec[0] != 0 || rec[1] != (16u | 7u << 8) || rec[2] != (unsigned)key)
            return 92;
        /* more than the queue holds: the rest is lost, and that is said too */
        for (int i = 0; i < 80; ++i) syscall(SYS_keyctl, 7 /* CLEAR */, -3);
        int lost = 0, n = 0;
        for (; n < 200 && !lost; ++n) {
            if (read(p[0], rec, sizeof rec) < 8) return 93;
            lost = rec[0] == (1u << 24) && rec[1] == 8;
            if (!lost && rec[0] != (1u | 4u << 24)) return 94;
        }
        if (!lost || n < 2 || n > 80) return 95;
        close(p[0]);
        close(p[1]);
    }
    return 77;
}
)lx";

int main() {
#if !defined(__linux__) || !defined(__x86_64__)
    std::puts("run_ns_rules: skipped (needs Linux/x86-64 host)");
    return 0;
#else
    const auto tree = lxtest::make_tree("ns_rules");
    if (!lxtest::compile_guest("run_ns_rules", tree, kSrc)) return 0;
    const auto r = lxtest::run_guest(tree);
    lxtest::remove_tree(tree);

    if (!r) { std::puts("run_ns_rules: skipped (ptrace unavailable)"); return 0; }
    if (*r == 77) {
        std::puts("run_ns_rules: users, namespaces and their files keep the kernel's rules, exit=77");
        return 0;
    }
    std::printf("run_ns_rules: FAIL guest exit=%d (the check with that number; 50+E: exec's errno)\n", *r);
    return 1;
#endif
}
