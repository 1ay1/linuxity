// A pid namespace, from inside and from above.
//
// The guest's first process is the init of its own (the initial) namespace,
// and a new one's first process is that one's.
// What a process in a namespace of its own sees and can signal, each fact as
// the kernel has it (taken from a run of the same program on Linux as root):
// its numbers and its session's, which signals reach the namespace's init and
// from where, who a signal says it is from, kill(-1), where orphans go, what
// becomes of the namespace when init dies, and its /proc. The first fact that
// differs is the guest's exit code.
#include "guest_harness.hpp"

#include <cstdio>

static const char* kSrc = R"lx(
#define _GNU_SOURCE
#include <errno.h>
#include <sched.h>
#include <signal.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CK(n, c) do { if (!(c)) _exit(n); } while (0)
static volatile int got_pid = -7;
static void on(int s, siginfo_t* si, void* u) { (void)s; (void)u; got_pid = si->si_pid; }
static int* shared;
static pid_t newpid(void) { return (pid_t)syscall(SYS_clone, CLONE_NEWPID | SIGCHLD, 0, 0, 0, 0); }
/* the child's exit code, or 100 + the signal that ended it */
static int end_of(pid_t k) {
    int st = 0;
    pid_t w;
    while ((w = waitpid(k, &st, 0)) < 0 && errno == EINTR) {}
    if (w != k) return 99;
    return WIFEXITED(st) ? WEXITSTATUS(st) : 100 + WTERMSIG(st);
}
static void until(volatile int* flag) { while (!*flag) usleep(1000); }

int main(void) {
    alarm(60);
    shared = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    pid_t k;
    int e;

    /* this program is the init of the guest: what a guest process sends it
       and it has no handler for goes nowhere, SIGKILL included */
    if (getpid() != 1) return 1;
    if (kill(1, SIGKILL) || kill(1, SIGTERM) || raise(SIGUSR2)) return 2;
    if (!(k = fork())) {
        if (kill(getppid(), SIGUSR1) || kill(1, SIGKILL) || kill(-1, SIGTERM) != -1 || errno != ESRCH) _exit(1);
        _exit(0);
    }
    if ((e = end_of(k))) return 3;
    {
        struct sigaction sa = {.sa_sigaction = on, .sa_flags = SA_SIGINFO}, dfl = {.sa_handler = SIG_DFL};
        sigaction(SIGUSR1, &sa, 0);   /* one it handles does arrive */
        if (!(k = fork())) _exit(kill(1, SIGUSR1) ? 1 : 0);
        if (end_of(k)) return 4;
        while (got_pid == -7) usleep(1000);
        if (got_pid != k) return 5;
        got_pid = -7;
        sigaction(SIGUSR1, &dfl, 0);
    }

    /* numbers: 1 with no parent, in a session and a group from outside */
    if (!(k = newpid())) {
        CK(10, getpid() == 1 && getppid() == 0 && syscall(SYS_gettid) == 1);
        CK(11, getsid(0) == 0 && getpgid(0) == 0 && getpgrp() == 0);
        CK(12, setsid() == 1 && getsid(0) == 1 && getpgid(0) == 1 && getsid(1) == 1);
        CK(13, kill(1, 0) == 0 && kill(2, 0) == -1 && errno == ESRCH);
        pid_t c = fork();
        if (!c) _exit(getpid() == 2 && getppid() == 1 && getsid(0) == 1 && getpgid(0) == 1 ? 0 : 1);
        CK(14, c == 2 && end_of(c) == 0);
        _exit(0);
    }
    if ((e = end_of(k))) return e;

    /* init is safe from its own namespace */
    if (!(k = newpid())) {
        CK(20, kill(1, SIGKILL) == 0 && kill(1, SIGTERM) == 0 && kill(1, SIGSTOP) == 0);
        CK(21, kill(-1, SIGKILL) == -1 && errno == ESRCH);
        CK(22, raise(SIGUSR2) == 0);
        pid_t c = fork();
        if (!c) {
            if (kill(1, SIGKILL) || kill(1, SIGUSR1)) _exit(1);
            _exit(kill(-1, SIGTERM) == -1 && errno == ESRCH ? 0 : 2);
        }
        CK(23, end_of(c) == 0);
        _exit(0);
    }
    if ((e = end_of(k))) return e;

    /* ...and from what its parent sends that it has no handler for, but SIGKILL */
    if (!(k = newpid())) { shared[0] = 1; pause(); _exit(0); }
    until(&shared[0]);
    if (kill(k, SIGTERM)) return 30;
    usleep(100000);
    if (waitpid(k, 0, WNOHANG) != 0) return 31;
    if (kill(k, SIGKILL) || end_of(k) != 100 + SIGKILL) return 32;

    /* a blocked signal waits for the handler that comes later */
    shared[0] = shared[1] = 0;
    if (!(k = newpid())) {
        sigset_t m;
        sigemptyset(&m);
        sigaddset(&m, SIGUSR1);
        sigprocmask(SIG_BLOCK, &m, 0);
        shared[0] = 1;
        until(&shared[1]);
        struct sigaction sa = {.sa_sigaction = on, .sa_flags = SA_SIGINFO};
        sigaction(SIGUSR1, &sa, 0);
        sigprocmask(SIG_UNBLOCK, &m, 0);
        _exit(got_pid == 0 ? 0 : 35);
    }
    until(&shared[0]);
    if (kill(k, SIGUSR1)) return 36;
    shared[1] = 1;
    if ((e = end_of(k))) return e;

    /* who it is from: nobody from outside, the local number from inside */
    shared[0] = 0;
    if (!(k = newpid())) {
        struct sigaction sa = {.sa_sigaction = on, .sa_flags = SA_SIGINFO};
        sigaction(SIGUSR1, &sa, 0);
        shared[0] = 1;
        while (got_pid == -7) usleep(1000);
        CK(40, got_pid == 0);
        got_pid = -7;
        kill(getpid(), SIGUSR1);
        CK(41, got_pid == 1);
        got_pid = -7;
        pid_t c = fork();
        if (!c) { kill(1, SIGUSR1); _exit(0); }
        CK(42, end_of(c) == 0);
        while (got_pid == -7) usleep(1000);
        CK(43, got_pid == c);
        _exit(0);
    }
    until(&shared[0]);
    kill(k, SIGUSR1);
    if ((e = end_of(k))) return e;

    /* kill(-1) from init: the namespace, but not init */
    if (!(k = newpid())) {
        pid_t c[4];
        for (int i = 0; i < 4; ++i)
            if (!(c[i] = fork())) { pause(); _exit(0); }
        CK(50, kill(-1, SIGUSR1) == 0);
        for (int i = 0; i < 4; ++i) CK(51, end_of(c[i]) == 100 + SIGUSR1);
        _exit(0);
    }
    if ((e = end_of(k))) return e;

    /* an orphan is init's; init's death ends whoever is left */
    shared[0] = shared[1] = shared[2] = 0;
    if (!(k = newpid())) {
        pid_t c = fork();
        if (!c) {
            pid_t g = fork();
            if (!g) { usleep(50000); shared[1] = getppid(); shared[0] = 1; for (;;) { shared[2]++; usleep(1000); } }
            _exit(0);
        }
        CK(60, end_of(c) == 0);
        until(&shared[0]);
        CK(61, shared[1] == 1);
        _exit(0);
    }
    if ((e = end_of(k))) return e;
    usleep(100000);
    const int beats = shared[2];
    usleep(100000);
    if (shared[2] != beats) return 62;

    /* its /proc */
    mkdir("/tmp", 0777);
    mkdir("/tmp/pn.proc", 0755);
    if (!(k = newpid())) {
        char b[64] = {0};
        CK(70, mount("none", "/tmp/pn.proc", "proc", MS_RDONLY, 0) == 0);
        CK(71, readlink("/tmp/pn.proc/self", b, sizeof b - 1) == 1 && b[0] == '1');
        CK(72, access("/tmp/pn.proc/1/status", F_OK) == 0);
        CK(73, umount("/tmp/pn.proc") == 0);
        _exit(0);
    }
    if ((e = end_of(k))) return e;

    /* one inside another */
    if (!(k = newpid())) {
        pid_t in = newpid();
        if (!in) _exit(getpid() == 1 && getppid() == 0 ? 0 : 1);
        CK(80, in == 2 && end_of(in) == 0);
        _exit(0);
    }
    if ((e = end_of(k))) return e;
    return 77;
}
)lx";

int main() {
#if !defined(__linux__) || !defined(__x86_64__)
    std::puts("run_pidns: skipped (needs Linux/x86-64 host)");
    return 0;
#else
    const auto tree = lxtest::make_tree("pidns_own");
    if (!lxtest::compile_guest("run_pidns", tree, kSrc)) return 0;
    const auto r = lxtest::run_guest(tree);
    lxtest::remove_tree(tree);

    if (!r) { std::puts("run_pidns: skipped (ptrace unavailable)"); return 0; }
    if (*r == 77) {
        std::puts("run_pidns: a pid namespace is what the kernel makes of one, exit=77");
        return 0;
    }
    std::printf("run_pidns: FAIL guest exit=%d (the check with that number; 100+N: ended by signal N)\n", *r);
    return 1;
#endif
}
