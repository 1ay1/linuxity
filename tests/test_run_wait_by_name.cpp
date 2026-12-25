// Stops found by name.
//
// With many tasks the supervisor stops asking the kernel for "any child" (a
// walk over every tracee) and asks for the one the SIGCHLD names. SIGCHLD
// doesn't queue, so a stop while one is pending is announced by nothing: the
// tasks that stopped a moment ago are asked directly, and a sweep finds the
// rest. Here that way of waiting is on from the first task, and a guest does
// what would show a stop left unserved: forks and exits one after another,
// many processes and threads trapping at once, sleepers woken together, and
// children killed while they wait. It has a minute.
#include "guest_harness.hpp"

#include <cstdio>
#include <cstdlib>

static const char* kSrc = R"lx(
#define _GNU_SOURCE
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

enum { SLEEPERS = 60, BUSY = 16, THREADS = 6 };
static int wake[2];
static void on_usr1(int s) { (void)s; char c = 'w'; if (write(wake[1], &c, 1) != 1) _exit(40); }
static void* trapper(void* a) {
    for (int i = 0; i < 2000; ++i) if (syscall(SYS_getppid) < 0) return (void*)1;
    return a;
}

int main(void) {
    alarm(60);
    if (pipe(wake)) return 10;
    signal(SIGUSR1, on_usr1);
    pid_t sleeper[SLEEPERS];
    for (int i = 0; i < SLEEPERS; ++i) {
        sleeper[i] = fork();
        if (sleeper[i] < 0) return 11;
        if (!sleeper[i]) { for (;;) pause(); }
    }
    /* one after another: each stop is the only one */
    const pid_t me = getpid();
    for (int i = 0; i < 300; ++i) {
        const pid_t p = fork();
        if (p < 0) return 12;
        if (!p) _exit(getppid() == me ? i & 0x7f : 0x7f);
        int st = 0;
        if (waitpid(p, &st, 0) != p || !WIFEXITED(st) || WEXITSTATUS(st) != (i & 0x7f)) return 13;
        if (waitpid(-1, &st, WNOHANG) != 0) return 14;   /* the sleepers are still there */
    }
    /* many at once: their stops fall into each other's signals */
    pid_t busy[BUSY];
    for (int i = 0; i < BUSY; ++i) {
        busy[i] = fork();
        if (busy[i] < 0) return 15;
        if (!busy[i]) {
            for (int k = 0; k < 3000; ++k) if (syscall(SYS_getppid) != me) _exit(1);
            _exit(0);
        }
    }
    pthread_t t[THREADS];
    for (int i = 0; i < THREADS; ++i) if (pthread_create(&t[i], 0, trapper, 0)) return 16;
    for (int i = 0; i < THREADS; ++i) { void* r = 0; if (pthread_join(t[i], &r) || r) return 17; }
    for (int i = 0; i < BUSY; ++i) {
        int st = 0;
        if (waitpid(busy[i], &st, 0) != busy[i] || !WIFEXITED(st) || WEXITSTATUS(st)) return 18;
    }
    /* the sleepers, all woken together: none of them stopped a moment ago */
    for (int round = 0; round < 5; ++round) {
        for (int i = 0; i < SLEEPERS; ++i) if (kill(sleeper[i], SIGUSR1)) return 19;
        for (int got = 0; got < SLEEPERS;) {
            char buf[SLEEPERS];
            const ssize_t n = read(wake[0], buf, sizeof buf);
            if (n <= 0) return 20;
            got += (int)n;
        }
    }
    /* and killed where they wait */
    for (int i = 0; i < SLEEPERS; ++i) if (kill(sleeper[i], SIGKILL)) return 21;
    for (int i = 0; i < SLEEPERS; ++i) {
        int st = 0;
        const pid_t p = wait(&st);
        if (p <= 0 || !WIFSIGNALED(st) || WTERMSIG(st) != SIGKILL) return 22;
    }
    return wait(0) == -1 ? 77 : 23;
}
)lx";

int main() {
#if !defined(__linux__) || !defined(__x86_64__)
    std::puts("run_wait_by_name: skipped (needs Linux/x86-64 host)");
    return 0;
#else
    ::setenv("LINUXITY_TEST_BY_NAME_FROM", "1", 1);
    const auto tree = lxtest::make_tree("wait_by_name");
    if (!lxtest::compile_guest("run_wait_by_name", tree, kSrc)) return 0;
    const auto r = lxtest::run_guest(tree);
    lxtest::remove_tree(tree);

    if (!r) { std::puts("run_wait_by_name: skipped (ptrace unavailable)"); return 0; }
    if (*r == 77) {
        std::puts("run_wait_by_name: every stop is served when tasks are asked for by name, exit=77");
        return 0;
    }
    std::printf("run_wait_by_name: FAIL guest exit=%d (142: a stop was never served)\n", *r);
    return 1;
#endif
}
