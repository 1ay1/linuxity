#!/bin/bash
# signals.sh LINUXITY ROOT: signals that arrive while the in-guest handler is
# in the middle of an open or close. A handler may leave by siglongjmp; what a
# signal carries, its order and the mask it interrupts are the kernel's; and
# processes in one memory keep their own descriptors.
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
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>
static int fails;
#define CHECK(c, ...) do { if (!(c)) { if (fails++ < 20) { printf("FAIL " __VA_ARGS__); puts(""); } } } while (0)

/* every descriptor is what it was opened as */
static void sane(const char* when) {
    char link[64], at[256];
    for (int fd = 3; fd < 200; fd++) close(fd);
    int a = open("/etc/passwd", O_RDONLY), b = open("/usr/include", O_RDONLY | O_DIRECTORY), c = dup(a);
    CHECK(a == 3 && b == 4 && c == 5, "%s: numbers %d %d %d", when, a, b, c);
    const char* want[] = {"/etc/passwd", "/usr/include", "/etc/passwd"};
    for (int i = 0; i < 3; i++) {
        snprintf(link, sizeof link, "/proc/self/fd/%d", 3 + i);
        ssize_t n = readlink(link, at, sizeof at - 1);
        at[n > 0 ? n : 0] = 0;
        CHECK(!strcmp(at, want[i]), "%s: fd %d is %s", when, 3 + i, at);
    }
    struct stat s, t;
    CHECK(!fstatat(b, "stdio.h", &s, 0) && !stat("/usr/include/stdio.h", &t) && s.st_ino == t.st_ino, "%s: relative", when);
    close(a); close(b); close(c);
}
static void churn(void) {
    int fd = open("/etc/passwd", O_RDONLY);
    int e = dup(fd);
    close(e);
    close(fd);
    fd = open("/tmp/sig-made", O_CREAT | O_WRONLY, 0600);
    close(fd);
    unlink("/tmp/sig-made");
}

/* 1. handlers that never return */
static sigjmp_buf out;
static volatile sig_atomic_t may_jump, jumps;
static void jump(int s) { (void)s; if (may_jump) { may_jump = 0; jumps++; siglongjmp(out, 1); } }
static void jumping(void) {
    struct sigaction sa = {.sa_handler = jump};
    sigaction(SIGALRM, &sa, 0);
    struct itimerval it = {{0, 150}, {0, 150}}, off = {{0, 0}, {0, 0}};
    setitimer(ITIMER_REAL, &it, 0);
    while (jumps < 1500) {
        if (sigsetjmp(out, 1) == 0) { may_jump = 1; for (int i = 0; i < 400; i++) churn(); }
        may_jump = 0;
        for (int fd = 3; fd < 12; fd++) close(fd);
    }
    setitimer(ITIMER_REAL, &off, 0);
    signal(SIGALRM, SIG_IGN);
    sigset_t now;
    sigprocmask(SIG_SETMASK, 0, &now);
    CHECK(!sigismember(&now, SIGALRM) && !sigismember(&now, SIGUSR1), "mask after jumps");
    sane("jumps");
}

/* 2. queued signals: all of them, in order, with what they carry */
static volatile int next_value, other_mask;
static volatile pid_t sender;
static void queued(int s, siginfo_t* si, void* uc) {
    (void)s;
    if (si->si_value.sival_int != next_value) CHECK(0, "value %d, not %d", si->si_value.sival_int, next_value);
    next_value = si->si_value.sival_int + 1;
    if (si->si_code != SI_QUEUE || si->si_pid != sender) CHECK(0, "code %d from %d", si->si_code, si->si_pid);
    const sigset_t* m = &((ucontext_t*)uc)->uc_sigmask;
    if (!sigismember(m, SIGUSR2) || sigismember(m, SIGUSR1) || sigismember(m, SIGTERM)) other_mask++;
}
static volatile sig_atomic_t usr1;
static void count(int s, siginfo_t* si, void* uc) { (void)s; (void)uc; if (si->si_code != SI_USER || si->si_pid != sender) CHECK(0, "usr1 code %d", si->si_code); usr1++; }
static void queues(void) {
    enum { N = 4000 };
    struct sigaction sa = {.sa_sigaction = queued, .sa_flags = SA_SIGINFO | SA_RESTART};
    sigaction(SIGRTMIN + 1, &sa, 0);
    sa.sa_sigaction = count;
    sigaddset(&sa.sa_mask, SIGRTMIN + 1);   /* or the one would interrupt the other */
    sigaction(SIGUSR1, &sa, 0);
    sigset_t mine, now;
    sigemptyset(&mine);
    sigaddset(&mine, SIGUSR2);
    sigprocmask(SIG_SETMASK, &mine, 0);
    int go[2];
    if (pipe(go)) exit(2);
    pid_t c = fork();
    if (c == 0) {
        char x;
        if (read(go[0], &x, 1) != 1) _exit(1);
        for (int i = 0; i < N; i++) {
            while (sigqueue(getppid(), SIGRTMIN + 1, (union sigval){.sival_int = i})) usleep(100);
            if (i % 16 == 0) { kill(getppid(), SIGUSR1); usleep(50); }
        }
        _exit(0);
    }
    sender = c;
    if (write(go[1], "x", 1) != 1) exit(2);
    int st = 0;
    while (waitpid(c, &st, WNOHANG) == 0) churn();
    for (int i = 0; i < 1000 && next_value < N; i++) churn();
    CHECK(next_value == N, "%d of %d queued signals", next_value, N);
    CHECK(usr1 > 0, "no SIGUSR1");
    CHECK(!other_mask, "%d handlers saw another mask", other_mask);
    sigprocmask(SIG_SETMASK, 0, &now);
    CHECK(!memcmp(&now, &mine, 8), "mask after signals");
    sigemptyset(&mine);
    sigprocmask(SIG_SETMASK, &mine, 0);
    close(go[0]); close(go[1]);
    sane("queues");
}

/* 3. processes started in the parent's memory, all of them hit by signals */
static volatile sig_atomic_t beats;
static void beat(int s) {
    char under[600];   /* over whatever was left below the stack */
    memset(under, s, sizeof under);
    __asm__ volatile("" : : "r"(under) : "memory");
    beats++;
}
static int blocked(void) {
    sigset_t m;
    sigprocmask(SIG_SETMASK, 0, &m);
    return sigismember(&m, SIGUSR1) || sigismember(&m, SIGALRM) || sigismember(&m, SIGTERM);
}
static int given(void* bad) { *(volatile int*)bad = blocked(); churn(); return 7; }
static void storm(void) {
    static char stack[1 << 16] __attribute__((aligned(16)));
    struct sigaction sa = {.sa_handler = beat, .sa_flags = SA_RESTART};
    sigaction(SIGUSR1, &sa, 0);
    sigaction(SIGALRM, &sa, 0);
    setpgid(0, 0);
    pid_t k = fork();
    if (k == 0) {
        signal(SIGUSR1, SIG_IGN);
        for (;;) { kill(0, SIGUSR1); usleep(40); }
    }
    struct itimerval it = {{0, 170}, {0, 170}}, off = {{0, 0}, {0, 0}};
    setitimer(ITIMER_REAL, &it, 0);
    posix_spawnattr_t at;
    sigset_t usr;
    sigemptyset(&usr);
    sigaddset(&usr, SIGUSR1);
    posix_spawnattr_init(&at);
    posix_spawnattr_setflags(&at, POSIX_SPAWN_SETSIGMASK);
    posix_spawnattr_setsigmask(&at, &usr);
    char* argv[] = {"true", 0};
    volatile int bad = 0;
    for (int i = 0; i < 2500; i++) {
        int st = 0;
        pid_t p;
        if (i % 16 == 5) {
            CHECK(!posix_spawn(&p, "/usr/bin/true", 0, &at, argv, argv + 1), "spawn");
            CHECK(waitpid(p, &st, 0) == p && st == 0, "spawned: %x", st);
            continue;
        }
        if (i % 4 == 1) p = clone(given, stack + sizeof stack, CLONE_VM | CLONE_VFORK | SIGCHLD, (void*)&bad);
        else if ((p = vfork()) == 0) { bad = blocked(); _exit(7); }
        CHECK(p > 0 && waitpid(p, &st, 0) == p && WIFEXITED(st) && WEXITSTATUS(st) == 7, "child %d of %d: %x", p, i, st);
        CHECK(!bad, "a child with signals blocked");
        if (i % 64 == 0) CHECK(!blocked(), "a parent with signals blocked");
        if (i % 32 == 0) churn();
    }
    setitimer(ITIMER_REAL, &off, 0);
    kill(k, SIGKILL);
    waitpid(k, 0, 0);
    CHECK(beats > 100, "only %d signals", (int)beats);
    CHECK(!blocked(), "mask after the storm");
    sane("storm");
}

/* 4. threads that get their own */
static volatile int stop;
static __thread volatile int hits;
static void hit(int s) { (void)s; hits++; }
static void* opener(void* got) { while (!stop) churn(); *(int*)got = hits; return 0; }
static void threads(void) {
    struct sigaction sa = {.sa_handler = hit, .sa_flags = SA_RESTART};
    sigaction(SIGUSR1, &sa, 0);
    pthread_t t[3];
    int got[3] = {0};
    for (int i = 0; i < 3; i++) pthread_create(&t[i], 0, opener, &got[i]);
    for (int i = 0; i < 3000; i++) { pthread_kill(t[i % 3], SIGUSR1); if (i % 8 == 0) usleep(20); }
    stop = 1;
    for (int i = 0; i < 3; i++) { pthread_join(t[i], 0); CHECK(got[i] > 0, "thread %d got none", i); }
    sane("threads");
}

/* 5. another process in this memory, with descriptors of its own */
static volatile int turn;
static int lodger(void* arg) {
    (void)arg;
    /* fd 3 is /etc/passwd here too, till this closes its own */
    close(3);
    int fd = open("/usr/include", O_RDONLY | O_DIRECTORY);
    turn = 1;
    while (turn != 2) sched_yield();
    struct stat s;
    int bad = fd != 3 || fstat(3, &s) || !S_ISDIR(s.st_mode) || fstatat(3, "stdio.h", &s, 0);
    for (int i = 0; i < 50; i++) churn();
    return bad;
}
static void lodgers(void) {
    int a = open("/etc/passwd", O_RDONLY), st = 0;
    CHECK(a == 3, "first fd %d", a);
    char* stack = mmap(0, 1 << 18, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    for (int i = 0; i < 20; i++) {
        turn = 0;
        pid_t c = clone(lodger, stack + (1 << 18), CLONE_VM | SIGCHLD, 0);
        while (turn != 1) sched_yield();
        struct stat s;
        CHECK(!fstat(3, &s) && S_ISREG(s.st_mode), "ours became theirs");
        CHECK(fstatat(3, "stdio.h", &s, 0) && errno == ENOTDIR, "ours lists as theirs");
        turn = 2;
        for (int k = 0; k < 20; k++) churn();
        CHECK(waitpid(c, &st, 0) == c && st == 0, "lodger: %x", st);
    }
    pid_t v = vfork();
    if (v == 0) { close(3); _exit(open("/usr/bin", O_RDONLY) == 3 ? 0 : 1); }
    CHECK(waitpid(v, &st, 0) == v && st == 0, "vfork child: %x", st);
    struct stat s;
    CHECK(!fstat(3, &s) && S_ISREG(s.st_mode), "ours after vfork");
    sane("lodgers");
}
/* 6. what a vfork child does to itself is not done to its parent */
static void vforks(void) {
    int s = socket(AF_UNIX, SOCK_STREAM, 0), st = 0;
    struct sockaddr_un a = {.sun_family = AF_UNIX, .sun_path = "/tmp/sig-sock"}, b;
    unlink(a.sun_path);
    CHECK(!mkdir("/tmp/sig-priv", 0700) || errno == EEXIST, "mkdir");
    CHECK(!bind(s, (struct sockaddr*)&a, sizeof a), "bind");
    const pid_t me = getpid();
    for (int i = 0; i < 10; i++) {
        pid_t v = vfork();
        if (v == 0) {
            struct stat t;
            close(s);
            int bad = open("/etc/passwd", O_RDONLY) != s || getpid() == me;
            bad |= syscall(SYS_setresuid, 1234, 1234, 1234) || getuid() != 1234;
            bad |= !stat("/tmp/sig-priv/.", &t) || !access("/tmp/sig-priv/.", X_OK);
            _exit(bad);
        }
        CHECK(waitpid(v, &st, 0) == v && st == 0, "vfork child: %x", st);
        CHECK(getpid() == me && getuid() == 0, "who we are after vfork");
        socklen_t n = sizeof b;
        memset(&b, 0, sizeof b);
        CHECK(!getsockname(s, (struct sockaddr*)&b, &n) && !strcmp(b.sun_path, a.sun_path), "our socket after vfork: %s", b.sun_path);
        struct stat t;
        CHECK(!stat("/root/.", &t), "what we may do after vfork");
        churn();
    }
    /* the number means a file again, to everybody */
    close(s);
    CHECK(open("/usr/include", O_RDONLY | O_DIRECTORY) == s, "the socket's number");
    sane("vforks");
    /* a clone that failed says nothing of the next one */
    for (int i = 0; i < 4; i++) {
        const long flags = i & 1 ? CLONE_VM | CLONE_THREAD : CLONE_FS | CLONE_NEWNS;
        CHECK(syscall(SYS_clone, flags, 0, 0, 0, 0) == -1, "clone %lx", flags);   /* EINVAL, both */
        int fd = open("/etc/passwd", O_RDONLY);
        pid_t c = i & 2 ? fork() : vfork();
        if (c == 0) { close(fd); _exit(open("/usr/include", O_RDONLY | O_DIRECTORY) != fd); }
        CHECK(waitpid(c, &st, 0) == c && st == 0, "child after a failed clone: %x", st);
        struct stat t;
        CHECK(!fstat(fd, &t) && S_ISREG(t.st_mode), "ours after a failed clone");
        close(fd);
        churn();
    }
    sane("failed clones");
}
int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0);
    for (int fd = 3; fd < 200; fd++) close(fd);
    for (int i = 0; i < 20; i++) churn();
    lodgers(); vforks(); jumping(); queues(); storm(); threads(); lodgers();
    printf(fails ? "signals: %d failures\n" : "signals: all good\n", fails);
    return fails != 0;
}
EOF
cc -O1 -pthread -o "$d/t" "$d/t.c" || exit 2
u=$(mktemp -d)
rc=0
for i in 1 2; do
    LINUXITY_IG_DEBUG=1 timeout 60 "$L" --quiet --root "$R" --persist "$u" --bind "$d:/fps" /fps/t 2>"$d/err" || rc=1
    n=$(grep -c 'held back' "$d/err")
    echo "  $n signals held back"
    [ "$n" -gt 0 ] || { echo "FAIL: none hit the handler"; rc=1; }
done
rm -rf "$d" "$u"
exit $rc
