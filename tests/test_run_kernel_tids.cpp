// Thread ids the kernel reads from guest memory, and rights that are the
// guest's to have.
//
// A PI futex's word, a robust futex's owner and SIGEV_THREAD_ID's target are
// tids the guest wrote, and the host knows other ones. Passed on as they were:
// a contended PI mutex aborted the program ("The futex facility returned an
// unexpected error code"), a robust mutex whose owner died was never handed
// on, and timer_create(SIGEV_THREAD) was EINVAL. And guest root got EPERM for a
// realtime policy, a higher limit for its child, or a large mlock, because the
// host's user may not have them.
//
// The buffer a call borrowed is put back at its exit, by which time the tracer
// may be serving another process: it was written into that one's stack.
#include "guest_harness.hpp"

#include <cstdio>

static const char* kSrc =
    "#define _GNU_SOURCE\n"
    "#include <errno.h>\n"
    "#include <pthread.h>\n"
    "#include <sched.h>\n"
    "#include <signal.h>\n"
    "#include <sys/mman.h>\n"
    "#include <sys/resource.h>\n"
    "#include <sys/syscall.h>\n"
    "#include <sys/wait.h>\n"
    "#include <time.h>\n"
    "#include <unistd.h>\n"
    "struct shared { pthread_mutex_t m; long n; };\n"
    "static struct shared* s;\n"
    "static volatile int fired;\n"
    "static void cb(union sigval v) { (void)v; fired = 1; }\n"
    "static struct timespec in(long ms) {\n"
    "  struct timespec t; clock_gettime(CLOCK_REALTIME, &t);\n"
    "  t.tv_sec += ms / 1000; t.tv_nsec += ms % 1000 * 1000000;\n"
    "  if (t.tv_nsec >= 1000000000) { t.tv_sec++; t.tv_nsec -= 1000000000; }\n"
    "  return t;\n"
    "}\n"
    "static void* add(void* a) {\n"
    "  for (int i = 0; i < 2000; ++i) {\n"
    "    if (pthread_mutex_lock(&s->m)) return (void*)1;\n"
    "    s->n++;\n"
    "    if (i % 50 == 0) sched_yield();\n"
    "    if (pthread_mutex_unlock(&s->m)) return (void*)2;\n"
    "  }\n"
    "  return a;\n"
    "}\n"
    "static void* late(void* a) { (void)a; struct timespec t = in(50); return (void*)(long)pthread_mutex_timedlock(&s->m, &t); }\n"
    "static void* die(void* a) { pthread_mutex_lock(&s->m); return a; }\n"
    "static void fresh(int robust, int pi) {\n"
    "  pthread_mutexattr_t at; pthread_mutexattr_init(&at);\n"
    "  pthread_mutexattr_setpshared(&at, PTHREAD_PROCESS_SHARED);\n"
    "  if (robust) pthread_mutexattr_setrobust(&at, PTHREAD_MUTEX_ROBUST);\n"
    "  if (pi) pthread_mutexattr_setprotocol(&at, PTHREAD_PRIO_INHERIT);\n"
    "  pthread_mutex_init(&s->m, &at);\n"
    "}\n"
    // take over from an owner that died: a thread, then a process killed
    "static int inherit(int pi) {\n"
    "  pthread_t t; fresh(1, pi);\n"
    "  pthread_create(&t, 0, die, 0); pthread_join(t, 0);\n"
    "  struct timespec w = in(5000);\n"
    "  if (pthread_mutex_timedlock(&s->m, &w) != EOWNERDEAD) return 31;\n"
    "  fresh(1, pi); int p[2]; char c; if (pipe(p)) return 11;\n"
    "  pid_t k = fork();\n"
    "  if (!k) { pthread_mutex_lock(&s->m); (void)!write(p[1], \"x\", 1); pause(); _exit(0); }\n"
    "  (void)!read(p[0], &c, 1); kill(k, SIGKILL); waitpid(k, 0, 0);\n"
    "  w = in(5000);\n"
    "  return pthread_mutex_timedlock(&s->m, &w) == EOWNERDEAD ? 0 : 32;\n"
    "}\n"
    // six processes, the same buffer at the same address, each with its own tid
    "static int borrowed(void) {\n"
    "  for (int p = 0; p < 6; ++p) if (!fork()) {\n"
    "    struct sigevent se = {0}; int id, me = getpid();\n"
    "    se.sigev_notify = SIGEV_THREAD_ID; se.sigev_signo = SIGUSR1; se._sigev_un._tid = me;\n"
    "    for (int i = 0; i < 1000; ++i) {\n"
    "      if (syscall(SYS_timer_create, CLOCK_MONOTONIC, &se, &id)) _exit(1);\n"
    "      if (se._sigev_un._tid != me) _exit(1);\n"
    "      syscall(SYS_timer_delete, id);\n"
    "      if (se._sigev_un._tid != me) _exit(1);\n"
    "    }\n"
    "    _exit(0);\n"
    "  }\n"
    "  int bad = 0, st;\n"
    "  while (wait(&st) > 0) bad |= st;\n"
    "  return bad ? 33 : 0;\n"
    "}\n"
    "int main(void) {\n"
    "  alarm(50);\n"
    "  if (borrowed()) return 33;\n"
    "  s = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);\n"
    // PI: four threads in each of two processes on one mutex
    "  fresh(0, 1);\n"
    "  pid_t c = fork();\n"
    "  pthread_t t[4]; void* r; int bad = 0;\n"
    "  for (int i = 0; i < 4; ++i) pthread_create(&t[i], 0, add, 0);\n"
    "  for (int i = 0; i < 4; ++i) { pthread_join(t[i], &r); if (r) bad = 1; }\n"
    "  if (!c) _exit(bad);\n"
    "  int st; waitpid(c, &st, 0);\n"
    "  if (bad || st || s->n != 16000) return 21;\n"
    "  pthread_mutex_lock(&s->m); pthread_create(&t[0], 0, late, 0); pthread_join(t[0], &r);\n"
    "  if ((long)r != ETIMEDOUT || pthread_mutex_unlock(&s->m)) return 22;\n"
    "  int e = inherit(0); if (!e && (e = inherit(1))) e += 10;\n"
    "  if (e) return e;\n"
    "  struct sigevent se = {0}; timer_t tm; struct itimerspec it = {{0, 0}, {0, 1000000}};\n"
    "  se.sigev_notify = SIGEV_THREAD; se.sigev_notify_function = cb;\n"
    "  if (timer_create(CLOCK_MONOTONIC, &se, &tm) || timer_settime(tm, 0, &it, 0)) return 23;\n"
    "  for (int i = 0; i < 500 && !fired; ++i) usleep(10000);\n"
    "  if (!fired) return 24;\n"
    // root's rights, on a child
    "  c = fork(); if (!c) { pause(); _exit(0); }\n"
    "  struct sched_param sp = {.sched_priority = 7}, got = {0};\n"
    "  if (sched_setscheduler(c, SCHED_RR, &sp) || sched_getscheduler(c) != SCHED_RR) return 25;\n"
    "  if (sched_getparam(c, &got) || got.sched_priority != 7) return 25;\n"
    "  struct rlimit l = {95, 95}, g = {0, 0};\n"
    "  if (prlimit(c, RLIMIT_RTPRIO, &l, 0) || prlimit(c, RLIMIT_RTPRIO, 0, &g) || g.rlim_cur != 95) return 26;\n"
    "  kill(c, SIGKILL); waitpid(c, 0, 0);\n"
    "  char* b = mmap(0, 32 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);\n"
    "  if (mlock(b, 32 << 20)) return 27;\n"
    // ...and not an ordinary user's
    "  l.rlim_cur = l.rlim_max = 0;\n"
    "  if (setrlimit(RLIMIT_RTPRIO, &l) || setuid(1000)) return 28;\n"
    "  return sched_setscheduler(0, SCHED_RR, &sp) == -1 && errno == EPERM ? 77 : 28;\n"
    "}\n";

int main() {
#if !defined(__linux__) || !defined(__x86_64__)
    std::puts("run_kernel_tids: skipped (needs Linux/x86-64 host)");
    return 0;
#else
    const auto tree = lxtest::make_tree("kernel_tids");
    if (!lxtest::compile_guest("run_kernel_tids", tree, kSrc)) return 0;
    const auto r = lxtest::run_guest(tree);
    lxtest::remove_tree(tree);

    if (!r) { std::puts("run_kernel_tids: skipped (ptrace unavailable)"); return 0; }
    const char* what = "unexpected result";
    switch (*r) {
        case 77:
            std::puts("run_kernel_tids: PI and robust mutexes, thread timers and root's "
                      "scheduling and limits work, exit=77");
            return 0;
        case 21: what = "a contended PI mutex failed or let two in"; break;
        case 22: what = "a PI timedlock didn't time out"; break;
        case 23: case 24: what = "a SIGEV_THREAD timer didn't fire"; break;
        case 25: what = "guest root couldn't give a child SCHED_RR"; break;
        case 26: what = "guest root couldn't raise a child's limit"; break;
        case 27: what = "guest root couldn't mlock 32 MiB"; break;
        case 28: what = "an ordinary guest user got SCHED_RR"; break;
        case 31: case 41: what = "a robust mutex wasn't passed on from a dead thread"; break;
        case 32: case 42: what = "a robust mutex wasn't passed on from a killed process"; break;
        case 33: what = "timer_create's buffer was put back into another process"; break;
        default: break;
    }
    std::printf("run_kernel_tids: FAILED: %s (exit=%d)\n", what, *r);
    return 1;
#endif
}
