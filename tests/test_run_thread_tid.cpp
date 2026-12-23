// A thread's id must be the guest's BEFORE the thread runs.
//
// clone(CLONE_PARENT_SETTID) stores the new thread's tid in its own struct
// pthread, and glibc keeps it there as the thread's identity: every recursive
// or error-checking mutex records it as the owner. The kernel writes the HOST
// tid. linuxity used to put the guest's number there when the creator's clone
// returned, by which time the thread was already running -- so a thread could
// lock as 2702393 and unlock as 57. glibc refuses that unlock (EPERM), and the
// lock is held for good. It was the dynamic loader's own lock, taken by the
// first thread_local destructor a thread registers: fish hung at its prompt.
//
// So: threads that lock and unlock as the first thing they do, several
// processes at once to keep the tracer busy, and any unlock that fails is the
// bug. Each thread also checks that its id is what gettid() says, and so does
// a forked child, whose id comes from CLONE_CHILD_SETTID instead.
#include "guest_harness.hpp"

#include <cstdio>

using namespace lx;

static const char* kSrc =
    "#define _GNU_SOURCE\n"
    "#include <pthread.h>\n"
    "#include <sched.h>\n"
    "#include <stdatomic.h>\n"
    "#include <sys/syscall.h>\n"
    "#include <sys/wait.h>\n"
    "#include <unistd.h>\n"
    "static pthread_mutex_t m;\n"
    "static atomic_int bad;\n"
    // the owner glibc records is the tid it holds for this thread
    "static void* th(void* a) {\n"
    "  for (int i = 0; i < 200; ++i) {\n"
    "    pthread_mutex_lock(&m);\n"
    "    int own = m.__data.__owner;\n"
    "    if (i == 0 && own != (int)syscall(SYS_gettid)) atomic_store(&bad, 21);\n"
    "    if (pthread_mutex_unlock(&m) != 0) { atomic_store(&bad, 22); _exit(22); }\n"
    "  }\n"
    "  return a;\n"
    "}\n"
    "static int round_trip(void) {\n"
    "  pthread_t t[3];\n"
    "  for (int i = 0; i < 3; ++i) if (pthread_create(&t[i], 0, th, 0)) return 23;\n"
    "  for (int i = 0; i < 3; ++i) pthread_join(t[i], 0);\n"
    "  return atomic_load(&bad);\n"
    "}\n"
    "int main(void) {\n"
    "  pthread_mutexattr_t at;\n"
    "  pthread_mutexattr_init(&at);\n"
    "  pthread_mutexattr_settype(&at, PTHREAD_MUTEX_RECURSIVE);\n"
    "  pthread_mutex_init(&m, &at);\n"
    "  alarm(40);\n"
    "  for (int p = 0; p < 8; ++p) {\n"
    "    pid_t c = fork();\n"
    "    if (c < 0) return 11;\n"
    "    if (c == 0) {\n"
    "      for (int r = 0; r < 150; ++r) { int e = round_trip(); if (e) _exit(e); }\n"
    "      pthread_mutex_lock(&m);\n"
    "      if (m.__data.__owner != getpid()) _exit(24);\n"
    "      pthread_mutex_unlock(&m);\n"
    "      _exit(0);\n"
    "    }\n"
    "  }\n"
    "  int rc = 77;\n"
    "  for (int p = 0; p < 8; ++p) {\n"
    "    int st = 0;\n"
    "    if (wait(&st) < 0) return 12;\n"
    "    if (!WIFEXITED(st)) rc = 13; else if (WEXITSTATUS(st)) rc = WEXITSTATUS(st);\n"
    "  }\n"
    "  return rc;\n"
    "}\n";

int main() {
#if !defined(__linux__) || !defined(__x86_64__)
    std::puts("run_thread_tid: skipped (needs Linux/x86-64 host)");
    return 0;
#else
    const auto tree = lxtest::make_tree("thread_tid");
    if (!lxtest::compile_guest("run_thread_tid", tree, kSrc)) return 0;
    const auto r = lxtest::run_guest(tree);
    lxtest::remove_tree(tree);

    if (!r) { std::puts("run_thread_tid: skipped (ptrace unavailable)"); return 0; }
    switch (*r) {
        case 77:
            std::puts("run_thread_tid: every thread and forked child runs with its guest tid "
                      "from the first instruction, exit=77");
            return 0;
        case 21: case 22:
            std::printf("run_thread_tid: FAIL a thread ran before its tid was the guest's (code %d) -- "
                        "a lock it takes then can never be released.\n", *r);
            return 1;
        case 24:
            std::puts("run_thread_tid: FAIL a forked child's CLONE_CHILD_SETTID tid is the host's.");
            return 1;
        default:
            std::printf("run_thread_tid: FAIL guest exit=%d (142 = hung)\n", *r);
            return 1;
    }
#endif
}
