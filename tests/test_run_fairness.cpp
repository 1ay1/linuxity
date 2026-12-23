// Every busy process gets served.
//
// waitpid(-1) reports the first tracee, in the kernel's list order, that has a
// stop. With enough processes making calls back to back the same few always
// have one, and the rest wait: of 24 in a loop, some got 5 calls in 3 seconds
// while others got 190,000. A process that is never served is frozen, and
// what it holds (a lock, a pipe, a child to time out) is frozen with it.
//
// So: 24 processes in the same loop for the same time, and none may have been
// left out. (The parent is no measure: the kernel's order happens to favour it.)
//
// And a program's unreaped children are its own affair: each was looked at on
// every call anybody made, so 2000 of them slowed all others a hundredfold.
#include "guest_harness.hpp"

#include <cstdio>

static const char* kSrc =
    "#define _GNU_SOURCE\n"
    "#include <signal.h>\n"
    "#include <sys/mman.h>\n"
    "#include <sys/syscall.h>\n"
    "#include <sys/wait.h>\n"
    "#include <time.h>\n"
    "#include <unistd.h>\n"
    "enum { HOGS = 24 };\n"
    "static long ms(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000 + t.tv_nsec / 1000000; }\n"
    // the best of ten rounds of 200 calls, in ns
    "static long cost(void) {\n"
    "  long best = 1L << 60;\n"
    "  for (int k = 0; k < 10; ++k) {\n"
    "    struct timespec a, b; clock_gettime(CLOCK_MONOTONIC, &a);\n"
    "    for (int i = 0; i < 200; ++i) syscall(SYS_getsid, 0);\n"
    "    clock_gettime(CLOCK_MONOTONIC, &b);\n"
    "    long t = (b.tv_sec - a.tv_sec) * 1000000000 + b.tv_nsec - a.tv_nsec;\n"
    "    if (t < best) best = t;\n"
    "  }\n"
    "  return best;\n"
    "}\n"
    "int main(void) {\n"
    "  volatile long* n = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);\n"
    "  if (n == MAP_FAILED) return 10;\n"
    "  pid_t hog[HOGS];\n"
    "  long start = ms() + 500;\n"
    "  for (int i = 0; i < HOGS; ++i) {\n"
    "    hog[i] = fork();\n"
    "    if (hog[i] < 0) return 11;\n"
    "    if (hog[i] == 0) {\n"
    "      while (ms() < start) usleep(2000);\n"
    "      while (ms() < start + 3000) { syscall(SYS_getppid); ++n[i]; }\n"
    "      _exit(0);\n"
    "    }\n"
    "  }\n"
    "  for (int i = 0; i < HOGS; ++i) if (waitpid(hog[i], 0, 0) != hog[i]) return 12;\n"
    "  long lo = n[0], sum = 0;\n"
    "  for (int i = 0; i < HOGS; ++i) { sum += n[i]; if (n[i] < lo) lo = n[i]; }\n"
    // a twentieth of an even share is still far more than the starved ones got
    "  if (lo < sum / HOGS / 20) return 21;\n"
    "  long before = cost();\n"
    "  for (int i = 0; i < 800; ++i) { pid_t p = fork(); if (p < 0) return 11; if (!p) _exit(0); }\n"
    "  siginfo_t si;\n"
    "  waitid(P_ALL, 0, &si, WEXITED | WNOWAIT);\n"
    "  usleep(200000);\n"
    "  long with = cost();\n"
    "  while (wait(0) > 0) {}\n"
    "  return with < before * 6 ? 77 : 22;\n"
    "}\n";

int main() {
#if !defined(__linux__) || !defined(__x86_64__)
    std::puts("run_fairness: skipped (needs Linux/x86-64 host)");
    return 0;
#else
    const auto tree = lxtest::make_tree("fairness");
    if (!lxtest::compile_guest("run_fairness", tree, kSrc)) return 0;
    const auto r = lxtest::run_guest(tree);
    lxtest::remove_tree(tree);

    if (!r) { std::puts("run_fairness: skipped (ptrace unavailable)"); return 0; }
    if (*r == 77) {
        std::puts("run_fairness: 24 busy processes each get their turn, and 800 zombies cost others nothing, exit=77");
        return 0;
    }
    if (*r == 22) std::puts("run_fairness: FAIL every call got slower with 800 unreaped children around.");
    else if (*r == 21) std::puts("run_fairness: FAIL some processes were hardly served at all while others ran.");
    else std::printf("run_fairness: FAIL guest exit=%d\n", *r);
    return 1;
#endif
}
