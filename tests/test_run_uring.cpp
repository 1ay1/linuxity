// io_uring in a guest: real rings of the host's, with every entry that names
// a path or a descriptor of the guest's (open, statx, rename, unlink, close,
// connect to a unix socket...) made as the guest's own system call. The
// program (run_uring_guest.c) passes unchanged on a plain kernel; here it
// has to pass the same.
#include "guest_harness.hpp"

#include <cstdio>
#include <fstream>
#include <sstream>

int main() {
#if !defined(__linux__)
    std::puts("run_uring: skipped (not Linux)");
    return 0;
#else
    std::ifstream in{LX_URING_SRC};
    std::stringstream src;
    src << in.rdbuf();
    if (src.str().empty()) { std::puts("run_uring: FAILED: no " LX_URING_SRC); return 1; }
    const auto tree = lxtest::make_tree("uring", /*overlay=*/true,
        "mkdir -p /tmp/lx_uring_root/tmp /tmp/lx_uring_root/etc && echo ring > /tmp/lx_uring_root/etc/hostname");
    if (!lxtest::compile_guest("run_uring", tree, src.str().c_str())) return 0;
    const auto r = lxtest::run_guest(tree, {}, {"/bin/prog", "/tmp"});
    lxtest::remove_tree(tree);
    if (!r) { std::puts("run_uring: skipped (ptrace unavailable)"); return 0; }
    if (*r == 77) { std::puts("run_uring: skipped (this host has no io_uring to give)"); return 0; }
    if (*r == 0) { std::puts("run_uring: rings work, and what names the guest's files is the guest's"); return 0; }
    std::printf("run_uring: FAILED (exit=%d)\n", *r);
    return 1;
#endif
}
