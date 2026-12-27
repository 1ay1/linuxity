// tests/guest_harness.hpp
//
// The boilerplate every `test_run_*` repeats, written once.
//
// WHY THIS EXISTS. Twenty of the twenty-one integration tests repeat the same
// ~15 lines: write a C source to /tmp, compile it statically, skip cleanly if
// there is no gcc, build a Kernel over PosixHost, mount the rootfs and a
// synthesized /proc, construct PtraceTrap + Cpu, run, then rm -rf the
// scratch tree. Only the guest program and the assertions differ.
//
// That repetition is not harmless. Each copy re-decides what to do when the
// host can't compile a static binary, and they do NOT agree: some print
// "skipped (no static glibc / gcc)", some "skipped (no static gcc)", some
// forget to remove the temp .c file, and one leaks its scratch directory when
// the compile fails. A test that leaks state makes the NEXT run's failure
// mysterious, which is worse than the duplication.
//
// So the skip policy, the cleanup and the kernel wiring live here. A test
// keeps what is actually its own: the guest source and what it checks.
//
// SKIP, not fail: this suite must pass on a machine without a static libc.
// Returning 0 with a printed reason is deliberate -- a test that fails for
// an absent toolchain trains people to ignore red.
#pragma once

// No engine headers here: guest_harness.cpp compiles it once for every test.
#include <cstdio>
#include <cstdlib>
#include <optional>
#include <string>
#include <sys/stat.h>
#include <utility>
#include <vector>

namespace lxtest {

// Where a harness-run guest lives, and how it was set up.
struct GuestTree {
    std::string root;    // the read-only lower rootfs
    std::string upper;   // the writable overlay upper ("" = no overlay)
    std::string exec;    // guest path of the program, e.g. "/bin/prog"
    // Mount a synthesized /proc? True for almost every test, but run_daemon
    // and run_socket deliberately run WITHOUT one -- they check behaviour
    // that must not depend on procfs being present, so quietly mounting it
    // would weaken them.
    bool with_procfs{true};
};

// Build a scratch rootfs under /tmp. Creates <root>/bin and, when `overlay`
// is set, a sibling upper directory.
//
// `seed` is appended to the setup shell command, for the fixtures a test
// needs in the LOWER layer -- extra directories, or files the guest will
// read. It takes shell rather than a structured list on purpose: these are
// one-line `mkdir -p`/`printf` fixtures, and inventing a mini-DSL for them
// would be more code than the thing it replaces.
//
// The tree is removed first: a previous run that crashed mid-test would
// otherwise leave files that silently change what this run observes.
[[nodiscard]] inline GuestTree make_tree(const std::string& name,
                                          bool overlay = false,
                                          const std::string& seed = "",
                                          const std::string& exec = "/bin/prog") {
    GuestTree g;
    // the modes the tests expect are the ones a umask of 022 gives: a
    // caller's 077 made a guest's creat(f, 0444) a 0400 and failed four of them
    ::umask(022);
    g.root  = "/tmp/lx_" + name + "_root";
    g.upper = overlay ? "/tmp/lx_" + name + "_upper" : std::string{};
    g.exec  = exec;
    std::string cmd = "rm -rf " + g.root;
    if (overlay) cmd += " " + g.upper;
    cmd += " && mkdir -p " + g.root + "/bin";
    if (overlay) cmd += " " + g.upper;
    if (!seed.empty()) cmd += " && " + seed;
    std::system(cmd.c_str());
    return g;
}

inline void remove_tree(const GuestTree& g) {
    std::string cmd = "rm -rf " + g.root;
    if (!g.upper.empty()) cmd += " " + g.upper;
    std::system(cmd.c_str());
}

// A guest that didn't build is a skip only on a host that can't build any.
// Where an empty program does, the test's own source is wrong: say what gcc
// says and fail, or the test goes on "passing" without ever running.
inline void broken_guest(const char* test_name, const std::string& cmd, const std::string& csrc,
                         const GuestTree& g, const char* flags = "-static -O2") {
    const std::string probe = "echo 'int main(void){return 0;}' | gcc " + std::string{flags} +
                              " -x c -o " + csrc + ".probe - 2>/dev/null";
    const bool can = std::system(probe.c_str()) == 0;
    std::remove((csrc + ".probe").c_str());
    if (!can) return;
    std::printf("%s: FAIL its guest program doesn't compile\n", test_name);
    std::fflush(stdout);
    (void)!std::system((cmd + " 2>&1").c_str());
    std::remove(csrc.c_str());
    remove_tree(g);
    std::exit(1);
}

// Compile `src` into the guest tree at `g.exec`. Returns false if the host
// cannot produce a static binary, having already printed the skip reason --
// so a caller writes `if (!compile_guest(...)) return 0;`.
//
// Static on purpose: a dynamic guest would need its interpreter resolved
// through the very path-translation layer under test, so a failure there
// would look like a failure of whatever the test is actually about.
[[nodiscard]] inline bool compile_guest(const char* test_name,
                                         const GuestTree& g,
                                         const char* src) {
    const std::string csrc = "/tmp/lx_" + std::string{test_name} + "_src.c";
    {
        std::FILE* f = std::fopen(csrc.c_str(), "w");
        if (!f) {
            std::printf("%s: skipped (no writable /tmp)\n", test_name);
            return false;
        }
        std::fputs(src, f);
        std::fclose(f);
    }
    const std::string cmd = "gcc -static -O2 -o " + g.root + g.exec + " " +
                            csrc;
    const int rc = std::system((cmd + " 2>/dev/null").c_str());
    if (rc != 0) broken_guest(test_name, cmd, csrc, g);
    std::remove(csrc.c_str());          // always, even on failure
    if (rc != 0) {
        std::printf("%s: skipped (no static glibc / gcc)\n", test_name);
        // Don't leave the scratch tree behind on a skip: a leaked tree makes
        // the NEXT run's failure mysterious.
        remove_tree(g);
        return false;
    }
    return true;
}

// Compile an ADDITIONAL guest program into the tree at `guest_path`.
//
// Three tests build more than one binary: run_multiproc (a forker and the
// reader it execs), run_shebang (a launcher and the interpreter its script
// names), run_foreign_exec. Returns false having printed the skip reason, so
// it composes the same way as compile_guest.
//
// `flags` lets a caller drop -static: run_shebang needs a DYNAMIC interpreter
// on purpose, since resolving its PT_INTERP through the translation layer is
// the thing under test.
[[nodiscard]] inline bool compile_extra(const char* test_name,
                                        const GuestTree& g,
                                        const std::string& guest_path,
                                        const char* src,
                                        const char* flags = "-static -O2") {
    const std::string csrc = "/tmp/lx_" + std::string{test_name} + "_extra.c";
    {
        std::FILE* f = std::fopen(csrc.c_str(), "w");
        if (!f) {
            std::printf("%s: skipped (no writable /tmp)\n", test_name);
            return false;
        }
        std::fputs(src, f);
        std::fclose(f);
    }
    const std::string cmd = "gcc " + std::string{flags} + " -o " + g.root +
                            guest_path + " " + csrc;
    const int rc = std::system((cmd + " 2>/dev/null").c_str());
    if (rc != 0) broken_guest(test_name, cmd, csrc, g, flags);
    std::remove(csrc.c_str());
    if (rc != 0) {
        std::printf("%s: skipped (cannot build %s)\n", test_name,
                    guest_path.c_str());
        remove_tree(g);
        return false;
    }
    return true;
}

// Write a file INTO the guest tree (a shell script, a fixture the guest
// reads). `mode` is applied with chmod, so a script can be made executable.
inline void write_guest_file(const GuestTree& g, const std::string& guest_path,
                              const std::string& content,
                              const char* mode = nullptr) {
    const std::string host = g.root + guest_path;
    if (std::FILE* f = std::fopen(host.c_str(), "w")) {
        std::fwrite(content.data(), 1, content.size(), f);
        std::fclose(f);
    }
    if (mode) std::system(("chmod " + std::string{mode} + " " + host).c_str());
}

// What a test mounts or states beyond the rootfs and /proc.
struct GuestSetup {
    // /dev, as main.cpp mounts it; with_ctty resolves /dev/tty to the guest's
    // own controlling terminal
    enum class Dev { none, plain, with_ctty } dev{Dev::none};
    // pid 1's record; no command line = none
    std::string init_cmdline{}, init_comm{};
    std::vector<std::pair<std::string, std::string>> binds{};   // host dir, guest path
    std::vector<std::pair<std::string, std::string>> files{};   // guest path, content
};

// Run the compiled guest under the ptrace backend, with the rootfs mounted
// (over an overlay upper when `g.upper` is set) and /proc synthesized.
//
// `argv` defaults to just the program path, and `env` to EMPTY -- matching
// what the tests did before this harness existed, so converting one doesn't
// silently change what it exercises. A test that needs a populated
// environment passes one (run_bind does: a static glibc startup reads the
// environment, and an empty envp is a different code path).
//
// Returns the guest's exit code, or nullopt when ptrace is unavailable --
// which happens under a restrictive container or an existing tracer, and is
// a skip rather than a failure.
[[nodiscard]] std::optional<int> run_guest(
        const GuestTree& g, const GuestSetup& setup = {},
        std::vector<std::string> argv = {},
        std::vector<std::string> env = {});

// Run a host binary with no rootfs and no mounts, not even /proc.
[[nodiscard]] std::optional<int> run_bare(const std::string& host_exec);

// Does this path exist on the HOST? Used by tests asserting that a write
// landed in the overlay upper and left the lower pristine.
[[nodiscard]] inline bool host_exists(const std::string& p) {
    struct ::stat st{};
    return ::stat(p.c_str(), &st) == 0;
}

// Read a small host file, for checking what a guest actually wrote.
[[nodiscard]] inline std::string host_read(const std::string& p) {
    std::FILE* f = std::fopen(p.c_str(), "r");
    if (!f) return {};
    char buf[4096];
    const std::size_t n = std::fread(buf, 1, sizeof buf, f);
    std::fclose(f);
    return std::string(buf, n);
}

} // namespace lxtest
