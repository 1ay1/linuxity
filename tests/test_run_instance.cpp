// tests/test_run_instance.cpp
//
// The long-running mode, end to end through the real binary: make an env
// over a tiny static rootfs, start it, run sessions with `lx`, check that
// they share one kernel (one process table, one hostname), that a service
// starts and restarts, that a config change applies live, and that `stop`
// leaves nothing behind.
#include "guest_harness.hpp"

#include <sys/wait.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <string>

namespace {

int failures = 0;

void check(bool ok, const char* what) {
    if (!ok) {
        std::fprintf(stderr, "FAIL: %s\n", what);
        ++failures;
    }
}

std::string g_bin;
std::string g_home;

// Run `linuxity <args>` with LINUXITY_HOME set; capture stdout. `lx ...` is the lx door.
int run_cli(const std::string& args, std::string* out = nullptr) {
    const std::string cmd = "LINUXITY_HOME=" + g_home + " timeout 30 " + g_bin + " " + args + " 2>/dev/null";
    std::FILE* p = ::popen(cmd.c_str(), "r");
    if (!p) return -1;
    std::string s;
    char buf[4096];
    std::size_t n;
    while ((n = std::fread(buf, 1, sizeof buf, p)) > 0) s.append(buf, n);
    const int st = ::pclose(p);
    if (out) *out = s;
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

// The guest: a tiny multi-call program, so no distro is needed.
//   prog name     print uname's nodename
//   prog loop     print a line every 10ms forever (a service)
//   prog crash    exit 3 at once
//   prog code N   exit N
//   prog ids      print the real and effective uid
//   prog stats    stat a file 2000 times
//   prog pty      use a terminal of its own, and close that
const char* kProbe = R"(
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
int main(int argc, char** argv) {
    if (argc > 1 && !strcmp(argv[1], "name")) { struct utsname u; uname(&u); puts(u.nodename); return 0; }
    if (argc > 1 && !strcmp(argv[1], "loop")) {
        struct timespec t = {0, 10000000};
        for (;;) { puts("tick"); fflush(stdout); nanosleep(&t, 0); }
    }
    if (argc > 1 && !strcmp(argv[1], "crash")) return 3;
    if (argc > 2 && !strcmp(argv[1], "code")) return atoi(argv[2]);
    if (argc > 1 && !strcmp(argv[1], "ids")) { printf("%d %d\n", (int)getuid(), (int)geteuid()); return 0; }
    if (argc > 1 && !strcmp(argv[1], "stats")) {
        struct stat st;
        for (int i = 0; i < 2000; ++i) if (stat("/etc/passwd", &st)) return 1;
        return 0;
    }
    if (argc > 1 && !strcmp(argv[1], "pty")) {
        char name[64];
        int m = open("/dev/ptmx", O_RDWR | O_NOCTTY), s;
        if (m < 0 || grantpt(m) || unlockpt(m) || ptsname_r(m, name, sizeof name) || (s = open(name, O_RDWR | O_NOCTTY)) < 0) return 1;
        if (!fork()) {
            dup2(s, 0), dup2(s, 1), dup2(s, 2);
            _exit(tcgetpgrp(0) == 0);       /* as every shell asks as it starts */
        }
        wait(0);
        close(s);
        close(m);
        usleep(200000);
        puts("still here");
        return 0;
    }
    printf("pid=%d\n", getpid());
    return 0;
}
)";

}  // namespace

int main() {
    char self[4096];
    const ::ssize_t n = ::readlink("/proc/self/exe", self, sizeof self - 1);
    if (n <= 0) return 1;
    self[n] = '\0';
    std::string dir{self};
    dir.resize(dir.find_last_of('/'));
    g_bin = dir + "/../linuxity";
    if (::access(g_bin.c_str(), X_OK) != 0) {
        std::puts("run_instance: skipped (no linuxity binary next to the tests)");
        return 0;
    }
    g_home = "/tmp/lx_instance_home_" + std::to_string(::getpid());
    const auto tree = lxtest::make_tree("instance", false,
        "mkdir -p /tmp/lx_instance_root/etc && "
        "printf 'root:x:0:0:root:/:/bin/prog\\nme:x:1000:1000:me:/:/bin/prog\\n' > /tmp/lx_instance_root/etc/passwd");
    if (!lxtest::compile_guest("run_instance", tree, kProbe)) return 0;
    if (std::system(("cp " + tree.root + "/bin/prog " + tree.root + "/bin/raise && chmod 4755 " + tree.root + "/bin/raise").c_str()) != 0)
        return 1;

    check(run_cli("new " + tree.root + " box") == 0, "new from a directory");
    check(run_cli("config @box system.hostname=first") == 0, "config sets the hostname");

    // a service that restarts on failure, and one that runs
    {
        std::FILE* f = std::fopen((g_home + "/envs/box/env.vibe").c_str(), "a");
        std::fputs("\nservice {\n"
                   "  ticker { command [ /bin/prog loop ] restart always }\n"
                   "  crasher { command [ /bin/prog crash ] restart on-failure }\n"
                   "}\n", f);
        std::fclose(f);
    }
    std::string out;
    check(run_cli("info box", &out) == 0 && out.find("error") == std::string::npos, "the config with services is valid");
    ::setenv("LINUXITY_PROFILE", "1", 1);   // its counts go to the log at stop
    check(run_cli("start box") == 0, "start");
    ::unsetenv("LINUXITY_PROFILE");
    check(run_cli("start box") == 0, "start again is a no-op");

    check(run_cli("lx @box -T /bin/prog name", &out) == 0 && out == "first\n", "a session sees the hostname");
    check(run_cli("lx @box -T /bin/prog code 42") == 42, "a session's exit code comes back");
    check(run_cli("lx -T prog", &out) == 0 && out.starts_with("pid="), "the default env, a bare name found on PATH");
    check(run_cli("lx @box -T nosuchprog") != 0, "a name that isn't on PATH fails cleanly");
    check(run_cli("lx @box -T --user me prog ids", &out) == 0 && out == "1000 1000\n", "a session as an ordinary user");
    check(run_cli("lx @box -T --user me raise ids", &out) == 0 && out == "1000 0\n",
          "a session's own program can be set-user-ID (lx sudo ...)");
    check(run_cli("lx @box -T ./bin/prog code 7") == 7, "a program named relative to where the session starts");
    check(run_cli("lx @box -T ./nosuchprog") != 0, "one that isn't there fails cleanly");
    check(run_cli("lx @box -T prog stats") == 0, "2000 stats");

    // linuxity took the guest's terminal for its own, and hung up with it
    check(run_cli("lx @box -T prog pty", &out) == 0 && out == "still here\n", "a terminal a program closes doesn't end the instance");

    // two sessions, one kernel: guest pids keep counting up across sessions
    std::string a, b;
    (void)run_cli("lx @box -T /bin/prog", &a);
    (void)run_cli("lx @box -T /bin/prog", &b);
    check(a.starts_with("pid=") && b.starts_with("pid=") &&
              std::atoi(b.c_str() + 4) > std::atoi(a.c_str() + 4),
          "sessions share one pid space");

    check(run_cli("ps box", &out) == 0 && out.find("/sbin/init") != std::string::npos &&
              out.find("service ticker") != std::string::npos,
          "ps shows init and the service");

    // the crasher gives up after its quick exits; wait for that, bounded
    bool failed = false;
    for (int i = 0; i < 4000 && !failed; ++i) {
        (void)run_cli("svc @box", &out);
        failed = out.find("crasher      failed") != std::string::npos;
    }
    check(failed, "a crash-looping service is marked failed");
    check(out.find("ticker       running") != std::string::npos, "the healthy service keeps running");

    check(run_cli("config @box hostname=second") == 0, "config while running");
    check(run_cli("lx @box -T /bin/prog name", &out) == 0 && out == "second\n", "the hostname applies live");

    check(run_cli("info box --json", &out) == 0 && out.find("\"ok\":true") != std::string::npos, "info --json has the live state");
    check(run_cli("stop box") == 0, "stop");
    check(run_cli("info box", &out) == 0 && out.find("stopped") != std::string::npos, "stop really stopped it");
    check(!lxtest::host_exists(g_home + "/envs/box/run/control.sock") &&
              !lxtest::host_exists(g_home + "/envs/box/run/pid"),
          "stop removes the socket and pid file");
    {   // the sessions' calls are answered in the guest, as a one-off run's are
        std::string log;
        if (std::FILE* f = std::fopen((g_home + "/envs/box/logs/linuxity.log").c_str(), "r")) {
            char buf[4096];
            std::size_t got;
            while ((got = std::fread(buf, 1, sizeof buf, f)) > 0) log.append(buf, got);
            std::fclose(f);
        }
        const auto at = log.find("linuxity in-guest: ");
        check(at != std::string::npos && std::atoi(log.c_str() + at + 19) > 1000,
              "an instance answers calls in the guest");
    }

    check(run_cli("rm box --yes") == 0, "rm");
    lxtest::remove_tree(tree);
    std::system(("rm -rf " + g_home).c_str());
    if (failures) {
        std::fprintf(stderr, "run_instance: %d failure(s)\n", failures);
        return 1;
    }
    std::puts("run_instance: ok");
    return 0;
}
