// tests/test_packages.cpp
//
// env/packages.hpp, the guest's package library, run under the host's
// /bin/sh against stub package managers that log how they were called.
// The law it holds: on pacman nothing is installed except on top of a full
// upgrade (keyring, then -Su), and a failed upgrade installs nothing -- the
// partial upgrade that broke `linuxity new arch` when openssl went 3 -> 4.
#include "linuxity/env/catalog.hpp"
#include "linuxity/env/packages.hpp"

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

using namespace lx::env;

namespace {

int failures = 0;

void check(bool ok, const char* what) {
    if (!ok) {
        std::fprintf(stderr, "FAIL: %s\n", what);
        ++failures;
    }
}

std::string dir;

void put(const std::string& path, const std::string& text, bool exec = false) {
    std::ofstream{path} << text;
    if (exec) ::chmod(path.c_str(), 0755);
}

std::string slurp(const std::string& path) {
    std::ifstream f{path};
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

// A bin dir holding only the named stubs, so `command -v` finds exactly
// the package manager under test and never the host's own.
std::string bin_with(std::initializer_list<const char*> tools) {
    static int n = 0;
    const std::string b = dir + "/bin" + std::to_string(n++);
    ::mkdir(b.c_str(), 0755);
    const std::string logger = "#!/bin/sh\nprintf '%s\\n' \"${0##*/} $*\" >> \"$LOG\"\n";
    for (const std::string t : tools) {
        if (t == "pacman")
            put(b + "/pacman", logger +
                "case \"$1\" in\n"
                "  -Qq) printf 'archlinux-keyring\\n' ;;\n"
                "  -Su) [ -z \"$FAIL_SU\" ] || exit 1 ;;\n"
                "esac\n", true);
        else put(b + "/" + t, logger, true);
    }
    put(b + "/uname", "#!/bin/sh\necho x86_64\n", true);
    put(b + "/grep", "#!/bin/sh\nexit 0\n", true);  // the mirrorlist has a Server
    return b;
}

struct Run { int rc; std::string calls, err; };

// The tool calls a script made, keeping only the given tool's lines.
Run run(const std::string& script, const std::string& bin, const char* tool, bool fail_su = false) {
    const std::string sf = dir + "/script.sh", log = dir + "/log", err = dir + "/err";
    put(sf, script);
    put(log, "");
    const std::string cmd = "LOG='" + log + "' FAIL_SU='" + (fail_su ? "1" : "") + "' PATH='" + bin +
                            "' /bin/sh '" + sf + "' 2>'" + err + "'";
    const int st = std::system(cmd.c_str());
    Run r{WIFEXITED(st) ? WEXITSTATUS(st) : -1, {}, slurp(err)};
    std::istringstream in{slurp(log)};
    for (std::string l; std::getline(in, l);)
        if (l.starts_with(std::string{tool} + " ")) r.calls += l + "\n";
    return r;
}

void test_pacman_installs_only_after_a_full_upgrade() {
    const auto r = run(with_package_lib("lx_pkg_install sudo\n"), bin_with({"pacman", "pacman-key"}), "pacman");
    check(r.rc == 0, "pacman install succeeds");
    check(r.calls ==
              "pacman -Qq archlinux-keyring archlinuxarm-keyring\n"
              "pacman -Sy --noconfirm --needed archlinux-keyring\n"
              "pacman -Su --noconfirm\n"
              "pacman -S --noconfirm --needed sudo\n",
          "keyring, full upgrade, then the package");
}

void test_pacman_failed_upgrade_installs_nothing() {
    const auto r = run(with_package_lib("lx_pkg_install sudo\n"), bin_with({"pacman", "pacman-key"}), "pacman", true);
    check(r.rc != 0, "a failed upgrade fails the install");
    check(r.calls.find("sudo") == std::string::npos, "nothing installed onto a half-synced system");
}

void test_pacman_setup_offline_is_a_note() {
    const auto r = run(with_package_lib(kPacmanSetup), bin_with({"pacman", "pacman-key"}), "pacman", true);
    check(r.rc == 0, "offline setup doesn't fail `new`");
    check(r.err.find("pacman -Syu") != std::string::npos, "offline setup says what to run later");
}

void test_other_managers() {
    const auto a = run(with_package_lib("lx_pkg_install sudo\n"), bin_with({"apk"}), "apk");
    check(a.rc == 0 && a.calls == "apk add --no-cache sudo\n", "apk installs directly");
    const auto n = run(with_package_lib("lx_pkg_install sudo\n"), bin_with({}), "");
    check(n.rc != 0, "no package manager is an error");
}

void test_every_setup_parses() {
    for (const auto& i : kImages) {
        put(dir + "/setup.sh", with_package_lib(i.setup));
        const std::string cmd = "/bin/sh -n '" + dir + "/setup.sh'";
        check(std::system(cmd.c_str()) == 0, "a catalog setup script is valid sh");
    }
}

}  // namespace

int main() {
    char tmpl[] = "/tmp/lx-packages-XXXXXX";
    if (!::mkdtemp(tmpl)) return 1;
    dir = tmpl;
    test_pacman_installs_only_after_a_full_upgrade();
    test_pacman_failed_upgrade_installs_nothing();
    test_pacman_setup_offline_is_a_note();
    test_other_managers();
    test_every_setup_parses();
    const std::string rm = "rm -rf '" + dir + "'";
    (void)!std::system(rm.c_str());
    if (failures) return 1;
    std::puts("packages: ok");
    return 0;
}
