// The rules every backend shares: written once in kernel/ and abi/wire/, so
// they are tested once here, with no VM and on every host.
//
//   kernel/tty_foreground.hpp   tcgetpgrp agrees with getpgrp (bash job control)
//   kernel/seccomp_mode.hpp     strict enforced, a filter accepted
//   kernel/landlock.hpp         the syscalls' rules (validate, open, move, stack)
//   abi/wire/statfs.hpp         f_type by mount
//   host/win_names.hpp          Linux names on NTFS (pacman's epoch ':')
#include "linuxity/abi/wire/statfs.hpp"
#include "linuxity/host/win_names.hpp"
#include "linuxity/kernel/landlock.hpp"
#include "linuxity/kernel/process_table.hpp"
#include "linuxity/kernel/seccomp_mode.hpp"
#include "linuxity/kernel/tty_foreground.hpp"

#include <cstdio>
#include <string>

using namespace lx;

static int failures = 0;
static void check(bool cond, const char* what) {
    if (!cond) { std::fprintf(stderr, "FAIL: %s\n", what); ++failures; }
}

static void test_tty_foreground() {
    kernel::ProcessTable p;
    // init (pid 1) leads its session; a shell child in its own group
    p.add(2, 1);
    kernel::TtyForeground fg;
    constexpr std::int32_t tty = 0;
    p.set_ctty(1, tty);
    // a fresh terminal's foreground agrees with the caller's getpgrp: the
    // check bash loops on before it turns job control on
    check(fg.of(p, tty, 1) == p.pgid_of(1), "fresh tty: tcgetpgrp == getpgrp");
    // a job gets its own group and the terminal
    p.set_pgid(2, 2);
    check(kernel::TtyForeground::vet(p, 1, 2) == kernel::TtyForeground::Handoff::take, "hand to a live group");
    fg.set(tty, 2);
    check(fg.of(p, tty, 1) == 2, "the job owns the terminal");
    check(kernel::TtyForeground::vet(p, 1, 4242) == kernel::TtyForeground::Handoff::eperm, "no such group: EPERM");
    check(kernel::TtyForeground::vet(p, 1, 0) == kernel::TtyForeground::Handoff::einval, "group 0: EINVAL");
    check(kernel::TtyForeground::vet(p, 1, kernel::ProcessTable::kInheritedPgid) ==
              kernel::TtyForeground::Handoff::unclaim,
          "the sentinel handed back means unclaimed");
}

static void test_seccomp() {
    namespace sc = kernel::seccomp;
    using M = sc::Mode;
    auto s = sc::on_seccomp(sc::kOpSetModeFilter, 0, false, M::disabled, true);
    check(s.ret == 0 && s.next == M::filter, "a filter is accepted");
    s = sc::on_seccomp(sc::kOpSetModeFilter, 0, false, M::disabled, false);
    check(s.ret == -std::int64_t(Errno::eacces), "no no_new_privs and no CAP_SYS_ADMIN: EACCES");
    s = sc::on_seccomp(sc::kOpSetModeFilter, 0, true, M::disabled, true);
    check(s.ret == -std::int64_t(Errno::efault), "NULL filter: EFAULT");
    s = sc::on_seccomp(sc::kOpSetModeFilter, 0x40, false, M::disabled, true);
    check(s.ret == -std::int64_t(Errno::einval), "unknown flag: EINVAL");
    s = sc::on_seccomp(sc::kOpSetModeStrict, 0, true, M::disabled, true);
    check(s.ret == 0 && s.next == M::strict, "strict mode entered");
    check(sc::on_seccomp(sc::kOpSetModeFilter, 0, false, M::strict, true).ret == -std::int64_t(Errno::einval),
          "no filter after strict");
    check(sc::strict_allows(abi::Sysno::read) && !sc::strict_allows(abi::Sysno::openat),
          "strict leaves read, not openat");
    check(sc::on_prctl_set(3, true, M::disabled).ret == -std::int64_t(Errno::einval), "PR_SET_SECCOMP 3: EINVAL");
}

static void test_landlock() {
    namespace ll = kernel::landlock;
    ll::Ruleset rs;
    check(ll::check_ruleset(rs) == Errno::enomsg, "an empty ruleset: ENOMSG");
    rs.handled_fs = ll::kReadFile | ll::kWriteFile | ll::kMakeReg | ll::kReadDir | ll::kRemoveFile;
    check(ll::check_ruleset(rs) == Errno::ok, "a real ruleset");
    check(ll::check_path_rule(rs, ll::kReadDir, false) == Errno::einval, "dir-only right on a file: EINVAL");
    check(ll::check_path_rule(rs, ll::kExecute, true) == Errno::einval, "unhandled right: EINVAL");
    rs.paths.push_back({"/var/cache", ll::kReadFile | ll::kWriteFile | ll::kMakeReg | ll::kReadDir});
    ll::Domain d;
    check(ll::stack(d, rs, 1) == Errno::ok && d && d->size() == 1, "restrict stacks one layer");
    check(ll::allows(d, "/var/cache/pkg/x", ll::open_rights(2, false, false)), "rw beneath the rule");
    check(!ll::allows(d, "/etc/passwd", ll::open_rights(0, false, false)), "read outside it: refused");
    check(ll::move_allowed(d, "/var/cache/a", "/var/cache/b", false, false) == Errno::eacces,
          "rename needs REMOVE_FILE it was not given");
    check(ll::parent_of("/a/b") == "/a" && ll::parent_of("/a") == "/", "parent_of");
    check(ll::make_right(0140000) == ll::kMakeSock, "mknod a socket: MAKE_SOCK");
}

static void test_statfs() {
    using abi::wire::FsMagic;
    using abi::wire::synthetic_fs_type;
    check(synthetic_fs_type("/proc", FsMagic::ext4) == FsMagic::proc, "/proc is procfs");
    check(synthetic_fs_type("/proc/self/mounts", FsMagic::ext4) == FsMagic::proc, "below /proc");
    check(synthetic_fs_type("/process", FsMagic::ext4) == FsMagic::ext4, "/process is not /proc");
    check(synthetic_fs_type("/dev/pts/0", FsMagic::ext4) == FsMagic::devpts, "/dev/pts is devpts");
    check(synthetic_fs_type("/sys/class", FsMagic::tmpfs) == FsMagic::sysfs, "/sys is sysfs");
}

static void test_win_names() {
    namespace wn = host::winname;
    const std::string epoch = "zlib-1:1.3.1-2";
    const std::string stored = wn::to_host(epoch);
    check(stored.find(':') == std::string::npos, "no ':' reaches NTFS");
    check(stored == "zlib-1\xEF\x80\xBA" "1.3.1-2", "':' is Cygwin's U+F03A");
    check(wn::to_guest(stored) == epoch, "and comes back as ':'");
    check(wn::to_guest(wn::to_host("a*b?c|d<e>f\"g\\h")) == "a*b?c|d<e>f\"g\\h", "every reserved char round-trips");
    check(wn::to_guest(wn::to_host("trailing.")) == "trailing.", "a trailing dot survives");
    check(wn::to_host("..") == ".." && wn::to_host(".") == ".", "dot entries untouched");
    check(wn::to_guest("caf\xC3\xA9") == "caf\xC3\xA9", "ordinary UTF-8 untouched");
    check(wn::path_to_host("/var/lib/pacman/local/zlib-1:1.3") ==
              "/var/lib/pacman/local/zlib-1\xEF\x80\xBA" "1.3",
          "a path maps per component, separators kept");
}

int main() {
    test_tty_foreground();
    test_seccomp();
    test_landlock();
    test_statfs();
    test_win_names();
    if (failures) return 1;
    std::printf("shared rules: all ok\n");
    return 0;
}
