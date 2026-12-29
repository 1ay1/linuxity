// linuxity/runtime/linux/seccomp_filter.hpp
//
// SECCOMP-BPF trap acceleration — the single biggest performance lever, taken
// from proot and done the linuxity way.
//
// Without this, the ptrace backend drives every task with PTRACE_SYSCALL, so
// the guest STOPS on EVERY syscall (entry AND exit). A build or a `pacman
// -Syu` issues millions of read/write/mmap/futex/lseek calls that linuxity
// does not care about — each one pays two context switches into the tracer for
// nothing.
//
// The fix, exactly as proot does it: install a classic BPF seccomp filter in
// the guest that returns SECCOMP_RET_TRACE only for the syscalls linuxity must
// intercept (the path-carrying, identity, exec, process, tty and namespace
// calls), and SECCOMP_RET_ALLOW for everything else. Allowed syscalls then run
// natively in the guest with ZERO tracer involvement. The tracer switches from
// PTRACE_SYSCALL to PTRACE_CONT and only wakes on a PTRACE_EVENT_SECCOMP stop
// (or fork/exec/exit), servicing the intercepted call and continuing.
//
// The filter is installed pre-execve (in the same child hook that chroots and
// joins the cgroup) and, thanks to SECCOMP_FILTER_FLAG_TSYNC-free inheritance,
// applies to the whole forked tree — every descendant is filtered identically.
//
// A guest without seccomp support (old kernel, no CONFIG_SECCOMP_FILTER) is
// handled by the caller: install_trap_filter() returns false and the backend
// falls back to PTRACE_SYSCALL, so correctness never depends on seccomp.
//
// WHY NOT SECCOMP_RET_USER_NOTIF. It is the obvious next lever and it is
// measurably faster -- 4.04us against 6.63us per answered call on this host,
// cache-cold (a tight loop flatters it to 2.55 vs 5.24, which is not the
// pattern a real workload has). That would take `ls -lR /usr/include` from
// ~1.6s to ~0.8s.
//
// It cannot carry a REDIRECT, which is most of what linuxity does. To let a
// notified syscall proceed the supervisor replies with
// SECCOMP_USER_NOTIF_FLAG_CONTINUE, and linux/seccomp.h is blunt about what
// that means:
//
//     "This is problematic because of an inherent TOCTOU. An attacker can
//      exploit the time while the supervised process is waiting on a response
//      from the supervising process to rewrite syscall arguments which are
//      passed as pointers of the intercepted syscall. It should be absolutely
//      clear that this means that the seccomp notifier _cannot_ be used to
//      implement a security policy!"
//
// Path translation IS a security policy here -- it is what keeps a guest's
// /etc/passwd inside its rootfs. The race is live, not theoretical: guests get
// real threads sharing an address space (verified -- a guest pthread program
// reports tids 1, 2, 3), so while thread A waits for its openat to be
// answered, thread B can rewrite the path buffer A passed.
//
// RET_TRACE has no such window. The task is STOPPED, not merely blocked, and
// the kernel re-reads the arguments from registers the tracer controls.
//
// So a notif-fd backend could only serve the calls we ANSWER outright
// (identity, the one-stop stat), never the ones we rewrite -- which would mean
// running both mechanisms and keeping ptrace for the security-critical half.
// Worth revisiting if the answered set ever dominates; today it does not.
#pragma once

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <vector>

#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "linuxity/abi/wire/fcntl.hpp"
#include "linuxity/host/mq_broker.hpp"
#include "linuxity/host/net_links.hpp"
#include "linuxity/host/real_netns.hpp"
#include "linuxity/kernel/resolver.hpp"
#include "linuxity/runtime/linux/seccomp_arch.hpp"
#include "linuxity/runtime/linux/inguest_table.hpp"
#include "linuxity/runtime/linux/dso_patch.hpp"

namespace lx::runtime {

// The x86-64 syscall numbers linuxity INTERCEPTS. Every one is virtualized,
// redirected, translated, or otherwise serviced by abi::SyscallDispatch; all
// others are safe to run natively. Keep this in lock-step with the non-default
// cases of abi::SyscallDispatch::dispatch() and sysno.hpp's x86-64 decode. A
// syscall MISSING here that the dispatcher needs would silently run raw (e.g.
// an untranslated path hitting the host's /usr); an EXTRA one here only costs
// a needless stop, never correctness. When in doubt, include it.
// Deliberately untrapped, each declared with an explicit UNTRAPPED(name,nr)
// marker that tools/check_syscall_coverage.sh reads. A marker rather than
// prose: that check is a security boundary (an untrapped path-bearing syscall
// is a sandbox escape), and it must not be silenceable by rewording a comment.
//
// UNTRAPPED(exit,60) UNTRAPPED(exit_group,231): the task really does exit;
//   the trap observes the reap instead, so there is nothing to intercept.
// UNTRAPPED(rt_sigreturn,15): pops a signal frame. Trapping it would corrupt
//   the very frame it exists to restore.
inline constexpr int kTrappedX86_64[] = {
    // -- identity & process model ------------------------------------------
    39,   // getpid
    110,  // getppid
    // gettid(186) IS trapped. It used to be left native on the reasoning that
    // "the host tid equals the pid for a single-threaded process, so running
    // it natively is harmless" -- true of the HOST's pid, but the guest's pid
    // is virtualised to 1, so the guest saw getpid()==1 and gettid()==1507743
    // (the raw host tid). Linux guarantees tid == pid for a thread-group
    // leader, and every threading runtime relies on it.
    //
    // This is the fifth bug of the handled-but-untrapped shape, after
    // lseek/rewinddir, fchmodat2, creat and set_tid_address below. Found by
    // the differential harness.
    //
    // The bootstrap worry was real but misplaced: glibc's raise()/abort() call
    // gettid before TRACESECCOMP is armed, and an unarmed filter means the
    // call runs natively anyway -- trapping it cannot break what happens
    // before the trap exists.
    186,  // gettid
    102, 104, 107, 108,          // getuid/getgid/geteuid/getegid
    // set_tid_address(218): the dispatcher answers it with the GUEST tid, but
    // it was never trapped, so the handler was dead and glibc's _start got
    // the HOST tid instead (measured: 1370571 where the guest's is 1). Found
    // by tools/check_syscall_coverage.sh, which exists because this
    // handled-but-untrapped shape keeps causing bugs.
    218,                         // set_tid_address
    118, 120,                    // getresuid/getresgid (bash/sudo $UID at init)
    56, 57, 58,                  // clone/fork/vfork      (pid translated)
    435,                         // clone3 (glibc fork/posix_spawn) (pid translated)
    59, 322,                     // execve/execveat
    // A NATIVE guest execve resolves its target against the child's ROOT.
    // Unprivileged, chroot(2) fails, so that root is the HOST tree: a native
    // execve then runs the HOST's binary (namespace escape), and a #!-script
    // or static binary present only in the rootfs fails outright. Trapping
    // execve routes every exec through path_exec, which translates the target
    // into the overlay and rewrites dynamic/#! execs through the in-rootfs
    // interpreter. The bootstrap hazard (first exec trapping before the tracer
    // arms TRACESECCOMP) is handled in start(): the child tgkill-SIGSTOPs
    // itself after TRACEME so the parent arms options first.
    61,                          // wait4                 (pid translated both ways)
    101,                         // ptrace (a guest tracing a guest is emulated)
    247,                         // waitid    (id in, siginfo.si_pid out, both xlated)
    128,                         // rt_sigtimedwait (siginfo.si_pid out, xlated)
    317,                         // seccomp (STRICT mode is ours to keep too)
    62,                          // kill                  (signal to guest pid)
    // tkill(200)/tgkill(234) ARE trapped. The old note claimed "a guest tgkill
    // targets a thread that shares the host tgid, so running it natively is
    // already correct" -- false. The guest passes a GUEST pid (1), the host has
    // no such thread in its group, and both returned EPERM where Linux
    // succeeds. tgkill(self,self,0) is the thread-liveness probe every
    // threading runtime uses, and kill(self,0) worked while these did not.
    //
    // The bootstrap hazard the note described is real: the child self-stops
    // before the tracer arms TRACESECCOMP. It now does that through
    // rt_tgsigqueueinfo(297) with a mark in the unused half of its signal
    // argument, which the filter lets by (kSelfStopMark, below) -- so the
    // whole kill family can be intercepted. See ptrace_trap.hpp start().
    200,                         // tkill                 (guest tid in)
    234,                         // tgkill                (guest tid in)
    434,                         // pidfd_open            (guest pid in)
    424,                         // pidfd_send_signal     (/proc/<pid> as a pidfd; guest ids)
    438,                         // pidfd_getfd           (whose fds one may take is the guest's to say)
    240, 241,                    // mq_open/mq_unlink     (owners and modes are the guest's)
    129,                         // rt_sigqueueinfo       (guest pid in, siginfo ids)
    55,                          // getsockopt            (SO_PEERCRED pid out)
    51, 52,                      // getsockname/getpeername (AF_UNIX names in guest spelling)
    46, 47,                      // sendmsg/recvmsg       (SCM_CREDENTIALS ids, both ways)
    63,                          // uname
    99,                          // sysinfo
    204,                         // sched_getaffinity
    // pid in, translated at entry (see pid_arg_of in ptrace_trap.hpp):
    203, 144, 145, 142, 143, 148, // sched_setaffinity/setscheduler/getscheduler/setparam/getparam/rr_get_interval
    314, 315,                    // sched_setattr/getattr
    149, 151, 152, 325,          // mlock/mlockall/munlockall/mlock2 (CAP_IPC_LOCK is the guest's)
    302, 310, 311, 312,          // prlimit64/process_vm_readv/writev/kcmp
    256, 279, 274,               // migrate_pages/move_pages/get_robust_list
    216,                         // remap_file_pages (of a SysV segment)
    222, 283,                    // timer_create (SIGEV_THREAD_ID's tid)/timerfd_create (alarm clocks)
    251, 252,                    // ioprio_set/get
    298,                         // perf_event_open (pid in arg1)
    103,                         // syslog (the guest's own kernel log)
    169,                         // reboot (a pid namespace's answers)
    272, 308,                    // unshare/setns (the guest's own namespaces)
    170, 171,                    // sethostname/setdomainname (per UTS namespace)
    // SysV IPC: served by linuxity where the host has none (Android)
    29, 30, 31, 67,              // shmget/shmat/shmctl/shmdt
    64, 65, 66, 220,             // semget/semop/semctl/semtimedop
    68, 69, 70, 71,              // msgget/msgsnd/msgrcv/msgctl
    115,                         // getgroups (the guest's own list, not the host user's)
    // -- session / process groups ------------------------------------------
    111, 121, 124, 112, 109,     // getpgrp/getpgid/getsid/setsid/setpgid
    140, 141,                    // getpriority/setpriority
    // -- tty job control (virtualized so the shell owns its terminal) ------
    16,                          // ioctl (all but a few requests: see the filter)
    // -- filesystem namespace (path args resolved through OUR tree) --------
    2, 257,                      // open/openat
    437,                         // openat2
    // creat(85) is open(O_CREAT|O_WRONLY|O_TRUNC). It was NOT trapped and NOT
    // handled, which made it a real sandbox escape: a direct
    // syscall(SYS_creat, "/tmp/x") had its path passed straight to the host
    // kernel and created the file on the HOST, outside the rootfs. Verified
    // by doing it. glibc routes creat() through openat, so nothing ordinary
    // hits this -- but "nothing ordinary" is not a security boundary.
    85,                          // creat
    // fchmodat2(452) was the inverse: the dispatcher HANDLES it (do_chmod)
    // but it was never trapped, so that handler was dead code and the chmod
    // went to the host path. Same shape as the lseek/rewinddir bug -- a
    // correct handler is useless if the syscall never reaches it.
    452,                         // fchmodat2
    433,                         // fspick (takes a path)
    4, 6, 262,                   // stat/lstat/newfstatat
    5,                           // fstat (owner as the guest's world says)
    332,                         // statx
    137,                         // statfs        (path -> overlay redirect)
    // fstatfs on an fd linuxity synthesized (/proc, /sys, /dev) must report
    // THAT filesystem, not the host temp file behind it. Untrapped, fstatfs
    // on an open /proc said tmpfs, and systemd's proc_mounted() -- which
    // fstatfs's an O_PATH fd -- concluded /proc was not mounted.
    138,                         // fstatfs
    21, 269, 439,                // access/faccessat/faccessat2
    80,                          // chdir
    81,                          // fchdir        (syncs tracked cwd from fd)
    161,                         // chroot        (accepted namespace no-op)
    89, 267,                     // readlink/readlinkat
    79,                          // getcwd
    217,                         // getdents64
    // lseek MUST be trapped, for directory fds specifically. rewinddir(3) and
    // seekdir(3) are an lseek on the dirfd, and an overlay-union or virtual
    // directory's entries live in OUR dir_stream, not in the backing host fd.
    // Run natively, the host lseek rewinds a directory that holds only the
    // upper layer's entries (or nothing at all for a synthesized dir) while
    // our cursor stays at EOF -- so the second readdir pass returns ZERO
    // entries. That broke every rewinddir-driven tree walk: libalpm rewinds
    // the package DB, so `pacman -Q` found nothing on an intact database.
    // The dispatcher's Sysno::lseek case was already written for this and was
    // simply unreachable, which is exactly the failure this list's header
    // comment warns about: a syscall missing here silently runs raw.
    8,                           // lseek         (dir cursor is ours)
    // extended attributes: the path variants translate to the overlay; the
    // f* variants act on an already-open fd (still trapped so the dispatcher
    // can forward them uniformly).
    191, 192, 193,               // getxattr/lgetxattr/fgetxattr
    188, 189, 190,               // setxattr/lsetxattr/fsetxattr
    194, 195, 196,               // listxattr/llistxattr/flistxattr
    // The 6.13+ *at xattr family and the 6.14+ attribute calls. All carry a
    // path, and all were decoded on aarch64 but NOT on x86-64 -- so on this
    // ABI they reached the host with an untranslated path. Verified before
    // fixing: getxattrat(AT_FDCWD, "/etc/hostname", ...) returned ENODATA
    // from a guest whose tree has no /etc/hostname, i.e. it read the HOST's.
    463, 464, 465, 466,          // setxattrat/getxattrat/listxattrat/removexattrat
    467,                         // open_tree_attr
    468, 469,                    // file_getattr/file_setattr
    470,                         // listns (refused)
    197, 198, 199,               // removexattr/lremovexattr/fremovexattr
    // close(3) IS trapped, despite firing on every fd teardown, because a
    // virtual dir fd's DirStream has to die with it. Untrapped, the stream
    // outlived the fd and getdents64 kept serving it: a closed /proc fd
    // returned 0 (clean EOF) where Linux returns EBADF, so a guest looping
    // "read until 0" never saw the error. The fd-reuse half of this was
    // already patched in do_openat (the `ps aux` SIGFPE), which only works
    // when the number gets reused -- a closed-and-not-reused fd slipped
    // through. Found by the differential harness against the host kernel.
    //
    // Cost: one trap per close, ~25us, measured against openat's 200 traps
    // in 5ms. Worth it for an errno the guest can actually branch on.
    3,                           // close
    // dup/dup2/dup3/fcntl(F_DUPFD*) ARE trapped: a dup'd fd must inherit the
    // original's fd->path and virtual-dir bindings, or an *at call relative to
    // the new fd resolves against the wrong directory. coreutils `rm -rf`
    // opens a dir, dups the fd (fts's fd cache), then unlinkat(dupfd, name) --
    // without mirroring, `name` resolves against cwd, the unlink misses
    // (ENOENT), and the parent rmdir fails "Directory not empty".
    32, 33, 292,                 // dup/dup2/dup3
    72,                          // fcntl (only F_DUPFD/F_DUPFD_CLOEXEC acted on)
    // -- namespace MUTATION (create/remove/rename/relink/perm) -------------
    83, 258,                     // mkdir/mkdirat
    133, 259,                    // mknod/mknodat
    84, 87, 263,                 // rmdir/unlink/unlinkat
    90, 268,                     // chmod/fchmodat
    91,                          // fchmod        (records mode; then fwd)
    92, 94, 93, 260,             // chown/lchown/fchown/fchownat
    76,                          // truncate
    77,                          // ftruncate     (landlock TRUNCATE)
    235, 132, 280, 261,          // utimes/utime/utimensat/futimesat
    82, 264, 316,                // rename/renameat/renameat2
    86, 265,                     // link/linkat
    88, 266,                     // symlink/symlinkat
    // -- AF_UNIX socket path translation -----------------------------------
    // bind/connect carry a filesystem path inside a `struct sockaddr_un`. An
    // absolute guest path (e.g. gpg-agent's /etc/pacman.d/gnupg/S.gpg-agent)
    // must be rewritten to its overlay-upper host path so the socket file is
    // created/looked-up in the SAME place stat/chmod see it. Untrapped, the
    // bind lands in the chroot's lower layer and diverges from the overlay,
    // and gpg-agent's connect then fails.
    49, 42,                      // bind/connect
    // socket: for the one family linuxity does not provide. There is no audit
    // subsystem behind the guest, so a NETLINK_AUDIT socket answers as a
    // kernel built without CONFIG_AUDIT does. Untrapped it reached the host,
    // and Android's EACCES made systemd log "Failed to connect to audit log"
    // on every run.
    41,                          // socket
    // -- prctl: intercept PR_SET_DUMPABLE. A guest (gpg-agent, dirmngr, ssh)
    // drops dumpable for security, which makes its memory unreadable via BOTH
    // process_vm_readv AND ptrace peek for our unprivileged tracer — so we can
    // no longer read a bind()'s sockaddr to translate the AF_UNIX path (the
    // socket then leaks to the HOST). linuxity IS the kernel here; the guest
    // must stay inspectable. We no-op PR_SET_DUMPABLE and forward every other
    // prctl unchanged.
    157,                         // prctl
    // -- credentials (tracked per process, see abi/creds.hpp) --------------
    105, 106, 114, 113, 117, 119, 122, 123, 116,
    // setuid/setgid/setregid/setreuid/setresuid/setresgid/setfsuid/setfsgid/setgroups
    125, 126,                    // capget/capset
    // -- landlock (accepted no-op; the namespace already confines) ---------
    444, 445, 446,               // landlock_create_ruleset/add_rule/restrict_self
    // -- mount ops we own --------------------------------------------------
    165, 166,                    // mount/umount2
    // -- file watchers -----------------------------------------------------
    254,                         // inotify_add_watch
    300, 301,                    // fanotify_init/fanotify_mark
    // -- file-handle API: handles of our own, never the host's ----------------
    303, 304,                    // name_to_handle_at/open_by_handle_at
    // -- new mount API and mount-info API: the guest's own table ------------
    430, 431, 432,               // fsopen/fsconfig/fsmount
    429, 428, 442,               // move_mount/open_tree/mount_setattr
    457, 458,                    // statmount/listmount
    // -- what the host keeps for privilege, or for its own user ------------
    248, 249, 250,               // add_key/request_key/keyctl: keyrings of our own
    323,                         // userfaultfd
    321,                         // bpf: maps and socket filters of our own
    155,                         // pivot_root
    // -- privileged sysadmin ops: refused cleanly (never host-scoped raw) ---
    167, 168,                    // swapon/swapoff
    163,                         // acct
    153,                         // vhangup
    179,                         // quotactl
    136,                         // ustat
    // -- io_uring: the host's rings, with what names a path taken out of them
    //    first (uring.inc). io_uring_enter is trapped by argument, below.
    425, 427,                    // io_uring_setup/io_uring_register
};

// The upper half of the self-stop's signal argument; the kernel reads an int.
inline constexpr std::uint32_t kSelfStopMark = 0x6c785354;

// Install the seccomp trap filter in the CURRENT process (called in the child
// after chroot, before TRACEME + execve). Returns true if the filter was
// installed, false if seccomp filtering is unavailable — in which case the
// caller must drive tasks with PTRACE_SYSCALL instead.
//
// The classic-BPF program:
//   1. load arch; if not the expected AUDIT_ARCH, ENOSYS (an i386 int 0x80
//      would otherwise bypass path translation entirely).
//   2. load nr; x32 (bit 30) -> ENOSYS.
//   3. for each trapped nr, RET TRACE; otherwise RET ALLOW.
//
// A per-nr linear compare is O(n) in the filter but n is ~90 and the filter
// runs in-kernel per syscall — negligible next to the context switch it saves.
[[nodiscard]] inline bool install_trap_filter() {
    // No-new-privs is mandatory before a non-root process may load a filter.
    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        return false;

    // Everything arch-specific comes from seccomp_arch.hpp, derived from the
    // one trapped list above. Getting kArch wrong is invisible until a guest
    // runs, then it ENOSYS-es every syscall and spins.
    constexpr abi::Arch kHostArch = conform::host_arch();
    constexpr std::uint32_t kArch = seccomp_audit_arch(kHostArch);
    constexpr auto kTrappedAll = trapped_for(kHostArch, kTrappedX86_64);

    // Drop the syscalls this arch doesn't have (aarch64 has no open/stat/
    // fork), so the filter has no dead compares.
    std::vector<std::uint32_t> trapped;
    trapped.reserve(kTrappedAll.size() + 1);
    for (const std::uint64_t nr : kTrappedAll)
        if (nr != kNoSysno && nr != encode(kHostArch, abi::Sysno::fcntl) && nr != encode(kHostArch, abi::Sysno::ioctl))
            trapped.push_back(static_cast<std::uint32_t>(nr));
    // UNTRAPPED(mq_timedsend,242), UNTRAPPED(mq_timedreceive,243),
    // UNTRAPPED(mq_notify,244), UNTRAPPED(mq_getsetattr,245): trapped here,
    // where the host has no queues and they are linuxity's own.
    if (!host::has_posix_mq())
        for (const auto sc : {abi::Sysno::mq_timedsend, abi::Sysno::mq_timedreceive, abi::Sysno::mq_notify, abi::Sysno::mq_getsetattr})
            trapped.push_back(static_cast<std::uint32_t>(encode(kHostArch, sc)));
    // UNTRAPPED(listen,50): trapped here, where the host answers for a socket
    // that can't with what no program expects (do_listen).
    if (host::net::hidden()) trapped.push_back(static_cast<std::uint32_t>(encode(kHostArch, abi::Sysno::listen)));
    // UNTRAPPED(sendto,44): trapped by argument below. A send with a
    // destination address is trapped, since landlock's abstract-socket scope
    // has to see where it goes. The filter can't read the address, and its
    // length alone can't tell an abstract unix name from an inet one, so all
    // of them are trapped. Connected sends pass no address and stay native,
    // which is nearly every send. Where the host refuses generic netlink
    // (Android) the fds the emulated nl80211 sockets live in are trapped too;
    // and where it makes no network namespaces, the rtnetlink ones'.
    bool emulate_genl = std::getenv("LINUXITY_EMULATE_NL80211") != nullptr || !host::host_can_netns() || host::net::hidden();
    if (!emulate_genl) {
        const int s = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 16 /*NETLINK_GENERIC*/);
        if (s >= 0) ::close(s);
        else emulate_genl = errno == EACCES || errno == EPERM;
    }
    constexpr std::uint32_t kNlFdLo = 1008, kNlFdHi = 1023;   // syscall.hpp's band

    // The program, in order:
    //
    //   gates    a foreign arch and x32 -> ENOSYS
    //   numbers  every trapped nr -> TRACE
    //   by args  the calls trapped only with some arguments -> TRACE or ALLOW
    //   leaves   ALLOW; TRACE (or ALLOW, for the in-guest handler); ENOSYS
    //
    // SECURITY: the gates close raw-path escapes. The audit arch for x32 is
    // AUDIT_ARCH_X86_64, so an x32 call (nr | 0x40000000) would otherwise miss
    // every compare and run open() etc. untranslated on the host; an i386
    // `int 0x80` has a different arch and used to be ALLOWed outright.
    // (io_uring, whose IORING_OP_OPENAT/STATX/RENAMEAT/... take paths from a
    // shared ring the kernel reads by itself, was a third gate here until
    // uring.inc: every submission stops now, and those are made as calls.)
    //
    // SPEED: nothing up to a number's verdict may read an argument. The kernel
    // (5.11+) works out once which numbers a filter always allows and skips
    // the filter for them, but only if it can decide by number alone.
    struct To { enum Leaf : std::uint8_t { skip, allow, trace, enosys, enotsup } leaf{skip}; std::uint8_t n{0}; };
    constexpr To next{}, allow{To::allow}, trace{To::trace}, enosys{To::enosys}, enotsup{To::enotsup};
    const auto over = [](std::uint8_t n) { return To{To::skip, n}; };   // past the next n statements
    std::vector<sock_filter> f;
    struct Fix { std::size_t at; To yes, no; };
    std::vector<Fix> fixes;
    const auto load = [&](std::size_t off) {
        f.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, static_cast<std::uint32_t>(off)));
    };
    const auto test = [&](std::uint16_t op, std::uint64_t k, To yes, To no) {
        fixes.push_back({f.size(), yes, no});
        f.push_back(BPF_JUMP(static_cast<std::uint16_t>(BPF_JMP | op | BPF_K), static_cast<std::uint32_t>(k), 0, 0));
    };
    const auto ret = [&](std::uint32_t v) { f.push_back(BPF_STMT(BPF_RET | BPF_K, v)); };
    // the low word of argument i (little-endian), and the high one
    const auto arg = [](std::size_t i) { return offsetof(seccomp_data, args) + i * 8; };
    const auto arg_hi = [&](std::size_t i) { return arg(i) + 4; };
    constexpr auto num = [](abi::Sysno sc) { return encode(kHostArch, sc); };
    const auto& key = inguest::key();
    const auto lo = [](std::uint64_t v) { return static_cast<std::uint32_t>(v); };

    load(offsetof(seccomp_data, arch));
    test(BPF_JEQ, kArch, next, enosys);
    load(offsetof(seccomp_data, nr));
    if (has_x32_personality(kHostArch)) test(BPF_JGE, 0x40000000u, enosys, next);

    std::ranges::sort(trapped);
    trapped.erase(std::ranges::unique(trapped).begin(), trapped.end());
    for (std::size_t i = 0, j = 0; i < trapped.size(); i = j) {
        for (j = i + 1; j < trapped.size() && trapped[j] == trapped[j - 1] + 1;) ++j;
        if (j - i < 3) {
            for (std::size_t k = i; k < j; ++k) test(BPF_JEQ, trapped[k], trace, next);
        } else {   // a run of numbers
            test(BPF_JGE, trapped[i], next, over(1));
            test(BPF_JGT, trapped[j - 1], next, trace);
        }
    }

    // sendto: with a destination address (args[4] != 0) or, where nl80211 is
    // emulated, with an fd in that band.
    test(BPF_JEQ, num(abi::Sysno::sendto), next, over(emulate_genl ? 7 : 5));
    load(arg(4));
    test(BPF_JEQ, 0, next, trace);
    load(arg_hi(4));
    test(BPF_JEQ, 0, next, trace);
    if (emulate_genl) {
        load(arg(0));
        test(BPF_JGE, kNlFdLo, next, allow);
        test(BPF_JGT, kNlFdHi, allow, trace);
    } else {
        ret(SECCOMP_RET_ALLOW);
    }
    // UNTRAPPED(futex,202): trapped here by argument, only the PI operations
    // (6-8 and 11-13), whose word has a guest tid in it.
    test(BPF_JEQ, num(abi::Sysno::futex), next, over(6));
    load(arg(1));
    f.push_back(BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0x7f));
    test(BPF_JGE, 6, next, allow);
    test(BPF_JGT, 13, allow, next);
    test(BPF_JEQ, 9 /*WAIT_BITSET*/, allow, next);
    test(BPF_JEQ, 10 /*WAKE_BITSET*/, allow, trace);
    // UNTRAPPED(setsockopt,54): trapped here by argument, only SOL_SOCKET's
    // SO_SNDBUFFORCE and SO_RCVBUFFORCE, which take host privilege, and
    // SO_ATTACH_BPF and SO_DETACH_FILTER, for a program of linuxity's own; and
    // SOL_NETLINK's, where netlink sockets are emulated.
    test(BPF_JEQ, num(abi::Sysno::setsockopt), next, over(8));
    load(arg(1));
    test(BPF_JEQ, 270, emulate_genl ? trace : allow, next);
    test(BPF_JEQ, 1, next, allow);
    load(arg(2));
    test(BPF_JEQ, 32, trace, next);
    test(BPF_JEQ, 33, trace, next);
    test(BPF_JEQ, 27, trace, next);
    test(BPF_JEQ, 50, trace, allow);
    // UNTRAPPED(rt_sigaction,13): trapped here by argument, only for SIGSYS,
    // whose handler a refusal of the host's can take away (keep_sys_handler),
    // and only to set it: perl asks what it is as it starts.
    test(BPF_JEQ, num(abi::Sysno::rt_sigaction), next, over(6));
    load(arg(0));
    test(BPF_JEQ, SIGSYS, next, allow);
    load(arg(1));
    test(BPF_JEQ, 0, next, trace);
    load(arg_hi(1));
    test(BPF_JEQ, 0, allow, trace);
    // UNTRAPPED(clock_gettime,228): trapped here by argument, only for a
    // process's or thread's CPU clock: its id has the pid in it, and is
    // negative.
    test(BPF_JEQ, num(abi::Sysno::clock_gettime), next, over(2));
    load(arg(0));
    test(BPF_JSET, 0x80000000u, trace, allow);
    // UNTRAPPED(rt_tgsigqueueinfo,297): trapped here by argument, all but
    // linuxity's own self-stop (guest pid and tid in: pthread_sigqueue).
    test(BPF_JEQ, num(abi::Sysno::rt_tgsigqueueinfo), next, over(2));
    load(arg_hi(2));
    test(BPF_JEQ, kSelfStopMark, allow, trace);
    // UNTRAPPED(fcntl,72): trapped here by argument. Only F_DUPFD and
    // F_DUPFD_CLOEXEC (the new fd inherits the old one's path), F_GETLK
    // (l_pid is a host pid) and F_SETOWN/F_GETOWN[_EX] (as is the owner)
    // need linuxity; F_GETFD/F_SETFD/F_GETFL and the rest are what `find`
    // and every libc make thousands of, and they run natively.
    test(BPF_JEQ, num(abi::Sysno::fcntl), next, over(9));
    load(arg(1));   // cmd is an int
    for (const auto c : {abi::wire::Fcntl::dupfd, abi::wire::Fcntl::getlk, abi::wire::Fcntl::dupfd_cloexec})
        test(BPF_JEQ, abi::wire::bits(c), trace, next);
    for (const std::uint32_t own : {8u, 9u, 15u, 16u})   // F_SETOWN, F_GETOWN, F_SETOWN_EX, F_GETOWN_EX
        test(BPF_JEQ, own, trace, next);
    ret(SECCOMP_RET_ALLOW);
    // UNTRAPPED(pipe2,293): trapped here by argument, only a notification
    // pipe (O_NOTIFICATION_PIPE, which is O_EXCL). What it carries is key
    // events, and the keyrings are linuxity's own (kernel/keys.hpp), so the
    // pipe is too (abi/watch_queue.inc).
    test(BPF_JEQ, num(abi::Sysno::pipe2), next, over(2));
    load(arg(1));
    test(BPF_JSET, 0x80u, trace, allow);
    // UNTRAPPED(io_uring_enter,426): trapped here by argument, only when it
    // submits (to_submit != 0): what it submits is looked through first
    // (uring.inc); or wakes or waits for a ring's polling thread, which
    // linuxity stands in for. A wait for completions is the kernel's alone.
    test(BPF_JEQ, num(abi::Sysno::io_uring_enter), next, over(4));
    load(arg(1));
    test(BPF_JEQ, 0, next, trace);
    load(arg(3));
    test(BPF_JSET, 0x6u /*SQ_WAKEUP, SQ_WAIT*/, trace, allow);
    // UNTRAPPED(socketpair,53): trapped here by argument, all but AF_UNIX's:
    // of the rest there is nothing but refusals, in the host's words
    // (family_refused).
    test(BPF_JEQ, num(abi::Sysno::socketpair), next, over(2));
    load(arg(0));
    test(BPF_JEQ, AF_UNIX, allow, trace);
    // UNTRAPPED(recvfrom,45): trapped here by argument, only with the DNS
    // forwarder running (Android) and only with a source address wanted:
    // a reply from it must read back as port 53 (see dns_proxy.hpp).
    if (kernel::dns_proxy_port() != 0) {
        test(BPF_JEQ, num(abi::Sysno::recvfrom), next, over(5));
        load(arg(4));
        test(BPF_JEQ, 0, next, trace);
        load(arg_hi(4));
        test(BPF_JEQ, 0, next, trace);
        ret(SECCOMP_RET_ALLOW);
    }
    // UNTRAPPED(mmap,9): trapped here by argument, only memory that is to be
    // locked (do_mmap_locked), and memory both shared and writable, where a
    // lock can outlive its owner: from then on the task stops as it exits
    // (see exit_stop). Not the counters page every process maps for the
    // in-guest handler, nor one the handler asks for once the task does stop
    // (do_mmap in handler.c: half the key, where the kernel doesn't look at
    // prot and flags).
    test(BPF_JEQ, num(abi::Sysno::mmap), next, over(key.armed ? 11 : 7));
    load(arg(3));
    test(BPF_JSET, 0x2000 /*MAP_LOCKED*/, trace, next);
    test(BPF_JSET, 1 /*MAP_SHARED*/, next, allow);
    load(arg(2));
    test(BPF_JSET, 2 /*PROT_WRITE*/, next, allow);
    load(arg(0));
    test(BPF_JEQ, static_cast<std::uint32_t>(dso::fixed_base() + LX_IG_STATS_OFF), allow, key.armed ? next : trace);
    if (key.armed) {
        load(arg_hi(2));
        test(BPF_JEQ, lo(key.k[0]), next, trace);
        load(arg_hi(3));
        test(BPF_JEQ, lo(key.k[0] >> 32), allow, trace);
    }
    // UNTRAPPED(ioctl,16): trapped here by argument, all but the requests of
    // type 0x94: FICLONE, FICLONERANGE and FIDEDUPERANGE (and btrfs's own),
    // which act on files the guest already has open and name nothing of its
    // world. `cp` tries the first for every file it copies. (Device families
    // -- DRM, KVM, evdev -- stay trapped: a landlock domain may bar them.)
    test(BPF_JEQ, num(abi::Sysno::ioctl), next, over(4));
    load(arg(1));
    f.push_back(BPF_STMT(BPF_ALU | BPF_RSH | BPF_K, 8));
    f.push_back(BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0xff));
    // Where the host lets nobody make them (Android) the answer is the one of
    // a file system that can't share blocks.
    test(BPF_JEQ, 0x94, host::net::clone_refused() ? enotsup : allow, trace);
    // UNTRAPPED(pread64,17): trapped here by argument, offset 0 only: that is
    // how a monitor rereads a kept-open /proc file, which linuxity must
    // regenerate. Every other pread (databases, linkers) stays native.
    test(BPF_JEQ, num(abi::Sysno::pread64), next, allow);
    load(arg(3));
    test(BPF_JEQ, 0, next, allow);
    load(arg_hi(3));
    test(BPF_JEQ, 0, trace, allow);

    const std::size_t at_allow = f.size();
    ret(SECCOMP_RET_ALLOW);
    // The in-guest handler's own calls carry a 128-bit key in args 4 and 5
    // (inguest_table.hpp) and run. Only a few read-only calls ever carry it,
    // but checking the key alone is enough: nothing else guesses 128 random
    // bits -- or 96, for the two calls whose flags are an int in arg 4, with
    // the key's other half above it.
    const std::size_t at_trace = f.size();
    if (key.armed) {
        load(arg_hi(4));
        test(BPF_JEQ, lo(key.k[0] >> 32), next, over(10));
        load(arg(5));
        test(BPF_JEQ, lo(key.k[1]), next, over(8));
        load(arg_hi(5));
        test(BPF_JEQ, lo(key.k[1] >> 32), next, over(6));
        load(arg(4));
        test(BPF_JEQ, lo(key.k[0]), over(3), next);
        load(offsetof(seccomp_data, nr));
        test(BPF_JEQ, num(abi::Sysno::renameat2), over(1), next);
        test(BPF_JEQ, num(abi::Sysno::linkat), next, over(1));
        ret(SECCOMP_RET_ALLOW);
    }
    ret(SECCOMP_RET_TRACE);
    const std::size_t at_enosys = f.size();
    ret(SECCOMP_RET_ERRNO | 38u);
    const std::size_t at_enotsup = f.size();
    ret(SECCOMP_RET_ERRNO | 95u);

    for (const Fix& x : fixes) {
        const auto dist = [&](To t) -> std::size_t {
            switch (t.leaf) {
                case To::allow:  return at_allow - x.at - 1;
                case To::trace:  return at_trace - x.at - 1;
                case To::enosys: return at_enosys - x.at - 1;
                case To::enotsup: return at_enotsup - x.at - 1;
                case To::skip:   break;
            }
            return t.n;
        };
        // a jump is 8 bits; past that, stop at every call instead
        const std::size_t yes = dist(x.yes), no = dist(x.no);
        if (yes > 255 || no > 255) return false;
        f[x.at].jt = static_cast<std::uint8_t>(yes);
        f[x.at].jf = static_cast<std::uint8_t>(no);
    }

    sock_fprog prog{
        static_cast<unsigned short>(f.size()),
        f.data(),
    };

    // SECCOMP_SET_MODE_FILTER via the direct syscall (no libseccomp dep). The
    // filter is inherited across fork and preserved across execve, so the
    // whole guest tree is filtered from one install in the root child.
    long rc = ::syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog);
    if (rc != 0) {
        // Fall back to the legacy prctl entry point on kernels without the
        // seccomp(2) syscall.
        if (::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0)
            return false;
    }
    return true;
}

// For the tests: a host that refuses what Android refuses an app on x86-64,
// the calls of the 1990s its own libc no longer makes. Refused the way its
// filter does (SIGSYS, before ours is asked), so what ptrace_trap.hpp does
// about that can be checked on a desktop. False where there is nothing to do.
[[nodiscard]] inline bool install_refusing_filter() {
#if defined(__x86_64__)
    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return false;
    static constexpr int kOld[] = {
        SYS_open, SYS_stat, SYS_lstat, SYS_poll, SYS_access, SYS_pipe, SYS_select, SYS_dup2, SYS_pause, SYS_accept,
        SYS_fork, SYS_vfork, SYS_rename, SYS_mkdir, SYS_rmdir, SYS_creat, SYS_link, SYS_unlink, SYS_symlink,
        SYS_readlink, SYS_chmod, SYS_chown, SYS_lchown, SYS_getpgrp, SYS_mknod, SYS_epoll_create, SYS_epoll_wait,
        SYS_inotify_init, SYS_signalfd, SYS_eventfd,
    };
    std::vector<sock_filter> f;
    f.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, static_cast<std::uint32_t>(offsetof(seccomp_data, nr))));
    const std::size_t n = std::size(kOld);
    for (std::size_t i = 0; i < n; ++i)
        f.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, static_cast<std::uint32_t>(kOld[i]),
                             static_cast<std::uint8_t>(n - i), 0));
    f.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    f.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));
    sock_fprog prog{static_cast<unsigned short>(f.size()), f.data()};
    return ::syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) == 0;
#else
    return false;
#endif
}

}  // namespace lx::runtime
