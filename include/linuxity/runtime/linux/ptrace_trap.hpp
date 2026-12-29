// linuxity/runtime/linux/ptrace_trap.hpp
//
// A real, native-execution SyscallTrap backend using ptrace.
//
// The traced child executes its own instructions DIRECTLY on the host CPU at
// native speed. Its syscalls stop back into us at syscall-entry; for each we
// choose one of four fates (virtualize / forward / redirect / inject — see
// abi/syscall.hpp).
//
// MULTI-PROCESS + EVENT-DRIVEN. A real shell forks and execs children and
// blocks in wait4()/read() on them, so we (a) trace the WHOLE tree via
// PTRACE_O_TRACEFORK|VFORK|CLONE|EXEC, and (b) NEVER block on one task while
// another could make progress. The loop waits on -1 (any task); when a task
// stops at a syscall we service it and CONTINUE it, then go straight back to
// the wait. A parent's blocking wait4() therefore doesn't deadlock its
// still-scheduled child. Each task carries a tiny state machine: at a syscall
// -ENTRY stop we record the chosen action and let it run to its EXIT stop,
// where we finalize (write the virtualized return value / read the forwarded
// result). Every forked coreutils binary lives in the SAME virtual namespace
// as its parent shell — it never escapes to the host filesystem.
#pragma once

#include "linuxity/abi/syscall.hpp"
#include "linuxity/conform/arch.hpp"
#include "linuxity/runtime/linux/ptrace_regs.hpp"
#include "linuxity/abi/wire/errno_map.hpp"
#include "linuxity/abi/wire/io_uring.hpp"
#include "linuxity/runtime/trap.hpp"
#include "linuxity/runtime/linux/seccomp_filter.hpp"
#include "linuxity/runtime/linux/guest_filter.hpp"
#include "linuxity/runtime/linux/inguest.hpp"
#include "linuxity/runtime/linux/colocate.hpp"

#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include "linuxity/kernel/fuse.hpp"
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>
#include <csignal>
#include <dirent.h>
#include <memory>
#include <poll.h>
#include <cerrno>
#include <charconv>

#include <optional>
#include <algorithm>
#include <array>
#include <bitset>
#include <climits>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <functional>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>
#include <fcntl.h>
#include <set>
#include "linuxity/host/exec_stub.hpp"
#include "linuxity/runtime/linux/exec_stub_abi.h"
#include "linuxity/host/real_netns.hpp"
#include "linuxity/host/stat_fields.hpp"
#include "linuxity/host/stdio.hpp"

namespace lx::runtime {

// The per-arch register view (ptrace_regs.hpp). Named locally so the state
// machine below reads the same on x86-64 and aarch64.
using Regs = linux_regs::Regs;

// The arch whose syscall numbering the tracee uses. Same reason as Regs:
// every decode below reads this instead of naming a machine, so there is one
// place to change and none to forget. A wrong arch here does not fail to
// compile -- it silently names OTHER syscalls, so it must not be spelled
// twice.
inline constexpr abi::Arch kTraceeArch = conform::host_arch();

class PtraceTrap {
public:
    PtraceTrap(std::string path, std::vector<std::string> argv,
               std::vector<std::string> envp = {}, std::string root = {},
               std::function<void()> pre_exec = {})
        : path_{std::move(path)}, argv_{std::move(argv)},
          envp_{std::move(envp)}, root_{std::move(root)},
          pre_exec_{std::move(pre_exec)} {}

    // Per-task state machine. Declared here (before the methods that take a
    // Task&) so the public entry/exit helpers can name it.
    enum class Action { none, set_ret };
    // An entry of an io_uring ring being made as the system call it stands
    // for, in place of the io_uring_enter that would have submitted it
    // (uring.inc).
    struct UringStep {
        Regs entry{};            // the io_uring_enter, as the task made it
        Regs as{};               // the call made instead
        std::uint64_t ring{0};   // which ring, and which of its entries
        std::uint32_t slot{0};
        int ring_fd{-1};         // the ring as the task named it; -1: by a registered index
        // what the call gives goes into a registered-file slot (file_index,
        // as the entry has it): made by a second call, the descriptor then
        // closed by a third
        bool install{false};
        std::uint32_t file_index{0};
        std::uint8_t phase{0};
        std::int64_t keep{0}, res{0};
        std::optional<kernel::Creds> persona{};   // whose call it is, if not the task's own
    };
    // One io_uring_enter of the guest's being made in several steps (uring.inc).
    struct UringRun {
        bool on{false};
        bool expect{false};      // the task was put back on the instruction: its next enter there goes on
        bool sqpoll{false};
        Regs entry{};            // as the guest made it
        std::uint32_t total{0}, done{0};   // entries to submit; submitted by earlier steps
        enum class Step : std::uint8_t { none, first, last, wait } step{Step::none};   // the enter now running
        std::uint32_t n{0};      // ...and for how many
        // the entry of ours next in line is linked behind one with this
        // user_data, submitted by the enter now running (softly: its
        // failing cancels ours); where the ring's completions stood before
        // it; whether it can be waited for, is being, and failed
        bool link_any{false}, link_soft{false}, link_waits{false}, wait{false}, cancel{false};
        std::uint64_t link_ud{0}, link_ring{0};
        std::uint32_t link_tail{0};
        std::uint8_t link_op{0};
    };
    struct Task {
        bool in_call{false};   // currently between an ENTRY and its EXIT stop
        Action action{Action::none};
        std::int64_t ret{0};
        int pending_sig{0};    // a signal held during a redirect, to re-inject
        std::uint32_t name_cap{0};   // getsockname: the buffer size it came in with
        Regs regs{};
        // the registers as the GUEST issued the call, before the entry
        // translation rewrote its pids; a retried call starts from these
        Regs guest_regs{};
        // where a wait made of short ones goes on from, between two of them
        // (wait_then_retry); 0: in no such wait
        std::uint64_t again_pc{0};
        // run at the exit stop of a redirect that didn't wait for it
        std::function<void(std::int64_t)> on_exit{};
        // run once the guest's call is over, whichever way it was served,
        // with its result
        std::function<void(std::int64_t)> on_done{};
        // io_uring entries on their way through a call of their own (the
        // last one is the one being made; more only if a signal handler
        // submits while another waits)
        std::vector<UringStep> uring{};
        UringRun uring_run{};
        // descriptors closed by entries the io_uring_enter being given out submits
        std::vector<int> uring_forget{};
        // ...and its entries (of that ring, named that way) that connect to a path
        std::vector<std::uint32_t> uring_paths{};
        std::uint64_t uring_paths_ring{0};
        int uring_paths_fd{-1};
        // the number of a call the filter lets by, while it stands in for
        // one it doesn't (see set_watching)
        std::optional<std::uint64_t> stand_in{};
        // this open is a rewritten loader's, left to us by the blob (dso_patch.hpp)
        bool loader_open{false};
        std::optional<bool> clone_vm{};   // of the clone it is in, if it is in one: CLONE_VM
        bool clone_fs{false};             // ... CLONE_FS
        // the call is being forwarded as the guest issued it (so the normal
        // exit translations apply even with an on_exit hook)
        bool forwarded{false};
        std::uint64_t stand_pc{0};   // where it stands in
        std::uint64_t stand_nr{0};   // which call does (kStandIn, unless the guest forbids it that)
        bool stand_banned{false};
        bool step_refused{false};    // a SIGSYS already answered is still to come (answer_refused_step)
        // The host's seccomp filter refuses this call (Android's app policy):
        // it came to us under a number the filter allows. It can be answered,
        // or done with calls that are allowed, but never run itself.
        bool banned{false};
        // a sigtimedwait with a timeout: when that runs out, and whether the
        // call coming in is that wait going on (see rerun_if_ignored)
        std::chrono::steady_clock::time_point wait_end{};
        bool wait_on{false};
        // arm64: the wait a kick is about to cut short, its first argument
        // being where the kernel then puts EINTR (see kick)
        std::uint64_t kicked_sp{0}, kicked_nr{0}, kicked_a0{0};
        // A call of the 1990s the host refused and that runs again as the
        // one that replaced it (rerun_as_allowed): the number and arguments
        // the guest made it with, to give back when it is over, where it
        // was made, and whether the replacement has started. (More than one
        // only when a signal handler makes such a call in between.)
        struct Legacy {
            std::uint64_t nr; std::array<std::uint64_t, 6> args; std::uint64_t pc; bool entered;
            std::optional<std::int64_t> says{};     // what the guest's call answers where the replacement succeeds
        };
        std::vector<Legacy> legacy{};
    };

    [[nodiscard]] Status start(UAddr, UAddr) {
        short_slice(kTracerSliceNs, /*own=*/true);
        // the in-guest handler's key: ig_setup, which runs next, needs it, and
        // so does the filter every guest installs. An instance has launched
        // nothing yet, and left to launch() it never had the handler at all.
        if (inguest::wanted()) inguest::arm();
        colo_.arm();
        // No program: an instance. Sessions arrive later through spawn().
        if (path_.empty()) { instance_ = true; return ok(); }
        const ::pid_t pid = launch(path_, argv_, envp_, pre_exec_, {});
        if (pid < 0) return err(Errno::eagain);
        root_pid_ = pid;
        if (by_loader_) execfn_arg_[pid] = {1, {}};
        tasks_[pid];                       // create, at-entry state
        colo_.adopt(pid, born_narrow_);
        resume_run(pid, 0);
        ++live_;
        return ok();
    }

    // Instance mode: start a new session leader inside the running tree, a
    // child of guest init. `setup` runs in the child before anything else
    // (setsid, its fds); `pre` is the resource hook. Returns {host pid,
    // guest pid}, or {-1, 0} if the fork failed.
    std::pair<::pid_t, std::int32_t> spawn(const std::string& path,
                                           const std::vector<std::string>& argv,
                                           const std::vector<std::string>& envp,
                                           const std::function<void()>& pre,
                                           const std::function<void()>& setup, bool by_loader = false) {
        const ::pid_t pid = launch(path, argv, envp, pre, setup);
        if (pid < 0) return {-1, 0};
        if (by_loader) execfn_arg_[pid] = {1, {}};
        tasks_[pid];
        colo_.adopt(pid, born_narrow_);
        ++live_;
        // No fork event will tell of it: known now, or its end would be taken
        // for that of a child nobody had heard of yet, and the next process
        // to get its number for that one. Left standing at its first stop, it
        // hung whoever waited for it: on a phone, with 32768 numbers to go
        // round, any program of an environment that had been up for a while.
        announced_.insert(pid);
        exited_early_.erase(pid);
        bootstrapping_.insert(pid);
        tgid_cache_[pid] = pid;
        const std::int32_t g = gpid_of(pid);
        set_parent(g, init_gpid());
        resume_run(pid, 0);
        return {pid, g};
    }

    // Every trapped call is two handovers, guest to tracer and back, and on a
    // busy machine each waits for a CPU. A shorter slice (Linux 6.12; older
    // ones ignore it) gets a task one sooner after it wakes, for the same
    // share of CPU: under load a trapped call takes a third of the time, and
    // a fork likewise. `own`: for this thread only, not what it forks.
    static constexpr std::uint64_t kTracerSliceNs = 100'000, kGuestSliceNs = 1'000'000;
    static void short_slice(std::uint64_t ns, bool own) noexcept {
#if defined(SYS_sched_setattr) && defined(SYS_sched_getattr)
        struct {
            std::uint32_t size, policy;
            std::uint64_t flags;
            std::int32_t nice;
            std::uint32_t priority;
            std::uint64_t runtime, deadline, period;
        } a{};
        // only an ordinary task, and never one whose raised priority its
        // children would lose with the slice
        if (::syscall(SYS_sched_getattr, 0, &a, sizeof a, 0) != 0 || a.policy != 0 || a.nice < 0) return;
        a.size = sizeof a;
        a.flags = own ? 1 /*SCHED_FLAG_RESET_ON_FORK*/ : 0;
        a.runtime = ns;
        a.deadline = a.period = 0;
        (void)::syscall(SYS_sched_setattr, 0, &a, 0);
#endif
    }

    // Fork a traced child that will execve(path), a HOST path. It comes back
    // stopped and armed; the caller registers and resumes it. -1 on failure.
    ::pid_t launch(const std::string& path, const std::vector<std::string>& argv,
                   const std::vector<std::string>& envp,
                   const std::function<void()>& pre,
                   const std::function<void()>& setup) {
        // the loader as linuxity rewrote it, where it has (dso_patch.hpp)
        std::string exec_path = path;
        if (const std::string* copy = ig_copy_of(path, /*for_current=*/false)) exec_path = *copy;
        // (looked up here: the child's own calls are trapped by then)
        const bool stub = host::needs_exec_stub(exec_path);
        (void)host::host_can_netns();   // for its filter; it forks to find out
        // A tiny pipe lets the child report whether the seccomp trap filter
        // installed, so the parent knows to drive tasks with PTRACE_CONT (only
        // filtered syscalls stop) versus PTRACE_SYSCALL (every syscall stops).
        int seccomp_pipe[2] = {-1, -1};
        (void)::pipe2(seccomp_pipe, O_CLOEXEC);
        // (the netns probe above forks too, and that child is none of the guest's)
        born_narrow_ = colo_.narrow();
        const ::pid_t tracer = ::getpid();
        ::pid_t pid;
        {
            const host::KeepChildNarrow keep;
            pid = ::fork();
        }
        if (pid < 0) {
            if (seccomp_pipe[0] >= 0) { ::close(seccomp_pipe[0]); ::close(seccomp_pipe[1]); }
            return -1;
        }
        if (pid == 0) {
            if (seccomp_pipe[0] >= 0) ::close(seccomp_pipe[0]);
            short_slice(kGuestSliceNs, /*own=*/false);
#if defined(__ANDROID__)
            // A login has 1024 files to begin with, and what needs more asks.
            // Android gives an app all it may have, and what goes through
            // every number there is (closing them before an exec) is at it
            // for long, or can't select() on what it gets.
            if (struct ::rlimit l{}; ::getrlimit(RLIMIT_NOFILE, &l) == 0 && l.rlim_cur > 1024) {
                l.rlim_cur = 1024;
                (void)::setrlimit(RLIMIT_NOFILE, &l);
            }
#endif
            // A fresh process starts with NOTHING blocked. The mask is
            // inherited across fork and survives execve, so whatever the
            // launching shell had set would otherwise become the guest's --
            // and Android's adb shell blocks signal 32 (SigBlk 0x80000000).
            // glibc reserves 32 as SIGCANCEL, so python then rejected its
            // own mask ("invalid signal number 32") the moment
            // multiprocessing called pthread_sigmask. No real Linux hands a
            // new process that mask.
            //
            // The RAW syscall, not sigprocmask(3): libc's wrapper only
            // covers signals 1-31, and 32 is above that -- it would have
            // left the one bit that matters untouched.
            {
                std::uint64_t none = 0;
                (void)::syscall(SYS_rt_sigprocmask, SIG_SETMASK, &none,
                                nullptr, sizeof none);
            }
            if (!root_.empty()) {
                if (::chroot(root_.c_str()) == 0) (void)::chdir("/");
            }
            // The session and its fds first, so the resource hook below sees
            // 0/1/2 already in place when it fills the low slots.
            if (setup) setup();
            // Bound this task (and, by inheritance, every descendant) BEFORE
            // it starts running: the child writes its own pid into the
            // resource cgroup and installs rlimit fallbacks. Runs pre-TRACEME
            // so enforcement is in effect the instant the guest's _start runs.
            if (pre) pre();
            // Our own ids, read BEFORE the filter goes up: getpid and gettid
            // are both trapped, so calling them after the filter is installed
            // but before the tracer is armed would ENOSYS-fail.
            const int pre_pid = static_cast<int>(::syscall(SYS_getpid));
            const int pre_tid = static_cast<int>(::syscall(SYS_gettid));
            // Until the parent arms PTRACE_O_EXITKILL nothing ends us with it:
            // one killed in between left a child stopped for good below, with
            // the instance's lock among its fds, and the environment did not
            // start again.
            (void)::prctl(PR_SET_PDEATHSIG, SIGKILL);
            if (::getppid() != tracer) ::_exit(127);
            // TRACEME before the filter: ptrace itself is trapped (guests
            // tracing guests), so after it TRACEME would ENOSYS-fail
            ::ptrace(PTRACE_TRACEME, 0, nullptr, nullptr);
            // Install the seccomp trap filter so ONLY the syscalls linuxity
            // intercepts stop into the tracer; everything else runs natively.
            // Report the outcome to the parent, then let the filter be
            // inherited across the coming execve and every future fork. If
            // seccomp is unavailable the parent falls back to PTRACE_SYSCALL,
            // which is always correct (just slower). LINUXITY_TEST_NO_SECCOMP=1
            // forces that fallback (tests only).
            // (LINUXITY_TEST_HOST_REFUSES: a host that refuses the old calls, as Android does)
            if (std::getenv("LINUXITY_TEST_HOST_REFUSES")) (void)install_refusing_filter();
            char ok_byte = (!std::getenv("LINUXITY_TEST_NO_SECCOMP") &&
                            install_trap_filter()) ? 1 : 0;
            if (seccomp_pipe[1] >= 0) {
                (void)!::write(seccomp_pipe[1], &ok_byte, 1);
                ::close(seccomp_pipe[1]);
            }
            // Stop here so the parent can arm PTRACE_O_TRACESECCOMP before the
            // first (now TRACE-filtered) execve runs; otherwise that exec
            // traps with no tracer listening and ENOSYS-aborts (_exit 127).
            //
            // The self-stop must use a syscall this filter does NOT trap:
            // with the filter up but no tracer armed, a trapped syscall
            // ENOSYS-fails, the child never stops, and the parent waits
            // forever (observed: guests ran to completion printing nothing).
            // kill, getpid, gettid, tkill and tgkill are all trapped now, so
            // the stop goes through rt_tgsigqueueinfo(297), marked as ours
            // where the filter sees it and the kernel doesn't look. One
            // exception there is cheaper than leaving the whole kill family
            // native -- untrapped tkill/tgkill returned EPERM to guests,
            // because the guest passes a GUEST pid the host cannot signal.
            //
            // siginfo for a queued signal: si_code SI_TKILL (-6) makes the
            // kernel treat it exactly like tkill.
            struct {
                int si_signo, si_errno, si_code;
                int pad[29];
            } info{};
            info.si_signo = SIGSTOP;
            info.si_code = -6;                 // SI_TKILL
            if (::syscall(SYS_rt_tgsigqueueinfo, pre_pid, pre_tid,
                          (std::uint64_t{kSelfStopMark} << 32) | SIGSTOP, &info) != 0) {
                // Pre-5.x kernels or a seccomp policy we did not expect.
                // If the stop never happens the parent's waitpid reports the
                // exec instead, which the loop handles -- a degradation, not
                // a hang.
                ::syscall(SYS_tkill, pre_tid, SIGSTOP);
            }
            (void)::prctl(PR_SET_PDEATHSIG, 0);       // (armed by now, and the guest could see it)
            std::vector<char*> cargv;
            if (stub) {
                cargv.push_back(const_cast<char*>(exec_path.c_str()));
                cargv.push_back(const_cast<char*>(LX_EXEC_STUB_MARK));
            }
            for (const auto& a : argv) cargv.push_back(const_cast<char*>(a.c_str()));
            cargv.push_back(nullptr);
            std::vector<char*> cenvp;
            for (const auto& e : envp) cenvp.push_back(const_cast<char*>(e.c_str()));
            cenvp.push_back(nullptr);
            const char* const image = stub ? host::exec_stub().c_str() : exec_path.c_str();
            ::execve(image, cargv.data(), cenvp.data());
            ::dprintf(2, "linuxity: cannot start %s: %s\n", image, std::strerror(errno));
            ::_exit(127);
        }
        int st = 0;
        ::waitpid(pid, &st, 0);
        // A host seccomp policy (Android's app filter) can refuse a call the
        // child makes before its self-stop. Say which, instead of a bare
        // "killed by SIGSYS" later.
        if (WIFSTOPPED(st) && WSTOPSIG(st) == SIGSYS) {
            siginfo_t si{};
            if (::ptrace(PTRACE_GETSIGINFO, pid, 0, &si) == 0)
                std::fprintf(stderr, "linuxity: the host refused syscall %d while starting a task\n",
                             si.si_syscall);
        } else if (WIFSIGNALED(st) && WTERMSIG(st) == SIGSYS) {
            std::fprintf(stderr, "linuxity: the host killed a starting task with SIGSYS (seccomp)\n");
        }
        // Learn whether the child installed the seccomp filter.
        if (seccomp_pipe[1] >= 0) ::close(seccomp_pipe[1]);
        char ok_byte = 0;
        if (seccomp_pipe[0] >= 0) {
            (void)!::read(seccomp_pipe[0], &ok_byte, 1);
            ::close(seccomp_pipe[0]);
        }
        seccomp_ = (ok_byte == 1);
        // The child is stopped at the tkill-SIGSTOP it raised after TRACEME.
        // Arm options now (so the coming execve traps as PTRACE_EVENT_SECCOMP),
        // then resume it past the stop into its bootstrap execve.
        int opts = PTRACE_O_EXITKILL | PTRACE_O_TRACESYSGOOD |
                   PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK |
                   PTRACE_O_TRACECLONE | PTRACE_O_TRACEEXEC | PTRACE_O_TRACEEXIT;
        if (seccomp_) opts |= PTRACE_O_TRACESECCOMP;
        base_opts_ = opts;
        ::ptrace(PTRACE_SETOPTIONS, pid, 0, opts);
        if (stub) stubbed_[pid] = {exec_path, false};
        return pid;
    }

    // Block until some task reaches a syscall-ENTRY stop, and fill `f` with
    // its registers. EXIT stops are finalized here (applying the action the
    // dispatcher chose at entry) and the task is continued. Returns false once
    // the whole tree has exited.
    [[nodiscard]] Result<bool> next(TrapFrame& f) {
        for (;;) {
            // a syscall entry the guest tracer just let go (no seccomp: every
            // entry stop is ours to dispatch, after the tracer saw it)
            while (!redispatch_.empty()) {
                const ::pid_t w = redispatch_.front();
                redispatch_.pop_front();
                if (!tasks_.count(w)) continue;
                Regs rr{};
                if (!Regs::fetch(w, rr)) continue;
                Task& t = tasks_[w];
                cur_ = w;
                if (uring_any_) uring_at_entry(w, rr, t);
                t.regs = rr;
                t.guest_regs = rr;
                t.again_pc = 0;
                t.in_call = true;
                translate_entry_args(w, rr, t);
                fill_frame(f, rr);
                return ok(true);
            }
            int st = 0;
            ::pid_t w;
            if (draining_) {
                // After pid 1 exits: keep serving the survivors, but never
                // block past the grace deadline -- a daemon that ignores
                // SIGTERM and sleeps in the kernel would otherwise hold the
                // runtime open forever. Wait on the actual event (SIGCHLD,
                // blocked in begin_drain so it pends instead of being lost
                // between the waitpid and the wait) rather than polling.
                w = wait_any(st, WNOHANG);
                if (w == 0) {
                    const auto now = std::chrono::steady_clock::now();
                    if (now >= drain_deadline_) {
                        kill_remaining();
                        exited_ = true;
                        return ok(false);
                    }
                    const auto ns = std::chrono::duration_cast<
                        std::chrono::nanoseconds>(drain_deadline_ - now).count();
                    ::timespec ts{static_cast<::time_t>(ns / 1000000000),
                                  static_cast<long>(ns % 1000000000)};
                    ::sigset_t chld;
                    ::sigemptyset(&chld);
                    ::sigaddset(&chld, SIGCHLD);
                    (void)::sigtimedwait(&chld, nullptr, &ts);
                    continue;
                }
            } else if (instance_) {
                // An instance never runs out of work: with nothing to reap it
                // waits on SIGCHLD and the supervisor's own fds together.
                // Drain first, then reap: a SIGCHLD after the drain is either
                // seen by this waitpid or leaves the fd readable for poll.
                (void)chld_fd();
                drain_chld_fd();
                w = wait_any(st, WNOHANG);
                if (w == 0 || (w < 0 && errno == ECHILD)) {
                    if (flush_events_ && !proc_events_.empty()) flush_events_();
                    // sleepers owed a stop (kick_late) are looked at now and
                    // then, and so is everyone while a sweep is owed, so the
                    // wait is no longer than that
                    if (w == 0 && (!late_kicks_.empty() || sweep_owed_) && !stop_requested_ && idle_) {
                        ::pollfd p{chld_fd(), POLLIN, 0};
                        (void)::poll(&p, 1, late_kicks_.empty() ? 1 : static_cast<int>(late_kick_every().count() / 1000));
                        if (!idle_(chld_fd(), false)) stop_requested_ = true;
                        last_poll_ = std::chrono::steady_clock::now();
                        continue;
                    }
                    if (stop_requested_ || !idle_ || !idle_(chld_fd(), true)) {
                        kill_remaining();
                        exited_ = true;
                        return ok(false);
                    }
                    last_poll_ = std::chrono::steady_clock::now();
                    continue;
                }
                if (w < 0) continue;   // EINTR
                // a busy guest must not starve the control socket
                if (const auto now = std::chrono::steady_clock::now();
                    now - last_poll_ > std::chrono::milliseconds(10)) {
                    last_poll_ = now;
                    if (idle_ && !idle_(chld_fd(), false)) stop_requested_ = true;
                }
                // a host helper the supervisor ran itself (not a tracee)
                if (!tasks_.count(w) && (WIFEXITED(st) || WIFSIGNALED(st)) &&
                    !gpid_.count(w)) {
                    if (on_exit_) on_exit_(w, 0, WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st));
                    continue;
                }
            } else {
                w = wait_any(st, 0);
            }
            if (w < 0) return ok(false);

            if (WIFEXITED(st) || WIFSIGNALED(st)) {
                int code = WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
                if (WIFSIGNALED(st)) trace_killed(w, WTERMSIG(st));
                if (w == root_pid_) exit_code_ = code;
                if (!strict_tgids_.empty()) strict_tgids_.erase(w);
                colo_.at_exit(w);
                gt_on_exit(w, st);
                // a creator killed in its clone never announces the child
                if (!newborn_.empty()) free_orphans(w);
                const std::int32_t exited_g = exited_gpid(w);
                // A child can exit before its parent's fork event is seen.
                // Remember it, so that event doesn't bring it back to life.
                if (w != root_pid_ && !announced_.erase(w)) {
                    if (exited_early_.size() > 4096) exited_early_.clear();
                    exited_early_.insert(w);
                }
                if (const std::int32_t g = exited_g) {
                    // A process stays a zombie until its parent waits for it;
                    // a thread just goes.
                    const auto tc = tgid_cache_.find(w);
                    const bool leader = tc == tgid_cache_.end() || tc->second == w;
                    if (leader && w != root_pid_) {
                        proc_events_.push_back({ProcEvent::zombie, g, 0, {}, {}});
                        zombies_[g] = w;
                        zombies_due_.push_back(g);
                    } else {
                        proc_events_.push_back({ProcEvent::reap, g, 0, {}, {}});
                    }
                    end_pid_ns_of(g);
                    reparent_orphans_of(g);
                }
                // NB: do NOT erase gpid_[w] here. The parent's wait4() has not
                // run its exit stop yet; when it does, finalize_exit translates
                // the reaped HOST pid to its GUEST pid via this very map. If we
                // dropped the entry now, gpid_of() would mint a FRESH number
                // and $!/`wait N` would never match the pid the parent saw at
                // fork. A dead child's identity must outlive it until reaped;
                // guest pids are tiny ints, so retaining them is cheap.
                // Counted only if it ever was: a child killed before its first
                // stop (a group kill racing its fork) was never in tasks_, and
                // taking it off the count anyway ran the count down to nothing
                // with the guest still running -- which ended the session.
                legacy_forget(w);
                ig_late_.erase(w);
                filters_.erase(w);
                sys_actions_.erase(w);
                const bool counted = tasks_.erase(w) != 0;
                lean_.erase(w);
                stopped_.erase(w);
                stop_owed_.erase(w);
                // a thread group's leader gone: its region (and pid) go too
                if (tgid_cache_.count(w) && tgid_cache_[w] == w) ig_reaped(w);
                if (!rings_.empty()) uring_task_gone(w);
                // the host may hand this tid to an unrelated new process
                tgid_cache_.erase(w);
                bootstrapping_.erase(w);
                stubbed_.erase(w);
                ig_exec_copy_.erase(w);
                if (counted) --live_;
                if (on_exit_) on_exit_(w, exited_g, code);
                // The ROOT task is the guest's init/session leader. When it
                // exits the foreground session is over and control returns to
                // whoever launched linuxity -- exactly as a controlling
                // terminal returns to the parent shell when the session leader
                // dies. A DAEMON the guest detached (gpg-agent/dirmngr: double
                // fork + setsid) is still alive and, worse, typically inherited
                // our stdout/stderr, so it neither exits on its own nor lets
                // its pipe EOF: waiting for live_==0 would hang the runtime
                // forever. On a real host such a daemon survives reparented to
                // init; here linuxity OWNS the tree, so the faithful behaviour
                // is to shut the session down -- but through begin_drain(),
                // which keeps translating the survivors' syscalls until they
                // exit or the grace deadline passes. Releasing them
                // untraced was a sandbox escape.
                if (w == root_pid_) begin_drain();
                if (tasks_.empty() && !instance_) { exited_ = true; return ok(false); }
                continue;
            }
            if (!WIFSTOPPED(st)) continue;
            colo_.at_stop(w);

            int sig = WSTOPSIG(st);
            int event = st >> 16;

            // A new tracee appeared: register it and keep the parent moving.
            if (event == PTRACE_EVENT_FORK || event == PTRACE_EVENT_VFORK ||
                event == PTRACE_EVENT_CLONE) {
                unsigned long np = 0;
                ::ptrace(PTRACE_GETEVENTMSG, w, 0, &np);
                auto child = static_cast<::pid_t>(np);
                // Already exited: its reap event went out, so announcing it now
                // would leave a dead row in ps and /proc. The pid can't have
                // been reused: its parent is stopped right here, unable to reap.
                // (one that is there to be seen, and not as a zombie, is another
                // of the same number: that one's creator died without a word)
                const bool gone = np && exited_early_.erase(child) && !runs_still(child);
                // a process the blob made: what is noted of a clone is of an
                // earlier one that failed
                if (!tasks_[w].in_call) {
                    thread_clone_.erase(w);
                    sibling_clone_.erase(w);
                    untraced_clone_.erase(w);
                    pending_clone_ns_.erase(w);
                    pending_real_netns_.erase(w);
                }
                if (np && !gone) {
                    announced_.insert(child);
                    if (tasks_.emplace(child, Task{}).second) ++live_;   // may already be counted if it stopped first
                    if (lean_.count(w)) lean_.insert(child);   // the kernel copies the options
                    filters_inherit(w, child);
                    if (tasks_[w].in_call)
                        for (CloneTids& c : clone_tids_)
                            if (c.creator == w && c.child == 0) c.made = child;
                    // (a fork made again as clone: the child starts with the registers the guest had)
                    if (legacy_armed(w)) {
                        legacy_kids_[child] = tasks_[w].legacy.back().args;
                        legacy_child(child);
                    }
                    release_newborn(child);
                }
                // A fork/vfork is a new PROCESS in the guest's world; a
                // CLONE (thread) shares the tgid and is NOT a distinct pid to
                // a process monitor. Record only real processes, and map the
                // host tid to a small guest pid so /proc is a coherent, tiny
                // pid space (root == pid 1) rather than leaking host pids.
                // The parent link is recorded for EVERY new task, thread or
                // process. A PROCESS also gets a process-table entry (below);
                // a thread must not, since it is not a separate process in
                // the guest's view -- but it still needs gppid_, because
                // set_current_pid() seeds a task's cwd from its parent and a
                // missing link means seeding from pid 0, which has no record.
                // That resolved relative paths against "/": gcc under
                // `make -j` hit "can't create s4.o: Permission denied" because
                // it was trying to create /s4.o.
                // A CLONE event is a thread only if the child shares the
                // creator's thread group; clone3() for a plain fork (what
                // glibc's posix_spawn and subprocess use) reports CLONE too.
                // And a CLONE_THREAD whose exit signal is SIGCHLD says FORK.
                const bool is_thread = np && (event == PTRACE_EVENT_CLONE || thread_clone_.erase(w)) &&
                                       !gone && in_group(child, host_tgid_of(w));
                if (np && !gone) colo_.at_fork(w, child, is_thread);
                if (gone) {
                } else if (np && !is_thread) {
                    std::int32_t gpid = gpid_of(child);
                    std::int32_t gppid = gpid_of(host_tgid_of(w));   // a thread's child belongs to its process
                    // CLONE_PARENT: the creator's sibling, not its child
                    if (sibling_clone_.erase(w))
                        if (const auto pp = gppid_.find(gppid); pp != gppid_.end()) gppid = pp->second;
                    set_parent(gpid, gppid);
                    if (ig_table_) ig_table_->add_pid(child, gpid);
                    tgid_cache_[child] = child;
                    std::uint64_t nsf = 0;
                    if (auto it = pending_clone_ns_.find(w); it != pending_clone_ns_.end()) {
                        nsf = it->second;
                        pending_clone_ns_.erase(it);
                    }
                    // its user namespace needs maps before it runs a step
                    if (pending_real_netns_.erase(w))
                        (void)host::write_identity_maps(static_cast<int>(child));
                    proc_events_.push_back({ProcEvent::spawn, gpid, gppid, {}, {}, nsf, tasks_[w].in_call && tasks_[w].clone_fs});
                    cur_ = w;   // (a fork the blob made isn't a call we were handling)
                    ig_inherit(host_tgid_of(w), child, clone_shared_vm(w, event), nsf != 0);
                    if (ig_table_ && tasks_[w].in_call && tasks_[w].clone_fs) {
                        ig_own_.share_cwd(host_tgid_of(w));
                        ig_own_.share_cwd(child);
                    }
                    if (!rings_.empty()) uring_forked(host_tgid_of(w), child);
                    // The parent forked by itself (do_fork in the blob): what
                    // it did to its fds before that is the child's as well,
                    // what it does from here on is not.
                    if (seccomp_ && on_fork_ && !tasks_[w].in_call) on_fork_(w);
                } else if (np) {
                    if (seccomp_ && !tasks_[w].in_call) thread_made(w, child);
                    note_thread(w, child);
                }
                // If we're mid-servicing this task's clone/fork (in_call), it
                // still owes us its EXIT stop so finalize_exit can translate
                // the returned host pid to a guest pid. Step to that exit with
                // PTRACE_SYSCALL rather than letting CONT run past it — else $!
                // and jobs would show a host pid. Otherwise run free.
                gt_on_fork_event(w, event, child);
                if (auto gt = gtr_.find(w); gt != gtr_.end() && !gt->second.q.empty()) {
                    gt_park(w);   // the tracer sees the event first
                    continue;
                }
                resume_after_event(w);
                continue;
            }
            if (event == PTRACE_EVENT_EXIT) {
                task_exits(w);
                // a traced task about to exit: its tracer sees it first. If
                // it didn't ask to, on to the exit: a stop still queued for
                // it is void (PTRACE_KILL of a stopped task parked it again)
                if (gt_on_exit_event(w)) continue;
                ::ptrace(PTRACE_CONT, w, 0, 0);
                continue;
            }
            if (event == PTRACE_EVENT_EXEC) {
                // The image was replaced: the pid keeps its number but becomes
                // a new program. The ROOT's FIRST exec is the bootstrap of
                // path_ (a host path) -- mark it done so later guest execs are
                // dispatched through path_exec.
                if (w == root_pid_) booted_root_ = true;
                bootstrapping_.erase(w);
                colo_.at_exec(w);
                const ExecStack stack = read_exec_stack(w);
                {
                    std::string prog;
                    std::string cmd = cmdline_at_exec(w, stack, &prog);
                    std::string comm = comm_from(w, cmd, prog);
                    proc_events_.push_back({ProcEvent::exec, gpid_of(w), 0, std::move(comm), std::move(cmd)});
                }
                legacy_forget(w);
                tasks_[w] = Task{};        // fresh image, back at-entry
                if (!rings_.empty()) uring_execed(w);
                if (seccomp_ && !watching_ && !gtr_.count(w)) exit_stop(w, false);
                if (!stub_started(w) && execfn_arg_.count(host_tgid_of(w)) && stack.sp) name_execfn(w, stack.sp, &stack);
                ig_execed(host_tgid_of(w));
                sys_actions_.erase(host_tgid_of(w));
                gt_on_exec(w);
                // (the exec stub's image is not the program yet: see stub_call)
                exec_pc_ = stack.pc;
                if (!stub_started(w) && on_exec_ && !gtr_.count(w)) on_exec_(w);
                exec_pc_ = 0;
                resume_run(w, 0);
                continue;
            }
            // A seccomp-filter trap: the guest hit one of the syscalls we
            // intercept. This IS the syscall-ENTRY stop under the filter;
            // service it exactly like an ordinary entry (the seccomp event
            // fires BEFORE the syscall runs). Non-filtered syscalls never get
            // here — they ran natively without stopping.
            if (event == PTRACE_EVENT_SECCOMP) {
                Regs rr{};
                (void)Regs::fetch(w, rr);
                if (stub_call(w, rr)) {
                    (void)rr.store(w);
                    resume_run(w, 0);
                    continue;
                }
                tasks_[w].banned = false;
                // (a signal handler can get in between and make calls of its own)
                if (Task& tk = tasks_[w]; tk.stand_in && rr.pc() == tk.stand_pc && rr.nr() == tk.stand_nr) {
                    rr.set_nr(*std::exchange(tk.stand_in, {}));
                    (void)rr.store(w);
                    tk.banned = std::exchange(tk.stand_banned, false);
                    // left latched as the stand-in where the host would refuse the call itself
                    if (!tk.banned) (void)rr.commit_nr(w);
                }
                // The ROOT's bootstrap execve targets path_, already a resolved
                // HOST path; path_exec expects a GUEST path and would
                // mis-resolve it. Run that one exec natively; every guest exec
                // after the image is live goes through the dispatcher.
                std::uint64_t sysno = rr.nr();
                const abi::Sysno boot_sc = abi::decode(kTraceeArch, sysno);
                // shared memory to write to: a lock in it is to be let go of
                // when its holder dies. The mapping itself is the host's to make.
                if (boot_sc == abi::Sysno::mmap) {
                    if ((rr.arg(3) & 1 /*MAP_SHARED*/) && (rr.arg(2) & 2 /*PROT_WRITE*/)) {
                        exit_stop(w, true);
                        ig_exit_told(w);
                    }
                    if (!(rr.arg(3) & 0x2000 /*MAP_LOCKED*/)) {
                        resume_run(w, 0);
                        continue;
                    }
                }
                if (booting(w) &&
                    (boot_sc == abi::Sysno::execve ||
                     boot_sc == abi::Sysno::execveat)) {
                    // Let this bootstrap execve run NATIVELY. At a
                    // PTRACE_EVENT_SECCOMP stop the kernel has parked rax at
                    // -ENOSYS as the "skip unless the tracer re-arms it"
                    // sentinel; a bare PTRACE_CONT would return that ENOSYS and
                    // the exec would _exit(127). Re-write the entry registers
                    // (orig_rax = the exec nr) so the syscall is re-armed, then
                    // resume -- the exec proceeds and its PTRACE_EVENT_EXEC
                    // sets booted_root_.
                    (void)rr.store(w);
                    resume_run(w, 0);
                    continue;
                }
                Task& t = tasks_[w];
                cur_ = w;
                if (uring_any_) uring_at_entry(w, rr, t);
                t.regs = rr;
                t.guest_regs = rr;
                t.again_pc = 0;
                t.in_call = true;
                translate_entry_args(w, rr, t);
                fill_frame(f, rr);
                return ok(true);
            }
            if (event == 0 && sig != (SIGTRAP | 0x80)) {
                if (!ig_late_.empty()) ig_late_signal(w, sig);
                if (ig_hold_signal(w, sig)) { resume_run(w, 0); continue; }
            }
            // The initial SIGSTOP/ SIGTRAP of a freshly-attached child. This
            // may arrive BEFORE the parent's PTRACE_EVENT_FORK stop (the kernel
            // does not order the two), so this can be the FIRST time we see the
            // task. If so it must be counted in live_ here -- otherwise the
            // fork-event's `emplace(...).second` guard finds the task already
            // present, skips its ++live_, and the child is tracked but NEVER
            // counted. When it later exits, --live_ then undercounts the tree
            // and can drive live_ to 0 while real tasks remain, tearing the
            // whole runtime down mid-run (observed: gpg-agent's fast-exiting
            // double-fork intermediary killing the parent shell prematurely).
            if (sig == SIGSTOP || sig == SIGTSTP || sig == SIGTTIN || sig == SIGTTOU) {
                siginfo_t si{};
                const bool have_si = ::ptrace(PTRACE_GETSIGINFO, w, 0, &si) == 0;
                if (have_si && is_kick(sig, si)) {
                    rerun_if_ignored(w, sig, /*kicked=*/true);
                    resume_run(w, 0);
                    continue;
                }
                // GETSIGINFO fails with EINVAL only at a group-stop: the
                // signal was delivered and the task is now job-stopped.
                // Leave it stopped until a SIGCONT; resuming here undid
                // every kill -STOP and ^Z.
                if (!have_si && errno == EINVAL && tasks_.count(w)) {
                    if (stopped_.insert(w).second)
                        proc_events_.push_back({ProcEvent::stop, gpid_of(host_tgid_of(w)), 0, {}, {}});
                    continue;
                }
                // A fresh tracee's attach stop: a SIGSTOP the kernel added
                // with no siginfo (SI_USER from pid 0). A real one has a
                // sender and has to be delivered.
                const bool attach = sig == SIGSTOP && (!have_si ||
                    (si.si_code == SI_USER && si.si_pid == 0));
                if (attach) {
                    // Not announced yet? Its creator's clone event says whose
                    // it is, process or thread. Run before that and its first
                    // getppid or getpid is answered for the wrong family.
                    if (!tasks_.count(w) && !orphans_.erase(w)) {
                        newborn_.push_back({w, st});
                        continue;
                    }
                    if (tasks_.try_emplace(w).second) ++live_;
                    settle_clone_tids(w);
                    if (lean_.count(w) && host_tgid_of(w) != w) exit_stop(w, true);   // (one of thread_made's)
                    if (!legacy_kids_.empty()) legacy_child(w);
                    if (gt_on_new_task(w)) continue;
                    // A guest SIGSTOP sent before the attach stop was taken
                    // merged into it (one pending SIGSTOP max). Deliver it.
                    resume_run(w, stop_owed_.erase(w) ? SIGSTOP : 0);
                    continue;
                }
                if (sig == SIGSTOP) stop_owed_.erase(w);
                if (gt_on_signal_stop(w, sig)) continue;
            }
            if (sig == SIGTRAP) {
                // ...but only when it IS that attach stop. A SIGTRAP from a
                // real trap instruction (a breakpoint, an assert that
                // compiles to brk/int3) must be delivered: swallowing one is
                // an infinite loop, because resumed with signal 0 the guest
                // re-executes the same instruction at the same pc forever,
                // never dying and never progressing.
                //
                // si_code tells them apart, but not uniformly: arm64's brk
                // reports TRAP_BRKPT, while x86-64's int3 reports SI_KERNEL
                // (measured, both on this kernel). The attach stop instead
                // reports SI_USER/0, which is neither. So accept anything
                // that is positively a trap rather than listing one arch's
                // spelling.
                siginfo_t si{};
                const bool real_trap =
                    sig == SIGTRAP &&
                    ::ptrace(PTRACE_GETSIGINFO, w, 0, &si) == 0 &&
                    (si.si_code == TRAP_BRKPT || si.si_code == TRAP_TRACE ||
                     si.si_code == TRAP_HWBKPT || si.si_code == SI_KERNEL ||
                     was_sent(si));   // raise(SIGTRAP) was swallowed
                if (!real_trap) {
                    if (tasks_.try_emplace(w).second) ++live_;
                    settle_clone_tids(w);
                    if (!legacy_kids_.empty()) legacy_child(w);
                    if (gt_on_new_task(w)) continue;
                    resume_run(w, 0);
                    continue;
                }
                trace_fault(w, sig);
                if (gt_on_signal_stop(w, sig)) continue;   // a breakpoint or a step
                resume_run(w, sig);
                continue;
            }
            // A real syscall stop (TRACESYSGOOD => SIGTRAP|0x80). Under the
            // seccomp filter this is ONLY an EXIT stop (from the one-shot
            // PTRACE_SYSCALL a serviced entry issued); entries arrive as
            // PTRACE_EVENT_SECCOMP above. Without seccomp it is BOTH the entry
            // and the exit, distinguished by the -ENOSYS-primed RAX.
            if (sig == (SIGTRAP | 0x80)) {
                Task& t = tasks_[w];
                // a stop the guest tracer asked for (PTRACE_SYSCALL)
                if (gt_on_sys_stop(w, t)) continue;
                if (!t.legacy.empty() && legacy_stop(w, t)) continue;
                // Under the filter, the exit of a call being served: nothing
                // to tell apart, and finalize_exit reads what it needs.
                if (seccomp_ && t.in_call && !watched_ && !is_strict(w)) {
                    finalize_exit(w, t);
                    if (!t.legacy.empty() && !t.in_call) legacy_done(w, t);
                    resume_run(w, 0);
                    continue;
                }
                Regs rr{};
                (void)Regs::fetch(w, rr);
                // Entry or exit? The kernel says, since 5.3. The old test
                // (rax primed to -ENOSYS at entry) is x86-64 only: aarch64's
                // x0 is the first argument at entry, so on the phone every
                // entry read as an exit and nothing was ever dispatched.
                const int op = syscall_stop_op(w);
                // a strict-seccomp task (see set_strict) stops on every call
                if (seccomp_ && op == 1 && is_strict(w)) {
                    const abi::Sysno s = abi::decode(kTraceeArch, rr.nr());
                    using S = abi::Sysno;
                    if (s != S::read && s != S::write && s != S::exit &&
                        s != S::rt_sigreturn) {
                        ::kill(host_tgid_of(w), SIGKILL);
                        ::ptrace(PTRACE_CONT, w, 0, 0);
                        continue;
                    }
                    ::ptrace(PTRACE_SYSCALL, w, 0, 0);
                    continue;
                }
                if (seccomp_ && op == 2 && is_strict(w)) { ::ptrace(PTRACE_SYSCALL, w, 0, 0); continue; }
                if (seccomp_ && watched_ && !t.in_call && op > 0) {
                    // not a stop of a call we are serving
                    if (!watching_) { resume_run(w, 0); continue; }
                    if (op == 1 && !in_stub(w) && touches_files(abi::decode(kTraceeArch, rr.nr()))) {
                        t.stand_in = rr.nr();
                        t.stand_pc = rr.pc();
                        t.stand_banned = false;
                        t.stand_nr = stand_in_for(w, rr);
                        rr.set_nr(t.stand_nr);
                        (void)rr.store(w);
                        (void)rr.commit_nr(w);
                    }
                    ::ptrace(PTRACE_SYSCALL, w, 0, 0);
                    continue;
                }
                bool is_entry = !seccomp_ &&
                    (op > 0 ? op == 1 /*ENTRY*/
                            : static_cast<long long>(rr.ret()) == -38 /*ENOSYS*/ && !t.in_call);
                if (is_entry) {
                    // Same bootstrap exemption as the seccomp path, for the
                    // PTRACE_SYSCALL fallback (LINUXITY_TEST_NO_SECCOMP): the ROOT's
                    // first execve targets path_ (a resolved HOST path), which
                    // path_exec would mis-resolve as a guest path. Forward it
                    // natively; its PTRACE_EVENT_EXEC sets booted_root_ and
                    // every later guest exec is dispatched normally.
                    if (stub_call(w, rr)) {
                        t.in_call = true;
                        ::ptrace(PTRACE_SYSCALL, w, 0, 0);
                        continue;
                    }
                    std::uint64_t sysno = rr.nr();
                    const abi::Sysno bsc = abi::decode(kTraceeArch, sysno);
                    if (booting(w) &&
                        (bsc == abi::Sysno::execve ||
                         bsc == abi::Sysno::execveat)) {
                        t.in_call = true;
                        ::ptrace(PTRACE_SYSCALL, w, 0, 0);   // run exec to exit
                        continue;
                    }
                    cur_ = w;
                    if (uring_any_) uring_at_entry(w, rr, t);
                    t.regs = rr;
                    t.guest_regs = rr;
                    t.again_pc = 0;
                    t.in_call = true;
                    translate_entry_args(w, rr, t);
                    fill_frame(f, rr);
                    return ok(true);
                }
                // EXIT stop: finalize the action recorded at entry, then let
                // the task run FREE again (CONT) until its next filtered call.
                finalize_exit(w, t);
                if (!t.legacy.empty() && !t.in_call) legacy_done(w, t);
                resume_run(w, 0);
                continue;
            }
            // The host's filter refusing a call is between it and us: before any
            // guest tracer hears of a signal (strace saw its program killed).
            if (sig == SIGSYS && (cancelled_by_us(w) || step_refusal_seen(w))) { resume_run(w, 0); continue; }
            if (sig == SIGSYS) {
                siginfo_t si{};
                const bool refused = ::ptrace(PTRACE_GETSIGINFO, w, 0, &si) == 0 && si.si_code == 1 /*SYS_SECCOMP*/;
                // The guest's own filter has a say before the host's.
                const std::uint32_t says = refused && filters_.count(w) ? own_filters_say(w, si) : SECCOMP_RET_ALLOW;
                if ((says & SECCOMP_RET_ACTION_FULL) == SECCOMP_RET_ERRNO) {
                    Regs rr{};
                    if (Regs::fetch(w, rr)) {
                        rr.set_ret(-static_cast<std::int64_t>(std::min<std::uint32_t>(says & SECCOMP_RET_DATA, 4095)));
                        (void)rr.store(w);
                    }
                    resume_run(w, 0);
                    continue;
                }
                // TRAP: the signal is meant for the program, whose handler does
                // the call in some other way. Taken for the host's refusal it
                // was made again, and refused again, for ever: Firefox's pages
                // stayed blank.
                if (refused && (says & SECCOMP_RET_ACTION_FULL) == SECCOMP_RET_TRAP && keep_sys_handler(w)) {
                    // the handler was missing: once more, now that it is there
                    Regs rr{};
                    if (Regs::fetch(w, rr)) {
                        rr.set_nr(static_cast<std::uint64_t>(si.si_syscall));
                        rr.rewind_to_syscall();
                        (void)rr.store(w);
                        resume_run(w, 0);
                        continue;
                    }
                }
                if (refused && (says & SECCOMP_RET_ACTION_FULL) != SECCOMP_RET_TRAP && keep_sys_handler(w)) block_sys(w);
                if (refused && (says & SECCOMP_RET_ACTION_FULL) != SECCOMP_RET_TRAP) {
                    // A refused call with an allowed equivalent runs again as
                    // that: Android's app filter has accept4 but not accept,
                    // which glibc's accept() uses (gpg-agent spun on ENOSYS).
                    if (rerun_as_allowed(w, si.si_syscall)) continue;
                    // A filter the HOST installed refused this call (Android's
                    // app policy: setfsuid, set_robust_list, rseq, ...). Its
                    // SIGSYS outranks our trace rule, so the dispatcher never
                    // saw it. Make the call again under a number that filter
                    // allows and ours traps: the task then stops at an entry
                    // like any other, where the call can be answered or done
                    // by other means (SysV memory, a mount tree, a wait).
                    Regs rr{};
                    if (Regs::fetch(w, rr)) {
                        if (refused_.insert(si.si_syscall).second)
                            std::fprintf(stderr, "linuxity: the host refuses syscall %d; linuxity answers it\n",
                                         si.si_syscall);
                        if (si.si_syscall == SYS_set_robust_list) ig_own_.set_no_robust_list();
                        if (si.si_syscall == SYS_rseq) ig_own_.set_no_rseq();
                        Task& t = tasks_[w];
                        t.stand_in = static_cast<std::uint64_t>(si.si_syscall);
                        t.stand_pc = rr.pc();
                        t.stand_banned = true;
                        t.stand_nr = stand_in_for(w, rr);
                        rr.set_nr(t.stand_nr);
                        rr.rewind_to_syscall();
                        (void)rr.store(w);
                        resume_run(w, 0);
                        continue;
                    }
                }
            }
            // Any other signal: deliver it to the task. Rewrite si_pid first,
            // so a SA_SIGINFO handler sees the SENDER's guest pid rather than
            // a host pid that does not exist in its namespace.
            if (gt_on_signal_stop(w, sig)) continue;   // its tracer decides
            end_wait(w, sig);
            if (sig == SIGCHLD) {
                if (!ig_no_wait_.empty()) ig_wait_to_trap(w);
                siginfo_t csi{};
                if (::ptrace(PTRACE_GETSIGINFO, w, 0, &csi) == 0) {
                    if (gt_fix_chld(w, csi)) {
                        ::ptrace(PTRACE_SETSIGINFO, w, 0, &csi);
                        rerun_if_ignored(w, sig);
                        resume_run(w, sig);
                        continue;
                    }
                    // the kernel's own SIGCHLD (exited, killed, stopped...)
                    // names the child by its host pid
                    if (csi.si_code >= CLD_EXITED && csi.si_code <= CLD_CONTINUED && csi.si_pid > 0) {
                        const std::int32_t g = chld_gpid(w, csi.si_pid);
                        if (g > 0 && g != csi.si_pid) {
                            csi.si_pid = g;
                            ::ptrace(PTRACE_SETSIGINFO, w, 0, &csi);
                        }
                        rerun_if_ignored(w, sig);
                        resume_run(w, sig);
                        continue;
                    }
                }
            }
            if (init_drops(w, sig)) { rerun_if_ignored(w, sig, false, true); resume_run(w, 0); continue; }
            rewrite_siginfo_pid(w);
            // a fault in the in-guest handler's guarded copy: make the call fall back
            if ((sig == SIGSEGV || sig == SIGBUS) && ig_fixup_fault(w)) { resume_run(w, 0); continue; }
            trace_fault(w, sig);
            rerun_if_ignored(w, sig);
            resume_run(w, sig);
        }
    }

    // A signal a process ignores never reaches it, except under a tracer:
    // then it stops for us, and the kernel ends the wait it was in with EINTR.
    // Most waits restart by themselves; these return it to a program that on
    // its own would have slept on. Put it back in the call.
    //
    // `kicked`: the signal is a kick of ours, and the wait had only begun
    // (see set_watching), so one with a timeout can start over too.
    // `dropped`: the signal goes nowhere whatever /proc says of it.
    void rerun_if_ignored(::pid_t w, int sig, bool kicked = false, bool dropped = false) {
        Regs rr{};
        if (!Regs::fetch(w, rr) || static_cast<std::int64_t>(rr.ret()) != -EINTR) return;
        using S = abi::Sysno;
        const S sc = abi::decode(kTraceeArch, rr.nr());
#if defined(__aarch64__)
        // The answer is where the first argument was. That is known of a wait
        // that was asleep when kicked, and of sigtimedwait, which stops as it
        // is made.
        const auto made = tasks_.find(w);
        if (made == tasks_.end()) return;
        const Task& t = made->second;
        if (kicked && t.kicked_sp && t.kicked_sp == rr.sp() && t.kicked_nr == rr.nr()) rr.set_arg(0, t.kicked_a0);
        else if (sc == S::rt_sigtimedwait && abi::decode(kTraceeArch, t.regs.nr()) == sc && t.regs.sp() == rr.sp())
            rr.set_arg(0, t.regs.arg(0));
        else return;
#endif
        // With a timeout only sigtimedwait, whose start we saw; the rest get
        // their EINTR rather than a wait that starts over.
        switch (sc) {
            case S::rt_sigtimedwait: case S::semop: break;
            case S::epoll_wait: case S::epoll_pwait:
                if (static_cast<int>(rr.arg(3)) >= 0 && !kicked) return;
                break;
            case S::epoll_pwait2: case S::semtimedop:
                if (rr.arg(3) != 0 && !kicked) return;
                break;
            case S::io_getevents:
                if (rr.arg(4) != 0 && !kicked) return;
                break;
            // these when the socket has a timeout
            case S::recvfrom: case S::recvmsg: case S::accept: case S::accept4:
                if (!kicked) return;
                break;
            default: return;
        }
        if (!kicked && !dropped) {
            char path[40], line[256];
            std::snprintf(path, sizeof path, "/proc/%d/status", static_cast<int>(w));
            std::FILE* f = host::fopen_cloexec(path, "r");
            if (!f) return;
            unsigned long long ign = 0, cgt = 0;
            while (std::fgets(line, sizeof line, f))
                if (std::sscanf(line, "SigIgn: %llx", &ign) != 1 && std::sscanf(line, "SigCgt: %llx", &cgt) == 1) break;
            std::fclose(f);
            const unsigned long long bit = 1ull << (sig - 1);
            const bool quiet = sig == SIGCHLD || sig == SIGWINCH || sig == SIGURG || sig == SIGCONT;
            if (!(ign & bit) && !(quiet && !(cgt & bit))) return;
        }
        if (sc == S::rt_sigtimedwait) tasks_[w].wait_on = true;
        rr.rewind_to_syscall();
        (void)rr.store(w);
    }

    // PTRACE_GET_SYSCALL_INFO's op for a syscall stop: 1 entry, 2 exit,
    // 3 seccomp; 0 when the kernel predates it (< 5.3).
    [[nodiscard]] static int syscall_stop_op(::pid_t w) {
        struct { std::uint8_t op; std::uint8_t pad[7]; std::uint64_t rest[10]; } info{};
        constexpr long kGetSyscallInfo = 0x420e;
#if defined(__GLIBC__)
        const auto req = static_cast<__ptrace_request>(kGetSyscallInfo);
#else
        const auto req = static_cast<int>(kGetSyscallInfo);
#endif
        const long n = ::ptrace(req, w, reinterpret_cast<void*>(sizeof info), &info);
        return n > 0 ? info.op : 0;
    }

    // The filters each task has installed, or inherited (guest_filter.hpp).
    std::unordered_map<::pid_t, GuestFilters> filters_;
    void filters_inherit(::pid_t from, ::pid_t to) {
        if (!sys_actions_.empty() && in_group(to, to)) {
            const auto it = sys_actions_.find(host_tgid_of(from));
            if (it != sys_actions_.end()) { const SysAction a = it->second; sys_actions_[to] = a; }
            else sys_actions_.erase(to);
        }
        if (filters_.empty()) return;
        if (const auto it = filters_.find(from); it != filters_.end()) { const GuestFilters f = it->second; filters_[to] = f; }
        else filters_.erase(to);
    }
    // What each process does on SIGSYS, as it told the kernel (its struct
    // sigaction). A refused call sends that signal by force: to a thread that
    // has it blocked, the kernel first puts the whole process back to the
    // default, which is death. glibc starts every thread with all blocked and
    // set_robust_list its first call, which Android refuses, so a browser lost
    // the handler its sandbox works by to its own next thread.
    using SysAction = std::array<std::uint64_t, 4>;
    std::unordered_map<::pid_t, SysAction> sys_actions_;
    void note_sys_action(::pid_t w, std::uint64_t at, Task& t) {
        SysAction a{};
        ::iovec l{a.data(), sizeof a}, m{reinterpret_cast<void*>(at), sizeof a};
        if (at == 0 || ::process_vm_readv(w, &l, 1, &m, 1, 0) != static_cast<::ssize_t>(sizeof a)) return;
        t.on_exit = [this, w, a](std::int64_t ret) {
            if (ret != 0) return;
            if (a[0] > 1) sys_actions_[host_tgid_of(w)] = a;
            else sys_actions_.erase(host_tgid_of(w));       // SIG_DFL, SIG_IGN
        };
    }
    // At a stop just past a system call: if that handler is gone, have the
    // task install it again. True: it was, and is back.
    bool keep_sys_handler(::pid_t w) {
        if (sys_actions_.empty()) return false;
        const auto it = sys_actions_.find(host_tgid_of(w));
        if (it == sys_actions_.end()) return false;
        const SysAction a = it->second;
        if (signal_caught(gpid_of(host_tgid_of(w)), SIGSYS)) return false;
        Regs was{};
        if (!Regs::fetch(w, was)) return false;
        const std::uint64_t at = (was.sp() - 1024) & ~std::uint64_t{15};     // (past the red zone)
        ::iovec l{const_cast<std::uint64_t*>(a.data()), sizeof a}, m{reinterpret_cast<void*>(at), sizeof a};
        if (::process_vm_writev(w, &l, 1, &m, 1, 0) != static_cast<::ssize_t>(sizeof a)) return false;
        Regs r = was;
        r.set_nr(encode(kTraceeArch, abi::Sysno::rt_sigaction));
        r.set_arg(0, SIGSYS);
        r.set_arg(1, at);
        r.set_arg(2, 0);
        r.set_arg(3, 8);
        r.rewind_to_syscall();
        if (!r.store(w) || !step_to_exit(w)) return false;              // to its entry
        const int held = std::exchange(tasks_[w].pending_sig, 0);
        if (!step_to_exit(w)) return false;
        if (held) {
            if (tasks_[w].pending_sig) (void)::syscall(SYS_tgkill, host_tgid_of(w), w, held);
            else tasks_[w].pending_sig = held;
        }
        return was.store(w);
    }
    // ...and blocked again, as it was
    static void block_sys(::pid_t w) {
        std::uint64_t mask = 0;
        if (::ptrace(PTRACE_GETSIGMASK, w, reinterpret_cast<void*>(sizeof mask), &mask) != 0) return;
        mask |= std::uint64_t{1} << (SIGSYS - 1);
        (void)::ptrace(PTRACE_SETSIGMASK, w, reinterpret_cast<void*>(sizeof mask), &mask);
    }
    // seccomp(SECCOMP_SET_MODE_FILTER) or its prctl, about to be made: kept if it is taken.
    void note_filter(::pid_t w, std::uint64_t prog, std::uint64_t flags, Task& t) {
        struct { std::uint16_t len; std::uint16_t pad[3]; std::uint64_t code; } f{};
        ::iovec l{&f, sizeof f}, m{reinterpret_cast<void*>(prog), sizeof f};
        if (::process_vm_readv(w, &l, 1, &m, 1, 0) != static_cast<::ssize_t>(sizeof f) || f.len == 0 || f.len > BPF_MAXINSNS) return;
        auto made = std::make_shared<GuestFilter>();
        made->code.resize(f.len);
        l = {made->code.data(), f.len * sizeof(sock_filter)};
        m = {reinterpret_cast<void*>(f.code), l.iov_len};
        if (::process_vm_readv(w, &l, 1, &m, 1, 0) != static_cast<::ssize_t>(l.iov_len)) return;
        t.on_exit = [this, w, made, flags](std::int64_t ret) {
            if (ret < 0 || (ret > 0 && !(flags & SECCOMP_FILTER_FLAG_NEW_LISTENER))) return;
            if (const auto it = filters_.find(w); it != filters_.end()) made->before = it->second;
            filters_[w] = made;
            if (!(flags & SECCOMP_FILTER_FLAG_TSYNC)) return;
            const ::pid_t tg = host_tgid_of(w);
            for (const auto& [tid, task] : tasks_)
                if (tid != w && host_tgid_of(tid) == tg) filters_[tid] = made;
        };
    }
    [[nodiscard]] std::uint32_t own_filters_say(::pid_t w, const siginfo_t& si) {
        Regs rr{};
        const auto it = filters_.find(w);
        if (it == filters_.end() || !Regs::fetch(w, rr)) return SECCOMP_RET_ALLOW;
        seccomp_data d{};
        d.nr = si.si_syscall;
        d.arch = si.si_arch;
        d.instruction_pointer = reinterpret_cast<std::uintptr_t>(si.si_call_addr);
        for (int k = 0; k < 6; ++k) d.args[k] = rr.arg(k);
        return ask_filters(it->second, d);
    }
    // kStandIn, or where the guest's own filter has something against that
    // (Firefox's answers getppid itself) another like it.
    [[nodiscard]] std::uint64_t stand_in_for(::pid_t w, const Regs& rr) {
        const auto it = filters_.find(w);
        if (it == filters_.end()) return kStandIn;
        seccomp_data d{};
        d.arch = seccomp_audit_arch(kTraceeArch);
        d.instruction_pointer = rr.pc();
        for (int k = 0; k < 6; ++k) d.args[k] = rr.arg(k);
        using S = abi::Sysno;
        for (const S sc : {S::getppid, S::getpid, S::gettid, S::getuid, S::geteuid, S::getgid}) {
            const std::uint64_t nr = encode(kTraceeArch, sc);
            d.nr = static_cast<int>(nr);
            if ((ask_filters(it->second, d) & SECCOMP_RET_ACTION_FULL) == SECCOMP_RET_ALLOW) return nr;
        }
        return kStandIn;
    }

    // A call every host filter lets by and ours traps, to stand in for one
    // that isn't trapped, or that the host refuses.
    inline static const std::uint64_t kStandIn = encode(kTraceeArch, abi::Sysno::getppid);
    // Syscalls a host seccomp policy refused, reported once each.
    std::set<int> refused_;

    // The kernel skipped the call and left pc just past the syscall
    // instruction with the original arguments, so rewrite the number and
    // step back: the guest reissues it as the allowed form.
    bool rerun_as_allowed(::pid_t w, int nr) {
        const abi::Sysno sc = abi::decode(kTraceeArch, static_cast<std::uint64_t>(nr));
        Regs rr{};
        if (!Regs::fetch(w, rr)) return false;
        // The call that runs is not the one the guest made, and the guest must
        // not see that: a system call leaves every register but the result's
        // (and rcx, r11) as it found them, and compiled code counts on it.
        // musl keeps stat()'s buffer in r8 across its `stat`; made again as
        // newfstatat with the arguments moved (and r8 zeroed for the flags),
        // every `ls` of a directory died of SIGSEGV. So the guest's own are
        // kept (Task::legacy) and put back at the replacement's exit:
        // legacy_stop.
        const Task::Legacy made{static_cast<std::uint64_t>(nr),
                                {rr.arg(0), rr.arg(1), rr.arg(2), rr.arg(3), rr.arg(4), rr.arg(5)}, rr.pc(), false, {}};
        if (sc == abi::Sysno::accept) {
            rr.set_nr(encode(kTraceeArch, abi::Sysno::accept4));
            rr.set_arg(3, 0);   // accept4 flags: none, i.e. plain accept
            rr.rewind_to_syscall();
            if (!rr.store(w)) return false;
            tasks_[w].legacy.push_back(made);
            legacy_tids_.insert(w);
            resume_run(w, 0);
            return true;
        }
#if defined(__x86_64__)
        // x86-64 has the calls of the 1990s beside those that replaced them
        // (open and openat, stat and newfstatat, pipe and pipe2, poll and
        // ppoll), and programs still make them: musl's and busybox's every
        // stat, pipe, dup2 and poll. Android allows an app only what its own
        // libc makes, the new ones. Refused, each was "Function not
        // implemented": no shell could make a pipe, and making an environment
        // on an x86-64 Android (an emulator, a Chromebook) never ended. Each
        // is made again as the call that replaced it, which says the same.
        const auto a = [&](int i) { return rr.arg(i); };
        const std::uint64_t cwd = static_cast<std::uint64_t>(static_cast<std::int64_t>(AT_FDCWD));
        // somewhere of the task's own to put a timeout: under its stack, past the red zone
        const std::uint64_t scratch = (rr.sp() - 512) & ~std::uint64_t{15};
        const auto put = [&](const void* p, std::size_t n) {
            ::iovec l{const_cast<void*>(p), n}, m{reinterpret_cast<void*>(scratch), n};
            return ::process_vm_writev(w, &l, 1, &m, 1, 0) == static_cast<::ssize_t>(n);
        };
        abi::Sysno to = abi::Sysno::unknown;
        std::optional<std::int64_t> says;
        std::array<std::uint64_t, 6> v{a(0), a(1), a(2), a(3), a(4), a(5)};
        using S = abi::Sysno;
        switch (sc) {
            case S::open: to = S::openat; v = {cwd, a(0), a(1), a(2)}; break;
            case S::creat: to = S::openat; v = {cwd, a(0), O_CREAT | O_WRONLY | O_TRUNC, a(1)}; break;
            case S::stat: to = S::newfstatat; v = {cwd, a(0), a(1), 0}; break;
            case S::lstat: to = S::newfstatat; v = {cwd, a(0), a(1), AT_SYMLINK_NOFOLLOW}; break;
            case S::access: to = S::faccessat; v = {cwd, a(0), a(1)}; break;
            case S::pipe: to = S::pipe2; v = {a(0), 0}; break;
            case S::dup2:
                // (dup3 refuses a descriptor onto itself; dup2 says "it is", if it is one)
                if (static_cast<std::int32_t>(a(0)) == static_cast<std::int32_t>(a(1))) {
                    to = S::fcntl; v = {a(0), 1 /*F_GETFD*/};
                    says = static_cast<std::int32_t>(a(0));
                    break;
                }
                to = S::dup3; v = {a(0), a(1), 0}; break;
            case S::epoll_create: to = S::epoll_create1; v = {0}; break;
            case S::epoll_wait: to = S::epoll_pwait; v = {a(0), a(1), a(2), a(3), 0, 8}; break;
            case S::eventfd: to = S::eventfd2; v = {a(0), 0}; break;
            case S::signalfd: to = S::signalfd4; v = {a(0), a(1), a(2), 0}; break;
            case S::inotify_init: to = S::inotify_init1; v = {0}; break;
            case S::mkdir: to = S::mkdirat; v = {cwd, a(0), a(1)}; break;
            case S::rmdir: to = S::unlinkat; v = {cwd, a(0), AT_REMOVEDIR}; break;
            case S::unlink: to = S::unlinkat; v = {cwd, a(0), 0}; break;
            case S::rename: to = S::renameat; v = {cwd, a(0), cwd, a(1)}; break;
            case S::link: to = S::linkat; v = {cwd, a(0), cwd, a(1), 0}; break;
            case S::symlink: to = S::symlinkat; v = {a(0), cwd, a(1)}; break;
            case S::readlink: to = S::readlinkat; v = {cwd, a(0), a(1), a(2)}; break;
            case S::chmod: to = S::fchmodat; v = {cwd, a(0), a(1)}; break;
            case S::chown: to = S::fchownat; v = {cwd, a(0), a(1), a(2), 0}; break;
            case S::lchown: to = S::fchownat; v = {cwd, a(0), a(1), a(2), AT_SYMLINK_NOFOLLOW}; break;
            case S::mknod: to = S::mknodat; v = {cwd, a(0), a(1), a(2)}; break;
            case S::getpgrp: to = S::getpgid; v = {0}; break;
            // (the blob makes these itself; where it is off, or the program
            // is none it rewrote, every fork was "Function not implemented")
            case S::fork: to = S::clone; v = {SIGCHLD}; break;
            case S::vfork: to = S::clone; v = {CLONE_VM | CLONE_VFORK | SIGCHLD}; break;
            case S::pause: to = S::ppoll; v = {0, 0, 0, 0, 8}; break;
            case S::poll: {
                // its timeout is a count of milliseconds; ppoll's a time, in memory
                const auto ms = static_cast<std::int32_t>(a(2));
                std::uint64_t ts = 0;
                if (ms >= 0) {
                    const ::timespec t{ms / 1000, static_cast<long>(ms % 1000) * 1000000L};
                    if (!put(&t, sizeof t)) return false;
                    ts = scratch;
                }
                to = S::ppoll; v = {a(0), a(1), ts, 0, 8};
                break;
            }
            case S::select: {
                // (the time left is not written back: nobody portable counts on it)
                std::uint64_t ts = 0;
                if (a(4) != 0) {
                    ::timeval tv{};
                    ::iovec l{&tv, sizeof tv}, m{reinterpret_cast<void*>(a(4)), sizeof tv};
                    if (::process_vm_readv(w, &l, 1, &m, 1, 0) != static_cast<::ssize_t>(sizeof tv)) return false;
                    const ::timespec t{tv.tv_sec, static_cast<long>(tv.tv_usec) * 1000L};
                    if (!put(&t, sizeof t)) return false;
                    ts = scratch;
                }
                to = S::pselect6; v = {a(0), a(1), a(2), a(3), ts, 0};
                break;
            }
            default: return false;
        }
        rr.set_nr(encode(kTraceeArch, to));
        for (int i = 0; i < 6; ++i) rr.set_arg(i, v[static_cast<std::size_t>(i)]);
        rr.rewind_to_syscall();
        if (!rr.store(w)) return false;
        Task& t = tasks_[w];
        t.legacy.push_back(made);
        t.legacy.back().says = says;
        legacy_tids_.insert(w);
        resume_run(w, 0);       // (which asks for this task's syscall stops while that is set)
        return true;
#else
        return false;
#endif
    }

    // -- a call made again as its replacement: giving the guest's registers back --
    std::unordered_set<::pid_t> legacy_tids_;     // tasks with Task::legacy set
    // ...and the children such a call made (fork as clone), whose registers are still to be put right
    std::unordered_map<::pid_t, std::array<std::uint64_t, 6>> legacy_kids_;
    [[nodiscard]] bool legacy_armed(::pid_t w) const { return !legacy_tids_.empty() && legacy_tids_.count(w) != 0; }
    void legacy_forget(::pid_t w) {
        if (!legacy_tids_.empty()) legacy_tids_.erase(w);
        if (!legacy_kids_.empty()) legacy_kids_.erase(w);
    }
    // (when it is stopped: at once if its stop came before its maker's event, else at that stop)
    void legacy_child(::pid_t c) {
        const auto it = legacy_kids_.find(c);
        if (it == legacy_kids_.end()) return;
        Regs rr{};
        if (!Regs::fetch(c, rr)) return;
        for (int i = kTraceeArch == abi::Arch::aarch64 ? 1 : 0; i < 6; ++i) rr.set_arg(i, it->second[static_cast<std::size_t>(i)]);
        (void)rr.store(c);
        legacy_kids_.erase(it);
    }
    // A syscall stop of such a task. True: dealt with, and the task runs on.
    bool legacy_stop(::pid_t w, Task& t) {
        Regs rr{};
        if (!Regs::fetch(w, rr)) return false;
        const int op = syscall_stop_op(w);
        Task::Legacy& l = t.legacy.back();
        const bool ours = rr.pc() == l.pc;
        // (a kernel that can't say which: the first stop there is the entry)
        const bool entry = op ? op == 1 : ours && !l.entered && !t.in_call;
        if (entry) {
            if (t.in_call) return false;
            if (ours) l.entered = true;
            ::ptrace(PTRACE_SYSCALL, w, 0, 0);      // on to our filter's stop, or the exit
            return true;
        }
        if (t.in_call) return false;                // the exit of a call being served: finalize_exit's first
        if (ours && l.entered) {
            legacy_done(w, t);
            resume_run(w, 0);
            return true;
        }
        ::ptrace(PTRACE_SYSCALL, w, 0, 0);          // some other call's exit (a signal handler's)
        return true;
    }
    // The replacement is over: the guest's arguments are in its registers
    // again. One the kernel is about to start over (-ERESTART*) starts over
    // as the guest made it, and comes back here the way it first did.
    // (aarch64 has the result where the first argument was.)
    void legacy_done(::pid_t w, Task& t) {
        const Task::Legacy& l = t.legacy.back();
        Regs rr{};
        if (!Regs::fetch(w, rr) || rr.pc() != l.pc || !l.entered) return;   // (some other call's exit)
        for (int i = kTraceeArch == abi::Arch::aarch64 ? 1 : 0; i < 6; ++i) rr.set_arg(i, l.args[static_cast<std::size_t>(i)]);
        if (const auto rv = static_cast<long long>(rr.ret()); rv <= -512 && rv >= -514) rr.set_nr(l.nr);
        else if (l.says && rv >= 0) rr.set_ret(*l.says);
        (void)rr.store(w);
        t.legacy.pop_back();
        if (t.legacy.empty()) legacy_tids_.erase(w);
    }

    // A guest died on a signal. Under LINUXITY_TRACE say so, because the
    // trace otherwise just stops mid-stream and a fatal SIGILL/SIGSEGV looks
    // identical to a clean exit.
    void trace_killed(::pid_t w, int sig) const {
        const char* path = std::getenv("LINUXITY_TRACE");
        if (!path || !*path) return;
        std::FILE* out = std::fopen(path, "ae");
        if (!out) return;
        std::fprintf(out, "[lx] KILLED host_tid=%d sig=%d\n", static_cast<int>(w), sig);
        std::fclose(out);
    }

    // Under LINUXITY_TRACE, say WHERE a hardware fault happened. A guest that
    // dies with "Illegal instruction" otherwise leaves nothing to go on: the
    // trace just stops, because no syscall was involved. Reporting the faulting
    // pc and the mapping it lands in turns that into a one-line answer.
    void trace_fault(::pid_t w, int sig) const {
        if (sig != SIGILL && sig != SIGSEGV && sig != SIGBUS && sig != SIGFPE)
            return;
        const char* path = std::getenv("LINUXITY_TRACE");
        if (!path || !*path) return;

        siginfo_t si{};
        (void)::ptrace(PTRACE_GETSIGINFO, w, 0, &si);
        Regs rr{};
        (void)Regs::fetch(w, rr);
        const std::uint64_t pc = rr.pc();

        // Which mapping holds the pc, so the address means something without
        // a debugger attached.
        std::string where;
        if (std::FILE* m = std::fopen(("/proc/" + std::to_string(w) + "/maps").c_str(), "re")) {
            char line[512];
            while (std::fgets(line, sizeof line, m)) {
                unsigned long long lo = 0, hi = 0;
                if (std::sscanf(line, "%llx-%llx", &lo, &hi) != 2) continue;
                if (pc < lo || pc >= hi) continue;
                std::string s{line};
                while (!s.empty() && (s.back() == '\n' || s.back() == ' ')) s.pop_back();
                const auto sp = s.find('/');
                where = sp == std::string::npos ? s : s.substr(sp);
                // Offset within the mapping is what an addr2line wants.
                where += " +" + hex_of(pc - lo);
                break;
            }
            std::fclose(m);
        }

        std::FILE* out = std::fopen(path, "ae");
        if (!out) return;
        std::fprintf(out, "[lx] FAULT sig=%d code=%d pc=%#llx addr=%p %s\n",
                     sig, si.si_code, static_cast<unsigned long long>(pc), si.si_addr,
                     where.c_str());
        std::fclose(out);
    }

    static std::string hex_of(std::uint64_t v) {
        char b[32];
        std::snprintf(b, sizeof b, "%#llx", static_cast<unsigned long long>(v));
        return b;
    }

    // Fill the arch-neutral TrapFrame from x86-64 registers at a syscall stop.
    static void fill_frame(TrapFrame& f, const Regs& rr) {
        kernel::CallClock::tick();
        f.regs.nr     = rr.nr();
        f.regs.arg[0] = rr.arg(0); f.regs.arg[1] = rr.arg(1);
        f.regs.arg[2] = rr.arg(2); f.regs.arg[3] = rr.arg(3);
        f.regs.arg[4] = rr.arg(4);  f.regs.arg[5] = rr.arg(5);
        f.pc          = rr.pc();
    }

    // Is the child of w's fork event in w's memory? The flags of the clone it
    // is in say. Without: a vfork, or the blob's own fork.
    [[nodiscard]] bool clone_shared_vm(::pid_t w, int event) {
        const Task& t = tasks_[w];
        return t.in_call && t.clone_vm ? *t.clone_vm : event != PTRACE_EVENT_FORK;
    }

    // At a syscall-ENTRY stop, translate any GUEST pid arguments to host tids
    // before the kernel runs the (forwarded) call. Currently: wait4(pid,...).
    // A forwarded wait4 carries a GUEST pid in arg0 (we hand the guest small
    // pids from fork); the host kernel only knows the real host tid, so a raw
    // guest pid would wait on nothing and return -1/ECHILD. Rewrite a positive
    // pid to its host tid; the reaped pid is translated back at the exit stop
    // (returns_pid). pid<=0 (any child / process group) passes through.
    void translate_entry_args(::pid_t w, Regs& rr, Task& t) {
        const abi::Sysno sc = abi::decode(kTraceeArch, rr.nr());
        t.clone_vm.reset();
        t.clone_fs = false;
        // CLONE_NEW*: linuxity keeps the guest's namespaces itself, so the
        // host never sees them (Android refuses them). The flags are noted
        // for the child; the clone itself is an ordinary one. Except a
        // network namespace, which only the host can make real: that one
        // goes through, with a user namespace to allow it.
        if (sc == abi::Sysno::clone || sc == abi::Sysno::clone3) {
            constexpr std::uint64_t kNew = 0x7e020080;
            std::uint64_t flags = 0;
            if (sc == abi::Sysno::clone) flags = rr.arg(0);
            else {
                errno = 0;
                const long f = ::ptrace(PTRACE_PEEKDATA, w, reinterpret_cast<void*>(rr.arg(0)), 0);
                if (errno) return;
                flags = static_cast<std::uint64_t>(f);
            }
            note_clone_tids(w, rr, sc, flags);
            t.clone_vm = (flags & 0x00000100 /*CLONE_VM*/) != 0;
            t.clone_fs = (flags & 0x00000200 /*CLONE_FS*/) != 0;
            // (a vfork child holds no locks: it has no robust list)
            if ((flags & 0x00000100 /*CLONE_VM*/) && !(flags & 0x00004000 /*CLONE_VFORK*/)) exit_stop(w, true);
            // CLONE_UNTRACED keeps a debugger from following the child. On the
            // host it would keep LINUXITY from following it: the child ran
            // with no tracer, and every filtered call it made was ENOSYS
            // (Breakpad clones its dump child this way). The guest's own
            // tracer still doesn't get it, see gt_on_fork_event.
            constexpr std::uint64_t kUntraced = 0x00800000;
            if (flags & kUntraced) untraced_clone_.insert(w);
            else untraced_clone_.erase(w);
            if (flags & 0x00008000 /*CLONE_PARENT*/) sibling_clone_.insert(w);
            else sibling_clone_.erase(w);
            if ((flags & 0x00010000 /*CLONE_THREAD*/) && sc == abi::Sysno::clone && (flags & 0xff) == SIGCHLD)
                thread_clone_.insert(w);
            else thread_clone_.erase(w);
            if (!(flags & (kNew | kUntraced))) return;
            if (flags & kNew) pending_clone_ns_[w] = flags & (kNew | kCloneShares);
            std::uint64_t keep = 0;
            if ((flags & host::kCloneNewnet) && host::host_can_netns()) {
                keep = host::real_netns_flags();
                pending_real_netns_.insert(w);
            }
            const std::uint64_t out = (flags & ~(kNew | kUntraced)) | keep;
            if (sc == abi::Sysno::clone) {
                Regs wr = rr;
                wr.set_arg(0, out);
                (void)wr.store(w);
                t.regs = wr;
                rr = wr;
            } else {
                ::ptrace(PTRACE_POKEDATA, w, reinterpret_cast<void*>(rr.arg(0)),
                         reinterpret_cast<void*>(out));
            }
            return;
        }
        if (sc == abi::Sysno::pidfd_open) {
            // A guest pid; one outside the tree must be ESRCH, not some
            // unrelated host process. No host pid is ever INT_MAX.
            auto gpid = static_cast<std::int32_t>(static_cast<long long>(rr.arg(0)));
            if (gpid > 0) {
                const ::pid_t host = host_tid_of(gpid);
                Regs wr = rr;
                wr.set_arg(0, static_cast<std::uint64_t>(host > 0 ? host : 0x7fffffff));
                (void)wr.store(w);
                t.regs = wr;
                rr = wr;
            }
            return;
        }
        // sendmsg with SCM_CREDENTIALS names the sender in guest terms; the
        // host kernel checks it against host ids, so restate it in those.
        if (sc == abi::Sysno::sendmsg) {
            sent_creds_.reset();
            rewrite_scm_creds(w, rr.arg(1), t);
            return;
        }
        if (sc == abi::Sysno::rt_sigaction) return note_sys_action(w, rr.arg(1), t);     // (SIGSYS's only)
        if (sc == abi::Sysno::seccomp && rr.arg(0) == SECCOMP_SET_MODE_FILTER) return note_filter(w, rr.arg(2), rr.arg(1), t);
        if (sc == abi::Sysno::prctl && rr.arg(0) == PR_SET_SECCOMP && rr.arg(1) == SECCOMP_MODE_FILTER)
            return note_filter(w, rr.arg(2), 0, t);
        // a CPU clock names its process or thread: ~pid << 3 | which
        if (sc == abi::Sysno::clock_gettime) {
            const auto id = static_cast<std::int32_t>(rr.arg(0));
            const std::int32_t g = ~(id >> 3);
            if (id >= 0 || (id & 7) == 3 /*an fd's*/ || g <= 0) return;
            const ::pid_t host = host_tid_of(global_pid(known_gpid_of(host_tgid_of(w)), g));
            Regs wr = rr;
            wr.set_arg(0, static_cast<std::uint64_t>(static_cast<std::int64_t>((~(host > 0 ? host : 0x0fffffff)) << 3 | (id & 7))));
            (void)wr.store(w);
            t.regs = wr;
            rr = wr;
            return;
        }
        if (sc == abi::Sysno::rt_sigtimedwait) {
            const bool on = std::exchange(t.wait_on, false);
            ::timespec ts{};
            ::iovec here{&ts, sizeof ts}, there{reinterpret_cast<void*>(rr.arg(2)), sizeof ts};
            const auto now = std::chrono::steady_clock::now();
            if (rr.arg(2) == 0) return;
            if (!on) {
                if (::process_vm_readv(w, &here, 1, &there, 1, 0) != sizeof ts || ts.tv_sec < 0 || ts.tv_sec > 1000000000) return;
                t.wait_end = now + std::chrono::seconds(ts.tv_sec) + std::chrono::nanoseconds(ts.tv_nsec);
                return;
            }
            // what is left of it, from below the stack's red zone
            const auto left = std::max(std::chrono::nanoseconds(0),
                                       std::chrono::duration_cast<std::chrono::nanoseconds>(t.wait_end - now)).count();
            ts = {static_cast<time_t>(left / 1000000000), static_cast<long>(left % 1000000000)};
            const std::uint64_t at = (rr.sp() - 256) & ~15ull;
            there.iov_base = reinterpret_cast<void*>(at);
            if (::process_vm_writev(w, &here, 1, &there, 1, 0) != sizeof ts) return;
            Regs wr = rr;
            wr.set_arg(2, at);
            (void)wr.store(w);
            t.regs = wr;
            rr = wr;
            return;
        }
        if (sc == abi::Sysno::getsockname || sc == abi::Sysno::getpeername) {
            errno = 0;
            const long cap = rr.arg(2) ? ::ptrace(PTRACE_PEEKDATA, w, reinterpret_cast<void*>(rr.arg(2)), 0) : 0;
            t.name_cap = errno ? 0 : static_cast<std::uint32_t>(cap);
            return;
        }
        // Calls whose pid (0 = self) names a task: map a guest pid to its host
        // task, so sched_setaffinity(pid) pins OUR child, not a host stranger.
        if (const int at = pid_arg_of(sc); at >= 0) {
            auto gpid = static_cast<std::int32_t>(static_cast<long long>(rr.arg(at)));
            // ioprio's `who` is only a pid for IOPRIO_WHO_PROCESS (1)
            const bool is_pid = (sc != abi::Sysno::ioprio_get && sc != abi::Sysno::ioprio_set) ||
                                rr.arg(0) == 1;
            if (gpid > 0 && is_pid) {
                const std::int32_t viewer = known_gpid_of(host_tgid_of(w));
                const ::pid_t host = host_tid_of(global_pid(viewer, gpid));
                Regs wr = rr;
                wr.set_arg(at, static_cast<std::uint64_t>(host > 0 ? host : 0x7fffffff));
                if (sc == abi::Sysno::kcmp || sc == abi::Sysno::rt_tgsigqueueinfo) {
                    const auto g2 = static_cast<std::int32_t>(static_cast<long long>(rr.arg(1)));
                    const ::pid_t h2 = g2 > 0 ? host_tid_of(global_pid(viewer, g2)) : -1;
                    if (g2 > 0) wr.set_arg(1, static_cast<std::uint64_t>(h2 > 0 ? h2 : 0x7fffffff));
                }
                // the siginfo the guest built names the sender by guest ids
                if (sc == abi::Sysno::rt_sigqueueinfo) fix_queued_siginfo(w, rr.arg(2), t);
                (void)wr.store(w);
                t.regs = wr;
                rr = wr;
            }
            return;
        }
        if (sc == abi::Sysno::wait4) {
            auto gpid = static_cast<std::int32_t>(static_cast<long long>(rr.arg(0)));
            // the pid as the caller's pid namespace numbers it, like every
            // other pid argument; fork already returned it that way, so
            // waiting by it inside `unshare -p` named another process
            const std::int32_t viewer = known_gpid_of(host_tgid_of(w));
            if (gpid > 0) gpid = global_pid(viewer, gpid);
            else if (gpid < -1) gpid = -global_pid(viewer, -gpid);
            if (gpid > 0) {
                ::pid_t host = host_tid_of(gpid);
                if (host > 0) {
                    Regs wr = rr;
                    wr.set_arg(0, static_cast<std::uint64_t>(host));
                    (void)wr.store(w);
                    t.regs = wr;
                    rr = wr;
                }
            } else if (gpid < -1) {
                // wait4(-pgid): any member of that group. When setpgid was
                // mirrored onto the host, the group's host id is its
                // leader's host pid and this is a real group wait. Where the
                // host refused the mirror, waiting on the leader is the best
                // a shell gets (fish's `help` pager hung on ECHILD before).
                const ::pid_t host = host_tid_of(-gpid);
                if (host > 0) {
                    const bool real = host_groups_.count(-gpid) != 0;
                    Regs wr = rr;
                    wr.set_arg(0, real ? static_cast<std::uint64_t>(-static_cast<std::int64_t>(host))
                                       : static_cast<std::uint64_t>(host));
                    (void)wr.store(w);
                    t.regs = wr;
                    rr = wr;
                }
            }
        } else if (sc == abi::Sysno::waitid) {
            // waitid(idtype /*rdi*/, id /*rsi*/, siginfo* /*rdx*/, opts /*r10*/).
            // Kernel idtype enum: P_ALL=0, P_PID=1, P_PGID=2, P_PIDFD=3. For
            // P_PID/P_PGID the `id` is a GUEST pid/pgid we map to a host tid;
            // P_ALL and P_PIDFD carry no guest pid.
            auto idtype = static_cast<unsigned>(rr.arg(0));
            auto gid = static_cast<std::int32_t>(static_cast<long long>(rr.arg(1)));
            if (idtype == 1 /*P_PID*/ && gid > 0) gid = global_pid(known_gpid_of(host_tgid_of(w)), gid);
            if ((idtype == 1 /*P_PID*/ || idtype == 2 /*P_PGID*/) && gid > 0) {
                ::pid_t host = host_tid_of(gid);
                if (host > 0) {
                    Regs wr = rr;
                    wr.set_arg(1, static_cast<std::uint64_t>(host));
                    (void)wr.store(w);
                    t.regs = wr;
                    rr = wr;
                }
            }
        }
    }

    // Resume a task to run FREE until its next stop of interest: CONT when a
    // seccomp filter is active (only filtered syscalls stop), PTRACE_SYSCALL
    // otherwise (every syscall entry/exit stops). `sig` is delivered on resume.
    void resume_run(::pid_t w, int sig) {
        if (any_on_done_) run_on_done(w);
        if (watching_) exit_stop(w, true);
        // a guest-traced task with a stop queued waits for its tracer
        if (auto it = gtr_.find(w); it != gtr_.end()) {
            exit_stop(w, true);
            if (!it->second.q.empty()) { if (sig) it->second.carry_sig = sig; gt_park(w); return; }
            gt_plain_resume(w, sig);
            return;
        }
        ::ptrace(seccomp_ && !watching_ && !strict_tgids_.count(host_tgid_of(w)) && !legacy_armed(w) ? PTRACE_CONT : PTRACE_SYSCALL, w, 0, sig);
    }
    // Whether stopped task w stops once more as it exits. That stop puts
    // right the locks it dies holding (robust_on_exit) and tells whoever
    // watches it: nothing to do for a program with one thread, no memory
    // another process shares, no tracer and no watch on its files, which is
    // most of them, and it is a sixth of what starting one costs.
    void exit_stop(::pid_t w, bool on) {
        if (on == !lean_.count(w)) return;
        if (::ptrace(PTRACE_SETOPTIONS, w, 0, on ? base_opts_ : base_opts_ & ~PTRACE_O_TRACEEXIT) != 0) return;
        if (on) lean_.erase(w);
        else lean_.insert(w);
    }
    std::unordered_set<::pid_t> lean_;   // tasks without that stop

    // Processes started through the exec stub (host/exec_stub.hpp), and the
    // host file each was told to map. `live` from the exec until the stub
    // says the program is in place.
    struct Stubbed { std::string path; bool live{false}; std::string prog{}; };     // (prog: LX_EXEC_STUB_BOTH)
    std::unordered_map<::pid_t, Stubbed> stubbed_;
    std::uint64_t image_pc_{0};   // where that program starts, for ig_mail
    [[nodiscard]] bool in_stub(::pid_t w) const {
        if (stubbed_.empty()) return false;
        const auto it = stubbed_.find(w);
        return it != stubbed_.end() && it->second.live;
    }
    // The exec event of w: is it the stub that runs now?
    bool stub_started(::pid_t w) {
        const auto it = stubbed_.find(w);
        if (it == stubbed_.end()) return false;
        if (!host::started_by_stub(w)) { stubbed_.erase(it); return false; }
        return it->second.live = true;
    }
    // The new image's stack as the kernel made it, read in one call: argc,
    // argv, envp and the auxiliary vector, and right above them the strings
    // they point to. (Its readers each asked for their piece themselves: the
    // command line through /proc, then words and strings one by one, eleven
    // calls an exec.)
    struct ExecStack {
        std::uint64_t sp{0};   // 0: nothing was read
        std::string bytes;     // [sp, sp + bytes.size())
        std::uint64_t pc{0};   // where the image starts
        [[nodiscard]] bool has(std::uint64_t at, std::size_t n) const noexcept {
            return sp && at >= sp && at - sp <= bytes.size() && n <= bytes.size() - (at - sp);
        }
        [[nodiscard]] bool words(std::uint64_t at, std::uint64_t* to, std::size_t n) const noexcept {
            if (!has(at, n * 8)) return false;
            std::memcpy(to, bytes.data() + (at - sp), n * 8);
            return true;
        }
        // the string at `at`, if all of it is here
        [[nodiscard]] std::optional<std::string_view> text(std::uint64_t at) const noexcept {
            if (!has(at, 1)) return std::nullopt;
            const char* const s = bytes.data() + (at - sp);
            const std::size_t room = bytes.size() - (at - sp), z = ::strnlen(s, room);
            if (z == room) return std::nullopt;
            return std::string_view{s, z};
        }
    };
    std::uint64_t exec_pc_{0};   // during on_exec_: the new image's first instruction
    // Page by page, so that the read ends where the stack does. Six pages
    // hold the vectors and strings of any ordinary environment; a longer one
    // is asked for piece by piece, as before.
    [[nodiscard]] static ExecStack read_exec_stack(::pid_t w) {
        ExecStack s;
        Regs r{};
        if (!Regs::fetch(w, r) || r.sp() == 0) return s;
        constexpr std::size_t kPages = 6;
        std::array<::iovec, kPages> there{};
        std::uint64_t at = r.sp();
        std::size_t total = 0;
        for (::iovec& v : there) {
            const std::size_t n = 4096 - (at & 4095);
            v = {reinterpret_cast<void*>(at), n};
            at += n;
            total += n;
        }
        s.bytes.resize_and_overwrite(total, [&](char* to, std::size_t n) {
            ::iovec here{to, n};
            const ::ssize_t got = ::process_vm_readv(w, &here, 1, there.data(), there.size(), 0);
            return got > 0 ? static_cast<std::size_t>(got) : std::size_t{0};
        });
        s.pc = r.pc();
        if (!s.bytes.empty()) s.sp = r.sp();
        return s;
    }
    // AT_EXECFN is the name a program was run by: "/usr/bin/ls". The kernel
    // makes it the file IT was given, and that is the loader we run programs
    // through (a path of the host's, at that). Nothing minded until a program
    // took its own name from there: uutils' coreutils, which is every `ls`
    // and `chown` of Ubuntu 26.04, said "unknown program 'ld-linux-x86-64.so'"
    // to all of them. The program's path is one of the new image's arguments
    // (which one: execfn_arg_), so the entry is pointed at that string.
    // `sp`: the new image's stack as the kernel made it (argc, argv, envp, auxv).
    void name_execfn(::pid_t w, std::uint64_t sp, const ExecStack* have = nullptr) {
        const auto it = execfn_arg_.find(host_tgid_of(w));
        if (it == execfn_arg_.end()) return;
        const std::size_t idx = it->second.arg;
        const std::string told = std::move(it->second.name);
        execfn_arg_.erase(it);
        const auto peek = [&](std::uint64_t at, std::uint64_t* to, std::size_t words) {
            if (have && have->words(at, to, words)) return true;
            ::iovec l{to, words * 8}, m{reinterpret_cast<void*>(at), words * 8};
            return ::process_vm_readv(w, &l, 1, &m, 1, 0) == static_cast<::ssize_t>(words * 8);
        };
        std::uint64_t argc = 0, prog = 0;
        if (!peek(sp, &argc, 1) || argc > (std::uint64_t{1} << 21)) return;
        if (told.empty() && (idx >= argc || !peek(sp + 8 * (1 + idx), &prog, 1) || prog == 0)) return;
        // past the environment to the auxiliary vector, a page's worth at a time
        std::uint64_t at = sp + 8 * (argc + 2);
        std::array<std::uint64_t, 64> buf{};
        for (bool in_env = true;;) {
            std::size_t n = std::min<std::size_t>(buf.size(), (4096 - (at & 4095)) / 8);
            if (n == 0) n = 1;
            // (a pair that lies across two pages: given up on, one start in
            // fourteen of anything in Ubuntu 26.04 did not know its own name)
            if (!in_env && (n &= ~std::size_t{1}) == 0) n = 2;
            if (n == 0 || at - sp > (std::uint64_t{64} << 20) || !peek(at, buf.data(), n)) return;
            std::size_t i = 0;
            if (in_env) {
                while (i < n && buf[i] != 0) ++i;
                if (i == n) { at += 8 * n; continue; }
                in_env = false;
                at += 8 * (i + 1);
                continue;               // (read again from where the vector starts: pairs)
            }
            for (; i + 1 < n; i += 2) {
                if (buf[i] == 0) return;                    // AT_NULL
                if (buf[i] == 31) {                         // AT_EXECFN
                    // The kernel keeps a copy of the vector (prctl
                    // PR_GET_AUXV, /proc/<pid>/auxv: where rustix, and so
                    // uutils, reads it), and both name the same string at the
                    // top of the stack. So the string itself is rewritten
                    // where the program's path fits in it, which it does but
                    // for a path longer than the loader's own; then the entry
                    // on the stack (what getauxval reads) is pointed at the
                    // argument instead.
                    const auto text = [&](std::uint64_t from) {
                        if (have)
                            if (const auto t = have->text(from)) return std::string{*t};
                        std::string out;
                        char c[256];
                        for (std::uint64_t p2 = from; out.size() < 4096;) {
                            const std::size_t k = std::min<std::size_t>(sizeof c, 4096 - (p2 & 4095));
                            ::iovec l{c, k}, m{reinterpret_cast<void*>(p2), k};
                            if (::process_vm_readv(w, &l, 1, &m, 1, 0) != static_cast<::ssize_t>(k)) return std::string{};
                            const std::size_t z = ::strnlen(c, k);
                            out.append(c, z);
                            if (z < k) return out;
                            p2 += k;
                        }
                        return std::string{};
                    };
                    const std::string was = text(buf[i + 1]), name = told.empty() ? text(prog) : told;
                    if (name.empty()) return;
                    if (!was.empty() && name.size() <= was.size()) {
                        ::iovec l{const_cast<char*>(name.c_str()), name.size() + 1}, m{reinterpret_cast<void*>(buf[i + 1]), name.size() + 1};
                        if (::process_vm_writev(w, &l, 1, &m, 1, 0) == static_cast<::ssize_t>(name.size() + 1)) return;
                    }
                    if (prog == 0 && (!peek(sp + 8, &prog, 1) || prog == 0)) return;    // (argv[0] is the nearest there is)
                    ::iovec l{&prog, 8}, m{reinterpret_cast<void*>(at + 8 * (i + 1)), 8};
                    (void)::process_vm_writev(w, &l, 1, &m, 1, 0);
                    return;
                }
            }
            at += 8 * n;
        }
    }
    // That argument, or where none of them is it, the name.
    struct ExecName { std::size_t arg{0}; std::string name{}; };
    std::unordered_map<::pid_t, ExecName> execfn_arg_;

    // A trapped call of w: is it one the stub makes, to run as it is? Only
    // the open of the file it was given and its last close are, whatever else
    // a tracer has made of it: the path is the host's, and nobody's to choose.
    [[nodiscard]] bool stub_call(::pid_t w, const Regs& r) {
        if (!in_stub(w)) return false;
        const abi::Sysno nr = abi::decode(kTraceeArch, r.nr());
        if (nr == abi::Sysno::openat && reg_arg(r, 2) == O_CLOEXEC) {
            for (const std::string& want : {stubbed_[w].path, stubbed_[w].prog}) {
                if (want.empty()) continue;
                std::string got(want.size() + 1, 'x');
                ::iovec l{got.data(), got.size()}, m{reinterpret_cast<void*>(reg_arg(r, 1)), got.size()};
                if (::process_vm_readv(w, &l, 1, &m, 1, 0) == static_cast<::ssize_t>(got.size()) &&
                    std::memcmp(got.data(), want.c_str(), got.size()) == 0)
                    return true;
            }
        }
        if (nr == abi::Sysno::close && reg_arg(r, 2) == LX_EXEC_STUB_NEXT && !stubbed_[w].prog.empty()) return true;
        // without a filter to let them by, the calls that need no translation
        using S = abi::Sysno;
        if (!seccomp_ && (nr == S::read || nr == S::pread64 || nr == S::mmap || nr == S::mprotect || nr == S::munmap))
            return true;
        stubbed_.erase(w);
        if (nr != abi::Sysno::close || reg_arg(r, 2) != LX_EXEC_STUB_DONE) return false;
        name_execfn(w, reg_arg(r, 3));
        if (on_exec_ && !gtr_.count(w)) {
            image_pc_ = reg_arg(r, 1);
            on_exec_(w);
            image_pc_ = 0;
        }
        return true;
    }
    // SECCOMP_MODE_STRICT can't stack on our filter in the kernel, so we
    // enforce it: the task stops on every call and anything not allowed dies.
    [[nodiscard]] bool is_strict(::pid_t w) { return !strict_tgids_.empty() && strict_tgids_.count(host_tgid_of(w)); }
    std::unordered_set<::pid_t> strict_tgids_;

public:
    // Show the dispatcher the calls the filter lets by but that touch files
    // (a fanotify group exists). Every task then stops at each call's entry,
    // where such a call is given the number of one the filter traps; the trap
    // that follows puts its own back and is served like any other. A task
    // some guest debugger traces is left to that.
    void set_watching(bool on) {
        if (!seccomp_ || on == watching_) return;
        watching_ = on;
        watched_ = true;
        late_kicks_.clear();
        if (!on) return;            // each stops once more, then runs free
        // Tasks that run free have to stop once to begin with. One in a wait
        // with a timeout would have it cut short, and how much is left nobody
        // can say; one asleep on a futex would be taken off its queue and put
        // back on the word it named, which is no longer where a requeue left
        // it, so its waker would never find it. Neither touches a file
        // meanwhile, so it is let be until it has run again.
        for (const auto& [tid, t] : tasks_) {
            if (tid == cur_ || stopped_.count(tid)) continue;
            if (const auto runs = wait_of(tid) != Wait::none ? times_run(tid) : 0) late_kicks_.push_back({tid, runs});
            else kick(tid);
        }
    }
    // The current task's fd `fd` is another socket now: have a thread of its
    // process that sleeps in a recv of the old one make the call again.
    void kick_recv(int fd) {
        const ::pid_t tg = host_tgid_of(cur_);
        for (const auto& [tid, t] : tasks_) {
            if (tid == cur_ || stopped_.count(tid) || host_tgid_of(tid) != tg) continue;
            std::ifstream f{"/proc/" + std::to_string(tid) + "/syscall"};
            std::string nr, at;
            if (!(f >> nr)) continue;
            if (nr != "running" && nr != std::to_string(SYS_recvfrom) && nr != std::to_string(SYS_recvmsg)) continue;
            if (f >> at && std::strtoull(at.c_str(), nullptr, 16) != static_cast<unsigned>(fd)) continue;
            kick(tid);
        }
    }
    // For the current call (Task::on_done).
    void set_on_done(std::function<void(std::int64_t)> f) { tasks_[cur_].on_done = std::move(f); any_on_done_ = true; }
    // Called as a task exits, its files and memory still there.
    void set_on_task_exit(std::function<void()> f) { on_task_exit_ = std::move(f); }
private:
    bool watching_{false}, watched_{false};   // now; ever
    std::function<void()> on_task_exit_;
    bool any_on_done_{false};
    // The call is over and everything about it noted: the last moment before
    // the task runs on.
    void run_on_done(::pid_t w) {
        const auto it = tasks_.find(w);
        if (it == tasks_.end() || it->second.in_call) return;
        if (it->second.on_done) {
            const auto fn = std::exchange(it->second.on_done, {});
            Regs r{};
            if (!Regs::fetch(w, r)) return;
            const ::pid_t keep = std::exchange(cur_, w);
            fn(static_cast<std::int64_t>(r.ret()));
            cur_ = keep;
        }
        if (!it->second.uring.empty()) uring_done(w, it->second);
    }
    static constexpr int kKickMark = 0x4c58eb1f;
    struct LateKick { ::pid_t tid; unsigned long long runs; };
    std::vector<LateKick> late_kicks_;
    std::chrono::steady_clock::time_point late_kicks_at_{};

    void kick(::pid_t tid) {
#if defined(__aarch64__)
        if (const auto it = tasks_.find(tid); it != tasks_.end()) {
            unsigned long long nr = 0, a0 = 0, sp = 0;
            const bool in = std::sscanf(proc_line(tid, "syscall").c_str(), "%llu %llx %*x %*x %*x %*x %*x %llx", &nr, &a0, &sp) == 3;
            it->second.kicked_sp = in ? sp : 0;
            it->second.kicked_nr = nr;
            it->second.kicked_a0 = a0;
        }
#endif
        siginfo_t si{};
        si.si_code = SI_QUEUE;
        si.si_value.sival_int = kKickMark;
        (void)::syscall(SYS_rt_tgsigqueueinfo, host_tgid_of(tid), tid, SIGSTOP, &si);
    }
    void kick_late() {
        const auto now = std::chrono::steady_clock::now();
        if (now - late_kicks_at_ < late_kick_every()) return;
        late_kicks_at_ = now;
        std::erase_if(late_kicks_, [&](LateKick& k) {
            if (!tasks_.count(k.tid)) return true;
            const auto runs = times_run(k.tid);
            if (runs == k.runs) return false;                  // asleep still
            // Woken, and asleep on a futex again: that one is as much to be
            // left alone as the first. A timed wait has only just begun.
            if (runs && wait_of(k.tid) == Wait::futex) { k.runs = runs; return false; }
            kick(k.tid);
            return true;
        });
    }
    // How often to look at the sleepers: every millisecond, and less often
    // the more there are, so that looking stays a small part of one CPU.
    [[nodiscard]] std::chrono::microseconds late_kick_every() const {
        return std::chrono::microseconds{std::max<std::size_t>(1000, late_kicks_.size() * 50)};
    }
    [[nodiscard]] static std::string proc_line(::pid_t tid, const char* leaf) {
        char path[40], line[256];
        std::snprintf(path, sizeof path, "/proc/%d/%s", static_cast<int>(tid), leaf);
        std::FILE* f = host::fopen_cloexec(path, "r");
        if (!f) return {};
        const bool got = std::fgets(line, sizeof line, f) != nullptr;
        std::fclose(f);
        return got ? line : "";
    }
    // How often it has been given a CPU; 0 if the host doesn't say.
    [[nodiscard]] static unsigned long long times_run(::pid_t tid) {
        unsigned long long n = 0;
        return std::sscanf(proc_line(tid, "schedstat").c_str(), "%*u %*u %llu", &n) == 1 ? n : 0;
    }
    // Asleep in a call a stop would change? `timed`: the kernel ends it with
    // EINTR, for all it would have gone on. `futex`: the kernel puts it back,
    // but on the word the call named. (The rest are put back as they were,
    // timeouts and all.)
    enum class Wait { none, timed, futex };
    [[nodiscard]] static Wait wait_of(::pid_t tid) {
        unsigned long long nr = 0, a[6]{};
        if (std::sscanf(proc_line(tid, "syscall").c_str(), "%llu %llx %llx %llx %llx %llx %llx", &nr, a, a + 1, a + 2,
                        a + 3, a + 4, a + 5) != 7)
            return Wait::none;
        const auto timed = [](bool yes) { return yes ? Wait::timed : Wait::none; };
        using S = abi::Sysno;
        switch (abi::decode(kTraceeArch, nr)) {
            case S::epoll_wait: case S::epoll_pwait: return timed(static_cast<int>(a[3]) >= 0);
            case S::epoll_pwait2: case S::semtimedop: case S::rt_sigtimedwait: return timed(a[3] != 0 || a[2] != 0);
            case S::io_getevents: return timed(a[4] != 0);
            case S::recvfrom: case S::recvmsg: case S::recvmmsg: case S::accept: case S::accept4:
            case S::connect: case S::sendto: case S::sendmsg: case S::sendmmsg: return Wait::timed;
            case S::futex: {
                const auto op = a[1] & 0x7f;   // WAIT, WAIT_BITSET, WAIT_REQUEUE_PI
                return op == 0 || op == 9 || op == 11 ? Wait::futex : Wait::none;
            }
            case S::futex_wait: case S::futex_waitv: return Wait::futex;
            default: return Wait::none;
        }
    }
    // The SIGSTOP set_watching sends a task that runs free: only the stop is
    // wanted, the signal is never delivered.
    [[nodiscard]] static bool is_kick(int sig, const siginfo_t& si) noexcept {
        return sig == SIGSTOP && si.si_code == SI_QUEUE && si.si_value.sival_int == kKickMark;
    }
    [[nodiscard]] static bool is_kick(::pid_t w, int sig) {
        siginfo_t si{};
        return sig == SIGSTOP && ::ptrace(PTRACE_GETSIGINFO, w, 0, &si) == 0 && is_kick(sig, si);
    }
    [[nodiscard]] static constexpr bool touches_files(abi::Sysno sc) noexcept {
        using S = abi::Sysno;
        switch (sc) {
            case S::read: case S::readv: case S::pread64: case S::preadv: case S::preadv2:
            case S::write: case S::writev: case S::pwrite64: case S::pwritev: case S::pwritev2:
            case S::sendfile: case S::copy_file_range: case S::splice: case S::fallocate: case S::ftruncate:
            case S::close_range:
            case S::sendto:      // without an address: to a socket some bpf program filters?
                return true;
            default: return false;
        }
    }
    void task_exits(::pid_t w) {
        robust_on_exit(w);
        note_pidfd_of(w);
        if (!watching_ || !on_task_exit_) return;
        const ::pid_t keep = std::exchange(cur_, w);
        on_task_exit_();
        cur_ = keep;
    }

public:

    // Resume after a fork/exec EVENT stop. If the task is still inside a
    // syscall WE are servicing (clone/fork/execve), it owes us its EXIT stop,
    // so step to it with PTRACE_SYSCALL even under seccomp; otherwise run free.
    void resume_after_event(::pid_t w) {
        bool in_call = false;
        if (auto it = tasks_.find(w); it != tasks_.end()) in_call = it->second.in_call;
        if (seccomp_ && in_call) ::ptrace(PTRACE_SYSCALL, w, 0, 0);
        else                     resume_run(w, 0);
    }

    // VIRTUALIZE: neutralize the syscall now; write `ret` into RAX at exit.
    [[nodiscard]] Status resume(std::int64_t ret) {
        Task& t = tasks_[cur_];
        Regs r = t.regs;
        r.skip_call();
        if (seccomp_) {
            // One stop, not two. At a PTRACE_EVENT_SECCOMP stop,
            // orig_rax = -1 skips the call and the kernel returns whatever we
            // leave in rax (seccomp(2), SECCOMP_RET_TRACE). The old path
            // stepped to the syscall EXIT just to write rax there: 7 ptrace
            // calls and 2 waits per answered syscall, measured. Now 3 and 1.
            r.set_ret(static_cast<std::int64_t>(ret));
            if (!store_and_skip(r)) return err(Errno::eio);
            t.action = Action::none;
            sys_done(cur_, /*kernel_owes_exit=*/true);
            const int sig = t.pending_sig;
            t.pending_sig = 0;
            resume_run(cur_, sig);
            return ok();
        }
        // PTRACE_SYSCALL fallback (no seccomp): at an ordinary entry stop the
        // kernel still owes us the exit stop, so write rax there.
        if (!store_and_skip(r)) return err(Errno::eio);
        t.action = Action::set_ret;
        t.ret = ret;
        // A one-shot PTRACE_SYSCALL runs the (neutralized) call to its EXIT
        // stop, where finalize_exit writes `ret` into RAX. This is correct
        // under BOTH drive modes: from a seccomp-event entry stop or an
        // ordinary syscall-entry stop, PTRACE_SYSCALL always halts at the
        // matching exit. After finalize we return to the free-running CONT.
        ::ptrace(PTRACE_SYSCALL, cur_, 0, 0);
        return ok();
    }

    // Write the answer back and neutralize the call.
    //
    // Writing the general registers is only HALF of neutralizing a syscall.
    // On aarch64 the kernel latches the syscall number before the tracer
    // stop, so x8 is advisory by then and the original call still runs --
    // NT_ARM_SYSTEM_CALL is the register set that actually selects it. Both
    // steps, in order, in one place, because doing the store without the
    // commit silently runs the syscall we meant to answer ourselves (seen as
    // a virtualized uname returning EFAULT: the handler's reply was
    // overwritten by the real one).
    //
    // Returns false only on a REAL failure: a tracee that has already died is
    // not one. A guest that signals itself fatally -- kill(getpid(), SIGKILL),
    // which is what a crashing child or an OOM kill looks like -- is gone by
    // the time we resume it, so ptrace answers ESRCH. Treating that as a
    // failure aborted the whole runtime with "runtime error 5": one guest
    // process dying took linuxity and every sibling with it. The death is
    // observed as an ordinary reap by next() on a later iteration, exactly
    // like any other fatal signal.
    [[nodiscard]] bool store_and_skip(const Regs& r) const {
        if (r.store(cur_) && r.commit_skip(cur_)) return true;
        return errno == ESRCH;        // already gone: nothing to write to
    }

    // FORWARD: let the host kernel run this syscall in the task. We report the
    // result asynchronously as 0 (the loop doesn't need it for a plain
    // forward); the real value lands in the guest's RAX by the kernel itself.
    // A one-shot PTRACE_SYSCALL steps to the EXIT stop so finalize_exit can
    // translate a returned host pid (fork/wait) to a guest pid before the
    // guest reads it -- but only for the calls that need it, see below.
    // Does a FORWARDED syscall still owe us its EXIT stop? True exactly when
    // finalize_exit has something to do there -- translating a returned host
    // pid, or rewriting waitid's si_pid. Derived from returns_pid, the SSOT
    // for the pid-returning set, so adding a syscall there cannot forget this.
    //
    // Everything else (read, close, lgetxattr, getdents64, ...) gets nothing
    // from the exit stop, and that stop is not free: it is a wait4 and a pair
    // of context switches. A plain forward is the most common fate there is --
    // lgetxattr, close and getdents64 alone are 77K of the 150K traps in one
    // `ls -lR /usr/include`.
    [[nodiscard]] static bool owes_exit_stop(unsigned long long nr) {
        const auto s = abi::decode(kTraceeArch, nr);
        return returns_pid(nr) || s == abi::Sysno::waitid || s == abi::Sysno::rt_sigtimedwait ||
               s == abi::Sysno::getsockname || s == abi::Sysno::getpeername ||
               (s == abi::Sysno::recvfrom && kernel::dns_proxy_port() != 0);
    }

    // fcntl(F_GETLK) fills struct flock's l_pid with the HOST pid of the
    // lock holder, and SO_PEERCRED's ucred holds a host pid/uid/gid. Both
    // need their exit stop to be put in the guest's terms.
    static constexpr std::uint64_t kFGetLk = 5;
    [[nodiscard]] static bool is_getlk(const Regs& r) {
        return abi::decode(kTraceeArch, r.nr()) == abi::Sysno::fcntl &&
               r.arg(1) == kFGetLk && r.arg(2) != 0;
    }
    [[nodiscard]] static bool is_peercred(const Regs& r) {
        return abi::decode(kTraceeArch, r.nr()) == abi::Sysno::getsockopt &&
               r.arg(1) == 1 /*SOL_SOCKET*/ && r.arg(2) == 17 /*SO_PEERCRED*/ &&
               r.arg(3) != 0;
    }
    [[nodiscard]] bool needs_out_fixup(const Regs& r, ::pid_t w = -1) const {
        return is_getlk(r) || is_peercred(r) || is_recv_creds(r, w) || ipc_pid_field(r) != 0 ||
               recvmsg_name(r, w > 0 ? w : cur_) != 0;
    }
    // Where a recvmsg puts the sender's address, when the DNS forwarder runs
    // (dns_proxy.hpp) and one is wanted; else 0. musl's resolver asks this
    // way, and takes an answer only from the very address and port it asked.
    [[nodiscard]] static std::uint64_t recvmsg_name(const Regs& r, ::pid_t w) {
        if (!kernel::dns_proxy_port() || abi::decode(kTraceeArch, r.nr()) != abi::Sysno::recvmsg || r.arg(1) == 0)
            return 0;
        errno = 0;
        const long at = ::ptrace(PTRACE_PEEKDATA, w, reinterpret_cast<void*>(r.arg(1)), 0);
        return errno == 0 ? static_cast<std::uint64_t>(at) : 0;
    }
    // An answer from the DNS forwarder reads back as from port 53: `sa` is
    // the address task `w` just got.
    static void name_dns_reply(::pid_t w, std::uint64_t sa) {
        const std::uint16_t port = kernel::dns_proxy_port();
        if (!port || !sa) return;
        errno = 0;
        const long word = ::ptrace(PTRACE_PEEKDATA, w, reinterpret_cast<void*>(sa), 0);
        if (errno != 0) return;
        const auto u = static_cast<std::uint64_t>(word);
        const std::uint16_t fam = static_cast<std::uint16_t>(u & 0xffff);
        const std::uint16_t p_be = static_cast<std::uint16_t>((u >> 16) & 0xffff);
        const std::uint16_t p = static_cast<std::uint16_t>((p_be >> 8) | (p_be << 8));
        const std::uint32_t a = static_cast<std::uint32_t>(u >> 32);
        std::uint32_t want = 0;
        std::memcpy(&want, kernel::kDnsGuestAddr.data(), 4);
        if (fam == AF_INET && p == port && a == want) {
            const std::uint64_t nw = (u & ~0xffff0000ull) | (std::uint64_t{0x3500} << 16);
            ::ptrace(PTRACE_POKEDATA, w, reinterpret_cast<void*>(sa), reinterpret_cast<void*>(nw));
        }
    }
    // SysV IPC answers that carry host pids: the *ctl stat structs (msg
    // lspid/lrpid at 96/100, shm cpid/lpid at 80/84) and semctl(GETPID)'s
    // return. Returns 1 msg, 2 shm, 3 GETPID, 0 none. Only seen when the
    // host has SysV IPC (otherwise linuxity answers these itself).
    [[nodiscard]] static int ipc_pid_field(const Regs& r) {
        const auto sc = abi::decode(kTraceeArch, r.nr());
        const auto cmd = r.arg(sc == abi::Sysno::semctl ? 2 : 1) & ~0x100ull;
        if (sc == abi::Sysno::msgctl && (cmd == 2 || cmd == 11 || cmd == 13) && r.arg(2)) return 1;
        if (sc == abi::Sysno::shmctl && (cmd == 2 || cmd == 13 || cmd == 15) && r.arg(2)) return 2;
        if (sc == abi::Sysno::semctl && cmd == 11) return 3;
        return 0;
    }
    // A host pid as the calling guest names it; 0 when it isn't a guest's.
    // A child the parent hears about in SIGCHLD, by the parent's numbering.
    [[nodiscard]] std::int32_t chld_gpid(::pid_t parent, std::int32_t host) {
        if (host_pids_) return host;
        return guest_view_of_host(parent, host);
    }
    // A host pid as the calling guest names it; 0 when it isn't a guest's.
    [[nodiscard]] std::int32_t guest_view_of_host(::pid_t w, std::int32_t host) {
        if (host <= 0) return 0;
        const std::int32_t g = known_gpid_of(host);
        if (g <= 0) return 0;
        const std::int32_t l = local_pid(known_gpid_of(host_tgid_of(w)), g);
        return l > 0 ? l : 0;
    }
    void translate_ipc_pids(::pid_t w, Regs& r) {
        const int kind = ipc_pid_field(r);
        const auto ret = static_cast<long long>(r.ret());
        if (ret < 0) return;
        if (kind == 3) {
            r.set_ret(guest_view_of_host(w, static_cast<std::int32_t>(ret)));
            (void)r.store(w);
            return;
        }
        const std::uint64_t at = r.arg(2) + (kind == 1 ? 96 : 80);
        errno = 0;
        const long word = ::ptrace(PTRACE_PEEKDATA, w, reinterpret_cast<void*>(at), 0);
        if (errno) return;
        const auto a = static_cast<std::int32_t>(static_cast<std::uint32_t>(word));
        const auto b = static_cast<std::int32_t>(static_cast<std::uint64_t>(word) >> 32);
        const auto na = static_cast<std::uint32_t>(guest_view_of_host(w, a));
        const auto nb = static_cast<std::uint32_t>(guest_view_of_host(w, b));
        const auto nw = static_cast<std::uint64_t>(na) | (static_cast<std::uint64_t>(nb) << 32);
        ::ptrace(PTRACE_POKEDATA, w, reinterpret_cast<void*>(at), reinterpret_cast<void*>(nw));
    }
    // `w` is the task the registers belong to; at an exit stop that is not
    // necessarily cur_ any more.
    [[nodiscard]] bool is_recv_creds(const Regs& r, ::pid_t w = -1) const {
        if (abi::decode(kTraceeArch, r.nr()) != abi::Sysno::recvmsg || r.arg(1) == 0) return false;
        errno = 0;
        const long ctllen = ::ptrace(PTRACE_PEEKDATA, w > 0 ? w : cur_,
                                     reinterpret_cast<void*>(r.arg(1) + 40), 0);
        return errno == 0 && ctllen >= 28;
    }

    // recvmsg: SCM_CREDENTIALS from a peer in the tree comes back as the
    // host's {pid, uid, gid}; restate it as the guest sees that process.
    void translate_recv_creds(::pid_t w, const Regs& r) {
        if (static_cast<long long>(r.ret()) < 0) return;
        auto peek = [&](std::uint64_t a, std::uint64_t& out) {
            errno = 0;
            const long v = ::ptrace(PTRACE_PEEKDATA, w, reinterpret_cast<void*>(a), 0);
            if (errno) return false;
            out = static_cast<std::uint64_t>(v);
            return true;
        };
        const std::uint64_t msg = r.arg(1);
        std::uint64_t ctl = 0, ctllen = 0;
        if (!peek(msg + 32, ctl) || !peek(msg + 40, ctllen) || !ctl) return;
        std::uint64_t off = 0;
        while (off + 16 <= ctllen) {
            std::uint64_t len = 0, lt = 0;
            if (!peek(ctl + off, len) || !peek(ctl + off + 8, lt) || len < 16) return;
            const auto level = static_cast<std::uint32_t>(lt), type = static_cast<std::uint32_t>(lt >> 32);
            if (level == 1 && type == 2 && len >= 28) {
                const std::uint64_t at = ctl + off + 16;
                std::uint64_t w0 = 0, w1 = 0;
                if (!peek(at, w0) || !peek(at + 8, w1)) return;
                const auto hp = static_cast<::pid_t>(static_cast<std::uint32_t>(w0));
                const std::int32_t g = known_gpid_of(hp);
                if (g <= 0) return;
                const std::int32_t viewer = known_gpid_of(host_tgid_of(w));
                const auto ids = guest_ids_of_ ? guest_ids_of_(viewer, g) : std::pair<std::uint32_t, std::uint32_t>{0, 0};
                const std::uint64_t n0 = static_cast<std::uint32_t>(local_pid(viewer, g)) | (static_cast<std::uint64_t>(ids.first) << 32);
                const std::uint64_t n1 = (w1 & ~0xffffffffull) | ids.second;
                ::ptrace(PTRACE_POKEDATA, w, reinterpret_cast<void*>(at), reinterpret_cast<void*>(n0));
                ::ptrace(PTRACE_POKEDATA, w, reinterpret_cast<void*>(at + 8), reinterpret_cast<void*>(n1));
            }
            off += (len + 7) & ~std::uint64_t{7};
        }
    }

    // The guest {uid, gid} of a guest pid, as another one sees them, for restating credentials the
    // host passes along (SCM_CREDENTIALS, SO_PEERCRED).
    void set_guest_ids(std::function<std::pair<std::uint32_t, std::uint32_t>(std::int32_t, std::int32_t)> f) {
        guest_ids_of_ = std::move(f);
    }
    // How guest process `viewer` numbers global guest pid `pid` (its pid
    // namespace), and the reverse. Unset means one flat namespace.
    void set_pid_view(std::function<std::int32_t(std::int32_t, std::int32_t)> to_local,
                      std::function<std::int32_t(std::int32_t, std::int32_t)> to_global) {
        pid_to_local_ = std::move(to_local);
        pid_to_global_ = std::move(to_global);
    }
    // Is guest process `g` the init of a pid namespace of its own?
    void set_ns_init(std::function<bool(std::int32_t)> f) { ns_init_ = std::move(f); }
    // A pid namespace ends with its init: whatever it leaves behind is killed
    // (the kernel's zap_pid_ns_processes). At once, here: what is left may
    // never make another call for anyone to notice by. They are its
    // descendants, the orphans it adopted among them.
    void end_pid_ns_of(std::int32_t g) {
        if (host_pids_ || !ns_init_ || !ns_init_(g)) return;
        std::vector<::pid_t> left;
        // gpid_ keeps the dead too (see next()): only what is still ours
        for (const auto& [tid, gp] : gpid_)
            if (gp != g && tasks_.count(tid) && descends_from(gp, g)) left.push_back(tid);
        for (const ::pid_t tid : left) (void)::kill(tid, SIGKILL);
    }
    [[nodiscard]] std::int32_t local_pid(std::int32_t viewer, std::int32_t pid) const {
        return pid_to_local_ && pid > 0 ? pid_to_local_(viewer, pid) : pid;
    }
    [[nodiscard]] std::int32_t global_pid(std::int32_t viewer, std::int32_t pid) const {
        return pid_to_global_ && pid > 0 ? pid_to_global_(viewer, pid) : pid;
    }
    // the guest pid a host pid had, even once it has exited; 0 if never ours
    [[nodiscard]] std::int32_t guest_pid_of_host(::pid_t host) const { return known_gpid_of(host); }
    // Has guest process `g` a handler of its own for `signum`? The
    // dispositions are the host process's, so the host's /proc says.
    [[nodiscard]] bool signal_caught(std::int32_t g, std::int32_t signum) const {
        const ::pid_t tid = host_tid_of(g);
        if (tid <= 0 || signum < 1 || signum > 64) return false;
        return (caught_by(tid) >> (signum - 1)) & 1;
    }

    // struct ucred {pid, uid, gid}. A peer in the guest tree is a guest
    // process, so it's root like every guest; one outside shows pid 0.
    void translate_peercred(::pid_t w, const Regs& r) {
        if (static_cast<long long>(r.ret()) != 0) return;
        const std::uint64_t at = r.arg(3);
        errno = 0;
        const long w0 = ::ptrace(PTRACE_PEEKDATA, w, reinterpret_cast<void*>(at), 0);
        const long w1 = ::ptrace(PTRACE_PEEKDATA, w, reinterpret_cast<void*>(at + 8), 0);
        if (errno != 0) return;
        const auto host = static_cast<std::int32_t>(static_cast<std::uint32_t>(w0));
        std::int32_t g = host > 0 ? known_gpid_of(host) : 0;
        // a child that connected before its fork event was processed (the
        // no-seccomp test mode makes this race easy to hit) is still one
        // we trace: give it its pid now, as the fork event would
        if (g <= 0 && host > 0 && tasks_.count(host)) g = gpid_of(host);
        if (g <= 0) return;   // not ours: leave the host's answer alone
        const std::int32_t viewer = known_gpid_of(host_tgid_of(w));
        const auto ids = guest_ids_of_ ? guest_ids_of_(viewer, g) : std::pair<std::uint32_t, std::uint32_t>{0, 0};
        const auto n0 = static_cast<std::uint64_t>(static_cast<std::uint32_t>(local_pid(viewer, g))) |
                        (static_cast<std::uint64_t>(ids.first) << 32);
        const auto n1 = (static_cast<std::uint64_t>(w1) & ~0xffffffffull) | ids.second;
        ::ptrace(PTRACE_POKEDATA, w, reinterpret_cast<void*>(at), reinterpret_cast<void*>(n0));
        ::ptrace(PTRACE_POKEDATA, w, reinterpret_cast<void*>(at + 8), reinterpret_cast<void*>(n1));
    }

    // l_pid sits at offset 24 of struct flock on x86-64 and aarch64. A
    // holder outside the guest tree shows as 0, like a pid namespace.
    void translate_getlk(::pid_t w, const Regs& r) {
        if (static_cast<long long>(r.ret()) != 0) return;
        const std::uint64_t at = r.arg(2) + 24;
        errno = 0;
        // no conflicting lock: l_type is F_UNLCK (2) and the kernel left the
        // rest, the caller's own l_pid included, as it was
        const long type = ::ptrace(PTRACE_PEEKDATA, w, reinterpret_cast<void*>(r.arg(2)), 0);
        if (errno != 0 || (type & 0xffff) == 2) return;
        const long word = ::ptrace(PTRACE_PEEKDATA, w, reinterpret_cast<void*>(at), 0);
        if (errno != 0) return;
        const auto host = static_cast<std::int32_t>(static_cast<std::uint32_t>(word));
        if (host <= 0) return;
        auto uw = static_cast<std::uint64_t>(word);
        uw = (uw & ~0xffffffffull) | static_cast<std::uint32_t>(known_gpid_of(host));
        ::ptrace(PTRACE_POKEDATA, w, reinterpret_cast<void*>(at), reinterpret_cast<void*>(uw));
    }

    // Forward, and run `then` at the call's exit stop. Unlike forward_sync
    // the tracer keeps serving other tasks while the call runs, so it suits
    // calls that may block (a socket waiting for its peer).
    [[nodiscard]] Result<std::int64_t> forward_then(std::function<void(std::int64_t)> then) {
        tasks_[cur_].on_exit = std::move(then);
        return forward();
    }

    [[nodiscard]] Result<std::int64_t> forward() {
        Task& t = tasks_[cur_];
        t.action = Action::none;
        // Under seccomp a call with no exit work can run FREE to its next
        // filtered syscall instead of stopping again at this one's exit.
        //
        // Only when nothing is owed. A blanket CONT here broke two things at
        // once: fork handed the guest a raw HOST pid (run_pid_namespace caught
        // it as fork-ret != child-getpid) and the two drive modes diverged
        // (run_seccomp, 15 vs 0). The exit stop is where that translation
        // happens, so skipping it is only safe per-syscall.
        if (seccomp_ && !owes_exit_stop(t.regs.nr()) && !needs_out_fixup(t.regs) && !t.on_exit && !t.on_done &&
            t.uring.empty() && !gt_wants_exit(cur_) && !args_rewritten(t)) {
            sys_done(cur_);
            resume_run(cur_, 0);
            return ok(std::int64_t{0});
        }
        t.forwarded = true;
        ::ptrace(PTRACE_SYSCALL, cur_, 0, 0);   // run the real syscall to exit
        return ok(std::int64_t{0});
    }

    // Did the entry translation change an argument? The guest gets its own
    // registers back at the exit: a syscall leaves them as they were.
    [[nodiscard]] static bool args_rewritten(const Task& t) noexcept {
        for (int k = 0; k < 6; ++k)
            if (t.regs.arg(k) != t.guest_regs.arg(k)) return true;
        return false;
    }
    // ...which is this: `r`, the task's registers at the exit of a call we
    // ran with other arguments (a path of the host's, a pid of the host's),
    // gets the guest's again. The kernel leaves every register but the
    // result's as it found it, and compiled code counts on that: a path still
    // in rdi after open() was the host's, in the scratch under the stack.
    // True if any moved. (aarch64 has the result where the first one was.
    // And not after an exec that went through: those are the new program's.)
    [[nodiscard]] static bool give_back(const Task& t, Regs& r) noexcept {
        if (r.pc() != t.guest_regs.pc()) return false;
        bool moved = false;
        for (int k = kTraceeArch == abi::Arch::aarch64 ? 1 : 0; k < 6; ++k)
            if (r.arg(k) != t.guest_regs.arg(k)) { r.set_arg(k, t.guest_regs.arg(k)); moved = true; }
        return moved;
    }

    // Like forward(), but SYNCHRONOUS: step the syscall to its EXIT stop and
    // return the kernel's real result (rax). Used for dup/dup2/dup3/fcntl,
    // whose returned fd we must observe to mirror the source fd's path/dir
    // binding onto the new fd. Safe because these calls never block on a
    // sibling. `post_exit` runs while the task is still stopped at exit.
    [[nodiscard]] Result<std::int64_t> forward_sync(
            std::function<void(std::int64_t)> post_exit = {}) {
        Task& t = tasks_[cur_];
        t.action = Action::none;
        if (!step_to_exit(cur_)) return ok(std::int64_t{-1});   // task exited
        Regs rr{};
        (void)Regs::fetch(cur_, rr);
        std::int64_t ret = static_cast<std::int64_t>(rr.ret());
        sys_done(cur_);
        if (post_exit) post_exit(ret);
        resume_task(cur_);
        return ok(ret);
    }

    // Run the real call for its host side effect (setsid, TIOCSCTTY), then
    // overwrite its result with `ret`, the guest's answer. These never block.
    [[nodiscard]] Result<std::int64_t> forward_sync_then_set(std::int64_t ret) {
        return forward_sync([this, ret](std::int64_t) { set_ret_now(ret); });
    }

    // Make the current task wait `ns` in the kernel (ppoll on no fds), then
    // run the syscall it trapped on again from scratch, so the dispatcher
    // sees it afresh. For an open that has to block on another guest task.
    // A signal ends the wait early and is handled on the way out; the call
    // then runs again, as with SA_RESTART. Ctrl-C still kills.
    // Run a few syscalls INSIDE the current task, in place of the one it
    // trapped on, and return the last one's result as that call's. Used
    // where only the guest itself can make the thing (a shared mapping in
    // its address space): each step is (sysno, 6 args); an arg of
    // kPrevRet is replaced by the previous step's return value. A step
    // failing stops the chain and its error is returned. `strings` are
    // poked onto the task's stack first; kStr0 + i in an arg names the i-th.
    static constexpr std::uint64_t kPrevRet = 0xfeedfacecafe0001ull;
    static constexpr std::uint64_t kStr0    = 0xfeedfacecafe0100ull;
    static constexpr std::uint64_t kStepRet = 0xfeedfacecafe0200ull;   // + step index
    struct GuestCall { abi::Sysno nr; std::array<std::uint64_t, 6> a; };

    // Run setup calls inside the current task, then put it back exactly as
    // it trapped and run the trapped call again from its instruction. Its
    // results come back in order (a negative one stops the chain), and
    // `between` runs after the chain with the task still stopped (to write
    // into what the chain made). Used by the in-guest handler to map its region
    // and patch a site: the guest's own call then takes the patched route.
    // False only if the task died.
    [[nodiscard]] bool inject_then_retry(const std::vector<GuestCall>& calls,
                                         std::vector<std::int64_t>& rets,
                                         const std::function<void(const std::vector<std::int64_t>&)>& between = {}) {
        Task& t = tasks_[cur_];
        const Regs entry = t.regs;          // the guest's own registers
        rets.clear();
        bool alive = true;
        for (std::size_t i = 0; i < calls.size(); ++i) {
            Regs r = entry;
            for (int k = 0; k < 6; ++k) {
                std::uint64_t v = calls[i].a[static_cast<std::size_t>(k)];
                if (v >= kStepRet && v < kStepRet + rets.size()) v = static_cast<std::uint64_t>(rets[v - kStepRet]);
                r.set_arg(k, v);
            }
            r.set_nr(encode(kTraceeArch, calls[i].nr));
            if (!r.store(cur_) || !r.commit_nr(cur_)) { alive = Regs::fetch(cur_, r); break; }
            if (!step_to_exit(cur_)) return false;
            Regs after{};
            (void)Regs::fetch(cur_, after);
            const auto ret = static_cast<std::int64_t>(after.ret());
            rets.push_back(ret);
            const bool stop = ret < 0 && ret >= -4095;
            if (i + 1 < calls.size() && !stop) {
                Regs again = after;
                again.rewind_to_syscall();
                (void)again.store(cur_);
                if (!step_to_entry(cur_)) return false;
            }
            if (stop) break;
        }
        if (!alive) return true;
        if (between) between(rets);
        // Back to the guest's own syscall instruction with its own registers,
        // so it runs again (now down the patched route, or trapping again).
        Regs back = entry;
        if (!calls.empty()) {
            // at an exit stop the pc is past the instruction
            back.rewind_to_syscall();
        } else {
            // still at the entry stop: skip this run, then rewind at its exit
            back.skip_call();
            back.set_ret(-static_cast<std::int64_t>(EINTR));
            if (!store_and_skip(back)) return true;
            if (!step_to_exit(cur_)) return false;
            back = entry;
            back.rewind_to_syscall();
        }
        (void)back.store(cur_);
        t.regs = entry;
        sys_done(cur_);
        t.action = Action::none;
        resume_task(cur_);
        return true;
    }
    [[nodiscard]] Result<std::int64_t> run_in_guest(const std::vector<GuestCall>& calls,
                                                    const std::vector<std::string>& strings = {},
                                                    int result_of = -1, std::int64_t retry_if_zero_ns = 0,
                                                    bool echild_is_zero = false) {
        Task& t = tasks_[cur_];
        const Regs entry = t.regs;
        // scratch for the strings, well below the red zone
        std::vector<std::uint64_t> saddr;
        std::uint64_t at = (entry.sp() - 512) & ~std::uint64_t{15};
        for (const auto& s : strings) {
            std::string z = s;
            z.push_back('\0');
            at = (at - z.size()) & ~std::uint64_t{15};
            if (!poke_scratch(at, z)) return err<std::int64_t>(Errno::efault);
            saddr.push_back(at);
        }
        std::int64_t prev = 0;
        std::vector<std::int64_t> rets;
        for (std::size_t i = 0; i < calls.size(); ++i) {
            Regs r = entry;
            for (int k = 0; k < 6; ++k) {
                std::uint64_t v = calls[i].a[static_cast<std::size_t>(k)];
                if (v == kPrevRet) v = static_cast<std::uint64_t>(prev);
                else if (v >= kStr0 && v < kStr0 + saddr.size()) v = saddr[v - kStr0];
                else if (v >= kStepRet && v < kStepRet + rets.size()) v = static_cast<std::uint64_t>(rets[v - kStepRet]);
                r.set_arg(k, v);
            }
            r.set_nr(encode(kTraceeArch, calls[i].nr));
            if (calls[i].nr == abi::Sysno::mmap && (calls[i].a[3] & 1 /*MAP_SHARED*/)) exit_stop(cur_, true);
            if (!r.store(cur_) || !r.commit_nr(cur_)) return err<std::int64_t>(Errno::eio);
            if (!step_to_exit(cur_)) return ok(std::int64_t{-1});   // task died
            Regs after{};
            (void)Regs::fetch(cur_, after);
            prev = static_cast<std::int64_t>(after.ret());
            // a real wait4 here reports a host pid; the guest gets its own
            if (calls[i].nr == abi::Sysno::wait4 && prev > 0) {
                const std::int32_t g = known_gpid_of(static_cast<::pid_t>(prev));
                zombies_due_.push_back(g);
                const std::int32_t l = local_pid(known_gpid_of(host_tgid_of(cur_)), g);
                prev = l > 0 ? l : g;
            }
            rets.push_back(prev);
            if (i + 1 < calls.size()) {
                if (prev < 0 && prev >= -4095 && !finish_) break;   // a step failed
                // back to the syscall instruction to run the next step; the
                // pc is the kernel's (past the svc), the args are set below
                Regs again = after;
                again.rewind_to_syscall();
                (void)again.store(cur_);
                if (!step_to_entry(cur_)) return ok(std::int64_t{-1});
            }
        }
        // the original call's registers, with the chain's answer: the chosen
        // step's result, or a failing step's error
        const bool failed = prev < 0 && prev >= -4095;
        if (!failed && result_of >= 0 && static_cast<std::size_t>(result_of) < rets.size())
            prev = rets[static_cast<std::size_t>(result_of)];
        if (echild_is_zero && prev == -ECHILD) prev = 0;
        if (prev == 0 && retry_if_zero_ns > 0) {
            // nothing yet: back to the guest's own call, wait, run it again
            Regs again{};
            (void)Regs::fetch(cur_, again);
            again.rewind_to_syscall();
            (void)again.store(cur_);
            if (!step_to_entry(cur_)) return ok(std::int64_t{-1});
            Regs orig = entry;
            (void)orig.store(cur_);
            t.regs = entry;
            if (auto st = wait_then_retry(retry_if_zero_ns); !st) return err<std::int64_t>(st.error());
            return ok(std::int64_t{0});
        }
        if (finish_) prev = std::exchange(finish_, {})(rets);
        Regs out{};
        (void)Regs::fetch(cur_, out);
        Regs keep = entry;
        for (int k = 0; k < 6; ++k) out.set_arg(k, keep.arg(k));
        out.set_ret(prev);
        (void)out.store(cur_);
        // still stopped: fill what the chain made before the guest uses it
        if (before_resume_) std::exchange(before_resume_, {})(prev);
        sys_done(cur_);
        t.action = Action::none;
        resume_task(cur_);
        return ok(prev);
    }
    // Run once by the next run_in_guest, with its result, before the task
    // resumes.
    void set_before_resume(std::function<void(std::int64_t)> f) { before_resume_ = std::move(f); }
    // The same for GuestCalls::finish.
    void set_finish(std::function<std::int64_t(const std::vector<std::int64_t>&)> f) { finish_ = std::move(f); }
    // Bytes the NEXT redirect hands the host through pointer arg `arg`
    // (openat2's open_how with resolve cleared). One-shot.
    void set_arg_blob(int arg, std::string bytes) { blob_arg_ = arg; blob_ = std::move(bytes); }

    // Poke the pending blob below `floor` and point its arg at it. Returns
    // the guest's own pointer for that arg, or nothing if there was no blob.
    [[nodiscard]] std::optional<std::pair<int, std::uint64_t>> place_blob(Regs& r, std::uint64_t floor) {
        if (blob_arg_ < 0) return std::nullopt;
        const int arg = std::exchange(blob_arg_, -1);
        const std::string bytes = std::exchange(blob_, {});
        const std::uint64_t at = (floor - 256 - bytes.size() - 1) & ~std::uint64_t{15};
        if (!poke_path(at, bytes, /*dead_scratch=*/true)) return std::nullopt;
        const std::uint64_t old = r.arg(arg);
        set_arg(r, arg, at);
        return std::pair{arg, old};
    }
    void drop_blob() noexcept { blob_arg_ = -1; blob_.clear(); }

    [[nodiscard]] std::uint64_t stack_pointer() const {
        const auto it = tasks_.find(cur_);
        return it == tasks_.end() ? 0 : it->second.regs.sp();
    }
    // Virtualize::wait_call: `nr` in place of the task's own call, not waited
    // for here. A wakeup, a changed word or a signal runs the task's own again.
    // `any`: so does success, and a signal interrupts it (Virtualize::wait_any).
    [[nodiscard]] Status call_then_retry(const abi::Virtualize::WaitCall& c, bool any = false) {
        Task& t = tasks_[cur_];
        Regs r = t.regs;
        std::uint64_t words = 0;
        for (int k = 0; k < 6; ++k) {
            std::uint64_t v = c.a[static_cast<std::size_t>(k)];
            if (const std::uint64_t i = v - c.word(0); i < c.words.size()) {
                if (!words) {
                    words = (t.regs.sp() - 256 - sizeof c.words - 8) & ~std::uint64_t{15};
                    std::string raw(sizeof c.words, '\0');
                    std::memcpy(raw.data(), c.words.data(), raw.size());
                    if (!poke_scratch(words, raw)) return err(Errno::efault);
                }
                v = words + i * 8;
            }
            r.set_arg(k, v);
        }
        r.set_nr(encode(kTraceeArch, c.nr));
        if (!r.store(cur_) || !r.commit_nr(cur_)) return err(Errno::eio);
        t.action = Action::none;
        t.on_exit = [w = cur_, own = t.guest_regs, any](std::int64_t ret) {
            Regs back = own;
            const bool restart = !any && ret <= -512 && ret >= -516;   // ERESTART*
            if ((any && ret > 0) || ret == 0 || ret == -EAGAIN || ret == -EINTR || restart) back.rewind_to_syscall();
            else back.set_ret(ret == -514 ? -512 : ret);   // a ppoll's ERESTARTNOHAND: ERESTARTSYS for what it stands for
            (void)back.store(w);
        };
        ::ptrace(PTRACE_SYSCALL, cur_, 0, 0);
        return ok();
    }

    // A task is about to exit. The kernel goes through the robust futexes it
    // still holds, marks the ones whose word has its tid OWNER_DIED and wakes
    // a waiter -- but the words have the guest's tid. Put the host's in, and
    // leave the rest to it. (Someone may be setting WAITERS as we write; then
    // its wait finds the word changed, and it looks again.)
    void robust_on_exit(::pid_t w) {
        if (host_pids_) return;
        std::uint64_t head = 0;
        std::size_t len = 0;
        if (::syscall(SYS_get_robust_list, w, &head, &len) != 0 || !head) return;
        const auto get = [w](std::uint64_t at, void* to, std::size_t n) {
            ::iovec l{to, n}, r{reinterpret_cast<void*>(at), n};
            return ::process_vm_readv(w, &l, 1, &r, 1, 0) == static_cast<ssize_t>(n);
        };
        const auto put = [w](std::uint64_t at, const void* from, std::size_t n) {
            ::iovec l{const_cast<void*>(from), n}, r{reinterpret_cast<void*>(at), n};
            return ::process_vm_writev(w, &l, 1, &r, 1, 0) == static_cast<ssize_t>(n);
        };
        struct { std::uint64_t next; std::int64_t offset; std::uint64_t pending; } h{};
        if (!get(head, &h, sizeof h) || ((h.next & ~std::uint64_t{1}) == head && !h.pending)) return;
        const auto mine = static_cast<std::uint32_t>(local_pid(known_gpid_of(host_tgid_of(w)), known_gpid_of(w)));
        if (!mine) return;
        // `link` is the pointer that led to the entry; its low bit says PI. A
        // PI futex's waiters sleep as any other's here (do_futex_pi), so the
        // kernel is to wake them as such.
        const auto settle = [&](std::uint64_t link, std::uint64_t entry) {
            const std::uint64_t at = (entry & ~std::uint64_t{1}) + static_cast<std::uint64_t>(h.offset);
            std::uint32_t v = 0;
            if (!get(at, &v, sizeof v) || (v & 0x3fffffffu) != mine) return;
            v = (v & ~0x3fffffffu) | static_cast<std::uint32_t>(w);
            (void)put(at, &v, sizeof v);
            if (entry & 1) {
                const std::uint64_t plain = entry & ~std::uint64_t{1};
                (void)put(link, &plain, sizeof plain);
            }
        };
        std::uint64_t link = head, entry = h.next;
        for (int n = 0; n < 2048 && (entry & ~std::uint64_t{1}) != head; ++n) {
            std::uint64_t next = 0;
            if (!get(entry & ~std::uint64_t{1}, &next, sizeof next)) break;
            settle(link, entry);
            link = entry & ~std::uint64_t{1};
            entry = next;
        }
        if (h.pending) settle(head + 16, h.pending);
    }

    // `ends`: a signal's handler interrupts it (Virtualize::retry_ends).
    [[nodiscard]] Status wait_then_retry(std::int64_t ns, bool ends = false) {
        Task& t = tasks_[cur_];
        const Regs entry = t.regs;
        Regs r = entry;
        const std::uint64_t ts = (entry.sp() - 256 - 32) & ~std::uint64_t{15};
        std::string spec(16, '\0');
        const std::int64_t sec = ns / 1'000'000'000, nsec = ns % 1'000'000'000;
        std::memcpy(spec.data(), &sec, 8);
        std::memcpy(spec.data() + 8, &nsec, 8);
        if (!poke_scratch(ts, spec)) return err(Errno::efault);
        r.set_arg(0, 0);    // no fds
        r.set_arg(1, 0);
        r.set_arg(2, ts);
        r.set_arg(3, 0);    // keep the signal mask
        r.set_arg(4, 8);
        r.set_nr(encode(kTraceeArch, abi::Sysno::ppoll));
        if (!r.store(cur_) || !r.commit_nr(cur_)) return err(Errno::eio);
        t.action = Action::none;
        // Rewind to the guest's OWN call: the rerun traps and is translated
        // again, so re-issuing the pid-translated args translated them twice.
        // Harmless while guest pids are small and host pids large; inside a
        // pid namespace (claybin, unshare -p) the ranges overlap and guest 4
        // = host 6 became host 8, so wait4 returned another child or ECHILD.
        t.on_exit = [this, w = cur_, again = t.guest_regs, ends](std::int64_t ret) {
            Regs back = again;
            // (ERESTARTNOHAND: with no handler to run the kernel makes it again)
            if (ends && (ret == -514 || ret == -EINTR)) back.set_ret(-514);
            else back.rewind_to_syscall();
            if (ends && ret == 0) tasks_[w].again_pc = back.pc();
            (void)back.store(w);
        };
        ::ptrace(PTRACE_SYSCALL, cur_, 0, 0);
        return ok();
    }
    // A signal between two short waits ends the long one as it would have in
    // one: else its handler ran and the call went on waiting, for ever if it
    // was the signal it waited for.
    void end_wait(::pid_t w, int sig) {
        const auto it = tasks_.find(w);
        if (it == tasks_.end() || !it->second.again_pc) return;
        Regs rr{};
        if (!Regs::fetch(w, rr) || rr.pc() != it->second.again_pc || !(caught_by(w) >> (sig - 1) & 1)) return;
        it->second.again_pc = 0;
        Regs back = it->second.guest_regs;
        back.set_ret(-EINTR);
        (void)back.store(w);
    }
    // The signals w's process has handlers for.
    [[nodiscard]] static unsigned long long caught_by(::pid_t w) {
        unsigned long long cgt = 0;
        char path[40], line[256];
        std::snprintf(path, sizeof path, "/proc/%d/status", static_cast<int>(w));
        if (std::FILE* f = host::fopen_cloexec(path, "r")) {
            while (std::fgets(line, sizeof line, f))
                if (std::sscanf(line, "SigCgt: %llx", &cgt) == 1) break;
            std::fclose(f);
        }
        return cgt;
    }

    // Overwrite the return of the task stopped at its syscall exit. Only
    // valid inside a post_exit callback.
    void set_ret_now(std::int64_t ret) {
        Regs rr{};
        if (!Regs::fetch(cur_, rr)) return;
        rr.set_ret(ret);
        (void)rr.store(cur_);
    }

    // REDIRECT: rewrite the char* path arg to the translated host path (in the
    // task's stack scratch), then run the syscall to its EXIT stop and return
    // the kernel's real result (e.g. the fd for openat). This is SYNCHRONOUS:
    // path syscalls (open/stat/exec) never block on a sibling task, so
    // stepping to their exit can't deadlock the tree — and we need the real fd
    // to bind virtual-directory streams and readlinkat paths.
    [[nodiscard]] Result<std::int64_t> redirect(int path_arg,
                                                const std::string& host_path_in,
                                                std::function<void(std::int64_t)>
                                                    post_exit = {},
                                                int path_arg2 = -1,
                                                const std::string& host_path2 = {}) {
        Task& t = tasks_[cur_];
        Regs r = t.regs;
        // A rewritten loader's open: what it opens it maps, so a library
        // goes in as its rewritten copy (dso_patch.hpp).
        const std::string* use = &host_path_in;
        if (std::exchange(t.loader_open, false))
            if (const std::string* copy = ig_copy_of(host_path_in)) use = copy;
        const std::string& host_path = *use;
        // Park the translated path in the child's own stack, below the red
        // zone. The child is stopped at its syscall-ENTRY; on resume the
        // kernel copies this pathname from userspace via copy_from_user.
        //
        // The path MUST be written with PTRACE_POKEDATA, not process_vm_writev:
        // a cross-process vm write to a STOPPED tracee is not guaranteed
        // coherent with the very next in-kernel copy_from_user of the same
        // pages — empirically the syscall then reads a stale/partial path and
        // fails with a scattered ENOTDIR/EINVAL/EACCES/EPERM (flaky, masked by
        // any added latency). PTRACE_POKEDATA goes through the ptrace access
        // path, which IS ordered against the tracee's own memory accesses.
        std::size_t need = host_path.size() + 1;
        std::uint64_t scratch =
            (t.regs.sp() - 256 - need) & ~std::uint64_t{15};
        if (!poke_path(scratch, host_path, /*dead_scratch=*/true)) {
            drop_blob();
            // The path could not be written into this task's memory at all
            // (PTRACE_POKEDATA -> EIO and process_vm_writev -> EPERM). This
            // happens for a DAEMONIZED guest task: gpg spawns gpg-agent, which
            // double-forks + setsid()s; the resulting task sits in a ptrace
            // stop we cannot poke. Failing the syscall with -EFAULT breaks the
            // guest (gpg-agent's stat() returns "Bad address" and it refuses
            // to start). The correct degradation is to run the syscall
            // UNMODIFIED on the guest's own path: the guest is chroot'd into
            // the rootfs, so an in-rootfs path resolves correctly as-is, and
            // even an overlay/bind path fails no worse than before. Restore the
            // entry registers and forward.
            (void)t.regs.store(cur_);
            if (!step_to_exit(cur_)) return ok(std::int64_t{-1});
            Regs rr0{};
            (void)Regs::fetch(cur_, rr0);
            std::int64_t ret0 = static_cast<std::int64_t>(rr0.ret());
            sys_done(cur_);
            if (post_exit) post_exit(ret0);
            resume_task(cur_);
            return ok(ret0);
        }
        set_arg(r, path_arg, scratch);
        // A two-path mutation (rename/link/symlink): park the SECOND host path
        // in a distinct, non-overlapping scratch slot below the first and
        // rewrite its register too. Both operands are then translated before
        // the kernel runs the single syscall.
        std::uint64_t lowest = scratch;
        if (path_arg2 >= 0 && !host_path2.empty()) {
            std::size_t need2 = host_path2.size() + 1;
            std::uint64_t scratch2 =
                (scratch - 256 - need2) & ~std::uint64_t{15};
            if (!poke_path(scratch2, host_path2, /*dead_scratch=*/true)) {
                drop_blob();
                return err<std::int64_t>(Errno::efault);
            }
            set_arg(r, path_arg2, scratch2);
            lowest = scratch2;
        }
        (void)place_blob(r, lowest);
        (void)r.store(cur_);
        if (!step_to_exit(cur_)) return ok(std::int64_t{-1});   // task exited
        Regs rr{};
        (void)Regs::fetch(cur_, rr);
        std::int64_t ret = static_cast<std::int64_t>(rr.ret());
        if (give_back(t, rr)) (void)rr.store(cur_);
        sys_done(cur_);
        // Run the caller's post-exit patch WHILE the task is still stopped at
        // its syscall-exit (e.g. scrub a stat buffer the kernel just filled).
        // This must precede the resume below: once the task runs it may read
        // the buffer, so writing after resuming would race the child.
        if (post_exit) post_exit(ret);
        // Resume the task toward its next syscall (we consumed its exit stop),
        // delivering any signal held during the step.
        resume_task(cur_);
        return ok(ret);
    }

    // REDIRECT for a call that may block on ANOTHER guest task (opening a
    // FIFO waits for its other end). Rewrite the path and let it run;
    // `on_exit` gets the result at its exit stop, so the tracer keeps
    // serving the rest of the tree meanwhile.
    [[nodiscard]] Status redirect_deferred(int path_arg, const std::string& host_path,
                                           std::function<void(std::int64_t)> on_exit) {
        Task& t = tasks_[cur_];
        Regs r = t.regs;
        const std::size_t need = host_path.size() + 1;
        const std::uint64_t scratch = (t.regs.sp() - 256 - need) & ~std::uint64_t{15};
        std::optional<std::pair<int, std::uint64_t>> blob;
        if (poke_path(scratch, host_path, /*dead_scratch=*/true)) {
            set_arg(r, path_arg, scratch);
            blob = place_blob(r, scratch);
            (void)r.store(cur_);
        } else {
            drop_blob();
            (void)t.regs.store(cur_);   // same fallback as redirect()
        }
        t.action = Action::none;
        const std::uint64_t guest_ptr = t.regs.arg(path_arg);
        t.on_exit = [w = cur_, path_arg, guest_ptr, blob, pc = t.regs.pc(),
                     fn = std::move(on_exit)](std::int64_t ret) {
            // The guest's own pointers again: for the guest, which had them
            // there, and for the kernel if it runs the call again (-ERESTART*:
            // a signal handler may overwrite the scratch path on the stack).
            Regs now{};
            if (Regs::fetch(w, now) && now.pc() == pc && (now.arg(path_arg) != guest_ptr || blob)) {
                set_arg(now, path_arg, guest_ptr);
                if (blob) set_arg(now, blob->first, blob->second);
                (void)now.store(w);
            }
            fn(ret);
        };
        ::ptrace(PTRACE_SYSCALL, cur_, 0, 0);
        return ok();
    }

    // REWRITE_ARG: run the guest's syscall with one argument register replaced,
    // step to its exit, and let the caller patch the result buffer before the
    // guest can read it. Synchronous for the same reason redirect() is: the
    // fixup has to land while the task is still stopped at the exit.
    //
    // No path is involved, so nothing is poked into guest memory on entry --
    // just the one register.
    [[nodiscard]] Result<std::int64_t> rewrite_arg(
        int arg, std::uint64_t value_in,
        std::function<void(std::int64_t)> post_exit = {}) {
        Task& t = tasks_[cur_];
        Regs r = t.regs;
        set_arg(r, arg, value_in);
        (void)r.store(cur_);
        if (!step_to_exit(cur_)) return ok(std::int64_t{-1});   // task exited
        Regs rr{};
        (void)Regs::fetch(cur_, rr);
        const std::int64_t ret = static_cast<std::int64_t>(rr.ret());
        if (give_back(t, rr)) (void)rr.store(cur_);
        sys_done(cur_);
        if (post_exit) post_exit(ret);
        resume_task(cur_);
        return ok(ret);
    }

    // REWRITE_SOCKADDR: for an AF_UNIX bind/connect, poke the translated host
    // path into the guest's sun_path and set the socklen register, then
    // forward the call to the kernel. Like redirect(), the path bytes MUST go
    // in via PTRACE_POKEDATA (ordered against the kernel's copy_from_user on
    // resume) rather than process_vm_writev. The socket path lives in the
    // guest's OWN memory (the sockaddr the caller passed), so we overwrite it
    // in place; the new path is guaranteed by the dispatcher to fit in the
    // 108-byte sun_path. Asynchronous like forward(): the kernel runs the
    // bind/connect and lands the result in the guest's RAX itself.
    //
    // sun_path holds 108 bytes, and a short guest path can be long on the host
    // (an environment's upper layer is 60 bytes deep before the guest's part
    // starts). Then the kernel gets a short name for the same place:
    // /proc/<us>/fd/N, an O_PATH fd on the directory for a bind, or on the
    // socket itself for a connect. It used to get the guest's own path, raw:
    // the socket was looked up, or created, on the HOST's filesystem.
    void unix_paths_any_length() const {}
    // For the next rewrite: where the address length is when no register holds
    // it (sendmsg's msg_namelen), and what the guest called the socket.
    void next_sockaddr(UAddr len_at, std::string guest_name) {
        sock_len_at_ = value(len_at);
        sock_guest_name_ = std::move(guest_name);
    }
    std::uint64_t sock_len_at_{0};
    std::string sock_guest_name_;
    // host path a socket was bound to -> the guest's name for it. An accepted
    // socket has the listener's address, and only the host knows that.
    std::unordered_map<std::string, std::string> bound_names_;
    // An fd on `dir` that stays open. The name a socket is bound by is the
    // address its peers reply to, so the alias has to outlive the bind.
    int socket_dir_fd(const std::string& dir) {
        struct ::stat want{}, have{};
        if (::stat(dir.c_str(), &want) != 0) return -1;
        for (const auto& [d, fd] : sock_dirs_)
            if (d == dir && ::fstat(fd, &have) == 0 && have.st_ino == want.st_ino && have.st_dev == want.st_dev)
                return fd;
        const int fd = ::open(dir.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC);
        if (fd < 0) return -1;
        if (sock_dirs_.size() >= 64) { ::close(sock_dirs_.front().second); sock_dirs_.pop_front(); }
        sock_dirs_.emplace_back(dir, fd);
        return fd;
    }
    std::deque<std::pair<std::string, int>> sock_dirs_;
    [[nodiscard]] Status rewrite_sockaddr(UAddr path_addr,
                                          const std::string& full_path,
                                          int len_arg,
                                          std::uint64_t new_len,
                                          std::function<void(std::int64_t)> on_done = {}) {
        constexpr std::size_t kSunPath = 108;
        std::string host_path = full_path;
        std::shared_ptr<void> hold;                 // closes the fd once the call is over, or its task gone
        std::string rename_from;
        if (full_path.size() + 1 > kSunPath) {
            const bool binds = abi::decode(kTraceeArch, tasks_[cur_].regs.nr()) == abi::Sysno::bind;
            const std::size_t cut = full_path.rfind('/');
            const std::string dir = full_path.substr(0, cut);
            std::string name = full_path.substr(cut + 1);
            const int fd = binds ? socket_dir_fd(dir) : ::open(full_path.c_str(), O_PATH | O_CLOEXEC);
            if (fd < 0) return resume(-static_cast<std::int64_t>(errno));
            if (!binds) hold = std::shared_ptr<void>(nullptr, [fd](void*) { ::close(fd); });
            host_path = "/proc/" + std::to_string(::getpid()) + "/fd/" + std::to_string(fd);
            if (binds) {
                // a name too long even so is bound short, then renamed
                if (host_path.size() + 1 + name.size() + 1 > kSunPath) {
                    name = ".lx-bind-" + std::to_string(cur_);
                    rename_from = dir + "/" + name;
                }
                host_path += "/" + name;
            }
            new_len = 2 + host_path.size() + 1;
        }
        Task& t = tasks_[cur_];
        Regs r = t.regs;
        // Save the guest's own sockaddr bytes: the kernel reads ours but
        // never writes the buffer back, so without a restore the guest's
        // struct would hold the translated host path afterwards.
        const std::size_t span = std::max<std::size_t>(host_path.size() + 1, 108);
        std::vector<std::byte> saved(span);
        const bool have_saved = static_cast<bool>(copy_in(path_addr, saved));
        const std::uint64_t len_at = len_arg < 0 ? std::exchange(sock_len_at_, 0) : 0;
        const bool binds_name = abi::decode(kTraceeArch, r.nr()) == abi::Sysno::bind;
        const std::string guest_name = std::exchange(sock_guest_name_, {});
        std::uint64_t old_len = len_at ? 0 : reg_arg(r, len_arg);
        if (!poke_path(value(path_addr), host_path))
            return err(Errno::efault);
        if (len_at) {
            errno = 0;
            const long word = ::ptrace(PTRACE_PEEKDATA, cur_, reinterpret_cast<void*>(len_at), 0);
            if (errno) return err(Errno::efault);
            old_len = static_cast<std::uint64_t>(word);
            ::ptrace(PTRACE_POKEDATA, cur_, reinterpret_cast<void*>(len_at),
                     reinterpret_cast<void*>((old_len & ~0xffffffffull) | new_len));
        } else {
            set_arg(r, len_arg, new_len);
        }
        (void)r.store(cur_);
        t.action = Action::none;
        t.on_exit = [this, w = cur_, path_addr, saved = std::move(saved), have_saved, len_arg, len_at,
                     old_len, hold, rename_from, full_path, binds_name, guest_name, host_path,
                     before = std::move(t.on_exit), fn = std::move(on_done)](std::int64_t ret) {
            if (before) before(ret);   // sendmsg may have had its credentials restated too
            if (len_at) ::ptrace(PTRACE_POKEDATA, w, reinterpret_cast<void*>(len_at), reinterpret_cast<void*>(old_len));
            if (ret == 0 && binds_name && !guest_name.empty()) bound_names_[host_path] = guest_name;
            if (ret == 0 && !rename_from.empty()) (void)::rename(rename_from.c_str(), full_path.c_str());
            if (have_saved) {
                const pid_t keep = cur_;
                cur_ = w;
                (void)poke_bytes(value(path_addr),
                                 std::string(reinterpret_cast<const char*>(saved.data()), saved.size() - 1));
                cur_ = keep;
            }
            // the guest's socklen again: its own to find there, and the
            // kernel's to read if it runs the call again
            if (len_arg >= 0) {
                Regs now{};
                if (Regs::fetch(w, now) && now.arg(len_arg) != old_len) { now.set_arg(len_arg, old_len); (void)now.store(w); }
            }
            if (fn) fn(ret);
        };
        ::ptrace(PTRACE_SYSCALL, cur_, 0, 0);   // run the real bind/connect
        return ok();
    }

    // EXEC_INTERP: the guest execve'd a dynamic binary. Rewrite the call in
    // place into `interp_host <prog_guest> <orig argv[1..]>` so the child
    // execs the real dynamic linker (which then opens the program and its
    // libraries through redirected syscalls), then FORWARD it to the kernel.
    //
    // We build the new argument vector in the child's own stack, below rsp:
    //   [ interp_host\0 ][ prog_guest\0 ][ ptr array: &interp,&prog,
    //     orig_argv[1], orig_argv[2], ..., NULL ]
    // The original argv[1..] pointers still address valid guest strings, so we
    // reuse them; argv[0] is replaced by prog_guest, which is what the loader
    // opens. path_arg is the execve path register (0 for execve, 1 for
    // execveat); argv follows it.
    //
    // `keep_argv0`: the loader takes `--argv0 NAME`, so the caller's argv[0]
    // goes along and is what the program sees:
    //   [ &interp, "--argv0", orig_argv[0], &prog, orig_argv[1], ..., NULL ]
    //
    // An empty `prog_guest`: `interp_host` is the program itself and gets the
    // caller's argv as it is. Where the host won't exec our files, argv goes
    // behind the two words the exec stub takes (host/exec_stub.hpp).
    [[nodiscard]] Result<std::int64_t> exec_through_interp(
            int path_arg, const std::string& interp_host_in,
            const std::string& prog_guest,
            const std::vector<std::string>& prefix = {},
            const std::vector<std::string>& extra_args = {},
            bool keep_argv0 = false, const std::string& prog_host = {}, const std::string& load_as = {}) {
        Task& t = tasks_[cur_];
        Regs r = t.regs;
        // the loader as linuxity rewrote it, where it has (dso_patch.hpp)
        const std::string* loader = &interp_host_in;
        if (const std::string* copy = ig_copy_of(interp_host_in)) {
            loader = copy;
            ig_exec_copy_[host_tgid_of(cur_)] = *copy;
        }
        const std::string& interp_host = *loader;
        int argv_reg = path_arg + 1;
        std::uint64_t argv_ptr = reg_arg(r, argv_reg);

        // Read the original argv pointer array up to its NULL, in chunks.
        // The kernel's own limit is the stack rlimit, not an entry count.
        std::vector<std::uint64_t> orig;
        constexpr std::size_t kChunk = 512, kMaxArgs = std::size_t{1} << 21;
        for (bool done = false; !done && orig.size() < kMaxArgs;) {
            std::array<std::uint64_t, kChunk> buf{};
            const std::uint64_t at = argv_ptr + orig.size() * 8;
            // don't run a chunk across a page we may not own
            const std::size_t to_page = (4096 - (at & 4095)) / 8;
            const std::size_t n = std::min(kChunk, to_page == 0 ? kChunk : to_page);
            if (!copy_in(uaddr(at), std::as_writable_bytes(std::span{buf.data(), n}))) break;
            for (std::size_t i = 0; i < n; ++i) {
                if (buf[i] == 0) { done = true; break; }
                orig.push_back(buf[i]);
            }
        }

        // Lay strings then the pointer array into a scratch block below rsp.
        // Layout: interp_host, each prefix token, prog_guest, then the array
        // [ &interp, &prefix..., &prog, orig_argv[1..], NULL ].
        // an empty argv has no argv[0] to keep (the kernel makes one up: "")
        const bool keep = keep_argv0 && !orig.empty() && prog_host.empty();
        const bool direct = prog_guest.empty();
        execfn_arg_.erase(host_tgid_of(cur_));
        const std::string& stub = host::needs_exec_stub(interp_host) ? host::exec_stub() : std::string{};
        // the program mapped beside its loader: argv is then the program's own
        const bool both = !stub.empty() && !prog_host.empty();
        const std::string kMark{both ? LX_EXEC_STUB_BOTH : LX_EXEC_STUB_MARK};
        if (!stub.empty()) stubbed_[host_tgid_of(cur_)] = {interp_host, false, both ? prog_host : std::string{}};
        static const std::string kArgv0{kArgv0Opt};
        std::size_t nprefix = prefix.size();
        std::size_t narg = 2 + nprefix + (keep ? 2 : 0) +
                           (orig.empty() ? 0 : orig.size() - 1) + extra_args.size();
        std::size_t arr_bytes = (narg + 1) * 8;
        const std::string& named = keep && !load_as.empty() ? load_as : prog_guest;
        std::size_t strbytes = interp_host.size() + 1 + named.size() + 1 + kArgv0.size() + 1;
        for (const auto& s : prefix) strbytes += s.size() + 1;
        for (const auto& s : extra_args) strbytes += s.size() + 1;
        if (!stub.empty()) { narg += 2; arr_bytes += 16; strbytes += stub.size() + 1 + kMark.size() + 1; }
        if (direct && !orig.empty()) { ++narg; arr_bytes += 8; }
        if (both) { ++narg; arr_bytes += 8; strbytes += prog_host.size() + 1; }
        std::size_t block = strbytes + arr_bytes + 64;
        std::uint64_t base = (t.regs.sp() - 512 - block) & ~std::uint64_t{15};

        std::uint64_t cursor = base;
        auto put = [&](const std::string& s) -> std::uint64_t {
            std::uint64_t at = cursor;
            cursor += s.size() + 1;
            return at;
        };
        std::uint64_t p_interp = put(interp_host);
        const std::uint64_t p_opt = keep ? put(kArgv0) : 0;
        std::vector<std::uint64_t> p_prefix;
        for (const auto& s : prefix) p_prefix.push_back(put(s));
        std::uint64_t p_prog = put(named);
        std::vector<std::uint64_t> p_extra;
        for (const auto& s : extra_args) p_extra.push_back(put(s));
        const std::uint64_t p_stub = stub.empty() ? 0 : put(stub);
        const std::uint64_t p_mark = stub.empty() ? 0 : put(kMark);
        const std::uint64_t p_host = both ? put(prog_host) : 0;

        std::uint64_t arr = (cursor + 15) & ~std::uint64_t{15};
        std::vector<std::uint64_t> ptrs;
        if (p_stub) { ptrs.push_back(p_interp); ptrs.push_back(p_mark); }
        if (both) {
            ptrs.push_back(p_host);
            // a script: its interpreter, that one's argument, the script
            for (auto p : p_prefix) ptrs.push_back(p);
            if (!p_prefix.empty()) ptrs.push_back(p_prog);
            else ptrs.push_back(orig.empty() ? p_prog : orig[0]);
            for (auto p : p_extra) ptrs.push_back(p);
            execfn_arg_[host_tgid_of(cur_)] = {0, prog_guest};
        } else if (!direct) {
            ptrs.push_back(p_interp);          // argv[0] = interpreter
            if (keep) {                        // the name the program is to see
                ptrs.push_back(p_opt);
                ptrs.push_back(orig[0]);
            }
            for (auto p : p_prefix) ptrs.push_back(p);  // shebang arg / sh host path
            // (which argument of the new image it is: what AT_EXECFN is to
            // name, see name_execfn; the stub takes its own two off first)
            execfn_arg_[host_tgid_of(cur_)] = {ptrs.size() - (p_stub ? 2 : 0), &named == &prog_guest ? std::string{} : prog_guest};
            ptrs.push_back(p_prog);            // the program (guest path)
            // --overwrite "*" goes before the guest's own arguments: yay ends its
            // with "--", and anything after that is a package name to pacman
            for (auto p : p_extra) ptrs.push_back(p);
        } else if (!orig.empty()) {
            ptrs.push_back(orig[0]);
        }
        for (std::size_t i = 1; i < orig.size(); ++i)
            ptrs.push_back(orig[i]);       // original argv[1..]
        ptrs.push_back(0);                 // NULL terminator
        // strings and array in one write
        std::vector<std::byte> all(arr - base + ptrs.size() * 8);
        const auto lay = [&](std::uint64_t at, const std::string& s) {
            std::memcpy(all.data() + (at - base), s.c_str(), s.size() + 1);
        };
        lay(p_interp, interp_host);
        if (keep) lay(p_opt, kArgv0);
        for (std::size_t i = 0; i < nprefix; ++i) lay(p_prefix[i], prefix[i]);
        lay(p_prog, named);
        for (std::size_t i = 0; i < extra_args.size(); ++i) lay(p_extra[i], extra_args[i]);
        if (p_stub) { lay(p_stub, stub); lay(p_mark, kMark); }
        if (both) lay(p_host, prog_host);
        std::memcpy(all.data() + (arr - base), ptrs.data(), ptrs.size() * 8);
        if (!put_scratch(base, all)) return err<std::int64_t>(Errno::efault);

        set_arg(r, path_arg, p_stub ? p_stub : p_interp);   // exec the interpreter
        set_arg(r, argv_reg, arr);        // with the rebuilt argv
        (void)r.store(cur_);
        // Forward: the kernel runs the (rewritten) execve; on success it
        // replaces the image and we get a PTRACE_EVENT_EXEC. Don't step here.
        t.action = Action::none;
        // the exec is still to happen: run to it (a traced task too)
        if (gtr_.count(cur_)) ::ptrace(PTRACE_SYSCALL, cur_, 0, 0);
        else resume_run(cur_, 0);
        return ok(std::int64_t{0});
    }

    // Thin wrappers kept so existing call sites read unchanged; the arch
    // detail now lives in ptrace_regs.hpp.
    static std::uint64_t reg_arg(const Regs& r, int n) { return r.arg(n); }

    // Write to the task's stack below its stack pointer. A long argv reaches
    // past the pages the stack has so far; a ptrace write grows it, as the
    // guest's own store would, where process_vm_writev just says EFAULT.
    [[nodiscard]] bool put_scratch(std::uint64_t at, std::span<const std::byte> b) {
        if (copy_out(uaddr(at), b)) return true;
        errno = 0;
        const long low = ::ptrace(PTRACE_PEEKDATA, cur_, reinterpret_cast<void*>(at & ~7ull), 0);
        if (errno != 0 ||
            ::ptrace(PTRACE_POKEDATA, cur_, reinterpret_cast<void*>(at & ~7ull), reinterpret_cast<void*>(low)) != 0)
            return false;
        return static_cast<bool>(copy_out(uaddr(at), b));
    }

    static void set_arg(Regs& r, int n, std::uint64_t v) { r.set_arg(n, v); }

    // A task's program name for /proc/<pid>/comm, the (comm) field of stat,
    // and Name: in status.
    //
    // NOT the host's /proc/<tid>/comm. linuxity launches every dynamic guest
    // as `ld-linux-x86-64.so.2 /bin/prog ...`, so the host kernel's comm for
    // that task is the LOADER -- "ld-linux-x86-64" -- for every single dynamic
    // process. That made /proc report the same name for bash, ps and ls, so
    // `pgrep bash` found nothing while bash was running, `pstree` showed a
    // tree of identical loaders, and `top`'s COMMAND column was useless.
    //
    // cmdline_of() already strips that launch artifact for /proc/PID/cmdline.
    // comm is the same fact -- "what program is this" -- so it is derived from
    // the same cleaned argv instead of re-reading a second, wrong source. The
    // kernel truncates comm to TASK_COMM_LEN-1 (15) bytes; matching that keeps
    // `ps -o comm` columns and pgrep's exact-match semantics identical to a
    // real kernel.
    std::string comm_of(::pid_t tid) const {
        std::string prog;
        const std::string cmd = cmdline_of(tid, &prog);
        return comm_from(tid, cmd, prog);
    }
    // The same, from a command line already read (cmdline_of's two results).
    std::string comm_from(::pid_t tid, const std::string& cmd, const std::string& prog) const {
        if (!cmd.empty()) {
            // The file it runs, basename only: the program the loader was
            // given where the caller chose another argv[0] ("-bash" is
            // bash), else argv[0] of the de-translated command line.
            const std::string argv0 = !prog.empty() ? prog : cmd.substr(0, cmd.find('\0'));
            const auto slash = argv0.find_last_of('/');
            std::string base = slash == std::string::npos ? argv0
                                                          : argv0.substr(slash + 1);
            if (base.size() > 15) base.resize(15);   // TASK_COMM_LEN - 1
            if (!base.empty()) return base;
        }
        // No usable argv (a task that cleared its own): fall back to the
        // host's comm, which is right for a static guest with no loader.
        return host_comm_of(tid);
    }

    static std::string host_comm_of(::pid_t tid) {
        std::string path = "/proc/" + std::to_string(tid) + "/comm";
        int fd = ::open(path.c_str(), O_RDONLY | O_NOCTTY | O_CLOEXEC);
        if (fd < 0) return {};
        char buf[256]; auto n = ::read(fd, buf, sizeof buf - 1); ::close(fd);
        if (n <= 0) return {};
        std::string s(buf, static_cast<std::size_t>(n));
        if (!s.empty() && s.back() == '\n') s.pop_back();
        return s;
    }

    // Read a task's full NUL-joined argv from the host's /proc/<tid>/cmdline
    // at exec, so the process monitor shows the real command line. The raw
    // host argv is in HOST terms: linuxity launches a dynamic guest as
    // `<root>/lib64/ld-linux-x86-64.so.2 <root>/bin/prog ...`, so we (1) drop a
    // leading ELF interpreter (ld-linux/ld-musl) token — it's a linuxity
    // launch artifact, not part of the guest's command — and (2) de-translate
    // the overlay/root prefix off every remaining token so /proc shows the
    // GUEST path (/bin/htop) instead of /tmp/arch/root.x86_64/bin/htop.
    static constexpr std::string_view kArgv0Opt = "--argv0";
    // `prog`: the program's path when the launch names it apart from argv[0]
    // (`ld.so --argv0 NAME /bin/prog ...`), for comm.
    std::string cmdline_of(::pid_t tid, std::string* prog = nullptr) const {
        std::string path = "/proc/" + std::to_string(tid) + "/cmdline";
        int fd = ::open(path.c_str(), O_RDONLY | O_NOCTTY | O_CLOEXEC);
        if (fd < 0) return {};
        std::string s; char buf[512]; ssize_t n;
        while ((n = ::read(fd, buf, sizeof buf)) > 0)
            s.append(buf, static_cast<std::size_t>(n));
        ::close(fd);
        return cmdline_from(s, prog);
    }
    // The same at w's exec event, off the stack that was just read: the
    // file is the argument strings as they lie there, first to last.
    std::string cmdline_at_exec(::pid_t w, const ExecStack& st, std::string* prog) const {
        std::uint64_t argc = 0;
        if (st.words(st.sp, &argc, 1) && argc >= 1 && argc <= 4096) {
            std::vector<std::uint64_t> argv(argc);
            if (st.words(st.sp + 8, argv.data(), argc) && argv.back() >= argv.front() && st.has(argv.front(), 1))
                if (const auto last = st.text(argv.back())) {
                    const std::size_t len = static_cast<std::size_t>(argv.back() - argv.front()) + last->size() + 1;
                    return cmdline_from(st.bytes.substr(static_cast<std::size_t>(argv.front() - st.sp), len), prog);
                }
        }
        return cmdline_of(w, prog);
    }
    // `s`: a /proc/<pid>/cmdline as the host has it.
    std::string cmdline_from(const std::string& s, std::string* prog) const {
        // Split on the NUL argv separators into individual tokens.
        std::vector<std::string> args;
        for (std::size_t at = 0; at < s.size();) {
            const std::size_t z = std::min(s.find('\0', at), s.size());
            if (z > at || !args.empty()) args.emplace_back(s, at, z - at);
            at = z + 1;
        }
        // the exec stub's own two words (a guest that writes them itself
        // only shortens its own command line)
        if (args.size() >= 2 && args[1] == LX_EXEC_STUB_MARK) args.erase(args.begin(), args.begin() + 2);
        if (args.empty()) return {};
        // De-translate a host path back to the guest view: strip the overlay
        // upper prefix or the --root prefix so the guest sees its own path.
        auto detranslate = [this](std::string_view a) {
            if (!root_.empty() && a.size() > root_.size() && a.starts_with(root_) && a[root_.size()] == '/')
                a.remove_prefix(root_.size());
            return a;
        };
        if (args.size() >= 4 && args[1] == LX_EXEC_STUB_BOTH) {      // loader, mark, program; then its own argv
            if (prog) *prog = detranslate(args[2]);
            std::string out = args[3];
            for (std::size_t i = 4; i < args.size(); ++i) {
                out.push_back('\0');
                out += detranslate(args[i]);
            }
            return out;
        }
        // Drop a leading ELF interpreter token: it's how linuxity launches a
        // dynamic binary, not the guest command.
        //
        // The name is NOT the same everywhere. glibc ships ld-linux*.so*,
        // musl ships ld-musl*.so*, and BIONIC -- Android -- ships plain
        // `linker64` (or `linker` on 32-bit) with no .so suffix at all,
        // usually under /apex/com.android.runtime/bin/. Missing that last
        // one meant every guest on Android read its own /proc/self/cmdline
        // as "/apex/com.android.runtime/bin/linker64\0<program>" and its
        // comm as "linker64": anything that introspects its own argv --
        // argv[0]-based re-exec, a daemon logging its name, ps -- saw the
        // loader instead of itself. Caught by the procid conformance probe,
        // which was the one scenario still diverging on the device.
        auto is_interp = [](const std::string& a) {
            auto slash = a.find_last_of('/');
            const std::string_view base = std::string_view{a}.substr(slash == std::string::npos ? 0 : slash + 1);
            return base.starts_with("ld-linux") || base.starts_with("ld-musl") || base.starts_with("ld.so") ||
                   base == "linker64" || base == "linker";
        };
        std::size_t start = (args.size() > 1 && is_interp(args[0])) ? 1 : 0;
        // ...and `--argv0 NAME /bin/prog`: NAME is argv[0], the path is ours
        if (start == 1 && args.size() > 3 && args[1] == kArgv0Opt) {
            if (prog) *prog = detranslate(args[3]);
            std::string out = args[2];
            for (std::size_t i = 4; i < args.size(); ++i) {
                out.push_back('\0');
                out += detranslate(args[i]);
            }
            return out;
        }
        // NUL-joined, which is ProcInfo::cmdline's documented contract and
        // the exact /proc/<pid>/cmdline wire format. This used to join with
        // SPACES, contradicting the field's own comment -- so a guest got
        // "/tmp/argv C two three" where the kernel gives
        // "/tmp/argv\0C\0two\0three", and an argument containing a space
        // became indistinguishable from two arguments.
        std::string out;
        for (std::size_t i = start; i < args.size(); ++i) {
            if (i > start) out.push_back('\0');
            out += detranslate(args[i]);
        }
        return out;
    }

    // Map a host tid to a small, stable GUEST pid: the root task is pid 1,
    // and each newly-seen process gets the next number. This keeps /proc in
    // linuxity's own tiny pid space instead of exposing host pids.
    std::int32_t gpid_of(::pid_t tid) {
        if (host_pids_) return static_cast<std::int32_t>(tid);
        if (tid == root_pid_) return 1;
        auto [it, fresh] = gpid_.try_emplace(tid, 0);
        if (fresh) {
            it->second = next_gpid_++;
            host_of_gpid_[it->second] = tid;
            if (ig_table_) ig_own_.set_pid_top(static_cast<std::uint32_t>(it->second));
        }
        return it->second;
    }
    // The guest pid of a task that just exited, or 0 if it was never ours
    // (the root is reported by its own path).
    [[nodiscard]] std::int32_t exited_gpid(::pid_t w) const {
        if (host_pids_)
            return w != root_pid_ && (gppid_.count(static_cast<std::int32_t>(w)))
                ? static_cast<std::int32_t>(w) : 0;
        auto it = gpid_.find(w);
        return it != gpid_.end() ? it->second : 0;
    }

    // Guest pids are host pids (--host-pids). Set before start().
    void set_host_pids(bool on) noexcept { host_pids_ = on; }
    // The guest's init: the root task's pid as the guest names it.
    [[nodiscard]] std::int32_t init_gpid() const noexcept {
        // an instance has no root task; with host pids its init is us
        if (host_pids_) return instance_ ? static_cast<std::int32_t>(::getpid())
                                         : static_cast<std::int32_t>(root_pid_);
        return 1;
    }

    [[nodiscard]] bool exited() const noexcept { return exited_; }
    [[nodiscard]] int exit_code() const noexcept { return exit_code_; }

    // -- Live process tree -> ProcessTable bridge --------------------------
    // The trap observes every fork/exec/exit in the guest tree. It records
    // them as neutral events; the Cpu loop drains them each iteration and
    // applies them to the kernel's ProcessTable, so a process monitor sees
    // linuxity's real, live process list. The trap stays decoupled from the
    // kernel: it only emits events, it never touches ProcessTable itself.
    struct ProcEvent {
        enum Kind { spawn, exec, reap, thread, stop, cont, reparent, zombie } kind;
        ::pid_t pid;          // the affected task's tid (== pid for a process)
        ::pid_t ppid;         // parent (spawn), owning process (thread)
        std::string comm;     // program name (exec only)
        std::string cmdline;  // full argv, space-joined (exec only)
        std::uint64_t ns_flags{0};   // spawn: the CLONE_NEW* the clone asked for
        bool shares_fs{false};       // spawn: CLONE_FS
    };
    [[nodiscard]] std::vector<ProcEvent> drain_proc_events() {
        // A zombie lives as long as the host keeps it: once its parent's wait
        // (or an auto-reap: SIGCHLD ignored, parent gone) frees it, the host
        // drops /proc/<pid>, and so do we. Every wait form works the same.
        //
        // This runs at every call any guest makes, so it looks at the ones
        // likely gone (just dead, or named by a wait's result), and at all of
        // them only now and then: with 2000 unreaped children of one program,
        // each call of every other took milliseconds.
        if (!zombies_.empty()) {
            if (ig_table_ && !ig_table_->take_waited([this](std::int32_t g) { zombies_due_.push_back(g); }))
                zombie_sweep_at_ = {};
            const auto gone = [](::pid_t host) { return ::kill(host, 0) != 0 && errno == ESRCH; };
            using Clock = std::chrono::steady_clock;
            const auto now = zombies_.size() > 8 ? Clock::now() : Clock::time_point{};
            if (zombies_.size() <= 8 || now >= zombie_sweep_at_) {
                for (auto it = zombies_.begin(); it != zombies_.end();) {
                    if (gone(it->second)) {
                        if (ig_table_) ig_table_->pid_gone(it->second, it->first);
                        proc_events_.push_back({ProcEvent::reap, it->first, 0, {}, {}});
                        it = zombies_.erase(it);
                    } else ++it;
                }
                // a twentieth of the time at most
                if (now != Clock::time_point{})
                    zombie_sweep_at_ = now + std::max<Clock::duration>((Clock::now() - now) * 20, std::chrono::milliseconds{1});
            } else {
                for (const std::int32_t g : zombies_due_)
                    if (const auto it = zombies_.find(g); it != zombies_.end() && gone(it->second)) {
                        if (ig_table_) ig_table_->pid_gone(it->second, g);
                        proc_events_.push_back({ProcEvent::reap, g, 0, {}, {}});
                        zombies_.erase(it);
                    }
            }
        }
        zombies_due_.clear();
        return std::exchange(proc_events_, {});
    }
    // Zombies keyed by guest pid -> host pid, until the host reaps them.
    std::unordered_map<std::int32_t, ::pid_t> zombies_;
    std::vector<std::int32_t> zombies_due_;   // to look at next time
    std::chrono::steady_clock::time_point zombie_sweep_at_{};
    // CLONE_NEW* flags of a clone a task is in, by host tid
    std::unordered_map<::pid_t, std::uint64_t> pending_clone_ns_;
    std::unordered_set<::pid_t> thread_clone_;   // in a CLONE_THREAD clone with SIGCHLD
    // CLONE_VM, FS, SIGHAND, THREAD, PARENT: some don't go with a new namespace
    static constexpr std::uint64_t kCloneShares = 0x100 | 0x200 | 0x800 | 0x10000 | 0x8000;
    // Those flags for the current task's clone. They are off its registers by
    // the time the call is dispatched: the host never makes the namespaces.
    [[nodiscard]] std::uint64_t clone_namespaces() const {
        const auto it = pending_clone_ns_.find(cur_);
        return it == pending_clone_ns_.end() ? 0 : it->second;
    }
    void refuse_clone_namespaces() { pending_clone_ns_.erase(cur_); }
    // tasks whose clone in progress asked for CLONE_UNTRACED
    std::unordered_set<::pid_t> untraced_clone_;
    // ... and for CLONE_PARENT
    std::unordered_set<::pid_t> sibling_clone_;

    // The current guest tid, so the loop can attribute a syscall to a pid.
    [[nodiscard]] ::pid_t current_tid() const noexcept { return cur_; }
    [[nodiscard]] ::pid_t current_tgid() { return host_tgid_of(cur_); }
    void set_strict(::pid_t host_tgid) { strict_tgids_.insert(host_tgid); }

    // Stat a REAL host path, so the dispatcher can answer a host-backed guest
    // stat in the SAME trap stop instead of redirecting the call and stepping
    // the guest to its syscall exit. Optional by design: the dispatcher asks
    // with `requires`, so a backend without it keeps the two-stop path and the
    // worst case of not having it is slower, never wrong.
    //
    // The supervisor's own stat is safe here because the path has ALREADY been
    // translated through FileNamespace -- it is a host path we chose, not
    // guest-controlled text, so this cannot be used to escape the namespace.
    // The TRACEE's real memory map, as /proc/<pid>/maps text.
    //
    // The guest is a real host process, so its mappings are real and the
    // honest answer is to report them. procfs served an EMPTY file, which is
    // worse than it sounds: `pstack`, a debugger attaching to a guest, and
    // any allocator or sanitizer that walks its own mappings all read this,
    // and an empty map is not a plausible process.
    //
    // Host paths in the right-hand column are the caller's problem to
    // translate -- they are rootfs paths like /tmp/linuxity-tmp-N/usr/bin/sh
    // and must be mapped back into the guest's namespace before the guest
    // sees them, or the file leaks where its rootfs really lives.
    [[nodiscard]] std::optional<std::string> host_maps() {
        const std::string p = "/proc/" + std::to_string(cur_) + "/maps";
        const int f = ::open(p.c_str(), O_RDONLY | O_CLOEXEC);
        if (f < 0) return std::nullopt;
        std::string out;
        for (std::size_t have = 0;;) {   // (the kernel gives a page of it at a time)
            if (out.size() - have < 4096) out.resize(out.size() + 16384);
            const ::ssize_t n = ::read(f, out.data() + have, out.size() - have);
            if (n > 0) { have += static_cast<std::size_t>(n); continue; }
            if (n < 0 && errno == EINTR) continue;
            out.resize(have);
            break;
        }
        ::close(f);
        if (!host::exec_stub().empty()) {   // the kernel's way in, not the guest's
            std::string kept;
            for (std::size_t at = 0, end; at < out.size(); at = end) {
                end = std::min(out.find('\n', at), out.size() - 1) + 1;
                const std::string_view line{out.data() + at, end - at};
                if (line.find(host::exec_stub()) == std::string_view::npos) kept += line;
            }
            out = std::move(kept);
        }
        ig_guest_maps(out);
        return out;
    }

    // The supervisor's own stat is safe here because the path has ALREADY
    // been translated through FileNamespace -- it is a host path we chose,
    // not guest-controlled text, so this cannot be used to escape.
    [[nodiscard]] std::optional<abi::wire::StatFields>
    stat_host_path(const std::string& path) const {
        struct ::stat st{};
        if (::lstat(path.c_str(), &st) != 0) return std::nullopt;
        return host::stat_fields(st);
    }

    struct TaskIds { std::int32_t pid, tid, ppid; };

    // The HOST tid of the task whose syscall is being served. The dispatcher
    // needs it to read the tracee's own /proc (e.g. /proc/<tid>/fd/<n> to
    // identify an fd it never saw opened); guest pids do not exist there.
    [[nodiscard]] int host_tid() const noexcept { return cur_; }

    // Where tasks run (colocate.hpp). The mask the kernel has for `tid` is
    // not the guest's while the task is held on the supervisor's CPU: then
    // this fills in the one to report and says so.
    [[nodiscard]] bool held_mask(::pid_t tid, ::cpu_set_t& out) { return colo_.mask_of(tid, out); }
    // The guest sets `tid`'s affinity itself: it is left where that puts it.
    void guest_sets_affinity(::pid_t tid) { colo_.guest_sets(tid); }

    // The GUEST-namespace identity of the task that trapped: its pid, its
    // thread id (== pid for the main thread; a distinct host tid otherwise),
    // and its parent's guest pid. The dispatcher answers getpid/gettid/getppid
    // from THIS, so every task sees its own coherent pid rather than a fixed
    // "pid 1". The root task is pid 1 with ppid 0 (init has no parent in
    // linuxity's world).
    [[nodiscard]] TaskIds current_ids() {
        // A THREAD shares its thread-group leader's pid and keeps its own tid.
        // gpid_of is keyed by host TID, so asking it directly gave a thread a
        // fresh guest pid -- a pthread reported getpid()==2 where native
        // reports the same pid as main. Two things broke on that:
        //
        //   * getpid() lied, which any threaded runtime notices.
        //   * the dispatcher keys each task's CWD by guest pid, so a thread
        //     looked up a pid with no cwd record and got "/". Relative paths
        //     then resolved against the root: gcc under `make -j` failed with
        //     "can't create s7.o: Permission denied" because the trace shows
        //     it trying to create /s7.o. One root cause, two symptoms.
        //
        // Resolve the host tgid first and map THAT, so every thread of a
        // process answers with the process's guest pid.
        //
        // CACHED: tgid_of reads /proc/<tid>/status, and doing that on every
        // syscall cost 18.79us against 4.86us before -- a 4x regression on
        // the hot path. A task's tgid never changes, so one lookup per task
        // is enough.
        ::pid_t host_tgid = host_tgid_of(cur_);
        const std::int32_t pid = gpid_of(host_tgid);
        const std::int32_t tid = gpid_of(cur_);
        std::int32_t ppid = 0;
        if (auto it = gppid_.find(pid); it != gppid_.end()) {
            ppid = it->second;
        } else if (pid != init_gpid()) {
            // The child's attach stop can win the race with the parent's
            // fork event, so its first syscall arrives with no parent link.
            // The host knows the parent; take it from there.
            const ::pid_t hp = status_field(host_tgid, "PPid:");
            if (const std::int32_t gp = hp > 0 ? known_gpid_of(hp) : 0; gp > 0) {
                set_parent(pid, gp);
                ppid = gp;
            }
        } else if (host_pids_) {
            // init's parent is linuxity itself, which the guest can see
            ppid = static_cast<std::int32_t>(::getpid());
            set_parent(pid, ppid);
        }
        return TaskIds{pid, tid, ppid};
    }

    // Cached host tgid of a host tid.
    ::pid_t host_tgid_of(::pid_t tid) {
        if (auto it = tgid_cache_.find(tid); it != tgid_cache_.end()) return it->second;
        const ::pid_t t = tgid_of(tid);
        const ::pid_t out = t > 0 ? t : tid;
        tgid_cache_[tid] = out;
        return out;
    }

    // Every traced guest process (host tgids, one per process).
    [[nodiscard]] std::vector<::pid_t> host_tgids() {
        std::unordered_set<::pid_t> seen;
        std::vector<::pid_t> out;
        for (const auto& [tid, _] : tasks_)
            if (const ::pid_t tg = host_tgid_of(tid); seen.insert(tg).second) out.push_back(tg);
        return out;
    }

    // A new thread `child` in the same process as `creator` (in_group() said so).
    void note_thread(::pid_t creator, ::pid_t child) {
        const ::pid_t tg = host_tgid_of(creator);
        tgid_cache_[child] = tg;
        ig_bar_wait(tg);
        if (ig_table_) ig_table_->add_thread(child, gpid_of(child));
        proc_events_.push_back({ProcEvent::thread, gpid_of(child), gpid_of(tg), {}, {}});
    }

    // -- Signal delivery ---------------------------------------------------
    // The guest issued kill/tgkill/tkill against a GUEST pid. Translate that
    // pid to the real host tid of the traced task and deliver the signal
    // THERE (never to the raw host pid, which is an unrelated task). Returns
    // the guest-visible result: 0 on delivery, -ESRCH if the target guest pid
    // is unknown, or -errno if the host kill(2) itself fails.
    [[nodiscard]] std::int64_t deliver_signal(std::int32_t gpid,
                                              std::int32_t signum) {
        // kill(2)'s pid argument is a SUM, not a number:
        //   pid  > 0  -> that process
        //   pid == 0  -> every process in the CALLER's group
        //   pid == -1 -> every process we may signal
        //   pid  < -1 -> every process in group (-pid)
        //
        // All three non-positive forms used to collapse to the caller, so
        // kill(-childpgid, sig) signalled US instead of the child -- the
        // caller's handler ran and the target never saw it. LTP's kill10
        // caught this; it drives process groups with kill(-pid, SIGUSR1).
        //
        // We do not model process GROUPS on Linux: setpgid is accepted and
        // discarded (abi/syscall.hpp's flat model, since only the Darwin
        // backend declares models_process_groups), so the host pgid of every
        // traced task is the same and cannot distinguish one group from
        // another. Filtering on it signalled EVERY task, which leaked across
        // groups -- kill10 saw "unexpected signal 10".
        //
        // What we DO track is the guest process TREE (gppid_). A group leader
        // plus its descendants is a sound approximation: it is exactly right
        // for the shape programs actually use (fork children, setpgid the
        // leader, signal the group), and it is bounded -- unlike signalling
        // everything. Reaching only the leader was the other extreme, and
        // kill10's handshake hung waiting for acks that never came.
        if (gpid < -1 || gpid == 0 || gpid == -1) {
            const std::int32_t leader =
                (gpid < -1) ? -gpid : gpid_of(cur_);

            std::vector<::pid_t> targets;
            // Collect FIRST: deliver_to_tid calls gpid_of, which can insert
            // into gpid_ and invalidate an iterator we were holding.
            for (const auto& [tid, gp] : gpid_)
                if (gp == leader || descends_from(gp, leader))
                    targets.push_back(tid);
            // host pids keep no gpid_ map; the tree is gppid_ itself
            if (host_pids_)
                for (const auto& [gp, _] : gppid_)
                    if ((gp == leader || descends_from(gp, leader)) && tasks_.count(gp))
                        targets.push_back(static_cast<::pid_t>(gp));

            // The implicit forms (0 and -1) always include the caller, which
            // may not be in gpid_ (the root task is tracked separately). An
            // explicit -pgid must NOT add the caller unless it is in that
            // tree -- doing so unconditionally made the sender signal itself,
            // which native does not.
            const bool implicit = (gpid == 0 || gpid == -1);
            if (implicit &&
                std::find(targets.begin(), targets.end(), cur_) == targets.end())
                targets.push_back(cur_);

            int delivered = 0;
            std::int64_t first_err = 0;
            for (const ::pid_t tid : targets) {
                const std::int64_t rc = deliver_to_tid(tid, signum);
                if (rc == 0) ++delivered;
                else if (first_err == 0) first_err = rc;
            }
            if (delivered == 0)
                return first_err != 0 ? first_err
                                      : -static_cast<std::int64_t>(Errno::esrch);
            return 0;
        }

        const ::pid_t tid = host_tid_of(gpid);
        if (tid < 0) return -static_cast<std::int64_t>(Errno::esrch);
        // a host process outside the guest: the host kernel decides
        if (host_pids_ && !known_gpid_of(tid))
            return ::kill(tid, signum) == 0 ? 0 : -static_cast<std::int64_t>(errno);
        return deliver_to_tid(tid, signum);
    }

    // Is guest pid `p` a descendant of `root`? Walks gppid_ with a bounded
    // depth so a cycle (which should not happen, but a stale entry could
    // create one) cannot spin.
    [[nodiscard]] bool descends_from(std::int32_t p, std::int32_t root) const {
        for (int hops = 0; hops < 64 && p > 1 && p != init_gpid(); ++hops) {
            const auto it = gppid_.find(p);
            if (it == gppid_.end()) return false;
            p = it->second;
            if (p == root) return true;
        }
        return false;
    }

    // The signal being raised is a tkill/tgkill's (see Raise::to_thread).
    void signal_thread_next(bool on) noexcept { signal_thread_ = on; }
    bool signal_thread_{false};

    // Deliver one signal to one host tid, with the guest sender in si_pid.
    [[nodiscard]] std::int64_t deliver_to_tid(::pid_t tid, std::int32_t signum) {

        // WHO the signal came from. The supervisor is the one issuing the
        // delivery, so a plain tgkill puts the SUPERVISOR's host pid in
        // si_pid -- a six-digit number that does not exist in the guest's
        // namespace. LTP's kill10 reported "received unexpected signal 10
        // from 1690548" for every process-group signal because of it, and any
        // program that checks its sender (a supervisor, an init, a test
        // harness) gets a pid it cannot match.
        //
        // rt_tgsigqueueinfo lets the sender state si_pid explicitly, and we
        // know the right answer: the guest pid of the task that made the call.
        //
        // si_code has to be SI_QUEUE, not SI_USER. The kernel REFUSES a
        // foreign sender's SI_USER with EPERM (measured) -- that rule exists
        // so nobody can forge a sender identity, and we are a foreign sender
        // from its point of view. SI_QUEUE is permitted and carries si_pid
        // faithfully.
        //
        // The tradeoff is honest: a handler that inspects si_code sees
        // SI_QUEUE where native would say SI_USER. That is the lesser error --
        // si_pid is what programs actually branch on (LTP's kill10 replies to
        // si_pid and never looks at si_code), and the alternative was a host
        // pid the guest cannot resolve at all.
        siginfo_t si{};
        si.si_signo = signum;
        si.si_code  = SI_QUEUE;
        // the sender's PROCESS, as the receiver's pid namespace numbers it:
        // glibc's setuid() signals every thread and each ignores one that
        // isn't SI_TKILL from its own getpid() -- then setuid() never returns
        const ::pid_t tg = host_tgid_of(tid);
        si.si_pid   = local_pid(known_gpid_of(tg), known_gpid_of(host_tgid_of(cur_)));
        si.si_uid   = sender_uid_;       // the sender's real uid in the guest
        // marks it as a kill(2) or tkill(2), turned back into one at delivery
        si.si_value.sival_int = signal_thread_ ? kTkillMark : kKillMark;

        // signal 0 queues nothing -- it is a pure permission/liveness probe --
        // so it must go through the plain form. A stop is the main thread's
        // to take, which is where stop_owed_ expects it.
        const bool one = signal_thread_ || signum == SIGSTOP;
        long rc = signum == 0
                      ? ::syscall(SYS_tgkill, tg, tid, signum)
                  : one ? ::syscall(SYS_rt_tgsigqueueinfo, tg, tid, signum, &si)
                        : ::syscall(SYS_rt_sigqueueinfo, tg, signum, &si);
        if (rc != 0 && errno != EAGAIN && errno != ESRCH) {
            // A kernel that refuses the queued form still has to deliver;
            // fall back to the direct ones, which are right apart from si_pid.
            rc = one ? ::syscall(SYS_tgkill, tg, tid, signum) : ::kill(tg, signum);
        }
        // Translate through the ONE table (abi/wire/errno_map.hpp) rather than
        // casting: `Errno{errno}` asserts the host's errno numbering equals
        // the guest's. It happens to on Linux/x86-64, which is exactly why
        // the bug would survive here and surface on an ABI where it doesn't.
        if (rc == 0) {
            if (signum == SIGCONT) continue_group(tid);
            if (signum == SIGSTOP) stop_owed_.insert(tid);
            return 0;
        }
        return -static_cast<std::int64_t>(abi::wire::errno_from_host(errno));
    }

    // A traced task in group-stop sits in a ptrace stop, which SIGCONT can't
    // wake; only the tracer can. Resume every stopped thread of tid's process
    // so it picks up the SIGCONT and its parent sees WCONTINUED.
    void continue_group(::pid_t tid) {
        const ::pid_t tg = host_tgid_of(tid);
        std::vector<::pid_t> wake;
        for (::pid_t s : stopped_)
            if (host_tgid_of(s) == tg) wake.push_back(s);
        if (wake.empty()) return;
        for (::pid_t s : wake) {
            stopped_.erase(s);
            resume_run(s, 0);
        }
        proc_events_.push_back({ProcEvent::cont, gpid_of(tg), 0, {}, {}});
    }

    // Run the trapped setpgid(pid, pgid) on the host with both ids made
    // host ids, then give the guest `ret`. Records whether the group now
    // exists for real, which decides how wait4(-pgid) is served.
    [[nodiscard]] Result<std::int64_t> mirror_setpgid(std::int32_t gpid, std::int32_t gpgid,
                                                      std::int64_t ret) {
        const ::pid_t hp = gpid == 0 ? 0 : host_tid_of(gpid);
        const ::pid_t hg = gpgid == 0 ? 0 : host_tid_of(gpgid);
        if (hp < 0 || hg < 0) return forward_sync_then_set(ret);
        Task& t = tasks_[cur_];
        Regs r = t.regs;
        r.set_arg(0, static_cast<std::uint64_t>(hp));
        r.set_arg(1, static_cast<std::uint64_t>(hg));
        (void)r.store(cur_);
        t.regs = r;
        const std::int32_t group = gpgid ? gpgid : (gpid ? gpid : gpid_of(host_tgid_of(cur_)));
        return forward_sync([this, ret, group](std::int64_t host) {
            if (host == 0) host_groups_.insert(group);
            set_ret_now(ret);
        });
    }

    // Run the trapped TIOCSPGRP on the host with the group as a host id, so
    // the real tty sends ^C/^Z/SIGTTIN to the right job. The guest's pid_t
    // is put back afterwards.
    [[nodiscard]] Result<std::int64_t> mirror_tcsetpgrp(std::uint64_t argp, std::int32_t gpgid,
                                                        std::int64_t ret) {
        const ::pid_t hg = host_tid_of(gpgid);
        if (hg <= 0 || !argp) return forward_sync_then_set(ret);
        std::array<std::byte, 4> saved{};
        if (!copy_in(uaddr(argp), saved)) return forward_sync_then_set(ret);
        std::array<std::byte, 4> hb{};
        std::memcpy(hb.data(), &hg, 4);
        if (!copy_out(uaddr(argp), hb)) return forward_sync_then_set(ret);
        return forward_sync([this, ret, argp, saved](std::int64_t) {
            (void)copy_out(uaddr(argp), saved);
            set_ret_now(ret);
        });
    }

    // What the sendmsg being served says of its sender, in the guest's words.
    [[nodiscard]] const std::optional<abi::wire::Ucred>& sent_creds() const noexcept { return sent_creds_; }
    std::optional<abi::wire::Ucred> sent_creds_;
    // Walk sendmsg's control buffer for SCM_CREDENTIALS and replace the
    // guest's {pid, uid, gid} with the host task's, remembering the guest
    // bytes so they can be put back after the call. Root in the guest may
    // name any of its own processes; anything else is left for the kernel
    // to refuse.
    void rewrite_scm_creds(::pid_t w, std::uint64_t msg, Task& t) {
        auto peek = [&](std::uint64_t a, std::uint64_t& out) {
            errno = 0;
            const long v = ::ptrace(PTRACE_PEEKDATA, w, reinterpret_cast<void*>(a), 0);
            if (errno) return false;
            out = static_cast<std::uint64_t>(v);
            return true;
        };
        std::uint64_t ctl = 0, ctllen = 0;
        if (!msg || !peek(msg + 32, ctl) || !peek(msg + 40, ctllen) || !ctl) return;
        std::uint64_t off = 0;
        while (off + 16 <= ctllen) {
            std::uint64_t len = 0, lt = 0;
            if (!peek(ctl + off, len) || !peek(ctl + off + 8, lt) || len < 16) return;
            const auto level = static_cast<std::uint32_t>(lt), type = static_cast<std::uint32_t>(lt >> 32);
            if (level == 1 /*SOL_SOCKET*/ && type == 2 /*SCM_CREDENTIALS*/ && len >= 28) {
                std::uint64_t w0 = 0, w1 = 0;
                const std::uint64_t at = ctl + off + 16;
                if (!peek(at, w0) || !peek(at + 8, w1)) return;
                const std::int32_t gp = global_pid(known_gpid_of(host_tgid_of(w)), static_cast<std::int32_t>(static_cast<std::uint32_t>(w0)));
                const ::pid_t hp = host_tgid_of(host_tid_of(gp) > 0 ? host_tid_of(gp) : w);
                const auto hu = static_cast<std::uint64_t>(::getuid());
                const auto hg = static_cast<std::uint64_t>(::getgid());
                const std::uint64_t n0 = static_cast<std::uint32_t>(hp) | (hu << 32);
                const std::uint64_t n1 = (w1 & ~0xffffffffull) | hg;
                sent_creds_ = abi::wire::Ucred{static_cast<std::int32_t>(static_cast<std::uint32_t>(w0)),
                                               static_cast<std::uint32_t>(w0 >> 32), static_cast<std::uint32_t>(w1)};
                ::ptrace(PTRACE_POKEDATA, w, reinterpret_cast<void*>(at), reinterpret_cast<void*>(n0));
                ::ptrace(PTRACE_POKEDATA, w, reinterpret_cast<void*>(at + 8), reinterpret_cast<void*>(n1));
                t.on_exit = [w, at, w0, w1](std::int64_t) {
                    ::ptrace(PTRACE_POKEDATA, w, reinterpret_cast<void*>(at), reinterpret_cast<void*>(w0));
                    ::ptrace(PTRACE_POKEDATA, w, reinterpret_cast<void*>(at + 8), reinterpret_cast<void*>(w1));
                };
                return;
            }
            off += (len + 7) & ~std::uint64_t{7};
        }
    }

    // The siginfo a guest queues names its sender as the guest sees it, and
    // the kernel passes si_pid/si_uid through untouched for SI_QUEUE, to
    // itself or another process (measured on x86-64 and Android). It used
    // to be rewritten to the host pid and uid, so sigtimedwait saw a pid
    // that doesn't exist in the guest. Nothing to fix.
    void fix_queued_siginfo(::pid_t, std::uint64_t, Task&) {}

    // clone and clone3 can store the new task's tid in memory: the creator's
    // (CLONE_PARENT_SETTID, which glibc uses for a thread) or the child's
    // (CLONE_CHILD_SETTID, for a fork). glibc keeps that word as the task's
    // identity and never asks gettid() again: it is what a recursive mutex
    // records as its owner. The kernel writes the HOST tid, so it has to
    // become the guest's before the new task runs an instruction. Done when
    // the creator's clone returned, a thread could lock as one id and unlock
    // as the other; glibc refuses that unlock and the lock is held for good.
    //
    // The kernel orders neither the child's first stop nor the creator's
    // clone exit, so the pointers are noted at the clone's entry and each
    // side settles what it can. A word is only touched while it holds exactly
    // that child's host tid, which also tells whose clone an entry was.
    struct CloneTids {
        ::pid_t creator{0};
        ::pid_t child{0};            // known once the clone has returned
        std::uint64_t ptid{0}, ctid{0};
        bool new_pidns{false};       // the child is pid 1 to itself
        ::pid_t made{0};             // the same, from the clone's event on
    };
    std::vector<CloneTids> clone_tids_;

    void note_clone_tids(::pid_t w, const Regs& r, abi::Sysno sc, std::uint64_t flags) {
        constexpr std::uint64_t kParentSettid = 0x00100000, kChildSettid = 0x01000000, kNewpid = 0x20000000;
        // an earlier clone of this task's that failed or was restarted
        std::erase_if(clone_tids_, [&](const CloneTids& c) { return c.creator == w && c.child == 0; });
        if (host_pids_ || !(flags & (kParentSettid | kChildSettid))) return;
        CloneTids c{.creator = w, .new_pidns = (flags & kNewpid) != 0};
        if (sc == abi::Sysno::clone3) {
            // struct clone_args { u64 flags, pidfd, child_tid, parent_tid, ... }
            errno = 0;
            c.ctid = static_cast<std::uint64_t>(::ptrace(PTRACE_PEEKDATA, w, reinterpret_cast<void*>(r.arg(0) + 16), 0));
            c.ptid = static_cast<std::uint64_t>(::ptrace(PTRACE_PEEKDATA, w, reinterpret_cast<void*>(r.arg(0) + 24), 0));
            if (errno) return;
        } else {
            c.ptid = r.arg(2);
            c.ctid = r.arg(kTraceeArch == abi::Arch::aarch64 ? 4 : 3);   // tls and ctid swap places
        }
        if (!(flags & kParentSettid)) c.ptid = 0;
        if (!(flags & kChildSettid)) c.ctid = 0;
        clone_tids_.push_back(c);
    }

    // A thread its creator made with no stop at the call (do_thread in the
    // blob): what translate_entry_args and the call's exit do for the others.
    // The kernel has written the tid by now, and neither of the two has run.
    void thread_made(::pid_t w, ::pid_t child) {
        exit_stop(w, true);
        Regs r{};
        if (host_pids_ || !Regs::fetch(w, r) || abi::decode(kTraceeArch, r.nr()) != abi::Sysno::clone3) return;
        std::array<std::uint64_t, 4> a{};   // flags, pidfd, child_tid, parent_tid
        ::iovec local{a.data(), sizeof a}, remote{reinterpret_cast<void*>(r.arg(0)), sizeof a};
        if (::process_vm_readv(w, &local, 1, &remote, 1, 0) != static_cast<::ssize_t>(sizeof a)) return;
        if (a[0] & 0x00100000 /*CLONE_PARENT_SETTID*/) (void)swap_tid(w, a[3], child, gpid_of(child));
    }

    // Replace the tid at `at` in w's memory if it is `from`. Exactly four
    // bytes: other threads may be writing the ones next to it.
    static bool swap_tid(::pid_t w, std::uint64_t at, ::pid_t from, std::int32_t to) {
        if (at == 0) return false;
        errno = 0;
        const long word = ::ptrace(PTRACE_PEEKDATA, w, reinterpret_cast<void*>(at), 0);
        if (errno || static_cast<::pid_t>(static_cast<std::uint32_t>(word)) != from) return false;
        ::iovec local{&to, sizeof to}, remote{reinterpret_cast<void*>(at), sizeof to};
        if (::process_vm_writev(w, &local, 1, &remote, 1, 0) == static_cast<::ssize_t>(sizeof to)) return true;
        const auto uw = (static_cast<std::uint64_t>(word) & ~0xffffffffull) | static_cast<std::uint32_t>(to);
        return ::ptrace(PTRACE_POKEDATA, w, reinterpret_cast<void*>(at), reinterpret_cast<void*>(uw)) == 0;
    }

    // A new task's first stop: it has not run yet.
    void settle_clone_tids(::pid_t child) {
        // Its own record, where the event has said which that is: the words of
        // another may hold a guest tid by now, with the same number as child.
        const bool known = std::ranges::any_of(clone_tids_, [&](const CloneTids& c) { return c.made == child; });
        for (std::size_t i = 0; i < clone_tids_.size();) {
            const CloneTids c = clone_tids_[i];
            // the words hold the host tid, so look before giving out a number
            auto holds = [&](std::uint64_t at) {
                if (at == 0) return false;
                errno = 0;
                const long v = ::ptrace(PTRACE_PEEKDATA, child, reinterpret_cast<void*>(at), 0);
                return errno == 0 && static_cast<::pid_t>(static_cast<std::uint32_t>(v)) == child;
            };
            if ((!known || c.made == child) && (holds(c.ptid) || holds(c.ctid))) {
                (void)host_tgid_of(child);   // a thread that exits early is still known as one
                const std::int32_t g = gpid_of(child);
                const std::int32_t l = local_pid(gpid_of(host_tgid_of(c.creator)), g);
                (void)swap_tid(child, c.ptid, child, l > 0 ? l : g);
                (void)swap_tid(child, c.ctid, child, c.new_pidns ? 1 : l > 0 ? l : g);
            }
            if (c.child == child) clone_tids_.erase(clone_tids_.begin() + static_cast<std::ptrdiff_t>(i));
            else ++i;
        }
    }

    // The creator's clone returned `child`, `g` to the guest. Without a
    // shared address space the creator's copy of the tid is only here.
    void clone_returned(::pid_t w, ::pid_t child, std::int32_t g) {
        for (auto it = clone_tids_.begin(); it != clone_tids_.end(); ++it) {
            if (it->creator != w || it->child != 0) continue;
            (void)swap_tid(w, it->ptid, child, g);
            // still to make its first stop? then its own word is to do
            if (tasks_.count(child) && !gt_first_seen_.count(child)) it->child = child;
            else clone_tids_.erase(it);
            return;
        }
    }
    void forget_clone_tids(::pid_t gone) {
        std::erase_if(clone_tids_, [&](const CloneTids& c) {
            return c.child == gone || (c.creator == gone && c.child == 0);
        });
    }

    // Which argument of `sc` is a pid/tid the host would resolve, or -1.
    [[nodiscard]] static int pid_arg_of(abi::Sysno sc) noexcept {
        using S = abi::Sysno;
        switch (sc) {
            case S::sched_setaffinity: case S::sched_setscheduler:
            case S::sched_getscheduler: case S::sched_setparam:
            case S::sched_getparam: case S::sched_rr_get_interval:
            case S::sched_setattr: case S::sched_getattr:
            case S::prlimit64: case S::kcmp:
            case S::rt_sigqueueinfo: case S::rt_tgsigqueueinfo:
            case S::migrate_pages: case S::move_pages: case S::get_robust_list:
                return 0;
            case S::ioprio_get: case S::ioprio_set:
            case S::perf_event_open:   // (attr, pid, cpu, group_fd, flags)
                return 1;
            default:
                return -1;
        }
    }

    // Reverse of gpid_of: a guest pid -> its host tid, or -1. pid 1 is the
    // root task.
    //
    // Only guest pids. This used to also accept a raw traced host tid, from
    // when fork returned host pids to the guest; it doesn't any more, and on
    // a host with a small pid_max (Android's is 32768) host pids wrap into
    // the same range guest pids reach, so waitpid(child) sometimes landed on
    // an unrelated tracee and got ECHILD.
    [[nodiscard]] ::pid_t host_tid_of(std::int32_t pid) const {
        if (host_pids_) return pid > 0 ? static_cast<::pid_t>(pid) : -1;
        if (pid == 1) return root_pid_;
        if (auto it = host_of_gpid_.find(pid); it != host_of_gpid_.end()) return it->second;
        return -1;
    }

    // -- GuestMem: the CURRENT task's pages ARE the guest memory. -----------

    // process_vm_readv/writev for the current task: bytes moved between its
    // `local` ranges and guest process `pid`'s `remote` ones, or -errno.
    // Whether the host's kernel would let one guest process at another says
    // nothing about the guest's rules; linuxity traces both and may.
    [[nodiscard]] std::int64_t vm_transfer(std::int32_t pid, std::span<const ::iovec> local,
                                           std::span<const ::iovec> remote, bool write) const {
        const ::pid_t other = host_tid_of(pid);
        if (other <= 0) return -ESRCH;
        const ::pid_t from = write ? cur_ : other, to = write ? other : cur_;
        std::vector<std::byte> buf;
        std::int64_t total = 0;
        std::size_t li = 0, lo = 0, ri = 0, ro = 0;
        for (;;) {
            while (li < local.size() && lo == local[li].iov_len) { ++li; lo = 0; }
            while (ri < remote.size() && ro == remote[ri].iov_len) { ++ri; ro = 0; }
            if (li == local.size() || ri == remote.size()) return total;
            const std::size_t n = std::min({local[li].iov_len - lo, remote[ri].iov_len - ro, std::size_t{1} << 20});
            if (buf.size() < n) buf.resize(n);
            void* const lp = static_cast<char*>(local[li].iov_base) + lo;
            void* const rp = static_cast<char*>(remote[ri].iov_base) + ro;
            ::iovec here{buf.data(), n}, there{write ? lp : rp, n};
            ::ssize_t got = ::process_vm_readv(from, &here, 1, &there, 1, 0);
            if (got > 0) {
                here.iov_len = static_cast<std::size_t>(got);
                there = {write ? rp : lp, here.iov_len};
                got = ::process_vm_writev(to, &here, 1, &there, 1, 0);
            }
            if (got <= 0) return total ? total : errno == ESRCH ? -ESRCH : -EFAULT;
            total += got;
            if (static_cast<std::size_t>(got) < n) return total;
            lo += n;
            ro += n;
        }
    }
    // Queue a signal with its siginfo to a guest process. -errno or 0.
    [[nodiscard]] int queue_signal(std::int32_t pid, int sig, const void* info) const {
        const ::pid_t host = host_tid_of(pid);
        if (host <= 0) return -ESRCH;
        return ::syscall(SYS_rt_sigqueueinfo, host, sig, info) == 0 ? 0 : -errno;
    }
    // The guest process the current task's pidfd `fd` names: 0 = it is gone,
    // -1 = not a pidfd.
    [[nodiscard]] std::int32_t pid_of_pidfd(int fd) const {
        char path[64], line[256];
        std::snprintf(path, sizeof path, "/proc/%d/fdinfo/%d", static_cast<int>(cur_), fd);
        std::FILE* f = host::fopen_cloexec(path, "r");
        if (!f) return -1;
        int host = 0;
        bool found = false;
        while (!found && std::fgets(line, sizeof line, f)) found = std::sscanf(line, "Pid: %d", &host) == 1;
        std::fclose(f);
        if (!found) return -1;
        return host > 0 ? std::max(guest_pid_of_host(host), 0) : 0;
    }
    // Once a process has been waited for, the host no longer says whose a
    // pidfd was. A pidfd's inode is its process's alone (pidfs, Linux 6.9),
    // so each process leaves its own behind as it exits. Only asked about
    // by a caller in a pid namespace of its own, so only kept once there
    // is one: four system calls an exit that everything else is spared.
    void note_pidfd_of(::pid_t w) {
        if (!ig_ns_used_) return;
        const std::int32_t g = known_gpid_of(w);
        if (g <= 0) return;
        const int fd = static_cast<int>(::syscall(SYS_pidfd_open, w, 0));   // a process, not a thread
        if (fd < 0) return;
        struct ::stat st{};
        struct ::statfs fs{};
        if (::fstatfs(fd, &fs) == 0 && fs.f_type == 0x50494446 /*PID_FS_MAGIC*/ && ::fstat(fd, &st) == 0) {
            gone_pidfd_[st.st_ino] = g;
            if (gone_pidfd_.size() > 4096) gone_pidfd_.erase(gone_pidfd_.begin());
        }
        ::close(fd);
    }
    // The guest process the current task's pidfd `fd` named, 0 if unknown.
    [[nodiscard]] std::int32_t gone_pid_of_pidfd(int fd) const {
        char path[64];
        std::snprintf(path, sizeof path, "/proc/%d/fd/%d", static_cast<int>(cur_), fd);
        struct ::stat st{};
        if (gone_pidfd_.empty() || ::stat(path, &st) != 0) return 0;
        const auto it = gone_pidfd_.find(st.st_ino);
        return it == gone_pidfd_.end() ? 0 : it->second;
    }
    std::map<std::uint64_t, std::int32_t> gone_pidfd_;
    [[nodiscard]] Status copy_in(UAddr src, std::span<std::byte> dst) const {
        ::iovec local{dst.data(), dst.size()};
        ::iovec remote{reinterpret_cast<void*>(value(src)), dst.size()};
        auto n = ::process_vm_readv(cur_, &local, 1, &remote, 1, 0);
        if (n >= 0 && std::size_t(n) == dst.size()) return ok();
        // Memory the guest can't read is EFAULT, as it is for the kernel's own
        // copy. The peek below ignores page protection, so with it a PROT_NONE
        // pointer read as an empty string.
        if (n >= 0 || errno == EFAULT) return err(Errno::efault);
        // process_vm_readv is denied (EPERM) for a task that dropped its
        // dumpable flag or changed credentials — e.g. gpg-agent/dirmngr call
        // prctl(PR_SET_DUMPABLE,0) and setuid for security, which makes their
        // memory unreadable via the /proc-mem path EVEN for the tracer. The
        // ptrace peek path goes through the ptrace access check (we ARE the
        // tracer) and still works, so fall back to it. Without this, reading a
        // bind()'s sockaddr fails, the AF_UNIX path can't be translated, and
        // the socket leaks onto the HOST filesystem.
        return peek_in(value(src), dst);
    }
    // Word-granular read via PTRACE_PEEKDATA. Ordered against the tracee and
    // permitted for any task we trace regardless of its dumpable/cred state.
    [[nodiscard]] Status peek_in(std::uint64_t at, std::span<std::byte> dst) const {
        std::size_t off = 0;
        while (off < dst.size()) {
            errno = 0;
            long word = ::ptrace(PTRACE_PEEKDATA, cur_,
                                 reinterpret_cast<void*>(at + off), nullptr);
            if (word == -1 && errno != 0) return err(Errno::efault);
            auto* wb = reinterpret_cast<const unsigned char*>(&word);
            for (std::size_t i = 0; i < sizeof(long) && off + i < dst.size(); ++i)
                dst[off + i] = static_cast<std::byte>(wb[i]);
            off += sizeof(long);
        }
        return ok();
    }
    [[nodiscard]] Status copy_out(UAddr dst, std::span<const std::byte> src) const {
        ::iovec local{const_cast<std::byte*>(src.data()), src.size()};
        ::iovec remote{reinterpret_cast<void*>(value(dst)), src.size()};
        auto n = ::process_vm_writev(cur_, &local, 1, &remote, 1, 0);
        if (n >= 0 && std::size_t(n) == src.size()) return ok();
        if (n >= 0 || errno == EFAULT) return err(Errno::efault);   // as in copy_in
        // Same rationale as copy_in: fall back to the ptrace poke path for a
        // task whose /proc-mem write access is denied. Word-granular, reading
        // each final partial word first to preserve bytes past src.
        std::size_t off = 0;
        const std::uint64_t at = value(dst);
        while (off < src.size()) {
            errno = 0;
            long word = ::ptrace(PTRACE_PEEKDATA, cur_,
                                 reinterpret_cast<void*>(at + off), nullptr);
            if (word == -1 && errno != 0) return err(Errno::efault);
            auto* wb = reinterpret_cast<unsigned char*>(&word);
            for (std::size_t i = 0; i < sizeof(long) && off + i < src.size(); ++i)
                wb[i] = static_cast<unsigned char>(src[off + i]);
            if (::ptrace(PTRACE_POKEDATA, cur_, reinterpret_cast<void*>(at + off),
                         reinterpret_cast<void*>(word)) != 0)
                return err(Errno::efault);
            off += sizeof(long);
        }
        return ok();
    }

    // Write a path string into the current task. One process_vm_writev (it
    // has landed before it returns, and the task is stopped) instead of a
    // ptrace call per 8 bytes. copy_out falls back to pokes when the vm
    // write is refused (non-dumpable task, read-only page).
    [[nodiscard]] bool poke_path(std::uint64_t at, const std::string& s,
                                 bool dead_scratch = false) const {
        if (copy_out(uaddr(at), std::span<const std::byte>{
                reinterpret_cast<const std::byte*>(s.c_str()), s.size() + 1}))
            return true;
        return dead_scratch ? poke_scratch(at, s) : poke_bytes(at, s);
    }

    // Write a NUL-terminated string into DEAD stack scratch below rsp. Nothing
    // live sits in the tail of the last word there, so there is nothing to
    // preserve and no PEEK first: one POKE per word instead of PEEK+POKE.
    // Still PTRACE_POKEDATA, for the ordering reason in redirect().
    [[nodiscard]] bool poke_scratch(std::uint64_t at, const std::string& s) const {
        const std::size_t n = s.size() + 1;
        for (std::size_t off = 0; off < n; off += sizeof(long)) {
            long word = 0;
            std::memcpy(&word, s.c_str() + off, std::min(sizeof(long), n - off));
            if (::ptrace(PTRACE_POKEDATA, cur_, reinterpret_cast<void*>(at + off),
                         reinterpret_cast<void*>(word)) != 0)
                return false;
        }
        return true;
    }

    // Write a NUL-terminated string into the CURRENT task at `at` using
    // PTRACE_POKEDATA (word-granular). Unlike process_vm_writev, ptrace pokes
    // are ordered against the tracee's own subsequent copy_from_user, so a
    // path spliced here is reliably seen by the syscall we then step. Reads
    // the existing word first to preserve bytes past the string's NUL within
    // the final partial word. Returns false on any poke failure.
    [[nodiscard]] bool poke_bytes(std::uint64_t at, const std::string& s) const {
        const std::size_t n = s.size() + 1;             // include the NUL
        std::size_t off = 0;
        while (off < n) {
            errno = 0;
            long word = ::ptrace(PTRACE_PEEKDATA, cur_,
                                 reinterpret_cast<void*>(at + off), nullptr);
            if (word == -1 && errno != 0) return false;
            auto* wb = reinterpret_cast<unsigned char*>(&word);
            for (std::size_t i = 0; i < sizeof(long) && off + i < n; ++i)
                wb[i] = (off + i < s.size())
                            ? static_cast<unsigned char>(s[off + i])
                            : 0;                        // the terminating NUL
            if (::ptrace(PTRACE_POKEDATA, cur_,
                         reinterpret_cast<void*>(at + off),
                         reinterpret_cast<void*>(word)) != 0)
                return false;
            off += sizeof(long);
        }
        return true;
    }

private:
    // pid 1 exited: shut the rest of the tree down WITHOUT leaving the
    // dispatch loop.
    //
    // The survivors are detached daemons (gpg-agent, dirmngr) or foreground
    // children still running when the session leader exited -- pacman
    // mid-transaction, say. They get a CATCHABLE SIGTERM first, so pacman can
    // unlink db.lck and roll back instead of leaving a half-written local DB,
    // then SIGKILL after a 2s grace window for anything that ignores it.
    //
    // That grace window used to resume every task with PTRACE_CONT. Under
    // seccomp a syscall stop resumed that way runs the call NATIVELY,
    // untranslated, against the host filesystem -- so for two seconds after
    // init died every guest process was outside its root. python's
    // forkserver child, mid-import, opened /usr/lib/python3.14/threading.py
    // on the HOST and died with "No module named 'threading'", and pacman's
    // own cleanup was unlinking a host path instead of its lock. Now next()
    // keeps serving the survivors normally until they exit or the deadline
    // passes, and kill_remaining() ends it.
    void begin_drain() {
        draining_ = true;
        drain_deadline_ = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(2000);
        // Block SIGCHLD so next() can sigtimedwait for it: a blocked signal
        // pends even under the default (ignore) disposition, so a state
        // change can never slip in unnoticed between waitpid and the wait.
        ::sigset_t chld;
        ::sigemptyset(&chld);
        ::sigaddset(&chld, SIGCHLD);
        (void)::pthread_sigmask(SIG_BLOCK, &chld, nullptr);
        for (const auto& [tid, _] : tasks_) {
            ::kill(tid, SIGCONT);
            ::kill(tid, SIGTERM);
        }
    }

    // waitpid(-1), but nobody is left out. The kernel looks through the tracees
    // in list order and returns the first with a stop to report. With enough
    // processes making calls back to back the same few always have one, and
    // the rest are frozen: of 24 in a loop, some got 5 calls in 3 seconds.
    //
    // So once a millisecond, collect ALL that are waiting and serve those in
    // turn. In between, the kernel's order costs nothing extra (strict turns
    // for every stop cost a busy guest 10-25% of its calls).
    //
    // With many tasks the walk itself is the cost: every tracee until one has
    // a stop to report, and all of them before the call sleeps, 15 to 60 ns
    // each. With 1500 processes asleep a fork and exit took over twice as
    // long as with none. But a stop raises SIGCHLD with its task's id, and
    // asking for one task is one look (from Linux 5.13). So from kByNameFrom
    // tasks on, the signal says whom to ask.
    //
    // SIGCHLD doesn't queue: a stop while one is pending says nothing. Such a
    // stop came before that signal was taken, so at each one taken the tasks
    // that stopped a moment ago are asked too (the busy ones are the likely
    // ones), and a sweep is owed, which finds the rest.
    ::pid_t wait_any(int& st, int flags) {
        kernel::CallClock::tick();
        const bool named = by_name();
        if (const auto now = std::chrono::steady_clock::now();
            ready_.empty() && live_ > 1 && now - last_sweep_ >= sweep_every(named) && (!named || sweep_owed_))
            sweep(now);
        if (!late_kicks_.empty()) kick_late();
        if (ready_.empty() && !late_kicks_.empty() && !(flags & WNOHANG)) {
            // A look now and then for as long as they sleep, and a stop of
            // any task in between is served at once: SIGCHLD, blocked for the
            // while so that it pends, ends the wait.
            ::sigset_t chld, old;
            ::sigemptyset(&chld);
            ::sigaddset(&chld, SIGCHLD);
            ::pthread_sigmask(SIG_BLOCK, &chld, &old);
            ::pid_t w = 0;
            for (; !late_kicks_.empty(); kick_late()) {
                if (w = ::waitpid(-1, &st, __WALL | WNOHANG); w != 0) break;
                const auto us = late_kick_every().count();
                const ::timespec ts{static_cast<::time_t>(us / 1'000'000), static_cast<long>(us % 1'000'000 * 1000)};
                if (::sigtimedwait(&chld, nullptr, &ts) == SIGCHLD) sweep_owed_ = ask_recent_ = true;
            }
            ::pthread_sigmask(SIG_SETMASK, &old, nullptr);
            if (w != 0) {
                if (named && w > 0) note_recent(w);
                return w;
            }
        }
        if (ready_.empty() && !named) {
            named_.clear();
            ask_recent_ = false;
            streak_ = 0;
            const ::pid_t w = ::waitpid(-1, &st, __WALL | flags);
            if (w <= 0) sweep_owed_ = false;   // that was a look at them all
            return w;
        }
        if (named) streak_ = std::min(streak_ + 1, kProbeFrom);
        if (ready_.empty()) {
            const ::pid_t w = wait_named(st, flags);
            if (w > 0) note_recent(w);
            if (w != kInReady) return w;
        }
        const ReadyStop r = ready_.front();
        ready_.pop_front();
        st = r.status;
        // Something new to say already? Then it was killed while it waited its
        // turn, or an exec in another thread took over its tid: the stop we
        // hold is of a task that is gone. (One collected this instant has
        // waited no longer than any stop does between its report and us.)
        if (int s = 0; WIFSTOPPED(st) && std::chrono::steady_clock::now() - r.at > kFreshFor &&
                       ::waitpid(r.tid, &s, __WALL | WNOHANG) == r.tid)
            st = s;
        if (named) note_recent(r.tid);
        return r.tid;
    }
    struct ReadyStop { ::pid_t tid; int status; std::chrono::steady_clock::time_point at{}; };
    static constexpr std::chrono::microseconds kFreshFor{20};
    std::deque<ReadyStop> ready_;

    // Every task with a stop to report, into ready_.
    void sweep(std::chrono::steady_clock::time_point now) {
        last_sweep_ = now;
        sweep_owed_ = false;
        int s = 0;
        ::pid_t w;
        // ends: a stopped task reports nothing new until it is served
        while ((w = ::waitpid(-1, &s, __WALL | WNOHANG)) > 0) {
            const auto it = std::ranges::find(ready_, w, &ReadyStop::tid);
            if (it != ready_.end()) it->status = s;
            else ready_.push_back({w, s, now});
        }
        childless_ = w < 0 && errno == ECHILD && ready_.empty();
    }
    // By name the sweep is what finds a stop whose signal was lost, so it
    // comes as often as a twenty-fifth of the supervisor's time pays for (a
    // tenth cost a busy guest that much of its calls); otherwise it is only
    // there to give everyone a turn.
    [[nodiscard]] std::chrono::microseconds sweep_every(bool named) const {
        return std::chrono::microseconds{named ? std::max(250, live_ * 3 / 2) : 1000};
    }
    // Below this the walk is cheaper than being told: by name costs a
    // sigtimedwait and a look at the recent few for each stop, some 1.5 us,
    // and the two meet at around 500 tasks.
    static constexpr int kByNameFrom = 512;
    static constexpr std::size_t kRecent = 16;
    static constexpr std::chrono::microseconds kRecentFor{1000};
    static constexpr ::pid_t kInReady = -2;
    [[nodiscard]] static int by_name_from() {
        static const int from = [] {
            // LINUXITY_TEST_BY_NAME_FROM: the task count it starts at (tests only)
            if (const char* e = std::getenv("LINUXITY_TEST_BY_NAME_FROM")) return std::atoi(e);
            ::utsname u{};
            int major = 0, minor = 0;
            if (::uname(&u) != 0 || std::sscanf(u.release, "%d.%d", &major, &minor) != 2) return INT_MAX;
            // before 5.13 asking for one task walks them all as well
            return major > 5 || (major == 5 && minor >= 13) ? kByNameFrom : INT_MAX;
        }();
        return from;
    }
    [[nodiscard]] bool by_name() {
        if (live_ < by_name_from() || draining_) return false;
        if (!chld_held_) {
            // A stop raises SIGCHLD unless it is ignored outright (an
            // inherited SIG_IGN, SA_NOCLDSTOP), and only a blocked one stays
            // to be read. The stops so far raised none we can count on.
            struct ::sigaction sa{};
            if (::sigaction(SIGCHLD, nullptr, &sa) == 0 &&
                (sa.sa_handler == SIG_IGN || (sa.sa_flags & SA_NOCLDSTOP))) {
                sa = {};
                sa.sa_handler = SIG_DFL;
                (void)::sigaction(SIGCHLD, &sa, nullptr);
            }
            ::sigset_t chld;
            ::sigemptyset(&chld);
            ::sigaddset(&chld, SIGCHLD);
            (void)::pthread_sigmask(SIG_BLOCK, &chld, nullptr);
            chld_held_ = true;
            sweep_owed_ = true;
        }
        return true;
    }
    // The next stop, found by name: its tid, kInReady when ready_ has it,
    // 0 for none yet (WNOHANG), -1 with nothing left to wait for.
    ::pid_t wait_named(int& st, int flags) {
        ::sigset_t chld;
        ::sigemptyset(&chld);
        ::sigaddset(&chld, SIGCHLD);
        for (;;) {
            auto now = std::chrono::steady_clock::now();
            // For a while now no stop had to be waited for: then one is
            // there already, as a rule, and if the kernel's walk reaches it
            // soon that one call is all it takes (a guest of busy threads
            // made a seventh fewer calls asking for each by name). A walk
            // that finds none, or one only late, ends the run.
            if (streak_ >= kProbeFrom) {
                const ::pid_t w = ::waitpid(-1, &st, __WALL | WNOHANG);
                const auto then = std::chrono::steady_clock::now();
                if (w > 0) {
                    sweep_owed_ = true;   // the walk's order leaves the far ones out
                    if (then - now > kProbeWithin) streak_ = 0;
                    return w;
                }
                streak_ = 0;
                if (w < 0 && errno == ECHILD) return -1;
                if (w == 0) {   // that was a look at them all
                    last_sweep_ = now = then;
                    sweep_owed_ = false;
                }
            }
            if (std::exchange(ask_recent_, false)) {
                int s = 0;
                std::erase_if(recent_, [&](const Recent& r) {
                    if (now - r.at > kRecentFor) return true;
                    const ::pid_t w = ::waitpid(r.tid, &s, __WALL | WNOHANG);
                    if (w == r.tid) ready_.push_back({r.tid, s, now});
                    std::erase(named_, r.tid);
                    return w < 0;   // gone
                });
            }
            while (!named_.empty()) {
                const ::pid_t p = named_.back();
                named_.pop_back();
                if (const ::pid_t w = ::waitpid(p, &st, __WALL | WNOHANG); w > 0) return w;
            }
            if (!ready_.empty()) return kInReady;
            const auto every = sweep_every(true);
            if (sweep_owed_ && now - last_sweep_ >= every) {
                sweep(now);
                if (!ready_.empty()) return kInReady;
                if (childless_) {
                    errno = ECHILD;
                    return -1;
                }
            }
            // until told; or, with a sweep owed, until that is due
            ::timespec ts{0, 0};
            const ::timespec* until = &ts;
            if (!(flags & WNOHANG)) {
                if (!sweep_owed_) until = nullptr;
                else if (const auto left = std::chrono::duration_cast<std::chrono::nanoseconds>(
                             last_sweep_ + every - now).count(); left > 0)
                    ts = {static_cast<::time_t>(left / 1'000'000'000), static_cast<long>(left % 1'000'000'000)};
            }
            siginfo_t si{};
            const int got = ::sigtimedwait(&chld, &si, until);
            // had to wait for it?
            if (got != SIGCHLD || std::chrono::steady_clock::now() - now > kProbeWithin) streak_ = 0;
            if (got == SIGCHLD) {
                sweep_owed_ = ask_recent_ = true;
                if (si.si_pid > 0) named_.push_back(si.si_pid);
                continue;
            }
            if (got < 0 && errno == EINTR) continue;
            if (got < 0 && errno != EAGAIN) return ::waitpid(-1, &st, __WALL | flags);
            if (flags & WNOHANG) return 0;
        }
    }
    void note_recent(::pid_t tid) {
        const auto now = std::chrono::steady_clock::now();
        for (Recent& r : recent_)
            if (r.tid == tid) {
                r.at = now;
                return;
            }
        if (recent_.size() < kRecent) recent_.push_back({tid, now});
        else *std::ranges::min_element(recent_, {}, &Recent::at) = {tid, now};
    }
    struct Recent { ::pid_t tid; std::chrono::steady_clock::time_point at; };
    std::vector<Recent> recent_;      // tasks whose stop was just served
    std::vector<::pid_t> named_;      // tasks a SIGCHLD named, not asked yet
    bool chld_held_{false};           // SIGCHLD is blocked, so it pends
    bool sweep_owed_{false};          // a SIGCHLD was taken since the last sweep
    bool ask_recent_{false};          // ... and recent_ wasn't asked since
    bool childless_{false};
    int streak_{0};                   // stops in a row that were there when asked for
    static constexpr int kProbeFrom = 32;
    static constexpr std::chrono::microseconds kProbeWithin{2};
    // First stops of tasks whose creator's clone event isn't in yet.
    std::vector<ReadyStop> newborn_;
    std::unordered_set<::pid_t> orphans_;   // newborns nobody will announce: take them as they are
    [[nodiscard]] static bool runs_still(::pid_t tid) {
        const int fd = ::open(("/proc/" + std::to_string(tid) + "/stat").c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) return false;
        char b[128];
        const ::ssize_t n = ::read(fd, b, sizeof b - 1);
        ::close(fd);
        const std::string_view all{b, static_cast<std::size_t>(std::max<::ssize_t>(n, 0))};
        const auto at = all.rfind(") ");
        return at != all.npos && at + 2 < all.size() && all[at + 2] != 'Z' && all[at + 2] != 'X';
    }
    // Serve the held stop of `child` next.
    void release_newborn(::pid_t child) {
        std::erase_if(newborn_, [&](const ReadyStop& n) {
            if (n.tid != child) return false;
            ready_.push_front(n);
            return true;
        });
    }
    // `gone` exited. If it was a newborn itself, drop what we held; a newborn
    // whose parent isn't one of ours any more has lost its creator. A thread's
    // was a thread of the same process, whose parent says nothing of it: the
    // first process's is linuxity, and its threads were let go here before
    // their creator's event whenever something else ended just then.
    void free_orphans(::pid_t gone) {
        std::erase_if(newborn_, [&](const ReadyStop& n) { return n.tid == gone; });
        std::vector<::pid_t> lost;
        for (const ReadyStop& n : newborn_) {
            const ::pid_t group = tgid_of(n.tid);
            const ::pid_t parent = group > 0 && group != n.tid ? group : host_ppid_of(n.tid);
            if (parent == gone || !tasks_.count(parent)) lost.push_back(n.tid);
        }
        for (const ::pid_t c : lost) {
            orphans_.insert(c);
            release_newborn(c);
        }
    }
    std::chrono::steady_clock::time_point last_sweep_{};

    // waitpid(who), for this long at most: 0 if nothing came.
    ::pid_t wait_within(::pid_t who, int& st, std::chrono::milliseconds most) {
        if (const ::pid_t w = ::waitpid(who, &st, __WALL | WNOHANG); w != 0) return w;
        // (blocked, SIGCHLD pends and ends the sleep; taken here, it is made up for as in wait_any)
        ::sigset_t chld, old;
        ::sigemptyset(&chld);
        ::sigaddset(&chld, SIGCHLD);
        ::pthread_sigmask(SIG_BLOCK, &chld, &old);
        const auto until = std::chrono::steady_clock::now() + most;
        ::pid_t w = 0;
        while ((w = ::waitpid(who, &st, __WALL | WNOHANG)) == 0) {
            const auto ns = std::chrono::nanoseconds{until - std::chrono::steady_clock::now()}.count();
            if (ns <= 0) break;
            const ::timespec ts{static_cast<::time_t>(ns / 1'000'000'000), static_cast<long>(ns % 1'000'000'000)};
            if (::sigtimedwait(&chld, nullptr, &ts) == SIGCHLD) sweep_owed_ = ask_recent_ = true;
        }
        const int e = errno;
        ::pthread_sigmask(SIG_SETMASK, &old, nullptr);
        errno = e;
        return w;
    }

    // One task run on alone, and its next stop. False: there will be none for
    // us to wait for. It can't be resumed, so it is dying; or it is dead, and
    // leads a process whose other threads are not: that is reported only when
    // they are reaped, which is for next() to do. (Waited for here, everything
    // stood still for good.)
    bool run_alone(::pid_t w) { return ::ptrace(PTRACE_SYSCALL, w, 0, 0) == 0 || errno != ESRCH; }
    bool stop_alone(::pid_t w, int& st) {
        if (lean_.count(w)) return ::waitpid(w, &st, __WALL) == w;      // (no other threads: see exit_stop)
        for (;;) {
            const ::pid_t got = wait_within(w, st, std::chrono::milliseconds{50});
            if (got == w) return true;
            if (got < 0 && errno != EINTR) return false;
            if (got == 0 && !runs_still(w)) return ::waitpid(w, &st, __WALL | WNOHANG) == w;
        }
    }

    // Grace window over: force down whatever ignored SIGTERM (a detached
    // daemon) and drain its exit so no zombie is left behind.
    // All of them at once, then whoever reports: a process whose threads are
    // not reaped yet doesn't report its own end, so waiting for the one before
    // the others were reaped was waiting for ever.
    // And never waiting for a report that may not come: an instance was found
    // where all 15 threads of a program that had to go were stopped, and we
    // slept until one would say so. If nobody has anything to say for a while,
    // each is sent on once more.
    void kill_remaining() {
        std::unordered_set<::pid_t> left;
        for (const auto& [tid, _] : tasks_) { ::kill(tid, SIGKILL); left.insert(tid); }
        for (const auto& r : ready_) ::ptrace(PTRACE_CONT, r.tid, 0, SIGKILL);     // (stops already taken)
        for (int quiet = 0; !left.empty() && quiet < 100;) {
            int st = 0;
            const ::pid_t w = wait_within(-1, st, std::chrono::milliseconds{50});
            if (w < 0) { if (errno == EINTR) continue; break; }
            if (w == 0) {
                ++quiet;
                std::erase_if(left, [](::pid_t t) {
                    if (::kill(t, 0) != 0) return true;       // (reaped before)
                    ::ptrace(PTRACE_CONT, t, 0, SIGKILL);
                    return false;
                });
                continue;
            }
            quiet = 0;
            if (WIFSTOPPED(st)) ::ptrace(PTRACE_CONT, w, 0, SIGKILL);
            else left.erase(w);
        }
        tasks_.clear();
        ready_.clear();
        newborn_.clear();
        live_ = 0;
    }

    // Resume `w` toward its next syscall stop, delivering any signal we held
    // back during a redirect step (so a deferred SIGALRM/SIGCHLD/... is not
    // lost, just sequenced AFTER the rewritten syscall completed).
    void resume_task(::pid_t w) {
        int sig = 0;
        if (auto it = tasks_.find(w); it != tasks_.end()) {
            sig = it->second.pending_sig;
            it->second.pending_sig = 0;
        }
        // We've consumed this task's exit stop; let it run FREE to its next
        // filtered call (CONT under seccomp) rather than stopping at every
        // subsequent syscall (PTRACE_SYSCALL), delivering any held signal.
        resume_run(w, sig);
    }

    // getsockname/getpeername answered by the host with a path we bound: give
    // the guest its own name for it.
    [[nodiscard]] static bool is_sockname(const Regs& r) {
        const auto s = abi::decode(kTraceeArch, r.nr());
        return s == abi::Sysno::getsockname || s == abi::Sysno::getpeername;
    }
    void guest_socket_name(::pid_t w, const Regs& r) {
        if (bound_names_.empty() || static_cast<long long>(r.ret()) != 0 || !r.arg(1) || !r.arg(2))
            return;
        const ::pid_t keep = std::exchange(cur_, w);
        std::array<std::byte, 110> b{};
        std::uint32_t len = 0;
        if (copy_in(uaddr(r.arg(2)), std::as_writable_bytes(std::span{&len, 1})) && len > 3 && len <= b.size() &&
            copy_in(uaddr(r.arg(1)), std::span{b.data(), len}) && b[0] == std::byte{1} && b[1] == std::byte{0}) {
            const auto* p = reinterpret_cast<const char*>(b.data() + 2);
            if (const auto it = bound_names_.find(std::string(p, ::strnlen(p, len - 2)));
                it != bound_names_.end() && it->second.size() + 3 <= tasks_[w].name_cap) {
                (void)poke_path(r.arg(1) + 2, it->second);
                len = static_cast<std::uint32_t>(2 + it->second.size() + 1);
                (void)copy_out(uaddr(r.arg(2)), std::as_bytes(std::span{&len, 1}));
            }
        }
        cur_ = keep;
    }

    // At a task's syscall-EXIT stop, apply the action recorded at entry.
    void finalize_exit(::pid_t w, Task& t) {
        if (t.on_exit) {
            Regs r{};
            (void)Regs::fetch(w, r);
            auto fn = std::exchange(t.on_exit, {});
            // The hook reads and writes the guest's memory and fds as those of
            // the current task, which by now may be another: a buffer put back
            // after prlimit, connect or timer_create landed in some other
            // process's stack.
            const ::pid_t keep = std::exchange(cur_, w);
            fn(static_cast<std::int64_t>(r.ret()));
            cur_ = keep;
            // a deferred redirect owns its result; a forwarded call that only
            // borrowed a buffer still gets the usual translations below
            if (t.action != Action::none || !t.forwarded) {
                t.forwarded = false;
                // the call is over. Without seccomp in_call is what tells the
                // next stop's entry from an exit; left set, the guest's next
                // syscall (a getpid after connect) was taken for this one's
                // exit and ran unanswered, returning a host pid. on_exit may
                // already have restarted it (wait_then_retry), which is fine:
                // the rerun is a fresh entry either way.
                if (t.in_call) sys_done(w);
                return;
            }
        }
        t.forwarded = false;
        if (t.action == Action::set_ret) {
            Regs r{};
            (void)Regs::fetch(w, r);
            r.set_ret(static_cast<std::int64_t>(t.ret));
            (void)r.store(w);
        } else {
            // A FORWARDED syscall ran natively. The process-management calls
            // (fork/vfork/clone, wait4/waitid, getpgid/getsid/tcgetpgrp done
            // via forwarded ioctl) return a real HOST pid in RAX. Left raw it
            // would leak the host pid space into the guest — $! and jobs would
            // print six-digit host pids, and `wait N` on a small guest pid
            // would never match. Rewrite the returned pid to its small GUEST
            // pid so the whole tree lives in one coherent tiny namespace, the
            // way a PID-namespace container does. Only positive returns are
            // pids; negative (errno) and 0 (the child side of fork) pass
            // through untouched.
            Regs r{};
            (void)Regs::fetch(w, r);
            // -ERESTART*: the call will run again, re-entering as a fresh
            // syscall that we translate once more. With the args we already
            // translated still in place a pid was mapped twice; inside a pid
            // namespace, where guest and host numbers overlap, wait4(guest 2)
            // = wait4(host 4) became wait4(host 6) and the parent got ECHILD.
            if (const auto rv = static_cast<long long>(r.ret()); rv <= -512 && rv >= -516) {
                // x86-64 restarts from the registers as they are now, so put
                // the guest's own back. aarch64 restarts arg 0 from orig_x0,
                // which the kernel saved before we rewrote x0 (and x0 holds
                // the return here), so only x1-x5 need it.
                bool moved = false;
                for (int k = 0; k < 6; ++k)
                    if (r.arg(k) != t.guest_regs.arg(k) &&
                        (kTraceeArch != abi::Arch::aarch64 || k != 0)) {
                        r.set_arg(k, t.guest_regs.arg(k));
                        moved = true;
                    }
                if (moved) (void)r.store(w);
                t.action = Action::none;
                sys_done(w);
                return;
            }
            if (abi::decode(kTraceeArch, r.nr()) == abi::Sysno::waitid) {
                // waitid returns 0 in RAX (not a pid) and instead fills a
                // siginfo_t (guest ptr in rdx at entry, preserved at exit)
                // whose si_pid holds the reaped child — as a HOST tid. Rust's
                // std/nix reads si_pid and compares it to the guest pid it got
                // from fork; an untranslated host pid there makes fish's job
                // control panic ("Unexpected waitpid() return"). Rewrite
                // si_pid (offset 16 in the x86-64 siginfo_t) to the guest pid.
                auto ret = static_cast<long long>(r.ret());
                std::uint64_t infop = r.arg(2);
                if (ret == 0 && infop != 0) {
                    errno = 0;
                    long word = ::ptrace(PTRACE_PEEKDATA, w,
                                         reinterpret_cast<void*>(infop + 16), 0);
                    if (errno == 0) {
                        auto host = static_cast<std::int32_t>(
                            static_cast<std::uint32_t>(word & 0xffffffffu));
                        if (host > 0) {
                            std::int32_t g = gpid_of(host);
                            zombies_due_.push_back(g);
                            // as the caller's pid namespace numbers it
                            if (const std::int32_t l = local_pid(known_gpid_of(host_tgid_of(w)), g); l > 0) g = l;
                            std::uint64_t uw = static_cast<std::uint64_t>(word);
                            uw = (uw & ~0xffffffffull) |
                                 static_cast<std::uint32_t>(g);
                            ::ptrace(PTRACE_POKEDATA, w,
                                     reinterpret_cast<void*>(infop + 16),
                                     reinterpret_cast<void*>(uw));
                        }
                    }
                }
            } else if (abi::decode(kTraceeArch, r.nr()) == abi::Sysno::rt_sigtimedwait) {
                // the returned siginfo (arg 1) of a SIGCHLD names the child by
                // its host pid; other senders already carry a guest pid
                const auto ret = static_cast<long long>(r.ret());
                const std::uint64_t infop = r.arg(1);
                // a kill(2) queued by us says so: it reads as the kill it was
                // (a signal taken here never stops at a delivery, where the
                // others are put right)
                if (ret > 0 && infop != 0) {
                    siginfo_t si{};
                    ::iovec here{&si, 32}, there{reinterpret_cast<void*>(infop), 32};
                    if (::process_vm_readv(w, &here, 1, &there, 1, 0) == 32 && unmark_kill(si))
                        (void)::process_vm_writev(w, &here, 1, &there, 1, 0);
                }
                if (ret == SIGCHLD && infop != 0) {
                    errno = 0;
                    const long word = ::ptrace(PTRACE_PEEKDATA, w, reinterpret_cast<void*>(infop + 16), 0);
                    const long code = ::ptrace(PTRACE_PEEKDATA, w, reinterpret_cast<void*>(infop + 8), 0);
                    const auto c = static_cast<std::int32_t>(code & 0xffffffff);
                    if (errno == 0 && c >= CLD_EXITED && c <= CLD_CONTINUED) {
                        const auto host = static_cast<std::int32_t>(static_cast<std::uint32_t>(word & 0xffffffffu));
                        if (const std::int32_t g = host > 0 ? chld_gpid(w, host) : 0; g > 0 && g != host) {
                            auto uw = static_cast<std::uint64_t>(word);
                            uw = (uw & ~0xffffffffull) | static_cast<std::uint32_t>(g);
                            ::ptrace(PTRACE_POKEDATA, w, reinterpret_cast<void*>(infop + 16), reinterpret_cast<void*>(uw));
                        }
                    }
                }
            } else if (abi::decode(kTraceeArch, r.nr()) == abi::Sysno::recvfrom) {
                if (static_cast<long long>(r.ret()) >= 0) name_dns_reply(w, r.arg(4));
            } else if (is_getlk(r)) {
                translate_getlk(w, r);
            } else if (is_peercred(r)) {
                translate_peercred(w, r);
            } else if (abi::decode(kTraceeArch, r.nr()) == abi::Sysno::recvmsg) {
                if (static_cast<long long>(r.ret()) >= 0) name_dns_reply(w, recvmsg_name(r, w));
                if (is_recv_creds(r, w)) translate_recv_creds(w, r);
            } else if (ipc_pid_field(r)) {
                translate_ipc_pids(w, r);
            } else if (is_sockname(r)) {
                guest_socket_name(w, r);
            } else if (returns_pid(r.nr())) {
                auto host = static_cast<::pid_t>(static_cast<long long>(r.ret()));
                if (host > 0) {
                    const std::int32_t g = gpid_of(host);
                    const bool own = abi::decode(kTraceeArch, r.nr()) == abi::Sysno::set_tid_address;
                    if (!own) zombies_due_.push_back(g);   // if it is a wait's
                    // as the caller's pid namespace numbers it
                    const std::int32_t me = gpid_of(host_tgid_of(w));
                    const std::int32_t l = local_pid(me, g);
                    r.set_ret(static_cast<std::int64_t>(l > 0 ? l : g));
                    (void)r.store(w);
                    if (!own) clone_returned(w, host, l > 0 ? l : g);
                }
            }
            // (the entry translation's pids and flags: the guest had its own there)
            if (args_rewritten(t) && Regs::fetch(w, r) && give_back(t, r)) (void)r.store(w);
        }
        t.action = Action::none;
        sys_done(w);
    }

    // The forwarded syscalls whose successful return value IS a pid. We
    // translate these host pids to guest pids at their exit stop so the guest
    // never sees a host pid.
    //
    // Decoded through the generated Sysno table rather than matched against
    // literal numbers: the same syscall has different numbers per arch, so a
    // literal would silently name a DIFFERENT syscall elsewhere and translate
    // the return value of something that isn't a pid. sysno.hpp is the single
    // source of truth for this mapping, and kTraceeArch picks the column.
    static bool returns_pid(unsigned long long nr) {
        switch (abi::decode(kTraceeArch, nr)) {
            case abi::Sysno::clone:
            case abi::Sysno::fork:
            case abi::Sysno::vfork:
            case abi::Sysno::clone3:
            case abi::Sysno::wait4:
            case abi::Sysno::set_tid_address:
                return true;
            default:
                return false;
        }
    }

    // From an exit stop rewound onto the syscall instruction, run to the
    // next syscall-ENTRY stop (that same instruction). False if it died.
    bool step_to_entry(::pid_t w) {
        for (;;) {
            int st = 0;
            if (!run_alone(w) || !stop_alone(w, st)) return false;
            if (WIFEXITED(st) || WIFSIGNALED(st)) return false;
            if (!WIFSTOPPED(st)) return false;
            if (WSTOPSIG(st) == (SIGTRAP | 0x80)) return true;   // the entry stop
            if (WSTOPSIG(st) == SIGTRAP && (st >> 16) == PTRACE_EVENT_SECCOMP) return true;
            if (WSTOPSIG(st) == SIGTRAP && (st >> 16) == PTRACE_EVENT_EXIT) {
                task_exits(w);
                ::ptrace(PTRACE_CONT, w, 0, 0);
                return false;       // (as in step_to_exit)
            }
            // a signal arrived first: hold it for after the chain
            if (WSTOPSIG(st) != SIGTRAP && (st >> 16) == 0 && !is_kick(w, WSTOPSIG(st)) &&
                !(WSTOPSIG(st) == SIGSYS && (cancelled_by_us(w) || step_refusal_seen(w))))
                if (auto it = tasks_.find(w); it != tasks_.end()) it->second.pending_sig = WSTOPSIG(st);
        }
    }

    // Step ONE task from its syscall-ENTRY stop to its syscall-EXIT stop,
    // transparently passing any PTRACE_EVENT (fork/exec) stops. Used by the
    // SYNCHRONOUS redirect(); safe because path syscalls never block on a
    // sibling. Returns false if the task exited during the syscall.
    bool step_to_exit(::pid_t w) {
        if (!run_alone(w)) return false;
        int held_sig = 0;   // a signal that arrived mid-syscall, re-injected after
        for (;;) {
            int st = 0;
            if (!stop_alone(w, st)) return false;
            if (WIFEXITED(st) || WIFSIGNALED(st)) {
                int code = WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
                if (w == root_pid_) exit_code_ = code;
                if (!strict_tgids_.empty()) strict_tgids_.erase(w);
                colo_.at_exit(w);
                gt_on_exit(w, st);
                if (const std::int32_t g = exited_gpid(w)) {
                    const auto tc = tgid_cache_.find(w);
                    const bool leader = tc == tgid_cache_.end() || tc->second == w;
                    if (leader && w != root_pid_) {
                        proc_events_.push_back({ProcEvent::zombie, g, 0, {}, {}});
                        zombies_[g] = w;
                        zombies_due_.push_back(g);
                    } else {
                        proc_events_.push_back({ProcEvent::reap, g, 0, {}, {}});
                    }
                    end_pid_ns_of(g);
                    reparent_orphans_of(g);
                }
                // Retained past exit — see the note in next(): the parent's
                // wait4 still needs to translate this reaped pid.
                legacy_forget(w);
                ig_late_.erase(w);
                filters_.erase(w);
                sys_actions_.erase(w);
                if (tgid_cache_.count(w) && tgid_cache_[w] == w) ig_reaped(w);
                announced_.erase(w);
                const bool counted = tasks_.erase(w) != 0;   // see next()
                lean_.erase(w);
                stopped_.erase(w);
                stop_owed_.erase(w);
                tgid_cache_.erase(w);
                if (counted) --live_;
                if (tasks_.empty()) exited_ = true;
                return false;
            }
            if (!WIFSTOPPED(st)) return false;
            int event = st >> 16;
            if (event == PTRACE_EVENT_EXIT) {   // killed during the call
                // (its end is for next() to hear: if it leads a process that is
                // reported only once all its threads are reaped, which is there)
                task_exits(w);
                ::ptrace(PTRACE_CONT, w, 0, 0);
                return false;
            }
            if (event == PTRACE_EVENT_FORK || event == PTRACE_EVENT_VFORK ||
                event == PTRACE_EVENT_CLONE) {
                unsigned long np = 0;
                ::ptrace(PTRACE_GETEVENTMSG, w, 0, &np);
                auto child = static_cast<::pid_t>(np);
                if (np && tasks_.emplace(child, Task{}).second)
                    ++live_;
                if (np) {       // (as in next())
                    announced_.insert(child);
                    exited_early_.erase(child);
                }
                if (lean_.count(w)) lean_.insert(child);
                if (np) filters_inherit(w, child);
                release_newborn(child);
                const bool is_thread = np && event == PTRACE_EVENT_CLONE &&
                                       in_group(child, host_tgid_of(w));
                if (np && !is_thread) {
                    const std::int32_t gppid = gpid_of(host_tgid_of(w));
                    set_parent(gpid_of(child), gppid);
                    tgid_cache_[child] = child;
                    proc_events_.push_back({ProcEvent::spawn, gpid_of(child),
                                            gppid, {}, {}});
                    ig_inherit(host_tgid_of(w), child, clone_shared_vm(w, event), pending_clone_ns_.count(w) != 0);
                } else if (np) {
                    note_thread(w, child);
                }
                // traced with fork/clone options: the child becomes a tracee;
                // the parent's event stop is shown once this call returns
                gt_on_fork_event(w, event, child);
                if (!run_alone(w)) return false;
                continue;
            }
            if (event == PTRACE_EVENT_EXEC) {
                // exec replaced the image; there is no ordinary syscall-exit.
                // This is the exec we were redirecting: record the new image
                // so the process monitor sees the program it became.
                const ExecStack stack = read_exec_stack(w);
                {
                    std::string prog;
                    std::string cmd = cmdline_at_exec(w, stack, &prog);
                    std::string comm = comm_from(w, cmd, prog);
                    proc_events_.push_back({ProcEvent::exec, gpid_of(w), 0, std::move(comm), std::move(cmd)});
                }
                legacy_forget(w);
                tasks_[w] = Task{};
                if (!stub_started(w) && execfn_arg_.count(host_tgid_of(w)) && stack.sp) name_execfn(w, stack.sp, &stack);
                ig_execed(host_tgid_of(w));
                sys_actions_.erase(host_tgid_of(w));
                gt_on_exec(w);
                return true;
            }
            if (WSTOPSIG(st) == (SIGTRAP | 0x80)) {
                // The syscall-exit stop we were after. If a real signal was
                // held back during the syscall, re-inject it now so the task
                // still receives it — but on the NEXT resume, after we've read
                // the result and (for a redirect) any post_exit patch has run.
                if (held_sig) tasks_[w].pending_sig = held_sig;
                if (host_filters() || filters_.count(w)) answer_refused_step(w);
                return true;
            }
            // A real signal arrived while we were stepping the rewritten path
            // syscall to its exit. Delivering it HERE runs the guest's handler
            // mid-redirect, which reorders the handler's own syscalls ahead of
            // the result we're about to read. So HOLD the signal: resume with
            // 0 and re-inject it once the syscall has exited (via pending_sig).
            // SIGTRAP (a trap, not a real signal) is swallowed, unless
            // somebody sent it.
            int sig = WSTOPSIG(st);
            siginfo_t trap{};
            const bool sent = sig == SIGTRAP && (st >> 16) == 0 && ::ptrace(PTRACE_GETSIGINFO, w, 0, &trap) == 0 && was_sent(trap);
            if ((sig == SIGSEGV || sig == SIGBUS) && ig_fixup_fault(w)) {
                if (!run_alone(w)) return false;
                continue;
            }
            if ((sig != SIGTRAP || sent) && sig != (SIGTRAP | 0x80) && !is_kick(w, sig) && !init_drops(w, sig) &&
                !(sig == SIGSYS && (cancelled_by_us(w) || step_refusal_seen(w)))) {
                rewrite_siginfo_pid(w);
                trace_fault(w, sig);
                held_sig = sig;
            }
            if (!run_alone(w)) return false;
        }
    }

    // Did a process send this signal, the one it is for included? (The stops
    // that are only the tracer's to see come from nobody: SI_USER, pid 0.)
    [[nodiscard]] static bool was_sent(const siginfo_t& si) {
        return si.si_code == SI_TKILL || si.si_code == SI_QUEUE || (si.si_code == SI_USER && si.si_pid != 0);
    }

    // A signal's siginfo carries si_pid: WHO sent it. The kernel fills that
    // with the sender's real host pid, so a guest handler using SA_SIGINFO saw
    // a six-digit pid that does not exist in its namespace -- LTP's kill10
    // printed "received unexpected signal 10 from 1690548" for every one of
    // its process-group signals, and any program that checks the sender (an
    // init, a supervisor, a test harness) gets a pid it cannot match.
    //
    // Same translation waitid already does for the reaped child, applied to
    // the delivery path. Only SI_USER/SI_QUEUE/SI_TKILL carry a meaningful
    // sender; kernel-generated codes (SI_TIMER, SIGSEGV's fault address) use
    // the union differently and must not be touched.
    void rewrite_siginfo_pid(::pid_t w) {
        siginfo_t si{};
        if (::ptrace(PTRACE_GETSIGINFO, w, 0, &si) != 0) return;
        // SI_USER=0, SI_QUEUE=-1, SI_TKILL=-6: the three the sender fills.
        // SI_MESGQ=-3 is mq_notify's, and names who sent the message.
        if (si.si_code != SI_USER && si.si_code != SI_QUEUE &&
            si.si_code != -6 && si.si_code != SI_MESGQ)
            return;
        if (si.si_pid <= 0 && si.si_code != SI_QUEUE) return;
        // a kill(2) we had to queue: the tracer may set SI_USER, so it does
        if (unmark_kill(si)) {
            ::ptrace(PTRACE_SETSIGINFO, w, 0, &si);
            return;
        }
        if (si.si_pid <= 0) return;

        // LOOK UP ONLY -- never allocate. gpid_of() mints a fresh guest pid
        // for an unknown tid, so calling it here invented pid 3 for a sender
        // whose real guest pid was 2. si_pid also holds a thread-group id
        // while our map is keyed by tid, so a direct hit can miss; fall back
        // to scanning for a task whose tgid matches.
        const std::int32_t g = known_gpid_of(si.si_pid);
        if (g <= 0 || g == si.si_pid) return;
        // as the receiver's pid namespace numbers it (0 from outside)
        si.si_pid = local_pid(known_gpid_of(host_tgid_of(w)), g);
        // (one the blob sent, or mq_notify's: the kernel put the host's uid)
        if (si.si_code != SI_QUEUE && guest_ids_of_) si.si_uid = guest_ids_of_(g, g).first;
        ::ptrace(PTRACE_SETSIGINFO, w, 0, &si);
    }

    // A signal deliver_to_tid queued: make it the kill or tkill it stands for.
    [[nodiscard]] static bool unmark_kill(siginfo_t& si) noexcept {
        const int mark = si.si_value.sival_int;
        if (si.si_code != SI_QUEUE || (mark != kKillMark && mark != kTkillMark)) return false;
        si.si_code = mark == kKillMark ? SI_USER : -6 /*SI_TKILL*/;
        si.si_value.sival_int = 0;
        return true;
    }
    // A call we cancel becomes number -1. Cancelled at a syscall-entry stop
    // it still passes the host's own seccomp filter, and Android's (the one
    // every app runs under) traps a number it doesn't know: the SIGSYS that
    // follows is about our -1, not about anything the guest did. The answer
    // is unharmed, it is written at the exit stop, which came before.
    [[nodiscard]] static bool cancelled_by_us(::pid_t w) {
        siginfo_t si{};
        return ::ptrace(PTRACE_GETSIGINFO, w, 0, &si) == 0 && si.si_code == 1 /*SYS_SECCOMP*/ && si.si_syscall == -1;
    }

    // Does a filter from before linuxity apply to every guest?
    [[nodiscard]] static bool host_filters() {
        static const bool on = ::prctl(PR_GET_SECCOMP, 0, 0, 0, 0) == 2;
        return on;
    }
    // At the exit stop of a call we had the task make: if the host's filter
    // refused it, the call never ran, its "result" is its first argument, and
    // a SIGSYS is queued. Make it ENOSYS, and note that the signal is dealt
    // with. (Taken for the guest's own refused call, it had the dispatcher
    // make the same step again, forever: mq_open.)
    void answer_refused_step(::pid_t w) {
        struct { std::uint64_t off; std::uint32_t flags; std::int32_t nr; } ask{0, 0, 8};
        siginfo_t q[8]{};
        const long n = ::syscall(SYS_ptrace, 0x4209L /*PTRACE_PEEKSIGINFO*/, static_cast<long>(w), &ask, q);
        for (long i = 0; i < n; ++i) {
            if (q[i].si_signo != SIGSYS || q[i].si_code != 1 /*SYS_SECCOMP*/ || q[i].si_syscall == -1) continue;
            Regs r{};
            if (!Regs::fetch(w, r)) return;
            r.set_ret(-ENOSYS);
            if (r.store(w)) tasks_[w].step_refused = true;
            return;
        }
    }
    [[nodiscard]] bool step_refusal_seen(::pid_t w) {
        const auto it = tasks_.find(w);
        return it != tasks_.end() && std::exchange(it->second.step_refused, false);
    }

    // The init of a pid namespace is spared what it has no handler for: the
    // kernel drops such a signal as it would deliver it (SIGNAL_UNKILLABLE),
    // and here the host's kernel doesn't know this process is an init. A
    // fault of its own still ends it; SIGKILL never stops here at all.
    //
    // The guest's first process is the init of everything in it, and is
    // spared what another guest process sends (an orphan's signal to its
    // parent, which is init by then, must not end the guest). What comes from
    // outside still ends it: the terminal's Ctrl-C, linuxity's own.
    [[nodiscard]] bool init_drops(::pid_t w, int sig) {
        if (sig <= 0 || sig > 64 || sig == SIGSTOP || sig == SIGKILL || host_pids_) return false;
        const ::pid_t tg = host_tgid_of(w);
        const bool first = tg == root_pid_;
        const std::int32_t g = known_gpid_of(tg);
        if (!first && (g <= 1 || !pid_to_local_ || local_pid(g, g) != 1)) return false;
        siginfo_t si{};
        if (::ptrace(PTRACE_GETSIGINFO, w, 0, &si) != 0) return false;
        if (first) {
            const int mark = si.si_value.sival_int;
            const bool ours = si.si_code == SI_QUEUE && (mark == kKillMark || mark == kTkillMark);
            const bool guests = (si.si_code == SI_USER || si.si_code == SI_QUEUE || si.si_code == -6 /*SI_TKILL*/) &&
                                si.si_pid > 0 && tasks_.count(si.si_pid);
            if (!ours && !guests) return false;
        } else if (si.si_code > 0 && (sig == SIGSEGV || sig == SIGBUS || sig == SIGILL || sig == SIGFPE || sig == SIGTRAP ||
                                      sig == SIGSYS)) {
            return false;
        }
        return !signal_caught(g, sig);
    }
    static constexpr int kKillMark = 0x4c58eb1d, kTkillMark = 0x4c58eb1e;
public:
    // The guest uid of the task about to send a signal (set per kill).
    void set_sender_uid(std::uint32_t u) noexcept { sender_uid_ = u; }
private:
    std::uint32_t sender_uid_{0};

    // The guest pid for a host id we have ALREADY seen, or 0. Pure lookup, so
    // it cannot perturb the pid allocator the way gpid_of does.
    [[nodiscard]] std::int32_t known_gpid_of(::pid_t host) const {
        if (host == root_pid_) return init_gpid();
        if (host_pids_) {
            // ours only if we trace it (or did): a host stranger is not
            if (tasks_.count(host) || gppid_.count(static_cast<std::int32_t>(host)))
                return static_cast<std::int32_t>(host);
            for (const auto& [tid, _] : tasks_) {
                auto c = tgid_cache_.find(tid);
                if ((c != tgid_cache_.end() ? c->second : tgid_of(tid)) == host)
                    return static_cast<std::int32_t>(host);
            }
            return 0;
        }
        if (auto it = gpid_.find(host); it != gpid_.end()) return it->second;
        // si_pid carries the sender's THREAD-GROUP id; our map is keyed by
        // the tid we attached to. They differ only once the group's leader
        // thread is gone, so look among the live tasks for one in that group.
        for (const auto& [tid, _] : tasks_) {
            auto c = tgid_cache_.find(tid);
            const ::pid_t tg = c != tgid_cache_.end() ? c->second : tgid_of(tid);
            if (tg == host)
                if (auto it = gpid_.find(tid); it != gpid_.end()) return it->second;
        }
        return 0;
    }

    // A host task's thread-group id, from /proc. Returns 0 when unknown.
    [[nodiscard]] static ::pid_t tgid_of(::pid_t tid) { return status_field(tid, "Tgid:"); }
    // Is it `tgid`? Signal 0 asks the kernel just that, without /proc writing
    // out a whole status file for one number.
    [[nodiscard]] static bool in_group(::pid_t tid, ::pid_t tgid) {
        if (::syscall(SYS_tgkill, tgid, tid, 0) == 0) return true;
        return errno != ESRCH && tgid_of(tid) == tgid;
    }

    // When a process dies the kernel hands its children to the nearest
    // subreaper, or init. The host already did that (prctl is forwarded),
    // so read where each child went and say the same in guest pids. Only
    // a parent outside the tree means init, which is pid 1 here.
    void reparent_orphans_of(std::int32_t dead) {
        const auto node = children_.extract(dead);
        if (node.empty()) return;
        for (const std::int32_t child : node.mapped()) {
            if (const auto it = gppid_.find(child); it == gppid_.end() || it->second != dead || child == dead) continue;
            const ::pid_t host = host_tid_of(child);
            // (reaped long ago: a shell leaves one of these per command it ran)
            if (host <= 0 || (!tasks_.count(host) && !zombies_.count(child))) continue;
            const ::pid_t hp = status_field(host, "PPid:");
            if (hp <= 0) continue;   // gone already
            std::int32_t np = known_gpid_of(hp);
            // with host pids the new parent is the host's answer as is
            if (host_pids_) np = static_cast<std::int32_t>(hp);
            else if (np <= 0 || np == dead) np = 1;
            set_parent(child, np);
            proc_events_.push_back({ProcEvent::reparent, child, np, {}, {}});
        }
    }
    void set_parent(std::int32_t child, std::int32_t parent) {
        if (const auto [it, fresh] = gppid_.try_emplace(child, parent); !fresh) {
            if (it->second == parent) return;
            it->second = parent;
        }
        children_[parent].push_back(child);
    }

    // One numeric field ("Tgid:", "PPid:") of /proc/<tid>/status, or 0.
    [[nodiscard]] static ::pid_t status_field(::pid_t tid, const char* key) {
        char path[64];
        std::snprintf(path, sizeof path, "/proc/%d/status", static_cast<int>(tid));
        std::FILE* f = std::fopen(path, "r");
        if (f == nullptr) return 0;
        char line[256];
        const std::size_t kl = std::strlen(key);
        ::pid_t out = 0;
        while (std::fgets(line, sizeof line, f) != nullptr) {
            if (std::strncmp(line, key, kl) == 0) {
                out = static_cast<::pid_t>(std::atoi(line + kl));
                break;
            }
        }
        std::fclose(f);
        return out;
    }

    std::string path_;
    std::vector<std::string> argv_;
    bool by_loader_{false};
public:
    // The program is started as `LOADER PROGRAM args`: it is PROGRAM's name it
    // is to be told (name_execfn). `lx ls` in Ubuntu 26.04, whose ls goes by
    // that, was an "unknown program 'ld-linux-x86-64.so'".
    void set_by_loader(bool on) noexcept { by_loader_ = on; }
private:
    std::vector<std::string> envp_;
    std::string root_;
    std::function<void()> pre_exec_;   // child hook (post-fork, pre-execve)
    std::vector<ProcEvent> proc_events_;
    std::function<std::pair<std::uint32_t, std::uint32_t>(std::int32_t, std::int32_t)> guest_ids_of_;
    std::function<std::int32_t(std::int32_t, std::int32_t)> pid_to_local_, pid_to_global_;
    // guest process groups that also exist on the host (setpgid mirrored)
    std::unordered_set<std::int32_t> host_groups_;
    // tasks parked in a group-stop (kill -STOP, ^Z) until a SIGCONT
    std::unordered_set<::pid_t> stopped_;
    // SIGSTOPs we sent that the task hasn't taken yet (see the attach stop)
    std::unordered_set<::pid_t> stop_owed_;
    // children whose fork event has been handled, and ones that exited first
    std::unordered_set<::pid_t> announced_, exited_early_;
    std::unordered_map<::pid_t, std::int32_t> gpid_;   // host tid -> guest pid
    std::unordered_map<std::int32_t, ::pid_t> host_of_gpid_; // guest pid -> host tid
    std::unordered_map<std::int32_t, std::int32_t> gppid_; // guest pid -> ppid (set_parent)
    // guest pid -> the children it was ever given; gppid_ says which still are
    std::unordered_map<std::int32_t, std::vector<std::int32_t>> children_;
    // host tid -> host tgid. A task's tgid is fixed for its lifetime, and
    // tgid_of() reads /proc, so this is looked up once per task rather than
    // once per syscall.
    std::unordered_map<::pid_t, ::pid_t> tgid_cache_;
    std::function<bool(std::int32_t)> ns_init_;
    std::int32_t next_gpid_{2};                        // pid 1 = root/init
    ::pid_t cur_{-1};
    ::pid_t root_pid_{-1};
    bool booted_root_{false};      // root's bootstrap execve(path_) has completed
    // Instance mode: no root program; sessions come from spawn().
    bool instance_{false};
    bool stop_requested_{false};
    std::set<::pid_t> bootstrapping_;   // spawned, first execve not done yet
    std::function<bool(int, bool)> idle_;
    std::chrono::steady_clock::time_point last_poll_{};
    std::function<void(::pid_t, std::int32_t, int)> on_exit_;
    std::function<void()> flush_events_;
    std::function<void(::pid_t)> on_exec_;
    std::function<void(::pid_t)> on_fork_;
    int chld_fd_{-1};
    [[nodiscard]] bool booting(::pid_t w) const {
        return (w == root_pid_ && !booted_root_) || bootstrapping_.count(w) != 0;
    }
    int chld_fd() {
        if (chld_fd_ < 0) {
            ::sigset_t s;
            ::sigemptyset(&s);
            ::sigaddset(&s, SIGCHLD);
            (void)::pthread_sigmask(SIG_BLOCK, &s, nullptr);
            chld_fd_ = ::signalfd(-1, &s, SFD_NONBLOCK | SFD_CLOEXEC);
        }
        return chld_fd_;
    }
    void drain_chld_fd() {
        if (chld_fd_ < 0) return;
        ::signalfd_siginfo si[8];
        for (ssize_t n; (n = ::read(chld_fd_, si, sizeof si)) > 0;) {
            sweep_owed_ = ask_recent_ = true;
            for (std::size_t i = 0; i < static_cast<std::size_t>(n) / sizeof si[0]; ++i)
                if (si[i].ssi_pid) named_.push_back(static_cast<::pid_t>(si[i].ssi_pid));
        }
    }
public:
    // Instance mode. `idle(chld_fd, may_block)` serves the supervisor's own
    // fds: with may_block it should wait on them plus chld_fd (readable when
    // a task changed state), without it just take what is ready. Return
    // false to shut the instance down.
    void set_idle(std::function<bool(int, bool)> f) { idle_ = std::move(f); }
    // Called for every process that exits: (host pid, guest pid, status).
    void set_on_exit(std::function<void(::pid_t, std::int32_t, int)> f) { on_exit_ = std::move(f); }
    void set_flush_events(std::function<void()> f) { flush_events_ = std::move(f); }
    // Called with a task that forked without a trapped call, stopped at it.
    void set_on_fork(std::function<void(::pid_t)> f) { on_fork_ = std::move(f); }
    // Called with a task that has just exec'd, still stopped at it.
    void set_on_exec(std::function<void(::pid_t)> f) { on_exec_ = std::move(f); }
    void request_stop() { stop_requested_ = true; }
    // The host refuses the current call: whatever is done for it, it can't run.
    [[nodiscard]] bool refused_call() const {
        auto it = tasks_.find(cur_);
        return it != tasks_.end() && it->second.banned;
    }
    // Graceful stop: SIGTERM everything, SIGKILL what's left after the grace.
    void shutdown() { if (!draining_) begin_drain(); }
    [[nodiscard]] bool instance() const noexcept { return instance_; }
    [[nodiscard]] int live_count() const noexcept { return live_; }
private:
    int exit_code_{0};
    int live_{0};
    bool exited_{false};
    // Set once pid 1 exits: the survivors are being shut down but are still
    // served through the normal dispatch path until drain_deadline_.
    bool draining_{false};
    std::chrono::steady_clock::time_point drain_deadline_{};
    bool host_pids_{false};        // --host-pids: guest pids are host pids
    std::function<void(std::int64_t)> before_resume_{};
    std::function<std::int64_t(const std::vector<std::int64_t>&)> finish_;
    int blob_arg_{-1};             // set_arg_blob: pending for the next redirect
    std::string blob_{};
    std::set<::pid_t> pending_real_netns_;   // clones making a real netns
    bool seccomp_{false};          // trap filter active -> drive with PTRACE_CONT
    int base_opts_{0};             // linuxity's own ptrace options on every task
    std::unordered_map<::pid_t, Task> tasks_;
    Colocate colo_;
    bool born_narrow_{false};      // the last launch()'s child was forked on the supervisor's one CPU
#include "linuxity/runtime/linux/guest_ptrace.inc"
#include "linuxity/runtime/linux/inguest.inc"
#include "linuxity/runtime/linux/uring.inc"

};

// The Linux backend is the reference implementation: it has every capability,
// so assert the whole contract. If a method here is renamed or its signature
// drifts, THIS is the build error -- rather than the run loop quietly taking a
// fallback path and forwarding an untranslated path to the host.
static_assert(SyscallTrap<PtraceTrap>, "PtraceTrap must model SyscallTrap");
static_assert(CompleteTrap<PtraceTrap>,
              "PtraceTrap is the reference backend: it must have every "
              "capability (two-path redirect, forward_sync, sockets, "
              "exec-through-interp, signals)");
static_assert(ReportsProcEvents<PtraceTrap>,
              "PtraceTrap tracks the guest process tree, so it must report "
              "clone/exec/exit events");

} // namespace lx::runtime
