// linuxity/runtime/windows/proc.hpp
//
// Guest PROCESSES on Windows: fork, vfork, execve, wait, exit, signals.
//
// THE MODEL. Every guest process is one host THREAD running one vCPU in its
// own WHP partition (its address space), with its own descriptor table and
// signal state. The machine-wide facts -- who is alive, who is whose parent,
// groups, sessions, credentials -- live in ONE table, WhpTasks, under one
// lock. Identity, sessions and credentials are not reimplemented here: they
// are kernel::ProcessTable's (the same records /proc is synthesized from on
// every host), changed only by abi/creds.hpp's rules. What this file adds is
// what only a backend can: making a process exist.
//
//   fork     a new partition the size of the parent's, every frame the
//            parent owns copied to the same guest-physical address (so the
//            page tables copy verbatim), the full user register state
//            (GPRs, RIP/RFLAGS, FS/GS, SSE/x87) copied into a new vCPU with
//            rax = 0. A shell's footprint copies in about a millisecond.
//   vfork    CLONE_VM: a second vCPU in the PARENT's partition, so the child
//   (and     really shares its memory -- posix_spawn's child writes its
//   posix_   error code into the parent's stack -- while the parent waits for
//   spawn)   its exec or exit, as vfork(2) specifies.
//   execve   a brand-new partition loaded from the file, swapped in only once
//            loading succeeded: a failed exec returns its errno to a process
//            that is still intact.
//   signals  real delivery: an rt_sigframe on the guest stack in the x86-64
//            kernel's own layout, the handler entered with (sig, &info,
//            &uc), rt_sigreturn restoring from it. Default actions terminate
//            or are ignored exactly as signal(7) lists; stop signals are
//            ignored (there is no job-control stop on this host).
//
// Before this, the Windows backend had one process and answered fork,
// execve and wait4 with ENOSYS: no pipeline, no `bash -c`, no pacman.
#pragma once

#if defined(_WIN32) && (defined(_M_X64) || defined(__x86_64__))

#include "linuxity/abi/creds.hpp"
#include "linuxity/abi/identity.hpp"
#include "linuxity/abi/sysno.hpp"
#include "linuxity/abi/wire/signal.hpp"
#include "linuxity/conform/sysno_names.hpp"
#include "linuxity/kernel/process_table.hpp"
#include "linuxity/kernel/seccomp_mode.hpp"
#include "linuxity/kernel/tty_foreground.hpp"
#include "linuxity/loader/interp.hpp"
#include "linuxity/runtime/windows/fd.hpp"
#include "linuxity/runtime/windows/load.hpp"
#include "linuxity/runtime/windows/mm.hpp"
#include "linuxity/runtime/windows/sys.hpp"
#include "linuxity/runtime/windows/trap.hpp"
#include "linuxity/runtime/windows/vm.hpp"

#include <array>
#include <atomic>
#include <bit>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <thread>
#include <vector>

namespace lx::runtime {

// -- futexes ---------------------------------------------------------------------
// The wait queues of one address space, keyed by guest virtual address (a
// private futex's key on Linux too). Threads block here in FUTEX_WAIT and
// are released by FUTEX_WAKE from another vCPU: what pthread mutexes,
// condition variables, joins and once-guards are built on.
class WhpFutexes {
public:
    struct Waiter {
        std::uint64_t addr;
        std::uint32_t bits;
        HANDLE ev;
        bool woken{false};
    };
    std::mutex mu;

    // Under `mu`: queue a waiter (its event reset, so only this wait's wake
    // can signal it) / take it back out if nobody woke it.
    void enqueue(Waiter& w) {
        ::ResetEvent(w.ev);
        q_.push_back(&w);
    }
    void dequeue(Waiter& w) { q_.remove(&w); }

    // Wake up to `n` waiters on `addr` whose bitset meets `bits`.
    int wake(std::uint64_t addr, int n, std::uint32_t bits = ~0u) {
        std::lock_guard l{mu};
        return wake_locked(addr, n, bits);
    }
    int wake_locked(std::uint64_t addr, int n, std::uint32_t bits = ~0u) {
        int k = 0;
        for (auto it = q_.begin(); it != q_.end() && k < n;) {
            Waiter* w = *it;
            if (w->addr == addr && (w->bits & bits)) {
                w->woken = true;
                ::SetEvent(w->ev);
                it = q_.erase(it);
                ++k;
            } else {
                ++it;
            }
        }
        return k;
    }
    // FUTEX_REQUEUE: wake `n`, move up to `m` more over to `to`.
    int requeue_locked(std::uint64_t addr, int n, std::uint64_t to, int m) {
        int k = wake_locked(addr, n);
        for (Waiter* w : q_)
            if (m > 0 && w->addr == addr) { w->addr = to; --m; ++k; }
        return k;
    }

private:
    std::list<Waiter*> q_;
};

// -- one address space ----------------------------------------------------------
// A process's memory: a page-table root and its VMAs, in the machine's one
// partition. Shared (shared_ptr) by the processes a CLONE_VM ties together;
// each of those runs its own vCPU with the same CR3.
struct WhpSpace {
    explicit WhpSpace(WhpMachine& m) : machine{m}, mm{m} {}

    WhpMachine& machine;
    WhpMm mm;
    WhpFutexes futex;

    // The vCPUs running this space. After a translation goes away (munmap,
    // mprotect dropping a right) the others are kicked out of guest code so
    // they reload CR3 before touching memory again -- a TLB shootdown.
    void attach(WhpCpu* c) {
        std::lock_guard l{cpus_mu_};
        cpus_.push_back(c);
    }
    void detach(WhpCpu* c) {
        std::lock_guard l{cpus_mu_};
        std::erase(cpus_, c);
    }
    void shootdown(const WhpCpu* self) {
        std::lock_guard l{cpus_mu_};
        for (WhpCpu* c : cpus_)
            if (c != self) c->kick();
    }

    [[nodiscard]] static Result<std::shared_ptr<WhpSpace>> create(WhpMachine& m) {
        auto s = std::make_shared<WhpSpace>(m);
        if (!s->mm.init(WhpLayout::pie_base, WhpLayout::mmap_top))
            return err<std::shared_ptr<WhpSpace>>(Errno::enomem);
        return ok(std::move(s));
    }

private:
    std::mutex cpus_mu_;
    std::vector<WhpCpu*> cpus_;
};

// -- signals ---------------------------------------------------------------------
struct WhpSigAction {
    std::uint64_t handler{0}, flags{0}, restorer{0}, mask{0};
};
inline constexpr std::uint64_t kSigDfl = 0, kSigIgn = 1;
inline constexpr std::uint64_t kSaNoCldWait = 0x2, kSaSigInfo = 0x4, kSaRestorer = 0x04000000,
                               kSaOnStack = 0x08000000, kSaRestart = 0x10000000,
                               kSaNoDefer = 0x40000000, kSaResetHand = 0x80000000;
[[nodiscard]] constexpr std::uint64_t sigbit(int sig) noexcept { return 1ull << (sig - 1); }
inline constexpr std::uint64_t kUnblockable =
    sigbit(abi::wire::kSigKill) | sigbit(abi::wire::kSigStop);

// signal(7)'s default dispositions.
enum class SigDefault { terminate, ignore, stop };
[[nodiscard]] constexpr SigDefault sig_default(int sig) noexcept {
    using namespace abi::wire;
    switch (sig) {
        case kSigChld: case kSigCont: case kSigUrg: case kSigWinch: return SigDefault::ignore;
        case kSigStop: case kSigTstp: case kSigTtin: case kSigTtou:  return SigDefault::stop;
        default: return sig > 31 ? SigDefault::terminate : SigDefault::terminate;
    }
}

// wait(2) statuses.
[[nodiscard]] constexpr int wstatus_exited(int code) noexcept { return (code & 0xff) << 8; }
[[nodiscard]] constexpr int wstatus_signaled(int sig) noexcept { return sig & 0x7f; }

// -- the machine's process table ------------------------------------------------
class WhpTasks {
    // Declared first, so destroyed last: every address space and vCPU must
    // be gone before the partition they live in.
    WhpMachine machine_;

public:
    WhpTasks(std::shared_ptr<const WhpSysConfig> cfg, bool verbose)
        : cfg_{std::move(cfg)}, verbose_{verbose} {}

    // The machine every guest process lives in: one partition, one RAM.
    [[nodiscard]] Status boot(std::uint64_t ram) { return machine_.create(ram, WhpMachine::kMaxVcpus); }
    [[nodiscard]] WhpMachine& machine() noexcept { return machine_; }

    [[nodiscard]] const std::shared_ptr<const WhpSysConfig>& config() const noexcept { return cfg_; }
    [[nodiscard]] bool verbose() const noexcept { return verbose_; }

    // Everything below holds this.
    std::mutex mu;
    std::condition_variable cv;
    kernel::ProcessTable procs;   // identity, groups, sessions, credentials
    // The console's foreground group: the same rules as every host's ptys
    // (kernel/tty_foreground.hpp), so tcgetpgrp agrees with getpgrp.
    kernel::TtyForeground tty_fg;
    // The console's terminal number in ProcessTable's ctty bookkeeping.
    static constexpr std::int32_t kConsoleTty = 0;

    // A fresh Landlock domain id (scoping compares them). Under `mu`.
    [[nodiscard]] std::uint64_t next_ll_domain() noexcept { return ++ll_domain_; }

    // A signal the terminal itself generates (^C, ^\): to the console's
    // foreground group, as the line discipline does. Without this a ^C
    // reached the host's default handler and ended linuxity, guest and all.
    void terminal_signal(int sig) {
        std::int32_t pg = 0;
        {
            std::lock_guard l{mu};
            pg = tty_fg.signal_target(procs, kConsoleTty, procs.init_pid());
        }
        if (pg > 0) (void)kill(procs.init_pid(), -pg, sig);
    }

    // One entry per TASK (a process's main thread, or another of its
    // threads), keyed by its tid. A process is its thread group: the entry
    // keyed by its pid (= the main thread's tid, = tgid) is also where its
    // exit status waits for the parent, as a zombie.
    struct Life {
        std::int32_t ppid{0};          // the PROCESS's parent (same in every thread)
        std::int32_t tgid{0};          // the process this task belongs to
        bool exited{false};            // the PROCESS is gone (a zombie until reaped)
        bool gone{false};              // this TASK has stopped running
        bool quiet{false};             // ended by a sibling's execve, not by its process
        int wstatus{0};
        HANDLE interrupt{nullptr};     // set while alive: wakes a blocked call
        WhpCpu* cpu{nullptr};          // kicked out of guest code on a signal
        std::uint64_t pending{0}, blocked{0}, ignored{0};
        bool autoreap{false};          // SIGCHLD ignored: children leave no zombie
    };
    std::map<std::int32_t, Life> life;

    // A thread group's shared fate: how many of its tasks still run, and
    // the status exit_group or a fatal signal decided for all of them.
    struct Group {
        int live{0};
        std::optional<int> status;
    };
    std::map<std::int32_t, Group> groups;

    // A new process, child of `ppid` (0 for init), recorded everywhere.
    [[nodiscard]] std::int32_t add(std::int32_t ppid) {
        std::lock_guard l{mu};
        const std::int32_t pid = next_pid_++;
        if (pid != 1) {
            procs.add(pid, ppid);
            if (const auto* parent = procs.find(ppid))
                if (auto* child = procs.find_mut(pid)) {
                    child->creds() = parent->creds();
                    child->sid = 0;   // inherited through the tree
                }
        }
        Life lf;
        lf.ppid = ppid;
        lf.tgid = pid;
        lf.ignored = default_ignored();
        if (auto it = life.find(ppid); it != life.end()) {
            lf.blocked = it->second.blocked;
            lf.ignored = it->second.ignored;
        }
        life[pid] = lf;
        groups[pid].live = 1;
        return pid;
    }

    // A new thread in process `tgid`, started by task `creator` (whose mask
    // it inherits). Returns its tid.
    [[nodiscard]] std::int32_t add_thread(std::int32_t tgid, std::int32_t creator) {
        std::lock_guard l{mu};
        const std::int32_t tid = next_pid_++;
        procs.add_thread(tgid, tid);
        Life lf;
        const Life& lead = life[tgid];
        lf.ppid = lead.ppid;
        lf.tgid = tgid;
        lf.ignored = lead.ignored;
        lf.autoreap = lead.autoreap;
        lf.blocked = life[creator].blocked;
        life[tid] = lf;
        ++groups[tgid].live;
        return tid;
    }

    [[nodiscard]] static constexpr std::uint64_t default_ignored() noexcept {
        std::uint64_t m = 0;
        for (int s = 1; s <= 64; ++s)
            if (sig_default(s) != SigDefault::terminate) m |= sigbit(s);
        return m;
    }

    // Post `sig` to the one task `tid` (tkill, tgkill, a fault). 0 or ESRCH.
    Errno send_thread(std::int32_t tid, int sig, std::unique_lock<std::mutex>&) {
        auto it = life.find(tid);
        if (it == life.end() || it->second.gone) return it == life.end() ? Errno::esrch : Errno::ok;
        Life& t = it->second;
        if (t.exited || sig == 0) return Errno::ok;
        const std::uint64_t b = sigbit(sig);
        if ((t.ignored & b) && !(b & kUnblockable)) return Errno::ok;   // discarded at send
        t.pending |= b;
        if (!(t.blocked & b) || (b & kUnblockable)) wake(t);
        return Errno::ok;
    }

    // Post `sig` to the PROCESS `pid` (kill): any one of its threads that
    // does not block it takes it, the main thread first, as Linux picks.
    Errno send(std::int32_t pid, int sig, std::unique_lock<std::mutex>& l) {
        auto it = life.find(pid);
        if (it == life.end()) return Errno::esrch;
        const std::int32_t tg = it->second.tgid;
        if (sig == 0) return Errno::ok;
        const std::uint64_t b = sigbit(sig);
        std::int32_t pick = 0, fallback = 0;
        for (const auto& [tid, t] : life) {
            if (t.tgid != tg || t.gone || t.exited) continue;
            if (!fallback) fallback = tid;
            if (!(t.blocked & b) || (b & kUnblockable)) { pick = tid; break; }
        }
        if (!pick) pick = fallback;
        if (!pick) return Errno::ok;   // a zombie: nothing left to signal
        return send_thread(pick, sig, l);
    }
    Errno send(std::int32_t pid, int sig) {
        std::unique_lock l{mu};
        return send(pid, sig, l);
    }

    // kill(2)'s targeting: pid > 0 one process, 0 the caller's group, -1
    // everyone but init and the caller, < -1 the group -pid. Processes, so
    // each thread group is counted once (by its main entry).
    [[nodiscard]] Errno kill(std::int32_t caller, std::int32_t pid, int sig) {
        if (sig < 0 || sig > 64) return Errno::einval;
        std::unique_lock l{mu};
        if (pid > 0) return send(pid, sig, l);
        std::vector<std::int32_t> targets;
        const std::int32_t pg = pid == 0 ? procs.pgid_of(caller) : -pid;
        for (const auto& [p, t] : life) {
            if (t.exited || t.tgid != p) continue;
            if (pid == -1) { if (p != 1 && p != caller) targets.push_back(p); }
            else if (procs.pgid_of(p) == pg) targets.push_back(p);
        }
        if (targets.empty()) return Errno::esrch;
        for (std::int32_t p : targets) (void)send(p, sig, l);
        return Errno::ok;
    }
    // tgkill/tkill: one thread (of `tgid`, when given).
    [[nodiscard]] Errno tkill(std::int32_t tgid, std::int32_t tid, int sig) {
        if (sig < 0 || sig > 64 || tid <= 0) return Errno::einval;
        std::unique_lock l{mu};
        auto it = life.find(tid);
        if (it == life.end() || it->second.gone || (tgid > 0 && it->second.tgid != tgid)) return Errno::esrch;
        return send_thread(tid, sig, l);
    }

    // exit_group, a fatal signal, execve: the whole process ends with
    // `wstatus` (the first decision stands), every other thread killed.
    void group_exit(std::int32_t tgid, int wstatus, std::int32_t except) {
        std::unique_lock l{mu};
        auto& g = groups[tgid];
        if (!g.status) g.status = wstatus;
        for (const auto& [tid, t] : life)
            if (t.tgid == tgid && tid != except && !t.gone) (void)send_thread(tid, abi::wire::kSigKill, l);
    }
    // execve: the other threads go, but the process lives on (so their
    // deaths decide nothing for it: `quiet`).
    void kill_siblings(std::int32_t tgid, std::int32_t except) {
        std::unique_lock l{mu};
        for (auto& [tid, t] : life)
            if (t.tgid == tgid && tid != except && !t.gone) {
                t.quiet = true;
                (void)send_thread(tid, abi::wire::kSigKill, l);
            }
    }
    [[nodiscard]] bool quiet(std::int32_t tid) {
        std::lock_guard l{mu};
        auto it = life.find(tid);
        return it != life.end() && it->second.quiet;
    }

    // Task `tid` stopped running with `wstatus`. The last task of a process
    // ends the process (with the group's status if one was decided).
    void task_ended(std::int32_t tid, int wstatus) {
        std::int32_t tg = 0;
        int st = wstatus;
        {
            std::lock_guard l{mu};
            auto it = life.find(tid);
            if (it == life.end()) return;
            tg = it->second.tgid;
            it->second.gone = true;
            it->second.interrupt = nullptr;
            it->second.cpu = nullptr;
            if (tid != tg) {
                life.erase(it);
                procs.drop_thread(tid);
            }
            auto& g = groups[tg];
            if (--g.live > 0) return;
            st = g.status.value_or(wstatus);
            groups.erase(tg);
        }
        exited(tg, st);
    }

    // Wait until process `pid` has exited; its status.
    [[nodiscard]] int wait_exit(std::int32_t pid) {
        std::unique_lock l{mu};
        cv.wait(l, [&] { auto it = life.find(pid); return it == life.end() || it->second.exited; });
        auto it = life.find(pid);
        return it == life.end() ? 0 : it->second.wstatus;
    }

    // A process is gone with `wstatus`. Its children go to init; its parent
    // hears SIGCHLD and can reap it.
    void exited(std::int32_t pid, int wstatus) {
        std::unique_lock l{mu};
        auto it = life.find(pid);
        if (it == life.end()) return;
        it->second.exited = true;
        it->second.gone = true;
        it->second.wstatus = wstatus;
        it->second.interrupt = nullptr;
        it->second.cpu = nullptr;
        for (auto& [p, t] : life) if (t.ppid == pid) t.ppid = 1;
        const std::int32_t parent = it->second.ppid;
        if (auto pit = life.find(parent); pit != life.end() && !pit->second.exited) {
            if (pit->second.autoreap) {
                life.erase(it);
                procs.remove(pid);
            } else {
                (void)send(parent, abi::wire::kSigChld, l);
            }
        }
        cv.notify_all();
    }

    void wake(Life& t) {
        if (t.interrupt) ::SetEvent(t.interrupt);
        if (t.cpu) t.cpu->kick();
    }

    // Host threads still running a guest process (WhpProcess::start).
    std::atomic<int> running{0};

    // The first process is gone: end the rest, as the machine powering off
    // does, and wait until no thread touches the machine any more. Returns
    // false if some refused to stop in time.
    [[nodiscard]] bool shutdown(std::chrono::milliseconds patience) {
        {
            std::unique_lock l{mu};
            for (auto& [p, t] : life)
                if (!t.gone) (void)send_thread(p, abi::wire::kSigKill, l);
        }
        std::unique_lock l{mu};
        return cv.wait_for(l, patience, [&] { return running.load() == 0; });
    }

private:
    std::shared_ptr<const WhpSysConfig> cfg_;
    bool verbose_;
    std::int32_t next_pid_{1};
    std::uint64_t ll_domain_{0};
};

// What a loaded program needs to start running.
struct WhpLoaded {
    std::shared_ptr<WhpSpace> space;
    std::uint64_t entry{0}, sp{0};
    std::string exe;                    // canonical guest path of the program
    std::vector<std::string> argv;      // after #! rewriting
};

// Load `path` the way execve(2) does: follow links, run a #! script through
// its interpreter (up to 4 deep, as BINPRM's recursion limit), map an ELF
// and its PT_INTERP into a FRESH address space, build the stack. Shared by
// the first process and every execve, so there is one exec path.
[[nodiscard]] inline Result<WhpLoaded> whp_exec_image(const WhpSys& sys, WhpMachine& machine,
                                                      std::string path, std::vector<std::string> argv,
                                                      const std::vector<std::string>& envp) {
    for (int depth = 0;; ++depth) {
        auto t = sys.exec_target(path);
        if (!t) return err<WhpLoaded>(t.error());
        const auto hdr = loader::inspect_file_header(t->host);
        using K = loader::FileHeaderInfo::Kind;
        if (hdr.kind == K::script) {
            if (depth >= 4) return err<WhpLoaded>(Errno::eloop);
            std::vector<std::string> next{hdr.interp};
            if (!hdr.arg.empty()) next.push_back(hdr.arg);
            next.push_back(path);
            if (argv.size() > 1) next.insert(next.end(), argv.begin() + 1, argv.end());
            argv = std::move(next);
            path = hdr.interp;
            continue;
        }
        if (hdr.kind == K::unreadable) return err<WhpLoaded>(Errno::eacces);
        if (hdr.kind != K::static_elf && hdr.kind != K::dynamic_elf) return err<WhpLoaded>(Errno::enoexec);

        auto space = WhpSpace::create(machine);
        if (!space) return err<WhpLoaded>(space.error());
        WhpMm& mm = (*space)->mm;
        auto img = whp_load_elf(mm, t->host, WhpLayout::pie_base);
        if (!img) return err<WhpLoaded>(img.error());
        mm.set_brk_base(img->image_end);
        std::uint64_t entry = img->entry, at_base = 0;
        if (hdr.kind == K::dynamic_elf) {
            auto lt = sys.exec_target(hdr.interp);
            if (!lt) return err<WhpLoaded>(Errno::enoent);   // as the kernel says for a missing ld.so
            auto ld = whp_load_elf(mm, lt->host, 0);
            if (!ld) return err<WhpLoaded>(ld.error());
            at_base = ld->load_bias;
            entry = ld->entry;
        }
        auto sp = whp_build_stack(mm, *img, argv, envp, at_base, path);
        if (!sp) return err<WhpLoaded>(sp.error());
        return ok(WhpLoaded{std::move(*space), entry, *sp, t->guest, std::move(argv)});
    }
}

// -- one guest process --------------------------------------------------------------
class WhpProcess {
public:
    // A process whose image is `img` (pid 1, or a fork child set up by fork()).
    WhpProcess(WhpTasks& tasks, std::int32_t pid, std::shared_ptr<WhpSpace> space,
               std::shared_ptr<FdTable> fds, const WhpSys* parent_sys)
        : tasks_{tasks}, pid_{pid}, space_{std::move(space)}, fds_{std::move(fds)},
          sys_{parent_sys ? WhpSys{*parent_sys, space_->mm, *fds_}
                          : WhpSys{space_->mm, *fds_, tasks.config()}},
          interrupt_{::CreateEventW(nullptr, TRUE, FALSE, nullptr)},
          futex_ev_{::CreateEventW(nullptr, TRUE, FALSE, nullptr)} {
        sys_.set_interrupt(interrupt_);
        std::int32_t ppid = 0;
        {
            std::lock_guard l{tasks_.mu};
            auto& t = tasks_.life[pid_];
            t.interrupt = interrupt_;
            ppid = t.ppid;
            tgid_ = t.tgid ? t.tgid : pid_;
        }
        sys_.set_identity(tgid_, ppid);
    }
    WhpProcess(const WhpProcess&) = delete;
    WhpProcess& operator=(const WhpProcess&) = delete;
    ~WhpProcess() {
        cancel_alarm();
        {
            std::lock_guard l{tasks_.mu};
            if (auto it = tasks_.life.find(pid_); it != tasks_.life.end()) {
                it->second.interrupt = nullptr;
                it->second.cpu = nullptr;
            }
        }
        if (vfork_done_) ::SetEvent(vfork_done_);
        release_cpu();
        if (interrupt_) ::CloseHandle(interrupt_);
        if (futex_ev_) ::CloseHandle(futex_ev_);
    }

    // The TASK id (a thread's tid; for a process's main thread, its pid).
    [[nodiscard]] std::int32_t pid() const noexcept { return pid_; }
    [[nodiscard]] std::int32_t tgid() const noexcept { return tgid_; }
    [[nodiscard]] WhpSys& sys() noexcept { return sys_; }
    [[nodiscard]] WhpTasks& tasks() noexcept { return tasks_; }

    // This task stopped running with `st` (run()'s result). A thread that
    // called exit(2) ends alone; anything else -- exit_group, a fatal
    // signal -- ends its whole process. CLONE_CHILD_CLEARTID's word is
    // cleared and its futex woken, which is how pthread_join learns of it.
    void finish(int st) {
        if (!thread_exit_ && !tasks_.quiet(pid_)) tasks_.group_exit(tgid_, st, pid_);
        if (clear_tid_ && space_) {
            (void)space_->mm.mem().put(clear_tid_, std::int32_t{0});
            (void)space_->futex.wake(clear_tid_, 1);
        }
    }

    // Adopt a loaded image as this process's (pid 1, and execve).
    [[nodiscard]] Status adopt(WhpLoaded img) {
        WhpMachine& m = img.space->machine;
        auto cpu = std::make_unique<WhpCpu>();
        const std::uint32_t idx = m.acquire_vcpu();
        if (idx == WhpMachine::kNoVcpu) return err(Errno::eagain);
        if (auto st = cpu->create(m, idx); !st) {
            m.release_vcpu(idx);
            return st;
        }
        cpu->set_root(img.space->mm.root());
        auto trap = std::make_unique<WhpTrap>(m, *cpu);
        if (auto st = trap->start(UAddr(img.entry), UAddr(img.sp)); !st) {
            trap.reset();
            cpu.reset();
            m.release_vcpu(idx);
            return st;
        }
        install(std::move(img.space), std::move(cpu), std::move(trap), idx);
        const std::string comm = img.exe.substr(img.exe.rfind('/') + 1);
        {
            std::lock_guard l{tasks_.mu};
            tasks_.procs.set_comm(tgid_, comm.substr(0, 15));
            if (auto* p = tasks_.procs.find_mut(tgid_)) {
                p->exe = img.exe;
                std::string cmd;
                for (const auto& a : img.argv) { cmd += a; cmd += '\0'; }
                p->cmdline = cmd;
            }
            abi::creds::exec_happened(tasks_.procs, tgid_);
        }
        sys_.set_exe(img.exe, img.argv);
        return ok();
    }

    // The guest's life: run until it exits or dies, and return its wait
    // status.
    [[nodiscard]] int run() {
        TrapFrame f{};
        for (;;) {
            if (const int st = deliver_signals(); st >= 0) return st;
            // The page tables changed under this vCPU since it last ran.
            if (const auto g = space_->mm.tlb_generation(); g != tlb_seen_) {
                tlb_seen_ = g;
                (void)cpu_->flush_tlb();
            }
            auto got = trap_->next(f);
            if (!got) {
                switch (trap_->stop_reason()) {
                    case WhpStop::canceled:
                        continue;   // a signal: handled at the top
                    case WhpStop::fault: {
                        // A fault inside a known VMA is LAZY MEMORY we promised
                        // and have not backed: fill it and retry the
                        // instruction (a #PF is a fault, RIP is still on it).
                        // A protection fault on a present page never is.
                        const std::uint64_t at = trap_->fault_addr();
                        if (!trap_->fault_was_protection() && space_->mm.handle_fault(at)) continue;
                        if (tasks_.verbose())
                            std::fprintf(stderr, "linuxity: pid %d faulted at 0x%llx, rip=0x%llx (SIGSEGV)%s\n", pid_,
                                         static_cast<unsigned long long>(at),
                                         static_cast<unsigned long long>(cpu_->last_exit().VpContext.Rip),
                                         trap_->fault_was_protection() ? " [protection]" : "");
                        if (tasks_.verbose()) {
                            WhpCpu::UserState us{};
                            if (cpu_->save_user(us)) {
                                const std::uint64_t sp = us.v[WhpCpu::kURsp].Reg64;
                                std::fprintf(stderr, "linuxity:   rsp=0x%llx fs=0x%llx stack:", static_cast<unsigned long long>(sp),
                                             static_cast<unsigned long long>(us.v[WhpCpu::kUFs].Segment.Base));
                                for (int k = 0; k < 6; ++k) {
                                    std::uint64_t q = 0;
                                    (void)space_->mm.mem().get(sp + 8 * std::uint64_t(k), q);
                                    std::fprintf(stderr, " %llx", static_cast<unsigned long long>(q));
                                }
                                std::fprintf(stderr, "\n");
                            }
                        }
                        if (const int st = synchronous(abi::wire::kSigSegv); st >= 0) return st;
                        continue;
                    }
                    case WhpStop::illegal:
                        if (const int st = synchronous(abi::wire::kSigIll); st >= 0) return st;
                        continue;
                    default:
                        std::fprintf(stderr,
                                     "linuxity: pid %d stopped unexpectedly (WHP exit reason 0x%x, rip=0x%llx)\n",
                                     pid_, unsigned(cpu_->last_exit().ExitReason),
                                     (unsigned long long)cpu_->last_exit().VpContext.Rip);
                        return wstatus_signaled(abi::wire::kSigKill);
                }
            }
            if (!*got) return exit_status_;

            const Step s = service(f);
            trace(f, s.kind == Step::resume ? s.ret : 0);
            switch (s.kind) {
                case Step::exit:
                    return s.wstatus;
                case Step::consumed:
                    break;
                case Step::resume: {
                    if (s.raise) post_self(s.raise);
                    Status st;
                    if (s.ret == -win32::LINTR && restartable()) st = trap_->restart();
                    else st = trap_->resume(s.ret);
                    if (!st) {
                        std::fprintf(stderr, "linuxity: pid %d: could not resume the guest\n", pid_);
                        return wstatus_signaled(abi::wire::kSigKill);
                    }
                    break;
                }
            }
        }
    }

    // A process for a fork child, built while the parent is stopped in its
    // syscall. Returns the child, ready to run on its own thread.
    [[nodiscard]] Result<std::unique_ptr<WhpProcess>> fork_child(std::uint64_t flags, std::uint64_t newsp,
                                                                 std::uint64_t ptid, std::uint64_t ctid,
                                                                 std::uint64_t tls) {
        constexpr std::uint64_t kCloneVm = 0x100, kCloneFiles = 0x400, kCloneSighand = 0x800,
                                kCloneThread = 0x10000, kCloneSetTls = 0x80000,
                                kCloneParentSetTid = 0x100000, kCloneChildClearTid = 0x200000,
                                kCloneChildSetTid = 0x1000000;
        WhpCpu::UserState st{};
        if (!cpu_->save_user(st)) return err<std::unique_ptr<WhpProcess>>(Errno::eio);

        std::shared_ptr<WhpSpace> space;
        if (flags & kCloneVm) {
            space = space_;
        } else {
            auto s = WhpSpace::create(space_->machine);
            if (!s) return err<std::unique_ptr<WhpProcess>>(Errno::enomem);
            space = std::move(*s);
            if (!space->mm.fork_from(space_->mm)) {
                if (tasks_.verbose()) std::fprintf(stderr, "linuxity: fork: guest RAM is exhausted\n");
                return err<std::unique_ptr<WhpProcess>>(Errno::enomem);
            }
        }
        auto fds = (flags & kCloneFiles) ? fds_ : std::make_shared<FdTable>(*fds_);

        // A thread joins this process; anything else is a new process whose
        // parent is this one (not this thread: any thread may wait for it).
        const bool thread = (flags & kCloneThread) != 0;
        const std::int32_t cpid = thread ? tasks_.add_thread(tgid_, pid_) : tasks_.add(tgid_);
        auto child = std::make_unique<WhpProcess>(tasks_, cpid, space, std::move(fds), &sys_);
        // Dispositions are the process's (CLONE_SIGHAND shares the table).
        child->act_ = (flags & kCloneSighand) ? act_ : std::make_shared<SigTable>(*act_);
        child->blocked_ = blocked_;
        child->seccomp_ = seccomp_;
        if (!thread) child->altstack_ = altstack_;
        if (flags & kCloneChildClearTid) child->clear_tid_ = ctid;

        auto cpu = std::make_unique<WhpCpu>();
        const std::uint32_t idx = space->machine.acquire_vcpu();
        if (idx == WhpMachine::kNoVcpu || !cpu->create(space->machine, idx)) {
            space->machine.release_vcpu(idx);
            child.reset();
            tasks_.task_ended(cpid, wstatus_signaled(abi::wire::kSigKill));
            return err<std::unique_ptr<WhpProcess>>(Errno::eagain);
        }
        cpu->set_root(space->mm.root());
        // Control registers and segments first (long mode, CPL 3), then the
        // parent's user state over them: the child resumes after its
        // `syscall` with rax = 0, on `newsp` if one was given.
        if (!cpu->enter_user(0, 0)) return err<std::unique_ptr<WhpProcess>>(Errno::eio);
        st.v[WhpCpu::kURax].Reg64 = 0;
        st.v[WhpCpu::kURip].Reg64 += GuestRegs::kSyscallInsnLen;
        if (newsp) st.v[WhpCpu::kURsp].Reg64 = newsp;
        if (flags & kCloneSetTls) st.v[WhpCpu::kUFs].Segment.Base = tls;
        if (!cpu->load_user(st)) return err<std::unique_ptr<WhpProcess>>(Errno::eio);
        auto trap = std::make_unique<WhpTrap>(space->machine, *cpu);
        child->install(space, std::move(cpu), std::move(trap), idx);

        if (flags & kCloneParentSetTid) (void)space_->mm.mem().put(ptid, cpid);
        if (flags & kCloneChildSetTid) (void)child->space_->mm.mem().put(ctid, cpid);
        return ok(std::move(child));
    }

private:
    struct Step {
        enum Kind { resume, consumed, exit } kind{resume};
        std::int64_t ret{0};
        std::int32_t raise{0};
        int wstatus{0};
    };
    static Step resume_with(std::int64_t v) { return Step{Step::resume, v, 0, 0}; }

    void install(std::shared_ptr<WhpSpace> space, std::unique_ptr<WhpCpu> cpu, std::unique_ptr<WhpTrap> trap,
                 std::uint32_t vcpu) {
        {
            std::lock_guard l{tasks_.mu};
            tasks_.life[pid_].cpu = cpu.get();
        }
        release_cpu();
        trap_ = std::move(trap);
        cpu_ = std::move(cpu);
        space_ = std::move(space);
        vcpu_ = vcpu;
        space_->attach(cpu_.get());
        tlb_seen_ = space_->mm.tlb_generation();
        sys_.rebind(space_->mm);
        sys_.bind_cpu(cpu_.get());
        sys_.bind_partition(space_->machine.partition());
    }
    // Delete this process's vCPU and give its slot back.
    void release_cpu() {
        if (space_ && cpu_) space_->detach(cpu_.get());
        trap_.reset();
        cpu_.reset();
        if (space_ && vcpu_ != WhpMachine::kNoVcpu) space_->machine.release_vcpu(vcpu_);
        vcpu_ = WhpMachine::kNoVcpu;
    }

    // -- the task-level syscalls; everything else is WhpSys's -----------------
    [[nodiscard]] Step service(const TrapFrame& f) {
        using S = abi::Sysno;
        const auto& a = f.regs.arg;
        const S sc = abi::decode(abi::Arch::x86_64, f.regs.nr);
        auto neg = [](Errno e) { return resume_with(-std::int64_t(e)); };
        // SECCOMP_MODE_STRICT: anything but read/write/exit/sigreturn is SIGKILL.
        if (seccomp_ == kernel::seccomp::Mode::strict && !kernel::seccomp::strict_allows(sc))
            return Step{Step::exit, 0, 0, wstatus_signaled(abi::wire::kSigKill)};
        // A Landlock-restricted process: refuse what its domain does not allow
        // before anything acts on it.
        if (const Errno e = ll_gate(sc, a); e != Errno::ok) return neg(e);
        switch (sc) {
            case S::exit:
                // One thread ends; the process lives on while others run.
                thread_exit_ = true;
                return Step{Step::exit, 0, 0, wstatus_exited(int(a[0]))};
            case S::exit_group:
                return Step{Step::exit, 0, 0, wstatus_exited(int(a[0]))};

            case S::getpid: case S::gettid: case S::getppid: {
                std::int32_t ppid = 0;
                {
                    std::lock_guard l{tasks_.mu};
                    ppid = tasks_.life[tgid_].ppid;
                }
                return resume_with(*abi::identity_answer(sc, abi::TaskIdentity{tgid_, pid_, ppid}));
            }
            case S::set_tid_address:
                clear_tid_ = a[0];
                return resume_with(pid_);

            case S::fork: case S::vfork: case S::clone:
                return do_clone(sc, a);
            case S::clone3:
                return neg(Errno::enosys);   // glibc falls back to clone
            case S::execve:
                return do_execve(lxw::kAtFdCwd, a[0], a[1], a[2]);
            case S::execveat:
                return do_execve(int(a[0]), a[1], a[2], a[3]);
            case S::wait4:
                return do_wait4(std::int32_t(a[0]), a[1], int(a[2]), a[3]);
            case S::waitid:
                return do_waitid(int(a[0]), std::int32_t(a[1]), a[2], int(a[3]));

            case S::kill:
                return resume_with(-std::int64_t(tasks_.kill(tgid_, std::int32_t(a[0]), int(a[1]))));
            case S::tkill:
                return resume_with(-std::int64_t(tasks_.tkill(0, std::int32_t(a[0]), int(a[1]))));
            case S::tgkill:
                return resume_with(-std::int64_t(tasks_.tkill(std::int32_t(a[0]), std::int32_t(a[1]), int(a[2]))));
            case S::rt_sigaction:    return do_sigaction(int(a[0]), a[1], a[2]);
            case S::rt_sigprocmask:  return do_sigprocmask(int(a[0]), a[1], a[2]);
            case S::rt_sigpending: {
                std::uint64_t p = 0;
                {
                    std::lock_guard l{tasks_.mu};
                    p = tasks_.life[pid_].pending & blocked_;
                }
                return resume_with(sys_.mm().mem().put(a[0], p) ? 0 : -win32::LFAULT);
            }
            case S::rt_sigsuspend: {
                std::uint64_t m = 0;
                if (!sys_.mm().mem().get(a[0], m)) return resume_with(-win32::LFAULT);
                return do_sigsuspend(m);
            }
            case S::pause:
                return do_sigsuspend(blocked_);
            case S::rt_sigreturn:
                return do_sigreturn();
            case S::sigaltstack:     return do_sigaltstack(a[0], a[1]);
            case S::alarm:           return resume_with(set_alarm(std::uint64_t(a[0]) * 1000, 0));
            case S::setitimer:       return do_setitimer(int(a[0]), a[1], a[2]);
            case S::getitimer:       return do_getitimer(int(a[0]), a[1]);
            case S::futex:           return do_futex(a);

            // -- groups and sessions (kernel::ProcessTable) -------------------
            case S::getpgrp: case S::getpgid: case S::getsid: {
                std::lock_guard l{tasks_.mu};
                const std::int32_t who = (sc == S::getpgrp || a[0] == 0) ? tgid_ : std::int32_t(a[0]);
                if (!tasks_.life.count(who)) return neg(Errno::esrch);
                return resume_with(sc == S::getsid ? tasks_.procs.sid_of(who) : tasks_.procs.pgid_of(who));
            }
            case S::setpgid: {
                std::lock_guard l{tasks_.mu};
                const std::int32_t who = a[0] ? std::int32_t(a[0]) : tgid_;
                const std::int32_t pg = a[1] ? std::int32_t(a[1]) : who;
                if (!tasks_.life.count(who)) return neg(Errno::esrch);
                if (tasks_.procs.sid_of(who) == who) return neg(Errno::eperm);   // a session leader
                tasks_.procs.set_pgid(who, pg);
                return resume_with(0);
            }
            case S::setsid: {
                std::lock_guard l{tasks_.mu};
                if (tasks_.procs.pgid_of(tgid_) == tgid_) return neg(Errno::eperm);
                tasks_.procs.set_sid(tgid_);
                return resume_with(tgid_);
            }
            case S::ioctl:
                if (sys_.fds().is_tty(int(a[0])))
                    if (auto r = job_control_ioctl(a[1] & 0xffffffffu, a[2])) return resume_with(*r);
                break;

            // -- Landlock (kernel/landlock.hpp's rules, on the process record) --
            case S::landlock_create_ruleset: return resume_with(ll_create(a));
            case S::landlock_add_rule:       return resume_with(ll_add(a));
            case S::landlock_restrict_self:  return resume_with(ll_restrict(a));
            case S::seccomp:
                return resume_with(apply_seccomp(kernel::seccomp::on_seccomp(a[0], a[1], a[2] == 0, seccomp_,
                                                                            may_filter())));
            case S::prctl: {
                constexpr std::uint64_t kSetNoNewPrivs = 38, kGetNoNewPrivs = 39;
                if (a[0] == kernel::seccomp::kPrGetSeccomp) return resume_with(std::int64_t(seccomp_));
                if (a[0] == kernel::seccomp::kPrSetSeccomp)
                    return resume_with(apply_seccomp(kernel::seccomp::on_prctl_set(a[1], a[2] == 0, seccomp_,
                                                                                  may_filter())));
                if (a[0] != kSetNoNewPrivs && a[0] != kGetNoNewPrivs) break;
                std::lock_guard l{tasks_.mu};
                auto* p = tasks_.procs.find_mut(tgid_);
                if (a[0] == kGetNoNewPrivs) return resume_with(p && p->no_new_privs ? 1 : 0);
                // one-way, and inherited across fork and exec, as on Linux
                if (a[1] != 1 || a[2] || a[3] || a[4]) return neg(Errno::einval);
                if (p) p->no_new_privs = true;
                return resume_with(0);
            }

            // -- credentials (abi/creds.hpp's rules over the shared record) ---
            case S::getuid: case S::geteuid: case S::getgid: case S::getegid: {
                std::lock_guard l{tasks_.mu};
                const auto* p = tasks_.procs.find(tgid_);
                if (!p) return resume_with(*abi::root_credentials_answer(sc));
                const std::uint32_t v = sc == S::getuid ? p->uids[0] : sc == S::geteuid ? p->uids[1]
                                      : sc == S::getgid ? p->gids[0] : p->gids[1];
                return resume_with(v);
            }
            case S::getresuid: case S::getresgid: {
                std::array<std::uint32_t, 3> v{};
                {
                    std::lock_guard l{tasks_.mu};
                    if (const auto* p = tasks_.procs.find(tgid_)) {
                        const auto& ids = sc == S::getresuid ? p->uids : p->gids;
                        v = {ids[0], ids[1], ids[2]};
                    }
                }
                auto mem = sys_.mm().mem();
                if (!mem.put(a[0], v[0]) || !mem.put(a[1], v[1]) || !mem.put(a[2], v[2]))
                    return resume_with(-win32::LFAULT);
                return resume_with(0);
            }
            case S::setuid: case S::setgid: case S::setreuid: case S::setregid:
            case S::setresuid: case S::setresgid: case S::setfsuid: case S::setfsgid:
                return do_setid(sc, a);
            case S::getgroups: {
                std::vector<std::uint32_t> g;
                {
                    std::lock_guard l{tasks_.mu};
                    g = tasks_.procs.groups_of(tgid_);
                }
                if (a[0] == 0) return resume_with(std::int64_t(g.size()));
                if (a[0] < g.size()) return neg(Errno::einval);
                const std::span<const std::byte> s{reinterpret_cast<const std::byte*>(g.data()), g.size() * 4};
                return resume_with(sys_.mm().mem().copy_out(a[1], s) == s.size() ? std::int64_t(g.size())
                                                                                  : -win32::LFAULT);
            }
            case S::setgroups: {
                if (a[0] > 65536) return neg(Errno::einval);
                std::vector<std::uint32_t> g(static_cast<std::size_t>(a[0]));
                const std::span<std::byte> s{reinterpret_cast<std::byte*>(g.data()), g.size() * 4};
                if (sys_.mm().mem().copy_in(a[1], s) != s.size()) return resume_with(-win32::LFAULT);
                std::lock_guard l{tasks_.mu};
                const auto* p = tasks_.procs.find(tgid_);
                if (p && !abi::creds::capable(*p, abi::creds::kCapSetgid)) return neg(Errno::eperm);
                tasks_.procs.set_groups(tgid_, std::move(g));
                return resume_with(0);
            }
            case S::capget: {
                // v3: header {version, pid}, two {effective, permitted, inheritable} u32 triples.
                std::uint64_t e = 0, pr = 0, in = 0;
                {
                    std::lock_guard l{tasks_.mu};
                    if (const auto* p = tasks_.procs.find(tgid_)) { e = p->cap_eff; pr = p->cap_prm; in = p->cap_inh; }
                }
                if (!a[1]) return resume_with(0);
                const std::uint32_t d[6]{std::uint32_t(e), std::uint32_t(pr), std::uint32_t(in),
                                         std::uint32_t(e >> 32), std::uint32_t(pr >> 32), std::uint32_t(in >> 32)};
                return resume_with(sys_.mm().mem().put(a[1], d) ? 0 : -win32::LFAULT);
            }
            case S::capset:
                return resume_with(0);
            default:
                break;
        }
        const std::uint64_t gen = space_->mm.tlb_generation();
        const SysResult r = sys_.service(f);
        // A translation went away (munmap, mprotect, mremap): the space's
        // other vCPUs may hold it in their TLBs. Kick them so they reload CR3
        // before running on (run()'s loop flushes on a generation change).
        if (space_->mm.tlb_generation() != gen) {
            tlb_seen_ = space_->mm.tlb_generation();
            (void)cpu_->flush_tlb();
            space_->shootdown(cpu_.get());
        }
        if (r.ret == -std::int64_t(Errno::enosys) && tasks_.verbose())
            std::fprintf(stderr, "linuxity: pid %d: ENOSYS for syscall %llu\n", pid_,
                         static_cast<unsigned long long>(f.regs.nr));
        return Step{Step::resume, r.ret, r.raise, 0};
    }

    // The job-control ioctls on the console: who owns the terminal. Answered
    // from ProcessTable + TtyForeground exactly as the POSIX hosts answer
    // them for a pty, so tcgetpgrp agrees with getpgrp and bash keeps job
    // control (and line editing). nullopt: not a job-control request.
    [[nodiscard]] std::optional<std::int64_t> job_control_ioctl(std::uint64_t req, std::uint64_t arg) {
        using I = abi::wire::Ioctl;
        constexpr std::int32_t con = WhpTasks::kConsoleTty;
        auto mem = sys_.mm().mem();
        std::lock_guard l{tasks_.mu};
        auto& p = tasks_.procs;
        const bool ours = p.ctty_of(tgid_) == con;
        switch (static_cast<I>(req)) {
            case I::tiocsctty: {
                // Only a session leader may claim it; another session's
                // terminal only by stealing (arg 1), as on Linux.
                if (p.sid_of(tgid_) != tgid_) return neg_ret(Errno::eperm);
                if (!ours && arg != 1)
                    for (const std::int32_t q : p.pids())
                        if (q != tgid_ && p.sid_of(q) == q && p.find(q) && p.find(q)->ctty == con &&
                            tasks_.life.count(q) && !tasks_.life[q].exited)
                            return neg_ret(Errno::eperm);
                p.set_ctty(tgid_, con);
                tasks_.tty_fg.forget(con);
                return 0;
            }
            case I::tiocnotty:
                if (!ours) return neg_ret(Errno::enotty);
                p.clear_ctty(tgid_);
                return 0;
            case I::tiocgpgrp: {
                if (!ours) return neg_ret(Errno::enotty);
                const std::int32_t fg = tasks_.tty_fg.of(p, con, tgid_);
                return mem.put(arg, fg) ? 0 : -win32::LFAULT;
            }
            case I::tiocgsid: {
                if (!ours) return neg_ret(Errno::enotty);
                const std::int32_t sid = p.sid_of(tgid_);
                return mem.put(arg, sid) ? 0 : -win32::LFAULT;
            }
            case I::tiocspgrp: {
                if (!ours) return neg_ret(Errno::enotty);
                std::int32_t want = 0;
                if (!mem.get(arg, want)) return -win32::LFAULT;
                using H = kernel::TtyForeground::Handoff;
                switch (kernel::TtyForeground::vet(p, tgid_, want)) {
                    case H::unclaim: tasks_.tty_fg.forget(con); return 0;
                    case H::einval:  return neg_ret(Errno::einval);
                    case H::eperm:   return neg_ret(Errno::eperm);
                    case H::take:    tasks_.tty_fg.set(con, want); return 0;
                }
                return 0;
            }
            default:
                return std::nullopt;
        }
    }
    [[nodiscard]] static constexpr std::int64_t neg_ret(Errno e) noexcept { return -std::int64_t(e); }

    // -- seccomp (kernel/seccomp_mode.hpp: strict enforced, a filter recorded) --
    [[nodiscard]] bool may_filter() {
        std::lock_guard l{tasks_.mu};
        const auto* p = tasks_.procs.find(tgid_);
        return !p || p->no_new_privs || abi::creds::capable(*p, 21 /*CAP_SYS_ADMIN*/);
    }
    [[nodiscard]] std::int64_t apply_seccomp(kernel::seccomp::Step s) {
        if (s.ret == 0) seccomp_ = s.next;
        return s.ret;
    }

    // -- Landlock -------------------------------------------------------------------
    // The rules are kernel/landlock.hpp's, shared with the ptrace backend;
    // here are only the plumbing (a ruleset is an fd of kind landlock, a
    // domain lives on the process record) and the gate.
    [[nodiscard]] std::int64_t ll_create(const std::array<std::uint64_t, 6>& a) {
        namespace ll = kernel::landlock;
        if (a[2] == ll::kCreateVersion) return a[0] || a[1] ? neg_ret(Errno::einval) : ll::kAbi;
        if (a[2] == ll::kCreateErrata) return 0;
        if (a[2] != 0) return neg_ret(Errno::einval);
        if (a[1] < 8) return neg_ret(Errno::einval);
        if (a[1] > 4096) return neg_ret(Errno::e2big);
        auto mem = sys_.mm().mem();
        ll::Ruleset rs;
        if (!mem.get(a[0], rs.handled_fs)) return -win32::LFAULT;
        if (a[1] >= 16 && !mem.get(a[0] + 8, rs.handled_net)) return -win32::LFAULT;
        if (a[1] >= 24 && !mem.get(a[0] + 16, rs.scoped)) return -win32::LFAULT;
        if (const Errno e = ll::check_ruleset(rs); e != Errno::ok) return neg_ret(e);
        auto of = std::make_shared<OpenFile>(INVALID_HANDLE_VALUE, FileKind::landlock, 2,
                                             "anon_inode:landlock-ruleset");
        of->ll = std::move(rs);
        return sys_.fds().install(std::move(of), /*cloexec=*/true);
    }
    [[nodiscard]] std::int64_t ll_add(const std::array<std::uint64_t, 6>& a) {
        namespace ll = kernel::landlock;
        if (a[3] != 0) return neg_ret(Errno::einval);
        auto of = sys_.fds().get(int(a[0]));
        if (!of || of->kind() != FileKind::landlock) return neg_ret(Errno::ebadf);
        if (a[2] == 0) return -win32::LFAULT;
        auto mem = sys_.mm().mem();
        std::uint64_t access = 0;
        if (!mem.get(a[2], access)) return -win32::LFAULT;
        if (a[1] == ll::kRulePathBeneath) {
            std::int32_t pfd = 0;
            if (!mem.get(a[2] + 8, pfd)) return -win32::LFAULT;
            if (const Errno e = ll::check_path_rule(of->ll, access, true); e != Errno::ok) return neg_ret(e);
            auto parent = sys_.fds().get(pfd);
            if (!parent) return neg_ret(Errno::ebadf);
            const auto at = sys_.resolve(parent->path().empty() ? "/" : parent->path(), true);
            if (const Errno e = ll::check_path_rule(of->ll, access, at.is_dir()); e != Errno::ok) return neg_ret(e);
            of->ll.paths.push_back({at.guest, access});
            return 0;
        }
        if (a[1] == ll::kRuleNetPort) {
            std::uint64_t port = 0;
            if (!mem.get(a[2] + 8, port)) return -win32::LFAULT;
            if (const Errno e = ll::check_port_rule(of->ll, access, port); e != Errno::ok) return neg_ret(e);
            of->ll.ports.push_back({port, access});
            return 0;
        }
        return neg_ret(Errno::einval);
    }
    [[nodiscard]] std::int64_t ll_restrict(const std::array<std::uint64_t, 6>& a) {
        namespace ll = kernel::landlock;
        if (a[1] != 0) return neg_ret(Errno::einval);
        auto of = sys_.fds().get(int(a[0]));
        if (!of || of->kind() != FileKind::landlock) return neg_ret(Errno::ebadf);
        std::lock_guard l{tasks_.mu};
        auto* p = tasks_.procs.find_mut(tgid_);
        if (!p) return neg_ret(Errno::esrch);
        // the kernel's rule: no_new_privs, or CAP_SYS_ADMIN (21)
        if (!p->no_new_privs && !abi::creds::capable(*p, 21)) return neg_ret(Errno::eperm);
        ll::Domain d = p->landlock;
        if (const Errno e = ll::stack(d, of->ll, tasks_.next_ll_domain()); e != Errno::ok) return neg_ret(e);
        p->landlock = std::move(d);
        return 0;
    }

    // What a call needs under the caller's Landlock domain, as fs/landlock
    // checks it. EACCES (EXDEV for a refused cross-directory move, EPERM for
    // a scoped signal) when refused.
    [[nodiscard]] Errno ll_gate(abi::Sysno sc, const std::array<std::uint64_t, 6>& a) {
        namespace ll = kernel::landlock;
        using S = abi::Sysno;
        ll::Domain d;
        {
            std::lock_guard l{tasks_.mu};
            if (const auto* p = tasks_.procs.find(tgid_)) d = p->landlock;
        }
        if (!d) return Errno::ok;
        auto mem = sys_.mm().mem();
        auto obj = [&](std::uint64_t pathp, int dirfd, bool follow) {
            return sys_.resolve(mem.cstr(pathp), follow, dirfd);
        };
        auto need = [&](const std::string& p, std::uint64_t want) {
            return ll::allows(d, p, want) ? Errno::ok : Errno::eacces;
        };
        auto open_check = [&](std::uint64_t pathp, int dirfd, std::uint64_t flags) {
            if (lxw::has(flags, lxw::OpenFlag::path)) return Errno::ok;
            const auto p = obj(pathp, dirfd, !lxw::has(flags, lxw::OpenFlag::nofollow));
            if (!p.exists()) {
                if (!lxw::has(flags, lxw::OpenFlag::creat)) return Errno::ok;   // ENOENT is the file layer's
                return need(ll::parent_of(p.guest), ll::kMakeReg);
            }
            return need(p.guest, ll::open_rights(flags & 3u, p.is_dir(), lxw::has(flags, lxw::OpenFlag::trunc)));
        };
        auto move_check = [&](std::uint64_t sp, int sfd, std::uint64_t dp, int dfd, bool keep_src) {
            const auto src = obj(sp, sfd, false), dst = obj(dp, dfd, false);
            if (!src.exists()) return Errno::ok;
            return ll::move_allowed(d, src.guest, dst.guest, src.is_dir(), keep_src);
        };
        constexpr int cwd = lxw::kAtFdCwd;
        switch (sc) {
            case S::open:     return open_check(a[0], cwd, a[1]);
            case S::openat:   return open_check(a[1], int(a[0]), a[2]);
            case S::creat:    return open_check(a[0], cwd, 0101u | 01000u);
            case S::execve:   return need(obj(a[0], cwd, true).guest, ll::kExecute);
            case S::execveat: return need(obj(a[1], int(a[0]), true).guest, ll::kExecute);
            case S::truncate: return need(obj(a[0], cwd, true).guest, ll::kTruncate);
            case S::mkdir:    return need(ll::parent_of(obj(a[0], cwd, false).guest), ll::kMakeDir);
            case S::mkdirat:  return need(ll::parent_of(obj(a[1], int(a[0]), false).guest), ll::kMakeDir);
            case S::mknod:    return need(ll::parent_of(obj(a[0], cwd, false).guest), ll::make_right(std::uint32_t(a[1])));
            case S::mknodat:  return need(ll::parent_of(obj(a[1], int(a[0]), false).guest), ll::make_right(std::uint32_t(a[2])));
            case S::symlink:  return need(ll::parent_of(obj(a[1], cwd, false).guest), ll::kMakeSym);
            case S::symlinkat:return need(ll::parent_of(obj(a[2], int(a[1]), false).guest), ll::kMakeSym);
            case S::unlink:   return need(ll::parent_of(obj(a[0], cwd, false).guest), ll::kRemoveFile);
            case S::rmdir:    return need(ll::parent_of(obj(a[0], cwd, false).guest), ll::kRemoveDir);
            case S::unlinkat:
                return need(ll::parent_of(obj(a[1], int(a[0]), false).guest),
                            lxw::has_at(a[2], lxw::AtFlag::removedir) ? ll::kRemoveDir : ll::kRemoveFile);
            case S::rename:   return move_check(a[0], cwd, a[1], cwd, false);
            case S::renameat: case S::renameat2:
                return move_check(a[1], int(a[0]), a[3], int(a[2]), false);
            case S::link:     return move_check(a[0], cwd, a[1], cwd, true);
            case S::linkat:   return move_check(a[1], int(a[0]), a[3], int(a[2]), true);
            case S::kill: case S::tkill: case S::tgkill: {
                if (!ll::scopes(d, ll::kScopeSignal)) return Errno::ok;
                const auto target = std::int32_t(a[sc == S::tgkill ? 1 : 0]);
                if (target <= 0 || target == tgid_ || target == pid_) return Errno::ok;
                std::lock_guard l{tasks_.mu};
                auto it = tasks_.life.find(target);
                const std::int32_t tg = it == tasks_.life.end() ? target : it->second.tgid;
                const auto* t = tasks_.procs.find(tg);
                if (!t || tg == tgid_) return Errno::ok;
                return ll::within(t->landlock, d) ? Errno::ok : Errno::eperm;
            }
            case S::bind: case S::connect: {
                // TCP ports, for an inet stream socket
                const std::uint64_t want = sc == S::bind ? ll::kBindTcp : ll::kConnectTcp;
                if (std::none_of(d->begin(), d->end(), [&](const ll::Layer& l) { return l.rules.handled_net & want; }))
                    return Errno::ok;
                auto of = sys_.fds().get(int(a[0]));
                if (!of || of->kind() != FileKind::socket || of->si.type != lxw::kSockStream) return Errno::ok;
                std::uint8_t sa[4]{};
                if (!a[1] || !mem.get(a[1], sa)) return Errno::ok;
                const unsigned fam = sa[0] | (sa[1] << 8);
                if (fam != lxw::kAfInet && fam != lxw::kAfInet6) return Errno::ok;
                return ll::allows_port(d, (unsigned(sa[2]) << 8) | sa[3], want) ? Errno::ok : Errno::eacces;
            }
            default:
                // ftruncate and device ioctls on fds opened under a domain are
                // not gated here (the fd does not record the layers it was
                // opened under); paths, exec, signals and ports are.
                return Errno::ok;
        }
    }

    // LINUXITY_TRACE: one line per syscall, the same knob as every host
    // (runtime/trap.hpp). A path value (contains '/' or '\\') logs there.
    static std::FILE* trace_file() {
        static std::FILE* const f = [] () -> std::FILE* {
            const char* t = std::getenv("LINUXITY_TRACE");
            if (!t || !*t) return nullptr;
            if (std::strpbrk(t, "/\\"))
                if (std::FILE* fp = std::fopen(t, "w")) return fp;
            return stderr;
        }();
        return f;
    }
    void trace(const TrapFrame& f, std::int64_t ret) const {
        std::FILE* out = trace_file();
        if (!out) return;
        const auto sc = abi::decode(abi::Arch::x86_64, f.regs.nr);
        const auto name = conform::name_of(sc);
        std::fprintf(out, "[lx %d] %.*s(0x%llx, 0x%llx, 0x%llx) = %lld\n", pid_, int(name.size()), name.data(),
                     static_cast<unsigned long long>(f.regs.arg[0]),
                     static_cast<unsigned long long>(f.regs.arg[1]),
                     static_cast<unsigned long long>(f.regs.arg[2]), static_cast<long long>(ret));
        std::fflush(out);
    }

    // -- fork, vfork, clone -----------------------------------------------------
    [[nodiscard]] Step do_clone(abi::Sysno sc, const std::array<std::uint64_t, 6>& a) {
        constexpr std::uint64_t kCloneVm = 0x100, kCloneVfork = 0x4000, kCloneThread = 0x10000;
        std::uint64_t flags = 0, newsp = 0, ptid = 0, ctid = 0, tls = 0;
        if (sc == abi::Sysno::fork) {
            flags = abi::wire::kSigChld;
        } else if (sc == abi::Sysno::vfork) {
            flags = kCloneVm | kCloneVfork | abi::wire::kSigChld;
        } else {
            // x86-64 argument order: flags, newsp, parent_tid, child_tid, tls.
            flags = a[0]; newsp = a[1]; ptid = a[2]; ctid = a[3]; tls = a[4];
        }
        // A thread is a task sharing this process's memory and dispositions,
        // running on a vCPU of its own (the kernel's rule: CLONE_THREAD
        // needs CLONE_SIGHAND, which needs CLONE_VM).
        constexpr std::uint64_t kCloneSighand = 0x800;
        if ((flags & kCloneThread) && !(flags & kCloneSighand)) return resume_with(-std::int64_t(Errno::einval));
        if ((flags & kCloneSighand) && !(flags & kCloneVm)) return resume_with(-std::int64_t(Errno::einval));

        auto child = fork_child(flags, newsp, ptid, ctid, tls);
        if (!child) return resume_with(-std::int64_t(child.error()));
        const std::int32_t cpid = (*child)->pid();
        HANDLE done = nullptr;
        if (flags & kCloneVfork) {
            done = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
            (*child)->vfork_done_ = done;
        }
        start(std::move(*child));
        if (done) {
            // vfork(2): the parent is suspended until the child execs or exits.
            ::WaitForSingleObject(done, INFINITE);
            ::CloseHandle(done);
        }
        return resume_with(cpid);
    }

    // Run a process on its own host thread. When it ends, its descriptors
    // close FIRST (so a reader of its pipe sees EOF), then its parent hears.
    static void start(std::unique_ptr<WhpProcess> p) {
        WhpTasks& tasks = p->tasks();
        ++tasks.running;
        std::thread([p = std::move(p), &tasks]() mutable {
            const int st = p->run();
            const std::int32_t pid = p->pid();
            p->finish(st);
            p.reset();
            tasks.task_ended(pid, st);
            std::lock_guard l{tasks.mu};
            --tasks.running;
            tasks.cv.notify_all();
        }).detach();
    }

    // -- execve -------------------------------------------------------------------
    [[nodiscard]] Step do_execve(int dirfd, std::uint64_t pathp, std::uint64_t argvp, std::uint64_t envpp) {
        auto mem = sys_.mm().mem();
        std::string path = mem.cstr(pathp);
        if (path.empty()) return resume_with(-std::int64_t(Errno::enoent));
        if (dirfd != lxw::kAtFdCwd && path.front() != '/') {
            const std::string base = sys_.fds().path(dirfd);
            if (base.empty()) return resume_with(-std::int64_t(Errno::ebadf));
            path = base + "/" + path;
        }
        auto read_vec = [&](std::uint64_t vp, std::vector<std::string>& out) -> bool {
            std::size_t bytes = 0;
            for (std::uint64_t i = 0; vp; ++i) {
                std::uint64_t p = 0;
                if (!mem.get(vp + i * 8, p)) return false;
                if (!p) break;
                out.push_back(mem.cstr(p, 128 * 1024));
                bytes += out.back().size() + 1;
                if (bytes > (2u << 20) || out.size() > 65536) return false;   // ARG_MAX
            }
            return true;
        };
        std::vector<std::string> argv, envp;
        if (!read_vec(argvp, argv) || !read_vec(envpp, envp)) return resume_with(-std::int64_t(Errno::e2big));
        if (argv.empty()) argv.push_back(path);

        auto img = whp_exec_image(sys_, space_->machine, path, std::move(argv), envp);
        if (!img) return resume_with(-std::int64_t(img.error()));
        // Point of no return: the old image goes, and with it every other
        // thread of this process (execve(2) leaves only the caller).
        trap_->consume();
        tasks_.kill_siblings(tgid_, pid_);
        if (auto st = adopt(std::move(*img)); !st)
            return Step{Step::exit, 0, 0, wstatus_signaled(abi::wire::kSigKill)};
        sys_.fds().on_exec();
        // Caught signals revert to the default; ignored ones stay ignored.
        // The new image's table is its own (unshared from a CLONE_SIGHAND peer).
        act_ = std::make_shared<SigTable>(*act_);
        for (auto& act : *act_)
            if (act.handler != kSigDfl && act.handler != kSigIgn) act = WhpSigAction{};
        altstack_ = {};
        clear_tid_ = 0;   // the old image's thread word is gone with it
        sig_saves_.clear();
        publish_dispositions();
        if (vfork_done_) {
            ::SetEvent(vfork_done_);
            vfork_done_ = nullptr;
        }
        return Step{Step::consumed, 0, 0, 0};
    }

    // -- wait -------------------------------------------------------------------
    // Reap one child matching `which` (wait4's pid argument). Returns its pid
    // and status, 0 (WNOHANG, none ready), or -errno.
    [[nodiscard]] std::int64_t reap(std::int32_t which, int options, bool consume, int& wstatus,
                                    std::int32_t& got_pid) {
        constexpr int kWnohang = 1;
        std::unique_lock l{tasks_.mu};
        for (;;) {
            bool any = false;
            for (auto it = tasks_.life.begin(); it != tasks_.life.end(); ++it) {
                const auto& [p, t] = *it;
                if (t.ppid != tgid_ || p == tgid_ || t.tgid != p) continue;
                const bool match = which == -1 || (which > 0 && p == which) ||
                                   (which == 0 && tasks_.procs.pgid_of(p) == tasks_.procs.pgid_of(tgid_)) ||
                                   (which < -1 && tasks_.procs.pgid_of(p) == -which);
                if (!match) continue;
                any = true;
                if (!t.exited) continue;
                wstatus = t.wstatus;
                got_pid = p;
                if (consume) {
                    tasks_.life.erase(it);
                    tasks_.procs.remove(p);
                }
                return p;
            }
            if (!any) return -std::int64_t(Errno::echild);
            if (options & kWnohang) return 0;
            if (has_deliverable_locked()) return -win32::LINTR;
            tasks_.cv.wait_for(l, std::chrono::milliseconds(50));
        }
    }

    [[nodiscard]] Step do_wait4(std::int32_t which, std::uint64_t statusp, int options, std::uint64_t rusagep) {
        int ws = 0;
        std::int32_t p = 0;
        const std::int64_t r = reap(which, options, true, ws, p);
        if (r <= 0) return resume_with(r);
        auto mem = sys_.mm().mem();
        if (statusp && !mem.put(statusp, std::int32_t(ws))) return resume_with(-win32::LFAULT);
        if (rusagep) {
            std::int64_t ru[18]{};
            (void)mem.put(rusagep, ru);
        }
        return resume_with(r);
    }

    [[nodiscard]] Step do_waitid(int idtype, std::int32_t id, std::uint64_t infop, int options) {
        constexpr int kPAll = 0, kPPid = 1, kPPgid = 2, kWnowait = 0x1000000;
        std::int32_t which = -1;
        if (idtype == kPPid) which = id;
        else if (idtype == kPPgid) which = id ? -id : 0;
        else if (idtype != kPAll) return resume_with(-std::int64_t(Errno::einval));
        int ws = 0;
        std::int32_t p = 0;
        const std::int64_t r = reap(which, options, !(options & kWnowait), ws, p);
        if (r < 0) return resume_with(r);
        if (infop) {
            // siginfo_t for SIGCHLD: signo, errno, code; pid @16, uid @20, status @24.
            std::array<std::int32_t, 32> si{};
            if (r > 0) {
                const bool sig = (ws & 0x7f) != 0;
                si[0] = abi::wire::kSigChld;
                si[2] = sig ? 2 /*CLD_KILLED*/ : 1 /*CLD_EXITED*/;
                si[4] = p;
                si[6] = sig ? (ws & 0x7f) : ((ws >> 8) & 0xff);
            }
            if (!sys_.mm().mem().put(infop, si)) return resume_with(-win32::LFAULT);
        }
        return resume_with(0);
    }

    // -- credentials --------------------------------------------------------------
    [[nodiscard]] Step do_setid(abi::Sysno sc, const std::array<std::uint64_t, 6>& a) {
        using S = abi::Sysno;
        namespace cr = abi::creds;
        std::lock_guard l{tasks_.mu};
        auto* p = tasks_.procs.find_mut(tgid_);
        if (!p) return resume_with(0);
        auto id = [](std::uint64_t v) { return std::uint32_t(v); };
        Errno e = Errno::ok;
        switch (sc) {
            case S::setuid:    e = cr::set_one(*p, p->uids, cr::kCapSetuid, id(a[0])); break;
            case S::setgid:    e = cr::set_one(*p, p->gids, cr::kCapSetgid, id(a[0])); break;
            case S::setreuid:  e = cr::setre(*p, p->uids, cr::kCapSetuid, id(a[0]), id(a[1])); break;
            case S::setregid:  e = cr::setre(*p, p->gids, cr::kCapSetgid, id(a[0]), id(a[1])); break;
            case S::setresuid: e = cr::setres(*p, p->uids, cr::kCapSetuid, id(a[0]), id(a[1]), id(a[2])); break;
            case S::setresgid: e = cr::setres(*p, p->gids, cr::kCapSetgid, id(a[0]), id(a[1]), id(a[2])); break;
            case S::setfsuid:  return resume_with(cr::set_fs(*p, p->uids, cr::kCapSetuid, id(a[0])));
            case S::setfsgid:  return resume_with(cr::set_fs(*p, p->gids, cr::kCapSetgid, id(a[0])));
            default: break;
        }
        p->uid = p->uids[0];
        p->gid = p->gids[0];
        return resume_with(-std::int64_t(e));
    }

    // -- signals --------------------------------------------------------------------
    // Tell the table what this process discards at send time (ignored), and
    // whether its children are reaped automatically (SIGCHLD ignored).
    void publish_dispositions() {
        std::uint64_t ign = 0;
        for (int s = 1; s <= 64; ++s) {
            const auto& act = (*act_)[std::size_t(s)];
            if (act.handler == kSigIgn || (act.handler == kSigDfl && sig_default(s) != SigDefault::terminate))
                ign |= sigbit(s);
        }
        const auto& chld = (*act_)[std::size_t(abi::wire::kSigChld)];
        std::lock_guard l{tasks_.mu};
        tasks_.life[pid_].blocked = blocked_;
        // Dispositions are the process's: every thread discards the same.
        const bool autoreap = chld.handler == kSigIgn || (chld.flags & kSaNoCldWait);
        for (auto& [tid, t] : tasks_.life)
            if (t.tgid == tgid_) {
                t.ignored = ign;
                t.autoreap = autoreap;
            }
    }

    [[nodiscard]] Step do_sigaction(int sig, std::uint64_t actp, std::uint64_t oldp) {
        if (sig < 1 || sig > 64) return resume_with(-win32::LINVAL);
        auto mem = sys_.mm().mem();
        WhpSigAction& cur = (*act_)[std::size_t(sig)];
        WhpSigAction next{};
        if (actp) {
            if (sigbit(sig) & kUnblockable) return resume_with(-win32::LINVAL);
            if (!mem.get(actp, next)) return resume_with(-win32::LFAULT);
        }
        if (oldp && !mem.put(oldp, cur)) return resume_with(-win32::LFAULT);
        if (actp) {
            cur = next;
            publish_dispositions();
            // A now-ignored pending signal is discarded, as the kernel does.
            std::lock_guard l{tasks_.mu};
            auto& t = tasks_.life[pid_];
            t.pending &= ~(t.ignored & ~kUnblockable);
        }
        return resume_with(0);
    }

    [[nodiscard]] Step do_sigprocmask(int how, std::uint64_t setp, std::uint64_t oldp) {
        auto mem = sys_.mm().mem();
        if (oldp && !mem.put(oldp, blocked_)) return resume_with(-win32::LFAULT);
        if (setp) {
            std::uint64_t set = 0;
            if (!mem.get(setp, set)) return resume_with(-win32::LFAULT);
            switch (how) {
                case 0: blocked_ |= set; break;
                case 1: blocked_ &= ~set; break;
                case 2: blocked_ = set; break;
                default: return resume_with(-win32::LINVAL);
            }
            blocked_ &= ~kUnblockable;
            std::lock_guard l{tasks_.mu};
            auto& t = tasks_.life[pid_];
            t.blocked = blocked_;
            if (t.pending & ~blocked_) tasks_.wake(t);
        }
        return resume_with(0);
    }

    [[nodiscard]] Step do_sigsuspend(std::uint64_t mask) {
        // Wait with `mask` in force; the handler runs with it and the old
        // mask comes back at rt_sigreturn (it is what the frame saves).
        suspend_restore_ = blocked_;
        blocked_ = mask & ~kUnblockable;
        {
            std::lock_guard l{tasks_.mu};
            tasks_.life[pid_].blocked = blocked_;
        }
        for (;;) {
            {
                std::lock_guard l{tasks_.mu};
                if (has_deliverable_locked()) break;
            }
            ::WaitForSingleObject(interrupt_, 100);
        }
        return resume_with(-win32::LINTR);
    }

    [[nodiscard]] bool has_deliverable_locked() {
        const auto& t = tasks_.life[pid_];
        return (t.pending & (~blocked_ | kUnblockable)) != 0;
    }

    // An interrupted call restarts if the signal about to be handled asked
    // for SA_RESTART.
    [[nodiscard]] bool restartable() {
        std::lock_guard l{tasks_.mu};
        const std::uint64_t d = tasks_.life[pid_].pending & (~blocked_ | kUnblockable);
        if (!d) return false;
        const int sig = std::countr_zero(d) + 1;
        const auto& act = (*act_)[std::size_t(sig)];
        return act.handler > kSigIgn && (act.flags & kSaRestart);
    }

    void post_self(int sig) {
        std::unique_lock l{tasks_.mu};
        (void)tasks_.send_thread(pid_, sig, l);
    }

    // A fault or illegal instruction: delivered now, to this instruction. A
    // handler that returns re-runs it (as on Linux); with none, the process
    // dies of it.
    [[nodiscard]] int synchronous(int sig) {
        const auto& act = (*act_)[std::size_t(sig)];
        if (act.handler <= kSigIgn || (blocked_ & sigbit(sig))) return wstatus_signaled(sig) | 0x80;
        if (!push_frame(sig, 0)) return wstatus_signaled(abi::wire::kSigSegv) | 0x80;
        return -1;
    }

    // Act on pending signals at a return to user mode. -1 to keep running,
    // or the wait status of a process the signal killed.
    [[nodiscard]] int deliver_signals() {
        for (;;) {
            int sig = 0;
            {
                std::lock_guard l{tasks_.mu};
                auto& t = tasks_.life[pid_];
                const std::uint64_t d = t.pending & (~blocked_ | kUnblockable);
                if (!d) {
                    ::ResetEvent(interrupt_);
                    if (t.pending & ~blocked_) ::SetEvent(interrupt_);
                    return -1;
                }
                sig = std::countr_zero(d) + 1;
                t.pending &= ~sigbit(sig);
            }
            if (sig == abi::wire::kSigKill) return wstatus_signaled(sig);
            const auto& act = (*act_)[std::size_t(sig)];
            if (act.handler == kSigIgn) continue;
            if (act.handler == kSigDfl) {
                if (sig_default(sig) == SigDefault::terminate) return wstatus_signaled(sig);
                continue;   // ignore, and stop (no job-control stop here)
            }
            if (!push_frame(sig, sig == abi::wire::kSigChld ? 1 : 0))
                return wstatus_signaled(abi::wire::kSigSegv) | 0x80;
            return -1;   // one handler at a time; the rest wait for its return
        }
    }

    // struct sigcontext's GPRs, in its order, as positions in UserState.
    static constexpr std::size_t kSigctxRegs[18]{8, 9, 10, 11, 12, 13, 14, 15, 7, 6, 5, 3, 2, 0, 1, 4,
                                                 WhpCpu::kURip, WhpCpu::kURip + 1};
    struct SigFrame {
        std::uint64_t pretcode;
        // struct ucontext
        std::uint64_t uc_flags, uc_link;
        std::uint64_t ss_sp; std::int32_t ss_flags, ss_pad; std::uint64_t ss_size;
        std::uint64_t gregs[18];
        std::uint16_t cs, gs, fs, ss;
        std::uint64_t err, trapno, oldmask, cr2, fpstate, reserved[8];
        std::uint64_t uc_sigmask;
        // siginfo_t
        std::int32_t si_signo, si_errno, si_code, si_pad;
        std::int32_t si_pid, si_uid, si_status, si_more[25];
    };
    static_assert(offsetof(SigFrame, gregs) == 8 + 40);
    static_assert(offsetof(SigFrame, uc_sigmask) - offsetof(SigFrame, gregs) == 256);
    static_assert(offsetof(SigFrame, si_signo) - offsetof(SigFrame, uc_flags) == 304);
    static_assert(sizeof(SigFrame) == 8 + 304 + 128);

    // Enter the handler for `sig` with an rt_sigframe on the guest stack.
    [[nodiscard]] bool push_frame(int sig, int code) {
        WhpSigAction& act = (*act_)[std::size_t(sig)];
        WhpCpu::UserState st{};
        if (!cpu_->save_user(st)) return false;
        std::uint64_t sp = st.v[WhpCpu::kURsp].Reg64;
        if ((act.flags & kSaOnStack) && altstack_.size && !(sp >= altstack_.sp && sp < altstack_.sp + altstack_.size))
            sp = altstack_.sp + altstack_.size;
        sp -= 128;   // the red zone below the interrupted rsp is the guest's
        sp = ((sp - sizeof(SigFrame)) & ~std::uint64_t{15}) - 8;   // (sp + 8) % 16 == 0 at entry

        SigFrame fr{};
        fr.pretcode = act.restorer;
        fr.ss_sp = altstack_.sp;
        fr.ss_size = altstack_.size;
        for (std::size_t i = 0; i < 18; ++i) fr.gregs[i] = st.v[kSigctxRegs[i]].Reg64;
        fr.cs = 0x33;
        fr.ss = 0x2b;
        fr.uc_sigmask = suspend_restore_ ? *suspend_restore_ : blocked_;
        suspend_restore_.reset();
        fr.si_signo = sig;
        fr.si_code = code;
        if (sig == abi::wire::kSigChld) fr.si_pid = 0;
        if (sys_.mm().mem().copy_out(sp, std::span<const std::byte>{reinterpret_cast<const std::byte*>(&fr),
                                                                    sizeof fr}) != sizeof fr)
            return false;

        if (sig_saves_.size() >= 64) sig_saves_.erase(sig_saves_.begin());
        sig_saves_.push_back(st);
        st.v[WhpCpu::kURsp].Reg64 = sp;
        st.v[WhpCpu::kURip].Reg64 = act.handler;
        st.v[7].Reg64 = std::uint64_t(sig);                                // rdi
        st.v[6].Reg64 = sp + offsetof(SigFrame, si_signo);                 // rsi: &info
        st.v[2].Reg64 = sp + offsetof(SigFrame, uc_flags);                 // rdx: &uc
        st.v[WhpCpu::kURax].Reg64 = 0;
        st.v[WhpCpu::kURip + 1].Reg64 &= ~std::uint64_t{0x100 | 0x400};    // TF, DF clear
        if (!cpu_->load_user(st)) return false;

        blocked_ |= act.mask;
        if (!(act.flags & kSaNoDefer)) blocked_ |= sigbit(sig);
        blocked_ &= ~kUnblockable;
        if (act.flags & kSaResetHand) act = WhpSigAction{};
        publish_dispositions();
        return true;
    }

    [[nodiscard]] Step do_sigreturn() {
        WhpCpu::UserState st{};
        if (!cpu_->save_user(st)) return Step{Step::exit, 0, 0, wstatus_signaled(abi::wire::kSigSegv)};
        // The restorer ran after the handler's `ret` popped pretcode, so rsp
        // is the ucontext.
        const std::uint64_t frame = st.v[WhpCpu::kURsp].Reg64 - 8;
        SigFrame fr{};
        if (sys_.mm().mem().copy_in(frame, std::span<std::byte>{reinterpret_cast<std::byte*>(&fr), sizeof fr}) !=
            sizeof fr)
            return Step{Step::exit, 0, 0, wstatus_signaled(abi::wire::kSigSegv) | 0x80};
        if (!sig_saves_.empty()) {
            const auto fs = st.v[WhpCpu::kUFs];
            st = sig_saves_.back();   // SSE/x87 state from before the handler
            sig_saves_.pop_back();
            st.v[WhpCpu::kUFs] = fs;
        }
        for (std::size_t i = 0; i < 18; ++i) st.v[kSigctxRegs[i]].Reg64 = fr.gregs[i];
        if (!cpu_->load_user(st)) return Step{Step::exit, 0, 0, wstatus_signaled(abi::wire::kSigSegv)};
        trap_->consume();
        blocked_ = fr.uc_sigmask & ~kUnblockable;
        publish_dispositions();
        return Step{Step::consumed, 0, 0, 0};
    }

    struct AltStack { std::uint64_t sp{0}; std::int32_t flags{0}; std::uint64_t size{0}; };
    [[nodiscard]] Step do_sigaltstack(std::uint64_t ssp, std::uint64_t oldp) {
        constexpr std::int32_t kSsDisable = 2;
        auto mem = sys_.mm().mem();
        if (oldp) {
            struct { std::uint64_t sp; std::int32_t flags, pad; std::uint64_t size; } o{
                altstack_.sp, altstack_.size ? 0 : kSsDisable, 0, altstack_.size};
            if (!mem.put(oldp, o)) return resume_with(-win32::LFAULT);
        }
        if (ssp) {
            struct { std::uint64_t sp; std::int32_t flags, pad; std::uint64_t size; } n{};
            if (!mem.get(ssp, n)) return resume_with(-win32::LFAULT);
            altstack_ = (n.flags & kSsDisable) ? AltStack{} : AltStack{n.sp, n.flags, n.size};
        }
        return resume_with(0);
    }

    // -- timers ---------------------------------------------------------------------
    // ITIMER_REAL / alarm(2): a host timer that posts SIGALRM.
    static void CALLBACK alarm_fired(PVOID ctx, BOOLEAN) {
        auto* self = static_cast<WhpProcess*>(ctx);
        (void)self->tasks_.send(self->tgid_, abi::wire::kSigAlrm);
    }
    void cancel_alarm() {
        if (alarm_) {
            ::DeleteTimerQueueTimer(nullptr, alarm_, INVALID_HANDLE_VALUE);
            alarm_ = nullptr;
        }
    }
    // Arm (ms > 0) or disarm; returns the seconds left on the old alarm.
    std::int64_t set_alarm(std::uint64_t ms, std::uint64_t period_ms) {
        const ULONGLONG now = ::GetTickCount64();
        const std::int64_t left = alarm_ && alarm_due_ > now ? std::int64_t((alarm_due_ - now + 999) / 1000) : 0;
        cancel_alarm();
        if (ms) {
            alarm_due_ = now + ms;
            alarm_period_ = period_ms;
            if (!::CreateTimerQueueTimer(&alarm_, nullptr, alarm_fired, this, DWORD(ms), DWORD(period_ms),
                                         WT_EXECUTEDEFAULT))
                alarm_ = nullptr;
        }
        return left;
    }
    [[nodiscard]] Step do_setitimer(int which, std::uint64_t newp, std::uint64_t oldp) {
        if (which != 0) return resume_with(-std::int64_t(Errno::enosys));   // ITIMER_REAL only
        if (oldp) (void)do_getitimer(which, oldp);
        struct { std::int64_t isec, iusec, vsec, vusec; } it{};
        if (newp && !sys_.mm().mem().get(newp, it)) return resume_with(-win32::LFAULT);
        (void)set_alarm(std::uint64_t(it.vsec * 1000 + it.vusec / 1000), std::uint64_t(it.isec * 1000 + it.iusec / 1000));
        return resume_with(0);
    }
    [[nodiscard]] Step do_getitimer(int which, std::uint64_t outp) {
        if (which != 0) return resume_with(-std::int64_t(Errno::enosys));
        const ULONGLONG now = ::GetTickCount64();
        const std::uint64_t left = alarm_ && alarm_due_ > now ? alarm_due_ - now : 0;
        struct { std::int64_t isec, iusec, vsec, vusec; } it{
            std::int64_t(alarm_period_ / 1000), std::int64_t(alarm_period_ % 1000) * 1000,
            std::int64_t(left / 1000), std::int64_t(left % 1000) * 1000};
        return resume_with(sys_.mm().mem().put(outp, it) ? 0 : -win32::LFAULT);
    }

    // futex(2) over the address space's wait queues (WhpFutexes). Private
    // and shared futexes key alike: a MAP_SHARED word between two processes
    // is the one case this does not cover.
    [[nodiscard]] Step do_futex(const std::array<std::uint64_t, 6>& a) {
        constexpr int kWait = 0, kWake = 1, kRequeue = 3, kCmpRequeue = 4, kWakeOp = 5, kWaitBitset = 9,
                      kWakeBitset = 10;
        constexpr int kClockRealtime = 256;
        const int op = int(a[1]) & 0x7f;
        const std::uint64_t addr = a[0];
        auto& fx = space_->futex;
        auto mem = sys_.mm().mem();
        switch (op) {
            case kWake:
                return resume_with(fx.wake(addr, int(std::min<std::uint64_t>(a[2], INT32_MAX))));
            case kWakeBitset:
                if (std::uint32_t(a[5]) == 0) return resume_with(-win32::LINVAL);
                return resume_with(fx.wake(addr, int(std::min<std::uint64_t>(a[2], INT32_MAX)), std::uint32_t(a[5])));
            case kRequeue: case kCmpRequeue: {
                std::lock_guard l{fx.mu};
                if (op == kCmpRequeue) {
                    std::uint32_t v = 0;
                    if (!mem.get(addr, v)) return resume_with(-win32::LFAULT);
                    if (v != std::uint32_t(a[5])) return resume_with(-std::int64_t(Errno::eagain));
                }
                // val2 travels in the timeout slot
                return resume_with(fx.requeue_locked(addr, int(std::min<std::uint64_t>(a[2], INT32_MAX)), a[4],
                                                     int(std::min<std::uint64_t>(a[3], INT32_MAX))));
            }
            case kWakeOp: {
                // *uaddr2 = *uaddr2 OP oparg; wake uaddr; if (old CMP cmparg) wake uaddr2.
                const std::uint32_t enc = std::uint32_t(a[5]);
                const int wop = int((enc >> 28) & 7), cmp = int((enc >> 24) & 15);
                std::uint32_t oparg = (enc >> 12) & 0xfff, cmparg = enc & 0xfff;
                if ((enc >> 28) & 8) oparg = 1u << (oparg & 31);
                std::lock_guard l{fx.mu};
                std::uint32_t old = 0;
                if (!mem.get(a[4], old)) return resume_with(-win32::LFAULT);
                std::uint32_t nv = old;
                switch (wop) {
                    case 0: nv = oparg; break;
                    case 1: nv = old + oparg; break;
                    case 2: nv = old | oparg; break;
                    case 3: nv = old & ~oparg; break;
                    case 4: nv = old ^ oparg; break;
                    default: return resume_with(-std::int64_t(Errno::enosys));
                }
                if (!mem.put(a[4], nv)) return resume_with(-win32::LFAULT);
                bool hit = false;
                const auto o = std::int32_t(old), c = std::int32_t(cmparg);
                switch (cmp) {
                    case 0: hit = o == c; break;
                    case 1: hit = o != c; break;
                    case 2: hit = o < c; break;
                    case 3: hit = o <= c; break;
                    case 4: hit = o > c; break;
                    case 5: hit = o >= c; break;
                    default: return resume_with(-std::int64_t(Errno::enosys));
                }
                int n = fx.wake_locked(addr, int(std::min<std::uint64_t>(a[2], INT32_MAX)));
                if (hit) n += fx.wake_locked(a[4], int(std::min<std::uint64_t>(a[3], INT32_MAX)));
                return resume_with(n);
            }
            case kWait: case kWaitBitset: {
                const std::uint32_t bits = op == kWait ? ~0u : std::uint32_t(a[5]);
                if (bits == 0) return resume_with(-win32::LINVAL);
                // FUTEX_WAIT's timeout is relative; FUTEX_WAIT_BITSET's is an
                // absolute time on CLOCK_MONOTONIC (or CLOCK_REALTIME).
                DWORD ms = INFINITE;
                if (a[3]) {
                    lxw::Timespec ts{};
                    if (!mem.get(a[3], ts)) return resume_with(-win32::LFAULT);
                    std::int64_t rel_ns = ts.sec * 1'000'000'000 + ts.nsec;
                    if (op == kWaitBitset) {
                        const auto clock = (int(a[1]) & kClockRealtime) ? ClockId::realtime
                                                                        : ClockId::monotonic;
                        const auto now = WhpHostCalls{sys_.fds()}.clock_now(clock);
                        if (now) rel_ns -= now->sec * 1'000'000'000 + now->nsec;
                    }
                    if (rel_ns <= 0) ms = 0;
                    else ms = DWORD(std::min<std::int64_t>((rel_ns + 999'999) / 1'000'000, 0x7fffffff));
                }
                WhpFutexes::Waiter w{addr, bits, futex_ev_};
                {
                    std::lock_guard l{fx.mu};
                    std::uint32_t v = 0;
                    if (!mem.get(addr, v)) return resume_with(-win32::LFAULT);
                    if (v != std::uint32_t(a[2])) return resume_with(-std::int64_t(Errno::eagain));
                    fx.enqueue(w);
                }
                const HANDLE hs[2]{futex_ev_, interrupt_};
                const DWORD r = ms == 0 ? WAIT_TIMEOUT : ::WaitForMultipleObjects(2, hs, FALSE, ms);
                {
                    std::lock_guard l{fx.mu};
                    if (w.woken) return resume_with(0);
                    fx.dequeue(w);
                }
                return resume_with(r == WAIT_OBJECT_0 + 1 ? -win32::LINTR : -std::int64_t(Errno::etimedout));
            }
            default:
                // PI futexes (LOCK_PI and friends): glibc only uses them for
                // mutexes that ask for priority inheritance, and falls back.
                return resume_with(-std::int64_t(Errno::enosys));
        }
    }

    WhpTasks& tasks_;
    std::int32_t pid_;
    std::int32_t tgid_{0};             // the process (thread group) this task belongs to
    std::uint64_t clear_tid_{0};       // CLONE_CHILD_CLEARTID / set_tid_address
    bool thread_exit_{false};          // ended by exit(2): this thread only
    kernel::seccomp::Mode seccomp_{kernel::seccomp::Mode::disabled};
    std::shared_ptr<WhpSpace> space_;
    std::shared_ptr<FdTable> fds_;
    WhpSys sys_;
    std::unique_ptr<WhpCpu> cpu_;
    std::unique_ptr<WhpTrap> trap_;
    std::uint32_t vcpu_{WhpMachine::kNoVcpu};
    std::uint64_t tlb_seen_{0};
    HANDLE interrupt_{nullptr};
    HANDLE futex_ev_{nullptr};         // signalled by a FUTEX_WAKE of this task's wait
    HANDLE vfork_done_{nullptr};
    // The process's signal dispositions, shared by its threads (and by a
    // CLONE_SIGHAND child).
    using SigTable = std::array<WhpSigAction, 65>;
    std::shared_ptr<SigTable> act_{std::make_shared<SigTable>()};
    std::uint64_t blocked_{0};
    std::optional<std::uint64_t> suspend_restore_;
    std::vector<WhpCpu::UserState> sig_saves_;
    AltStack altstack_{};
    HANDLE alarm_{nullptr};
    ULONGLONG alarm_due_{0};
    std::uint64_t alarm_period_{0};
    int exit_status_{0};
};

} // namespace lx::runtime

#endif // _WIN32 && x86-64
