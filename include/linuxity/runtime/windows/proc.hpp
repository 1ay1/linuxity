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
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <thread>
#include <vector>

namespace lx::runtime {

// -- one address space ----------------------------------------------------------
// A process's memory: a page-table root and its VMAs, in the machine's one
// partition. Shared (shared_ptr) by the processes a CLONE_VM ties together;
// each of those runs its own vCPU with the same CR3.
struct WhpSpace {
    explicit WhpSpace(WhpMachine& m) : machine{m}, mm{m} {}

    WhpMachine& machine;
    WhpMm mm;

    [[nodiscard]] static Result<std::shared_ptr<WhpSpace>> create(WhpMachine& m) {
        auto s = std::make_shared<WhpSpace>(m);
        if (!s->mm.init(WhpLayout::pie_base, WhpLayout::mmap_top))
            return err<std::shared_ptr<WhpSpace>>(Errno::enomem);
        return ok(std::move(s));
    }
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

    struct Life {
        std::int32_t ppid{0};
        bool exited{false};
        int wstatus{0};
        HANDLE interrupt{nullptr};     // set while alive: wakes a blocked call
        WhpCpu* cpu{nullptr};          // kicked out of guest code on a signal
        std::uint64_t pending{0}, blocked{0}, ignored{0};
        bool autoreap{false};          // SIGCHLD ignored: children leave no zombie
    };
    std::map<std::int32_t, Life> life;

    // A new pid, child of `ppid` (0 for init), recorded everywhere.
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
        lf.ignored = default_ignored();
        if (auto it = life.find(ppid); it != life.end()) {
            lf.blocked = it->second.blocked;
            lf.ignored = it->second.ignored;
        }
        life[pid] = lf;
        return pid;
    }

    [[nodiscard]] static constexpr std::uint64_t default_ignored() noexcept {
        std::uint64_t m = 0;
        for (int s = 1; s <= 64; ++s)
            if (sig_default(s) != SigDefault::terminate) m |= sigbit(s);
        return m;
    }

    // Post `sig` to `pid`. 0, or ESRCH.
    Errno send(std::int32_t pid, int sig, std::unique_lock<std::mutex>&) {
        auto it = life.find(pid);
        if (it == life.end()) return Errno::esrch;
        Life& t = it->second;
        if (t.exited || sig == 0) return Errno::ok;
        const std::uint64_t b = sigbit(sig);
        if ((t.ignored & b) && !(b & kUnblockable)) return Errno::ok;   // discarded at send
        t.pending |= b;
        if (!(t.blocked & b) || (b & kUnblockable)) wake(t);
        return Errno::ok;
    }
    Errno send(std::int32_t pid, int sig) {
        std::unique_lock l{mu};
        return send(pid, sig, l);
    }

    // kill(2)'s targeting: pid > 0 one process, 0 the caller's group, -1
    // everyone but init and the caller, < -1 the group -pid.
    [[nodiscard]] Errno kill(std::int32_t caller, std::int32_t pid, int sig) {
        if (sig < 0 || sig > 64) return Errno::einval;
        std::unique_lock l{mu};
        if (pid > 0) return send(pid, sig, l);
        std::vector<std::int32_t> targets;
        const std::int32_t pg = pid == 0 ? procs.pgid_of(caller) : -pid;
        for (const auto& [p, t] : life) {
            if (t.exited) continue;
            if (pid == -1) { if (p != 1 && p != caller) targets.push_back(p); }
            else if (procs.pgid_of(p) == pg) targets.push_back(p);
        }
        if (targets.empty()) return Errno::esrch;
        for (std::int32_t p : targets) (void)send(p, sig, l);
        return Errno::ok;
    }

    // A process is gone with `wstatus`. Its children go to init; its parent
    // hears SIGCHLD and can reap it.
    void exited(std::int32_t pid, int wstatus) {
        std::unique_lock l{mu};
        auto it = life.find(pid);
        if (it == life.end()) return;
        it->second.exited = true;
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
                if (!t.exited) (void)send(p, abi::wire::kSigKill, l);
        }
        std::unique_lock l{mu};
        return cv.wait_for(l, patience, [&] { return running.load() == 0; });
    }

private:
    std::shared_ptr<const WhpSysConfig> cfg_;
    bool verbose_;
    std::int32_t next_pid_{1};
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
          interrupt_{::CreateEventW(nullptr, TRUE, FALSE, nullptr)} {
        sys_.set_interrupt(interrupt_);
        std::int32_t ppid = 0;
        {
            std::lock_guard l{tasks_.mu};
            auto& t = tasks_.life[pid_];
            t.interrupt = interrupt_;
            ppid = t.ppid;
        }
        sys_.set_identity(pid_, ppid);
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
    }

    [[nodiscard]] std::int32_t pid() const noexcept { return pid_; }
    [[nodiscard]] WhpSys& sys() noexcept { return sys_; }
    [[nodiscard]] WhpTasks& tasks() noexcept { return tasks_; }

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
            tasks_.procs.set_comm(pid_, comm.substr(0, 15));
            if (auto* p = tasks_.procs.find_mut(pid_)) {
                p->exe = img.exe;
                std::string cmd;
                for (const auto& a : img.argv) { cmd += a; cmd += '\0'; }
                p->cmdline = cmd;
            }
            abi::creds::exec_happened(tasks_.procs, pid_);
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
                            std::fprintf(stderr, "linuxity: pid %d faulted at 0x%llx (SIGSEGV)%s\n", pid_,
                                         (unsigned long long)at,
                                         trap_->fault_was_protection() ? " [protection]" : "");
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
        constexpr std::uint64_t kCloneVm = 0x100, kCloneFiles = 0x400, kCloneSetTls = 0x80000,
                                kCloneParentSetTid = 0x100000, kCloneChildSetTid = 0x1000000;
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

        const std::int32_t cpid = tasks_.add(pid_);
        auto child = std::make_unique<WhpProcess>(tasks_, cpid, space, std::move(fds), &sys_);
        child->act_ = act_;
        child->blocked_ = blocked_;
        child->altstack_ = altstack_;

        auto cpu = std::make_unique<WhpCpu>();
        const std::uint32_t idx = space->machine.acquire_vcpu();
        if (idx == WhpMachine::kNoVcpu || !cpu->create(space->machine, idx)) {
            space->machine.release_vcpu(idx);
            child.reset();
            tasks_.exited(cpid, wstatus_signaled(abi::wire::kSigKill));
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
        tlb_seen_ = space_->mm.tlb_generation();
        sys_.rebind(space_->mm);
        sys_.bind_cpu(cpu_.get());
        sys_.bind_partition(space_->machine.partition());
    }
    // Delete this process's vCPU and give its slot back.
    void release_cpu() {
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
        switch (sc) {
            case S::exit: case S::exit_group:
                return Step{Step::exit, 0, 0, wstatus_exited(int(a[0]))};

            case S::getpid: case S::gettid: case S::getppid: {
                std::int32_t ppid = 0;
                {
                    std::lock_guard l{tasks_.mu};
                    ppid = tasks_.life[pid_].ppid;
                }
                return resume_with(*abi::identity_answer(sc, abi::TaskIdentity{pid_, pid_, ppid}));
            }
            case S::set_tid_address:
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
                return resume_with(-std::int64_t(tasks_.kill(pid_, std::int32_t(a[0]), int(a[1]))));
            case S::tkill:
                return resume_with(-std::int64_t(tasks_.kill(pid_, std::int32_t(a[0]), int(a[1]))));
            case S::tgkill:
                return resume_with(-std::int64_t(tasks_.kill(pid_, std::int32_t(a[1]), int(a[2]))));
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
                const std::int32_t who = (sc == S::getpgrp || a[0] == 0) ? pid_ : std::int32_t(a[0]);
                if (!tasks_.life.count(who)) return neg(Errno::esrch);
                return resume_with(sc == S::getsid ? tasks_.procs.sid_of(who) : tasks_.procs.pgid_of(who));
            }
            case S::setpgid: {
                std::lock_guard l{tasks_.mu};
                const std::int32_t who = a[0] ? std::int32_t(a[0]) : pid_;
                const std::int32_t pg = a[1] ? std::int32_t(a[1]) : who;
                if (!tasks_.life.count(who)) return neg(Errno::esrch);
                if (tasks_.procs.sid_of(who) == who) return neg(Errno::eperm);   // a session leader
                tasks_.procs.set_pgid(who, pg);
                return resume_with(0);
            }
            case S::setsid: {
                std::lock_guard l{tasks_.mu};
                if (tasks_.procs.pgid_of(pid_) == pid_) return neg(Errno::eperm);
                tasks_.procs.set_sid(pid_);
                return resume_with(pid_);
            }
            case S::ioctl:
                if (sys_.fds().is_tty(int(a[0])))
                    if (auto r = job_control_ioctl(a[1] & 0xffffffffu, a[2])) return resume_with(*r);
                break;

            // -- credentials (abi/creds.hpp's rules over the shared record) ---
            case S::getuid: case S::geteuid: case S::getgid: case S::getegid: {
                std::lock_guard l{tasks_.mu};
                const auto* p = tasks_.procs.find(pid_);
                if (!p) return resume_with(*abi::root_credentials_answer(sc));
                const std::uint32_t v = sc == S::getuid ? p->uids[0] : sc == S::geteuid ? p->uids[1]
                                      : sc == S::getgid ? p->gids[0] : p->gids[1];
                return resume_with(v);
            }
            case S::getresuid: case S::getresgid: {
                std::array<std::uint32_t, 3> v{};
                {
                    std::lock_guard l{tasks_.mu};
                    if (const auto* p = tasks_.procs.find(pid_)) {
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
                    g = tasks_.procs.groups_of(pid_);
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
                const auto* p = tasks_.procs.find(pid_);
                if (p && !abi::creds::capable(*p, abi::creds::kCapSetgid)) return neg(Errno::eperm);
                tasks_.procs.set_groups(pid_, std::move(g));
                return resume_with(0);
            }
            case S::capget: {
                // v3: header {version, pid}, two {effective, permitted, inheritable} u32 triples.
                std::uint64_t e = 0, pr = 0, in = 0;
                {
                    std::lock_guard l{tasks_.mu};
                    if (const auto* p = tasks_.procs.find(pid_)) { e = p->cap_eff; pr = p->cap_prm; in = p->cap_inh; }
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
        const SysResult r = sys_.service(f);
        if (r.ret == -std::int64_t(Errno::enosys) && tasks_.verbose())
            std::fprintf(stderr, "linuxity: pid %d: ENOSYS for syscall %llu\n", pid_,
                         static_cast<unsigned long long>(f.regs.nr));
        trace(f, r.ret);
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
        const bool ours = p.ctty_of(pid_) == con;
        switch (static_cast<I>(req)) {
            case I::tiocsctty: {
                // Only a session leader may claim it; another session's
                // terminal only by stealing (arg 1), as on Linux.
                if (p.sid_of(pid_) != pid_) return neg_ret(Errno::eperm);
                if (!ours && arg != 1)
                    for (const std::int32_t q : p.pids())
                        if (q != pid_ && p.sid_of(q) == q && p.find(q) && p.find(q)->ctty == con &&
                            tasks_.life.count(q) && !tasks_.life[q].exited)
                            return neg_ret(Errno::eperm);
                p.set_ctty(pid_, con);
                tasks_.tty_fg.forget(con);
                return 0;
            }
            case I::tiocnotty:
                if (!ours) return neg_ret(Errno::enotty);
                p.clear_ctty(pid_);
                return 0;
            case I::tiocgpgrp: {
                if (!ours) return neg_ret(Errno::enotty);
                const std::int32_t fg = tasks_.tty_fg.of(p, con, pid_);
                return mem.put(arg, fg) ? 0 : -win32::LFAULT;
            }
            case I::tiocgsid: {
                if (!ours) return neg_ret(Errno::enotty);
                const std::int32_t sid = p.sid_of(pid_);
                return mem.put(arg, sid) ? 0 : -win32::LFAULT;
            }
            case I::tiocspgrp: {
                if (!ours) return neg_ret(Errno::enotty);
                std::int32_t want = 0;
                if (!mem.get(arg, want)) return -win32::LFAULT;
                using H = kernel::TtyForeground::Handoff;
                switch (kernel::TtyForeground::vet(p, pid_, want)) {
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
        // Threads share one process; this backend runs one vCPU per process.
        if (flags & kCloneThread) return resume_with(-std::int64_t(Errno::eagain));
        // A CLONE_VM child shares this address space, which is only safe
        // while this process is stopped -- i.e. with CLONE_VFORK.
        if ((flags & kCloneVm) && !(flags & kCloneVfork)) return resume_with(-std::int64_t(Errno::einval));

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
            p.reset();
            tasks.exited(pid, st);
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
        // Point of no return: the old image goes.
        trap_->consume();
        if (auto st = adopt(std::move(*img)); !st)
            return Step{Step::exit, 0, 0, wstatus_signaled(abi::wire::kSigKill)};
        sys_.fds().on_exec();
        // Caught signals revert to the default; ignored ones stay ignored.
        for (auto& act : act_)
            if (act.handler != kSigDfl && act.handler != kSigIgn) act = WhpSigAction{};
        altstack_ = {};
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
                if (t.ppid != pid_ || p == pid_) continue;
                const bool match = which == -1 || (which > 0 && p == which) ||
                                   (which == 0 && tasks_.procs.pgid_of(p) == tasks_.procs.pgid_of(pid_)) ||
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
        auto* p = tasks_.procs.find_mut(pid_);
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
            const auto& act = act_[std::size_t(s)];
            if (act.handler == kSigIgn || (act.handler == kSigDfl && sig_default(s) != SigDefault::terminate))
                ign |= sigbit(s);
        }
        const auto& chld = act_[std::size_t(abi::wire::kSigChld)];
        std::lock_guard l{tasks_.mu};
        auto& t = tasks_.life[pid_];
        t.ignored = ign;
        t.blocked = blocked_;
        t.autoreap = chld.handler == kSigIgn || (chld.flags & kSaNoCldWait);
    }

    [[nodiscard]] Step do_sigaction(int sig, std::uint64_t actp, std::uint64_t oldp) {
        if (sig < 1 || sig > 64) return resume_with(-win32::LINVAL);
        auto mem = sys_.mm().mem();
        WhpSigAction& cur = act_[std::size_t(sig)];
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
        const auto& act = act_[std::size_t(sig)];
        return act.handler > kSigIgn && (act.flags & kSaRestart);
    }

    void post_self(int sig) {
        std::unique_lock l{tasks_.mu};
        (void)tasks_.send(pid_, sig, l);
    }

    // A fault or illegal instruction: delivered now, to this instruction. A
    // handler that returns re-runs it (as on Linux); with none, the process
    // dies of it.
    [[nodiscard]] int synchronous(int sig) {
        const auto& act = act_[std::size_t(sig)];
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
            const auto& act = act_[std::size_t(sig)];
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
        WhpSigAction& act = act_[std::size_t(sig)];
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
        (void)self->tasks_.send(self->pid_, abi::wire::kSigAlrm);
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

    // futex(2) for a single-threaded process: nobody else can change the
    // word or wake us, so WAIT either fails EAGAIN at once or sleeps until
    // its timeout or a signal -- exactly what one thread would see on Linux.
    [[nodiscard]] Step do_futex(const std::array<std::uint64_t, 6>& a) {
        const int op = int(a[1]) & 0x7f;
        constexpr int kWait = 0, kWake = 1, kWaitBitset = 9, kWakeBitset = 10, kRequeue = 3, kCmpRequeue = 4,
                      kWakeOp = 5;
        switch (op) {
            case kWake: case kWakeBitset: case kRequeue: case kCmpRequeue: case kWakeOp:
                return resume_with(0);
            case kWait: case kWaitBitset: {
                std::uint32_t v = 0;
                if (!sys_.mm().mem().get(a[0], v)) return resume_with(-win32::LFAULT);
                if (v != std::uint32_t(a[2])) return resume_with(-std::int64_t(Errno::eagain));
                DWORD ms = INFINITE;
                if (a[3]) {
                    lxw::Timespec ts{};
                    if (!sys_.mm().mem().get(a[3], ts)) return resume_with(-win32::LFAULT);
                    ms = DWORD(std::max<std::int64_t>(0, ts.sec * 1000 + ts.nsec / 1'000'000));
                }
                return resume_with(::WaitForSingleObject(interrupt_, ms) == WAIT_OBJECT_0
                                       ? -win32::LINTR : -std::int64_t(Errno::etimedout));
            }
            default:
                return resume_with(-std::int64_t(Errno::enosys));
        }
    }

    WhpTasks& tasks_;
    std::int32_t pid_;
    std::shared_ptr<WhpSpace> space_;
    std::shared_ptr<FdTable> fds_;
    WhpSys sys_;
    std::unique_ptr<WhpCpu> cpu_;
    std::unique_ptr<WhpTrap> trap_;
    std::uint32_t vcpu_{WhpMachine::kNoVcpu};
    std::uint64_t tlb_seen_{0};
    HANDLE interrupt_{nullptr};
    HANDLE vfork_done_{nullptr};
    std::array<WhpSigAction, 65> act_{};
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
