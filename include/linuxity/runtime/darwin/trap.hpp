// linuxity/runtime/darwin/trap.hpp
//
// The macOS trap backend: run a Linux aarch64 guest on Apple Silicon.
//
// On Linux the ptrace backend borrows the HOST kernel: the guest is a real
// child process, and syscalls linuxity doesn't virtualize are FORWARDED to
// the host kernel, which already speaks Linux. On macOS there is no such
// kernel to borrow. XNU does not implement the Linux ABI, so EVERY guest
// syscall must be serviced by linuxity itself.
//
// So the guest doesn't get a host process; it gets a bare VM:
//
//   * Hypervisor.framework gives us an EL1/EL0 address space with no guest
//     kernel in it. We map one flat chunk of host anonymous memory as guest
//     physical memory (IPA 0..mem_size) and build 3-level page tables inside
//     it, so the guest runs with the MMU on at EL0.
//   * The guest's own instructions execute BARE on the CPU — this is an
//     aarch64 rootfs on an aarch64 host, no translation, native speed.
//   * `svc #0` from EL0 traps to our EL1 vector stub, which immediately
//     `hvc`s out to the hypervisor, i.e. to us. We decode x8/x0..x5 into
//     abi::Regs, hand them to abi::Syscalls, write the result into x0, and
//     resume at ELR_EL1. Exactly the SyscallTrap contract the Cpu loop in
//     runtime/trap.hpp already drives on Linux.
//
// Consequences of having no host kernel underneath, and how we answer them:
//
//   FORWARD    — there is nothing to forward to. On this backend `forward()`
//                means "emulate it against the macOS host": file I/O becomes
//                real Darwin pread/pwrite on the translated host path, and
//                memory syscalls (mmap/brk/mprotect) are served by our own
//                guest-physical allocator. See hvf_sys.hpp.
//   REDIRECT   — the path rewrite the dispatcher asks for is applied in our
//                own syscall emulation, not poked into guest memory. There is
//                no race (nothing else can run while we're stopped).
//   fork/clone — Hypervisor.framework refuses to operate in a forked child
//                (hv_vm_create returns HV_BAD_ARGUMENT there). Verified on
//                macOS 27: the VM must be TORN DOWN before fork(2) and
//                re-created on both sides, which works because guest physical
//                memory is ordinary COW anonymous memory. See fork_guest().
//   zeroing     — host writes into mapped guest memory ARE visible to the
//                guest, but mmap(MAP_FIXED) over it silently detaches the
//                guest's view (the IPA still points at the old pages). So a
//                fresh guest page is cleared with madvise(MADV_ZERO), never
//                by remapping. Verified on macOS 27.
#pragma once

#if defined(__APPLE__) && defined(__aarch64__)

#include "linuxity/host/entropy.hpp"
#include "linuxity/abi/identity.hpp"
#include "linuxity/abi/result.hpp"
#include "linuxity/abi/syscall.hpp"
#include "linuxity/abi/wire/at_flags.hpp"
#include "linuxity/abi/wire/fcntl.hpp"
#include "linuxity/abi/wire/fd_flags.hpp"
#include "linuxity/abi/wire/dirent64.hpp"
#include "linuxity/abi/wire/stat.hpp"
#include "linuxity/abi/wire/mmap.hpp"
#include "linuxity/abi/wire/open_flags.hpp"
#include "linuxity/host/long_path.hpp"
#include "linuxity/runtime/backend.hpp"
#include "linuxity/runtime/darwin/darwin.hpp"
#include "linuxity/runtime/darwin/epoll.hpp"
#include "linuxity/runtime/darwin/exec.hpp"
#include "linuxity/runtime/darwin/fd.hpp"
#include "linuxity/runtime/darwin/fdobj.hpp"
#include "linuxity/runtime/darwin/inflight.hpp"
#include "linuxity/runtime/darwin/futex.hpp"
#include "linuxity/runtime/darwin/ipc.hpp"
#include "linuxity/runtime/darwin/proc.hpp"
#include "linuxity/runtime/darwin/signal.hpp"
#include "linuxity/runtime/darwin/task.hpp"
#include "linuxity/runtime/darwin/timer.hpp"
#include "linuxity/runtime/darwin/tty.hpp"
#include "linuxity/runtime/darwin/mem.hpp"
#include "linuxity/runtime/darwin/net.hpp"
#include "linuxity/runtime/darwin/rtnetlink.hpp"
#include "linuxity/runtime/darwin/mqueue.hpp"
#include "linuxity/runtime/darwin/memsvc.hpp"
#include "linuxity/runtime/darwin/regs.hpp"
#include "linuxity/runtime/darwin/vdso.hpp"
#include "linuxity/runtime/darwin/vm.hpp"
#include "linuxity/runtime/shared/address_space.hpp"
#include "linuxity/runtime/trap.hpp"

#include <Hypervisor/Hypervisor.h>
#include <libkern/OSCacheControl.h>
#include <mach/mach.h>
#include <sys/clonefile.h>
#include <sys/mman.h>
#include <time.h>
#include <stdlib.h>

#include <bit>
#include <charconv>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <poll.h>
#include <functional>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <type_traits>
#include <future>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace lx::runtime {

// -- The trap backend ------------------------------------------------------
// Models runtime::SyscallTrap, so the SAME Cpu loop that drives ptrace on
// Linux drives this. Every difference follows from one fact: there is no
// host Linux kernel beneath us.
//
//   next()      reads the register snapshot once (nine hypervisor calls),
//               not once per accessor.
//   resume()    writes x0 + PC + PSTATE: three calls, the minimum. No
//               syscall ran, so unlike ptrace there is nothing to neutralize.
//   forward()   cannot mean "let the kernel do it". It emulates against
//               Darwin: memory from the VMA map, I/O via real Darwin calls.
//               Anything unimplemented returns ENOSYS, which libc handles;
//               a plausible-looking wrong answer would corrupt it silently.
//   redirect()  needs no guest write at all -- we hold the translated host
//               path as a std::string. The ptrace backend must poke it into
//               guest memory for the host kernel to read, which is where its
//               check-then-use race lives. Structurally absent here.
class HvfTrap {
public:
    // A trap serves ONE guest thread: its own vCPU and TaskState, plus the
    // ProcessState it shares with its siblings. `proc` and `machine` outlive
    // every trap built on them (main owns them); `cpu` and `task` belong to
    // this thread alone.
    HvfTrap(HvfMachine& machine, HvfCpu& cpu, ProcessState& proc,
            TaskState& task, PidSpace& pids) noexcept
        : machine_{machine}, cpu_{cpu}, proc_{proc}, task_{task}, pids_{pids} {}

    // runtime::WalksLongPaths: every redirected call is performed here, and
    // an over-long host path is walked a component at a time (do_path's
    // long-path retry), so the loop hands over absolute paths unchanged.
    [[nodiscard]] static constexpr bool walks_long_paths() noexcept { return true; }

    // Translate a guest path to a host path through the portable namespace.
    // Installed by the embedder (main/test), which owns the Kernel; the trap
    // needs it only for execve, where the PROGRAM image must be found.
    using Resolver = std::function<std::string(const std::string&)>;
    void set_resolver(Resolver r) { resolve_ = std::move(r); }
    // host path -> guest path, for readlink("/proc/self/fd/N").
    void set_unresolver(Resolver r) { unresolve_ = std::move(r); }
    // The tree's inotify hub (kernel/fsnotify.hpp), owned by the kernel.
    void set_fsnotify_hub(kernel::fsnotify::Hub* h) noexcept { hub_ = h; }
    void set_env_fallback(std::vector<std::string> env) { env_ = std::move(env); }

    // -- Identity bridge to the portable core. abi::Syscalls asks the memory
    //    accessor for current_ids(); HvfMem forwards here, so getpid/getppid
    //    and /proc/self answer with this process's GUEST pid.
    struct TaskIds { std::int32_t pid, tid, ppid; };
    [[nodiscard]] TaskIds current_ids() const noexcept {
        return {task_.tid, task_.tid, current_parent()};
    }
    // Our parent as it is NOW: a parent that ended handed us to its adopter
    // (PidSpace::reparent_children_of) or posted its exit; both are a shared
    // load, so this stays cheap on every identity question.
    [[nodiscard]] std::int32_t current_parent() const noexcept {
        if (parent_ > 1 && (pids_.ppid_of(tgid_) != parent_ || pids_.exit_of(parent_)))
            parent_ = pids_.live_parent_of(tgid_);
        return parent_;
    }
    // The host pid of guest pid `g` (this process included), or nullopt.
    // And back: a host pid -- or a host group/session id, which is its
    // leader's pid -- as the guest numbers it. A host id outside the guest
    // tree (linuxity's own launching shell's group or session) reads as 1:
    // the guest's world begins at its init, as in a container.
    [[nodiscard]] std::optional<pid_t> host_pid_of(std::int32_t g) const noexcept {
        if (g == task_.tid || g == tgid_) return ::getpid();
        return pids_.host_of(g);
    }
    [[nodiscard]] std::int32_t guest_pid_of(pid_t host) const noexcept {
        if (host == ::getpid()) return tgid_;
        const std::int32_t g = pids_.guest_of(host);
        return g > 0 ? g : 1;
    }
    // The host fd behind guest fd `gfd`, or -1 (for HvfMem::host_fd_of).
    [[nodiscard]] int host_fd_of(int gfd) const {
        return proc_.with_fds([&](const FdTable& t) { return t.host(gfd).value_or(-1); });
    }
    // ptrace of the call being dispatched now (the core checked permission).
    [[nodiscard]] std::int64_t guest_ptrace_now() { return do_guest_ptrace(); }

    // GuestCalls (abi/outcome.hpp): run a short chain of syscalls for the
    // trapped task, in place of its own, and complete it with the chosen
    // step's result. Every step is one this backend serves itself, so the
    // chain runs right here: registers set, service(), next. Strings go on
    // the guest stack below the red zone, as the chain's pointer args.
    struct GuestCall { abi::Sysno nr; std::array<std::uint64_t, 6> a; };
    // aarch64 numbers of the calls a GuestCalls chain uses (the inverse of
    // abi::decode for them; the full table lives with the Linux backend)
    [[nodiscard]] static std::uint64_t aarch64_nr(abi::Sysno s) noexcept {
        using S = abi::Sysno;
        switch (s) {
            case S::memfd_create: return 279; case S::close: return 57; case S::fcntl: return 25;
            case S::mmap: return 222; case S::munmap: return 215; case S::openat: return 56;
            case S::socket: return 198; case S::bind: return 200; case S::unshare: return 97;
            case S::wait4: return 260;
            default: return 0;
        }
    }
    void set_before_resume(std::function<void(std::int64_t)> f) { before_resume_ = std::move(f); }
    [[nodiscard]] Result<std::int64_t> run_in_guest(const std::vector<GuestCall>& calls,
                                                    const std::vector<std::string>& strings = {},
                                                    int result_of = -1, std::int64_t = 0,
                                                    bool echild_is_zero = false) {
        constexpr std::uint64_t kPrev = abi::GuestCalls::prev, kStr0 = abi::GuestCalls::str0,
                                kStep = abi::GuestCalls::prev_of(0);
        const GuestRegs entry = regs_;
        const GuestRam ram = machine_.ram();
        const auto st = cpu_.save();
        std::vector<std::uint64_t> saddr;
        std::uint64_t at = (st.sp_el0 - 512) & ~std::uint64_t{15};
        for (const auto& s : strings) {
            at = (at - (s.size() + 1)) & ~std::uint64_t{15};
            auto w = ram.at(at, s.size() + 1);
            if (w.size() != s.size() + 1) return complete(-14);
            std::memcpy(w.data(), s.c_str(), s.size() + 1);
            saddr.push_back(at);
        }
        std::int64_t prev = 0;
        std::vector<std::int64_t> rets;
        for (const auto& c : calls) {
            for (std::size_t k = 0; k < 6; ++k) {
                std::uint64_t v = c.a[k];
                if (v == kPrev) v = static_cast<std::uint64_t>(prev);
                else if (v >= kStr0 && v < kStr0 + saddr.size()) v = saddr[v - kStr0];
                else if (v >= kStep && v < kStep + rets.size()) v = static_cast<std::uint64_t>(rets[v - kStep]);
                regs_.x[k] = v;
            }
            regs_.x[8] = aarch64_nr(c.nr);
            if (regs_.x[8] == 0) { prev = -38; rets.push_back(prev); break; }
            prev = service(nullptr, nullptr);
            rets.push_back(prev);
            if (prev < 0 && prev >= -4095) break;
        }
        regs_ = entry;
        const bool failed = prev < 0 && prev >= -4095;
        if (!failed && result_of >= 0 && static_cast<std::size_t>(result_of) < rets.size())
            prev = rets[static_cast<std::size_t>(result_of)];
        if (echild_is_zero && prev == -10) prev = 0;
        if (auto f = std::exchange(before_resume_, {})) f(prev);
        return complete(prev);
    }
    // The same facts in abi/identity.hpp's shape, so the shared answers can
    // be used by this backend's own service routine too (not just through
    // the portable dispatcher's current_ids() probe).
    [[nodiscard]] abi::TaskIdentity task_identity() const noexcept {
        return {task_.tid, task_.tid, current_parent()};
    }
    // /proc/<pid>/exe for ANY pid in the tree (shared table, set on exec).
    [[nodiscard]] std::string exe_of_pid(std::int32_t pid) const {
        return pids_.exe_of(pid);
    }
    // A new task starts with its creator's nice, policy and affinity.
    void inherit_sched(std::int32_t from, std::int32_t to) noexcept {
        pids_.set_nice(to, pids_.nice_of(from));
        pids_.set_policy(to, pids_.policy_of(from));
        pids_.set_affinity(to, pids_.affinity_of(from));
    }
    [[nodiscard]] PidSpace& pid_space() const noexcept { return pids_; }
    [[nodiscard]] std::int32_t tgid() const noexcept { return tgid_; }
    [[nodiscard]] std::int32_t tid() const noexcept { return task_.tid; }

    // The loader has already written the image and stack into guest RAM, so
    // starting is just placing the entry state. `image_end` seeds the heap.
    [[nodiscard]] Status start(UAddr entry, UAddr sp) {
        if (value(entry)) cpu_.set_entry(value(entry), value(sp));
        // A cloned THREAD also comes through here (its loop calls start with
        // a null entry, already positioned). It must keep the tgid its
        // creator gave it -- adopting its own tid would publish the wrong
        // getpid for the whole process.
        if (!threaded_) tgid_ = task_.tid;
        refresh_guest_answers();
        return ok();
    }

    // Publish the syscalls the guest may answer WITHOUT a VM exit (see
    // darwin/inguest.hpp). The rule: a constant for this process image, no
    // side effect, nothing written to guest memory. Identity is exactly
    // that -- and it is ~8-20% of the syscalls a real workload makes
    // (measured over screenfetch, python, ls, git).
    //
    // Called whenever identity can change: start, after fork, after exec,
    // after setpgid/setsid. Anything NOT listed keeps trapping, so a
    // missing refresh is a lost optimisation, never a wrong answer.
    void refresh_guest_answers() {
        if (seccomp_mode_ == 1 || in_child_pidns_) return;   // every call must trap
        // The table is PROCESS-wide (one VM, one private page), so only a
        // value every thread agrees on may go in it. getpid is the THREAD
        // GROUP id -- the main thread's tid -- which is exactly that;
        // gettid is not, so a second thread revokes it for good.
        machine_.set_guest_answer(172, static_cast<std::uint64_t>(tgid_));          // getpid
        if (!threaded_) machine_.set_guest_answer(178, static_cast<std::uint64_t>(task_.tid));  // gettid
        machine_.clear_guest_answer(173);   // getppid: the parent can end (see PidSpace)
        machine_.set_guest_answer(124, 0);                                          // sched_yield
        publish_ids();
    }
    // getuid & co: the dispatcher's per-process credentials (abi/creds.hpp),
    // as last learned by ig_after_dispatch. Until then they are NOT
    // published -- the guest's getuid traps and the dispatcher answers --
    // because a default (0) here would be a wrong answer, not a slow one.
    void publish_ids() {
        const auto ids = proc_.ids();
        if (!ids) {
            for (int nr : {174, 175, 176, 177}) machine_.clear_guest_answer(nr);
            return;
        }
        machine_.set_guest_answer(174, ids->uid);    // getuid
        pids_.set_ids(tgid_, ids->euid, ids->egid);  // for a peer's SO_PEERCRED
        pids_.set_real_ids(tgid_, ids->uid, ids->gid);   // and another reader's /proc
        if (seccomp_mode_ == 1) { for (int nr : {174, 175, 176, 177}) machine_.clear_guest_answer(nr); return; }
        machine_.set_guest_answer(175, ids->euid);   // geteuid
        machine_.set_guest_answer(176, ids->gid);    // getgid
        machine_.set_guest_answer(177, ids->egid);   // getegid
    }

    // After every dispatch (runtime::AnswersInGuest): a call that may have
    // changed the caller's credentials republishes them, so a getuid the
    // guest answers in-VM agrees with what the dispatcher would say.
    template <class K, class S>
    void ig_after_dispatch(const abi::Regs& r, K&, S& sys) {
        const auto sc = abi::decode(abi::Arch::aarch64, r.nr);
        if (sc == abi::Sysno::landlock_restrict_self) ll_chain_ = sys.caller_ll_chain();
        // In a child pid namespace getpid & co are LOCAL numbers, which the
        // core keeps: stop answering them here (and in-guest).
        if (!in_child_pidns_ && (sc == abi::Sysno::unshare || sc == abi::Sysno::setns ||
                                 !proc_.ids()) && sys.caller_in_child_pidns()) {
            in_child_pidns_ = true;
            for (int nr : {172, 173, 178}) machine_.clear_guest_answer(nr);
        }
        if (!S::changes_creds(sc) && proc_.ids()) return;
        if (!proc_events_.empty()) return;   // an exec not yet applied: wait for it
        const auto c = sys.caller_ids();
        if (proc_.note_ids({c.uid, c.euid, c.gid, c.egid})) publish_ids();
    }

    // -- Process events (runtime::ReportsProcEvents) ------------------------
    // The exec this backend performs in-process, reported so the shared
    // loop applies execve's kernel-side transform (abi/creds.hpp
    // exec_happened): set-ID credentials, SysV detach. Forks and exits
    // need no event here -- each is its own linuxity with its own table.
    struct ProcEvent {
        enum Kind { spawn, exec, reap, thread, stop, cont, reparent, zombie } kind;   // zombie: never emitted here
        std::int32_t pid;
        std::int32_t ppid;
        std::string comm;
        std::string cmdline;
    };
    [[nodiscard]] std::vector<ProcEvent> drain_proc_events() {
        // An exec queued here changes credentials only once the loop has
        // applied it -- after this returns -- so the published ids are
        // stale until then: withdraw them, and the image's first getuid
        // traps and relearns them from the dispatcher.
        if (!proc_events_.empty()) {
            proc_.forget_ids();
            publish_ids();
        }
        return std::exchange(proc_events_, {});
    }

    // A thread adopts its creator's process identity (tgid) and its own tid.
    void adopt_thread(std::int32_t tgid) noexcept {
        tgid_ = tgid;
        threaded_ = true;                      // never publish gettid here
    }

    void set_arena(std::uint64_t image_end, std::uint64_t stack_floor) {
        sync_all_shared();                     // exec discards the old image
        proc_.with_space([&](AddressSpace& t) { return t.reset(image_end, stack_floor); });
    }

    // Record a region the LOADER mapped directly into guest RAM (ELF
    // segments, the stack). Without this the VMA map doesn't know they
    // exist, and the guest's own mprotect on them -- which glibc's ld.so
    // does to apply RELRO right before transferring control -- fails ENOMEM
    // and the program dies with "cannot apply additional memory protection
    // after relocation".
    void adopt(std::uint64_t begin, std::uint64_t end, GuestProt prot) {
        proc_.with_space([&](AddressSpace& t) { return t.adopt({AddressSpace::page_down(begin), AddressSpace::page_up(end),
                   prot, /*anonymous=*/false}); });
    }

    // The startup stack: from the initial sp's page up to the top of RAM.
    void adopt_stack(std::uint64_t sp, std::uint64_t mem_top) {
        proc_.with_space([&](AddressSpace& t) { return t.adopt({AddressSpace::page_down(sp) - kStackReserve,
                   AddressSpace::page_down(mem_top),
                   GuestProt::read | GuestProt::write, /*anonymous=*/true}); });
        proc_.name(AddressSpace::page_down(sp) - kStackReserve, AddressSpace::page_down(mem_top), "[stack]");
    }
    // A fresh image: what /proc/<pid>/maps names its ranges, and environ.
    void note_image(const ExecResult& ex) {
        proc_.with_names([](auto& v) { v.clear(); return 0; });
        for (std::size_t i = 0; i < ex.segments.size(); ++i) {
            const auto& sg = ex.segments[i];
            proc_.name(AddressSpace::page_down(sg.begin), AddressSpace::page_up(sg.end),
                       i < ex.program_segments ? ex.program : ex.interp);
        }
        proc_.set_environ(ex.environ);
        proc_.set_auxv(ex.auxv);
        proc_.set_cmdline(ex.cmdline);
        // The vDSO: a data page the guest reads and an image it runs. They
        // are mappings like any other (Linux lists [vvar] and [vdso]), and
        // the page tables only show what the map holds.
        const std::uint64_t vb = vdso::base_for(machine_.mem_size());
        proc_.with_space([&](AddressSpace& t) {
            t.adopt({vb, vb + 0x1000, GuestProt::read, false});
            t.adopt({vb + 0x1000, vb + vdso::span(), GuestProt::read | GuestProt::exec, false});
            return 0;
        });
        proc_.name(vb, vb + 0x1000, "[vvar]");
        proc_.name(vb + 0x1000, vb + vdso::span(), "[vdso]");
    }
    // Room below the initial sp for the stack to grow (Linux's default
    // RLIMIT_STACK, which is what prlimit64 reports).
    static constexpr std::uint64_t kStackReserve = ExecArena::stack_reserve;

    // A parent's setpgid of us, posted to the shared table (see setpgid):
    // apply it ourselves, which Darwin always allows.
    void apply_posted_pgid() {
        if (!pids_.pgid_posted(tgid_)) return;
        // apply FIRST, then acknowledge: the parent's setpgid returns when
        // the post is gone, and must find the group already changed
        const std::int32_t g = pids_.posted_pgid(tgid_);
        const auto hg = g == tgid_ ? std::optional<pid_t>{::getpid()} : pids_.host_of(g);
        if (hg) (void)::setpgid(0, *hg);
        (void)pids_.take_pgid(tgid_);
    }

    [[nodiscard]] Result<bool> next(TrapFrame& f) {
        constexpr std::uint64_t kEcSvc64 = 0x15;
        if (!ready_announced_) {
            pids_.mark_ready(tgid_);
            ready_announced_ = true;
            if (!threaded_) start_memsvc();
        }
        for (;;) {
            if (exited_) return ok(false);
            apply_posted_pgid();
            // A sibling called exit_group(2): this thread dies too, with the
            // group's status. Checked here (and again after every trap)
            // because the kick that woke us may have arrived while we were
            // inside the guest.
            if (proc_.group_exiting()) {
                exited_ = true;
                code_ = proc_.group_status();
                return ok(false);
            }
            // Signals are delivered here -- after resume() has written the
            // previous syscall's result into the vCPU, so the frame captures
            // the COMPLETED call (x0 = its return value, PC past the svc).
            // Delivering before the result is written makes the handler
            // return into a context whose x0 is the syscall's first ARGUMENT,
            // and the interrupted code then dereferences garbage.
            (void)deliver_pending();
            if (task_.tid == tgid_) proc_.leader_sigmask.store(task_.sig_mask, std::memory_order_relaxed);
            if (exited_) return ok(false);
            park_for_trace_stop();          // another thread holds a ptrace stop
            auto regs = cpu_.run();
            if (!regs) {
                if (regs.error() == Errno::eintr) continue;   // kicked: deliver
                return err<bool>(regs.error());
            }
            regs_ = *regs;
            if (regs_.ec() != kEcSvc64) {
                // A fault the guest HANDLES (handler frame now loaded into
                // the vCPU) must simply resume. Returning true here would
                // tell the caller "a syscall trapped": it would dispatch a
                // stale frame, write -EINVAL into x0 and reset PC to the
                // faulting instruction -- clobbering the handler entry, so
                // the fault recurred with x0=-22 and the program died.
                if (repair_fault()) { cpu_.retry(regs_); continue; }
                if (report_fault()) continue;
                return ok(false);
            }
            // aarch64 Linux: nr in x8, args x0..x5.
            f.regs.nr = regs_.nr();
            // SECCOMP_MODE_STRICT: read, write, exit, rt_sigreturn and
            // nothing else; any other call is SIGKILL (kernel/seccomp.c).
            if (seccomp_mode_ == 1) {
                const auto nr = regs_.nr();
                if (nr != 63 && nr != 64 && nr != 93 && nr != 139) kill_with(9);
            }
            // PTRACE_SYSCALL: stop at the entry (SIGTRAP, | 0x80 with
            // TRACESYSGOOD); the exit stop comes after the call (complete).
            if (syscall_stops_ && traced()) {
                const bool good = pids_.trace_opts(tgid_) & 1;
                in_syscall_stop_ = true;
                trace_point(0x7f | ((good ? 0x85 : 5) << 8));
                f.regs.nr = regs_.nr();
            }
            for (std::size_t i = 0; i < 6; ++i) f.regs.arg[i] = regs_.arg(i);
            f.pc = regs_.elr;
            return ok(true);
        }
    }

    [[nodiscard]] Status resume(std::int64_t ret) {
        // rt_sigreturn restored the ENTIRE interrupted context, x0 and PC
        // included; writing a return value would corrupt it.
        if (std::exchange(task_.in_sigreturn, false)) return ok();
        // A successful execve has REPLACED the image: the vCPU already points
        // at the new entry with a clean register file. Writing a return value
        // into x0 would hand the new program's _start a garbage argument.
        if (std::exchange(execed_, false)) {
            cpu_.set_entry(regs_.elr, cpu_.sp());
            return ok();
        }
        if (ret == kRestartSys) {
            // Interrupted before it did anything: back onto the svc with the
            // original x0, so the next delivery's frame resumes INTO the call
            // and it runs again (handler first, if there is one).
            GuestRegs again = regs_;
            again.elr -= 4;
            cpu_.set_result(again, static_cast<std::int64_t>(regs_.x[0]));
            return ok();
        }
        cpu_.set_result(regs_, ret);
        if (on_result_) on_result_(ret);
        return ok();
    }
    // Called with every syscall's final result (the dispatcher's fsnotify
    // commit). Installed by the loop, which owns the dispatcher.
    void set_result_observer(std::function<void(std::int64_t)> f) { on_result_ = std::move(f); }

    [[nodiscard]] bool exited() const noexcept { return exited_; }
    [[nodiscard]] int exit_code() const noexcept { return code_; }

    // The portable dispatcher turns kill/tkill/tgkill into a SIGNAL outcome
    // and asks the backend to deliver it (runtime/trap.hpp). Map the guest
    // pid to its host process and send the HOST signal: a self-kill comes
    // back to our own handler and is delivered on the next trap; a signal to
    // another guest process is delivered by its own linuxity the same way.
    [[nodiscard]] std::int64_t deliver_signal(std::int32_t gpid, std::int32_t sig) {
        if (sig < 0 || sig > kLinuxNsig) return -22;
        const int hs = signal_from_linux(sig);
        // Send `sig` to guest process `g` (host pid `h`). A signal with a
        // host twin goes by kill(2): the host merges and delivers it, and
        // job control (SIGSTOP/SIGCONT) is the host's. A real-time signal
        // (it must queue, one per send, with its sender) or one with no
        // twin goes through the target's mailbox, and a kick wakes it.
        auto send_to = [&](std::int32_t g, pid_t h) -> bool {
            if (sig == 0) return ::kill(h, 0) == 0;
            // A traced process stops for its TRACER, inside linuxity (a
            // signal-delivery stop the tracer's wait reports): the host's
            // SIGSTOP would freeze the whole host process instead, where no
            // guest wait can see it -- PTRACE_ATTACH then waited forever.
            if (sig == 19 && pids_.tracer_of(g) != 0) {
                if (!pids_.post_signal(g, {19, tgid_, 0 /*SI_USER*/, 0})) { errno = EAGAIN; return false; }
                (void)::kill(h, kKickSignal);
                return true;
            }
            if (hs > 0 && sig < 32) {
                // the host delivers it; the record says who sent it (si_pid)
                (void)pids_.post_signal(g, {sig, tgid_, 0 /*SI_USER*/, 0});
                return ::kill(h, hs) == 0;
            }
            if (!pids_.post_signal(g, {sig, tgid_, 0 /*SI_USER*/, 0})) { errno = EAGAIN; return false; }
            if (pids_.ready(g)) (void)::kill(h, kKickSignal);
            return true;
        };

        // A GROUP or broadcast signal must stay INSIDE the guest's process
        // tree. Passing 0 or -1 to the host kill(2) would signal linuxity's
        // own host process group -- which is the user's terminal session, so
        // `timeout` sending SIGTERM to its group killed linuxity itself (and
        // would kill the shell that launched it).
        //
        // The group is looked up in the shared pid table, so `kill(-pgid)`
        // and `kill(0)` reach exactly the guest processes that are really in
        // it -- and, crucially, a positive pid that happens to BE a group
        // leader signals only that one process, as Linux does.
        if (gpid <= 0) {
            const std::int32_t own = guest_pid_of(::getpgrp());
            const std::int32_t pgid = gpid == 0 ? own : (gpid == -1 ? 0 : -gpid);
            std::int64_t delivered = 0;
            const auto members = pids_.members_of(pgid ? pgid : own);
            for (std::int32_t member : members) {
                if (member == task_.tid) { mark_self_pending(sig); ++delivered; continue; }
                if (auto h = pids_.host_of(member); h && send_to(member, *h))
                    ++delivered;
            }
            // kill(-1) means "every process we may signal", which for a
            // guest is its whole tree, not just its group.
            if (gpid == -1)
                for (const Child& c : children_)
                    if (auto h = pids_.host_of(c.guest); h && send_to(c.guest, *h))
                        ++delivered;
            return delivered ? 0 : -3;                               // ESRCH
        }

        if (gpid == task_.tid) { mark_self_pending(sig); return 0; }

        auto h = pids_.host_of(gpid);
        if (!h) return -3;
        return send_to(gpid, *h) ? 0 : darwin::fail();
    }

    // signalfd: a pending signal in a signalfd's mask -- and blocked, which
    // is how signalfd is meant to be used -- becomes a 128-byte record in
    // that fd's pipe instead of being delivered. One pipe write per signal,
    // so a read sees whole records, each with its sender and code.
    void feed_signalfds() {
        if (signalfds_.empty()) return;
        std::lock_guard l{fdo_->mu};
        for (auto& [gfd, sf] : signalfds_) {
            const std::uint64_t want = sf.mask & task_.sig_mask;
            if (!want) continue;
            for (int n = 0; n < 64; ++n) {
                const auto got = g_pending.take(want);
                if (!got) break;
                LinuxSignalfdSiginfo r{};
                r.ssi_signo = static_cast<std::uint32_t>(got->signo);
                r.ssi_code = static_cast<std::uint32_t>(got->code);
                r.ssi_pid = static_cast<std::uint32_t>(got->pid);
                r.ssi_uid = proc_.ids() ? proc_.ids()->uid : 0;
                r.ssi_int = got->value;
                if (::write(sf.write_end, &r, sizeof r) != static_cast<ssize_t>(sizeof r)) {
                    g_pending.enqueue(*got);                     // full: keep it pending
                    break;
                }
            }
        }
    }

    // drain_mail: what other guest processes posted for us (see
    // PidSpace::post_signal) joins the pending queue. A classic signal's
    // record only names its sender -- the host signal itself is what makes
    // it pending -- so it merges; a real-time one IS the signal, and queues.
    void drain_mail() {
        for (int n = 0; n < PidSpace::kSigRing; ++n) {
            const auto r = pids_.take_signal(tgid_);
            if (!r.signo) break;
            if (r.signo == 19 && traced()) {
                // no host SIGSTOP accompanies it (deliver_signal): the
                // record IS the signal, a stop for the tracer
                g_pending.enqueue({r.signo, r.sender, r.code, r.value});
            } else if (r.signo < 32 && signal_from_linux(r.signo) > 0) {
                // the host signal may not have landed yet: record the sender
                // without making it pending on its own
                g_pending.note_sender({r.signo, r.sender, r.code, r.value});
            } else {
                g_pending.enqueue({r.signo, r.sender, r.code, r.value});
            }
        }
    }
    // A signal to OURSELVES is marked pending directly rather than sent
    // through the host: Linux delivers it before kill(2) returns to user
    // space, and our trap boundary is that point.
    void mark_self_pending(int sig) {
        if (sig == 0) return;
        // traced: even SIGSTOP is a signal-delivery stop for the tracer
        // (deliver_pending), not a host stop the tracer can't see
        if (sig == 19 && traced()) { g_pending.enqueue({19, tgid_, 0, 0}); return; }
        if (sig == 9 || sig == 19) {
            // SIGKILL/SIGSTOP from INSIDE the namespace cannot touch its init
            // (only an ancestor namespace can) -- see is_namespace_init().
            if (is_namespace_init()) return;
            kill_with(sig);
            return;
        }
        g_pending.enqueue({sig, tgid_, 0 /*SI_USER*/, 0});
        g_pending.notify_waiters();
    }

    // linuxity's pid 1 is the init of the guest's pid namespace, and Linux
    // gives that process SIGNAL_UNKILLABLE: a signal whose disposition is
    // SIG_DFL is DISCARDED rather than acted on -- whoever sent it, the init
    // itself included. That is what lets a stray `kill(1, SIGTERM)` be
    // harmless on every Linux system.
    //
    // It matters in practice because `bash -c 'pacman -Sy'` execs pacman as
    // pid 1, and pacman's cleanup signals a pid list that ends up containing
    // 1. On Linux that is a no-op against init; without this rule it was
    // suicide -- "Terminated" right after "aur is up to date".
    [[nodiscard]] bool is_namespace_init() const noexcept { return task_.tid == 1; }

    // The portable dispatcher decides AF_UNIX bind/connect: it translates the
    // socket's filesystem path into the overlay (the writable upper for a
    // bind, wherever the node lives for a connect) and hands the result here
    // as a SOCK_REWRITE outcome. The ptrace backend pokes the new path into
    // the guest's sockaddr; we never need to touch guest memory, because we
    // build the Darwin sockaddr directly from the translated string.
    //
    // Without this hook the Cpu loop falls back to a plain forward with the
    // UNTRANSLATED path, which is why gpg-agent failed with "error binding
    // socket to '/etc/pacman.d/gnupg/S.gpg-agent': No such file or
    // directory" -- the host has no /etc/pacman.d -- and `pacman -S` then
    // died with "keyring is not writable".
    [[nodiscard]] Result<std::int64_t> rewrite_sockaddr(UAddr path_addr, const std::string& host_path,
                                                        int a, unsigned long long b) {
        return rewrite_sockaddr(path_addr, host_path, a, b, nullptr);
    }
    // ...with `done(rc)` once the call has its result: the dispatcher then
    // records the bound node's owner and mode (a bind is a create) and the
    // name getsockname reports.
    [[nodiscard]] Result<std::int64_t> rewrite_sockaddr(UAddr path_addr, const std::string& host_path,
                                                        int, unsigned long long,
                                                        std::function<void(std::int64_t)> done) {
        const auto r = rewrite_sockaddr_(path_addr, host_path);
        if (done && r) done(*r == 0 ? 0 : -1);
        return r;
    }
    [[nodiscard]] Result<std::int64_t> rewrite_sockaddr_(UAddr path_addr, const std::string& host_path) {
        const auto sc = abi::decode(abi::Arch::aarch64, regs_.nr());
        const int h = host_fd(static_cast<int>(regs_.arg(0)));
        if (h < 0) return complete(-9);
        const int rc = net::unix_path_call(h, host_path, sc == abi::Sysno::bind);
        if (rc < 0) {
            // Darwin says ENOTSOCK for connecting to a path that is not a
            // socket (about the ADDRESS -- the fd is one); Linux, ECONNREFUSED.
            if (errno == ENOTSOCK && sc == abi::Sysno::connect) return complete(-111);
            return complete(darwin::fail());
        }
        // getsockname/getpeername give the guest back ITS spelling (a
        // relative "rel.sock" stays relative), not the translated host path.
        if (sc == abi::Sysno::bind)
            if (auto win = machine_.ram().clamp(value(path_addr), 108); !win.empty()) {
                const char* p = reinterpret_cast<const char*>(win.data());
                std::string name{p, ::strnlen(p, win.size())};
                if (!name.empty()) bound_paths_[host_path] = std::move(name);
            }
        return complete(0);
    }
    // The guest's spelling of an AF_UNIX path the host reports: what this
    // process bound it as, else the guest path the host path lies at.
    [[nodiscard]] std::optional<std::string> guest_unix_name(const ::sockaddr_storage& ss) const {
        if (ss.ss_family != AF_UNIX) return std::nullopt;
        const auto* sun = reinterpret_cast<const ::sockaddr_un*>(&ss);
        const std::string host{sun->sun_path, ::strnlen(sun->sun_path, sizeof sun->sun_path)};
        if (host.empty() || net::abstract_name_of(host)) return std::nullopt;
        if (auto it = bound_paths_.find(host); it != bound_paths_.end()) return it->second;
        if (unresolve_) return unresolve_(host);
        return std::nullopt;
    }
    [[nodiscard]] static std::uint64_t sock_ino(int h) noexcept {
        struct ::stat st{};
        return ::fstat(h, &st) == 0 ? static_cast<std::uint64_t>(st.st_ino) : 0;
    }

    [[nodiscard]] Result<std::int64_t> forward() {
        return complete(service(nullptr, nullptr));
    }

    // On ptrace, forward_sync exists only to observe the real return value at
    // the syscall-exit stop (dup fd mirroring). We always have it immediately.
    template <class F>
    [[nodiscard]] Result<std::int64_t> forward_sync(F&& observe) {
        std::int64_t rc = service(nullptr, nullptr);
        observe(rc);
        return complete(rc);
    }

    // `post` observes the result inside the stopped window (the dispatcher
    // uses it to scrub a stat buffer's owner before the guest can read it).
    // Accepts any invocable OR nullptr, so a caller that doesn't care pays
    // nothing: the branch is resolved at compile time.
    template <class F = std::nullptr_t>
    [[nodiscard]] Result<std::int64_t> redirect(int, const std::string& host_path,
                                                F post = nullptr, int = -1,
                                                const std::string& host_path2 = {}) {
        const auto sc = abi::decode(abi::Arch::aarch64, regs_.nr());
        if (sc == abi::Sysno::execve) return complete(do_execve(host_path));
        std::int64_t rc = service(&host_path,
                                  host_path2.empty() ? nullptr : &host_path2);
        if constexpr (std::is_invocable_v<F, std::int64_t>) post(rc);
        return complete(rc);
    }

    // The dispatcher asks for this when a guest execs a DYNAMIC program: on
    // ptrace it rewrites the call into "exec ld.so prog" because the host
    // kernel would resolve PT_INTERP against the host root. Our exec loads
    // PT_INTERP itself, from the guest namespace, so the original program is
    // all we need -- this collapses to a normal execve.
    [[nodiscard]] Result<std::int64_t> exec_through_interp(
            int, const std::string&, const std::string& prog_guest,
            const std::vector<std::string>& = {},
            const std::vector<std::string>& = {}) {
        if (!resolve_) return complete(-38);
        return complete(do_execve(resolve_(prog_guest)));
    }

    // A snapshot of the address space, for diagnostics and tests. Copies
    // under the lock rather than handing out a reference that another
    // thread could mutate while the caller walks it.
    [[nodiscard]] std::vector<Vma> address_space_snapshot() {
        return proc_.with_space([&](AddressSpace& t) { return t.vmas(); });
    }

    // Is guest address `a` in a file-backed mapping, on a page that starts
    // at or past the file's current end?
    [[nodiscard]] bool past_file_end(std::uint64_t a) {
        return proc_.with_backings([&](auto& v) {
            for (const auto& b : v) {
                if (a < b.at || a >= b.at + b.len) continue;
                struct ::stat st{};
                if (::fstat(b.fd, &st) != 0) return false;
                const std::uint64_t page_off = static_cast<std::uint64_t>(b.off) + ((a - b.at) & ~std::uint64_t{4095});
                return page_off >= static_cast<std::uint64_t>(st.st_size);
            }
            return false;
        });
    }


private:
    [[nodiscard]] Result<std::int64_t> complete(std::int64_t rc) {
        // strace-style line with the REAL result. The core's LINUXITY_TRACE
        // shows the dispatcher's decision; only the backend knows what the
        // emulated call actually returned, which is what debugging needs.
        static const bool strace = std::getenv("LINUXITY_STRACE") != nullptr;
        // LINUXITY_STRACE=2 also shows the bytes a write carried. A failing
        // program usually SAYS why -- to a log, a pipe, or its parent -- and
        // seeing that text beats reverse-engineering it from return codes.
        static const bool payloads = [] {
            const char* v = std::getenv("LINUXITY_STRACE");
            return v && v[0] == '2';
        }();
        if (strace)
            std::fprintf(stderr, "[%d] %3llu(%#llx, %#llx, %#llx, %#llx, %#llx) = %lld\n",
                         task_.tid, static_cast<unsigned long long>(regs_.nr()),
                         static_cast<unsigned long long>(regs_.arg(0)),
                         static_cast<unsigned long long>(regs_.arg(1)),
                         static_cast<unsigned long long>(regs_.arg(2)),
                         static_cast<unsigned long long>(regs_.arg(3)),
                         static_cast<unsigned long long>(regs_.arg(4)),
                         static_cast<long long>(rc));
        if (payloads && regs_.nr() == 64 && rc > 0) {          // aarch64 write
            auto win = machine_.ram().clamp(regs_.arg(1), static_cast<std::size_t>(rc));
            std::string shown;
            for (std::byte b : win.first(std::min<std::size_t>(win.size(), 200))) {
                const auto c = static_cast<unsigned char>(b);
                if (c >= 0x20 && c < 0x7f) shown.push_back(static_cast<char>(c));
                else { char hex[5]; std::snprintf(hex, sizeof hex, "\\x%02x", c); shown += hex; }
            }
            std::fprintf(stderr, "      \"%s\"\n", shown.c_str());
        }
        // A send on a socket the peer RESET: Darwin says EPIPE and keeps
        // the ECONNRESET in SO_ERROR; Linux reports that pending error from
        // the send (consuming it), with no SIGPIPE.
        if (rc == -32) {
            const auto sc = abi::decode(abi::Arch::aarch64, regs_.nr());
            if (sc == abi::Sysno::sendto || sc == abi::Sysno::sendmsg || sc == abi::Sysno::write ||
                sc == abi::Sysno::writev || sc == abi::Sysno::sendmmsg) {
                const int h = host_fd_of(static_cast<int>(regs_.arg(0)));
                int e = 0; socklen_t el = sizeof e;
                if (h >= 0 && ::getsockopt(h, SOL_SOCKET, SO_ERROR, &e, &el) == 0 && e && e != EPIPE)
                    rc = -static_cast<std::int64_t>(darwin::errno_to_linux(e));
            }
        }
        account_io(rc);
        // PTRACE_SYSCALL's exit stop, the call's result in x0
        if (in_syscall_stop_ && traced()) {
            in_syscall_stop_ = false;
            regs_.x[0] = static_cast<std::uint64_t>(rc);
            if (syscall_stops_) {
                const bool good = pids_.trace_opts(tgid_) & 1;
                trace_point(0x7f | ((good ? 0x85 : 5) << 8));
                rc = static_cast<std::int64_t>(regs_.x[0]);
            }
        }
        LX_TRY(resume(rc));
        return ok(rc);
    }
    // getrlimit/setrlimit/prlimit64 on this process's table: `set` and
    // `old` are guest addresses of struct rlimit64 (either may be 0).
    [[nodiscard]] std::int64_t rlimit(std::uint64_t res, std::uint64_t set, std::uint64_t old) {
        if (res >= proc_.rlimits.size()) return -22;
        struct L { std::uint64_t cur, max; };
        const GuestRam ram = machine_.ram();
        auto& slot = proc_.rlimits[res];
        const L prev{slot.cur, slot.max};
        if (set) {
            L n{};
            if (!ram.get(set, n)) return -14;
            if (n.cur > n.max) return -22;
            // NOFILE can't exceed what the fd table holds (Linux: nr_open)
            if (res == 7 && n.max > static_cast<std::uint64_t>(FdTable::kMaxFds)) return -1;
            const auto ids = proc_.ids();
            const bool root = !ids || ids->euid == 0;
            if (n.max > slot.max && !root) return -1;             // EPERM
            slot = {n.cur, n.max};
            // Every guest process is its own host process, so a limit on
            // what the process itself consumes is enforced for it here:
            // CPU time by the timer wheel (the host never raises SIGXCPU
            // inside hv_vcpu_run), file size by the host (SIGXFSZ/EFBIG).
            if (res == 0 /*RLIMIT_CPU*/) timers_.set_cpu_limit(n.cur, n.max);
            // NOFILE: the fd table enforces the soft limit (EMFILE)
            if (res == 7) proc_.with_fds([&](FdTable& t) { t.set_limit(static_cast<std::size_t>(n.cur)); return 0; });
            if (res == 1 /*RLIMIT_FSIZE*/) {
                struct ::rlimit hl{};
                hl.rlim_cur = n.cur == ~0ull ? RLIM_INFINITY : static_cast<rlim_t>(n.cur);
                hl.rlim_max = n.max == ~0ull ? RLIM_INFINITY : static_cast<rlim_t>(n.max);
                (void)::setrlimit(RLIMIT_FSIZE, &hl);
            }
        }
        if (old && !ram.put(old, prev)) return -14;
        return 0;
    }
    // /proc/<pid>/io: rchar/wchar are bytes moved by read- and write-class
    // calls (files, pipes, sockets alike), syscr/syscw the calls made.
    void account_io(std::int64_t rc) noexcept {
        using S = abi::Sysno;
        switch (abi::decode(abi::Arch::aarch64, regs_.nr())) {
            case S::read: case S::pread64: case S::readv: case S::preadv:
            case S::preadv2: case S::recvfrom: case S::recvmsg:
                proc_.syscr.fetch_add(1, std::memory_order_relaxed);
                if (rc > 0) proc_.rchar.fetch_add(static_cast<std::uint64_t>(rc), std::memory_order_relaxed);
                break;
            case S::write: case S::pwrite64: case S::writev: case S::pwritev:
            case S::pwritev2: case S::sendto: case S::sendmsg:
                proc_.syscw.fetch_add(1, std::memory_order_relaxed);
                if (rc > 0) proc_.wchar.fetch_add(static_cast<std::uint64_t>(rc), std::memory_order_relaxed);
                // Writing to a socket whose peer is gone is EPIPE AND
                // SIGPIPE on Linux, unless the call said MSG_NOSIGNAL
                // (0x4000). Sockets run with Darwin's SO_NOSIGPIPE (a
                // signal there would hit linuxity, not the guest), so the
                // host gives only the EPIPE: raise the guest's signal here.
                // (A pipe's SIGPIPE needs nothing: the host raises it, and
                // the handler routes it to the guest.)
                if (rc == -32) {
                    const auto sc = abi::decode(abi::Arch::aarch64, regs_.nr());
                    const std::uint64_t fl = sc == S::sendto ? regs_.arg(3)
                                           : sc == S::sendmsg ? regs_.arg(2) : 0;
                    int typ = 0; socklen_t tl = sizeof typ;
                    const int h = host_fd(static_cast<int>(regs_.arg(0)));
                    if (!(fl & 0x4000) && h >= 0 &&
                        ::getsockopt(h, SOL_SOCKET, SO_TYPE, &typ, &tl) == 0)
                        mark_self_pending(13);
                }
                break;
            default: break;
        }
    }
    // A non-SVC exception is a genuine guest fault. Linux turns these into a
    // SYNCHRONOUS signal at the faulting instruction -- SIGSEGV for a bad
    // address, SIGBUS for misalignment, SIGILL for a bad opcode -- and a
    // handler that longjmps out, remaps the page, or just prints a backtrace
    // resumes normally. Tearing down the VM instead broke real programs:
    // gpg probes memory to size its secure heap and expects to CATCH the
    // SIGSEGV, so `pacman-key` failed the whole transaction with "no secret
    // key available" on what Linux treats as a routine recoverable fault.
    //
    // Returns true to keep running (a handler was entered, or the signal is
    // ignored and the instruction will be retried), false to stop.
    [[nodiscard]] bool report_fault() {
        const char* kind = "exception";
        int sig = 11;                                  // SIGSEGV
        std::int32_t code = sicode::kSegvMaperr;
        switch (regs_.ec()) {
            case 0x24: case 0x25: kind = "data abort";        break;
            case 0x20: case 0x21: kind = "instruction abort"; break;
            case 0x26: kind = "SP alignment fault";
                sig = 7; code = sicode::kBusAdraln; break;     // SIGBUS
            case 0x0e: kind = "illegal execution state";
                sig = 4;  code = sicode::kIllIllopc; break;    // SIGILL
            case 0x00: kind = "undefined instruction";
                sig = 4;  code = sicode::kIllIllopc; break;
            default: break;
        }
        // A fault inside a MAPPED range is a permission problem (ACCERR);
        // outside any VMA it is an unmapped address (MAPERR). That
        // distinction is what a guard-page handler keys on. FAR_EL1 is read
        // HERE, not on every trap: faults are rare and syscalls are not.
        const std::uint64_t far = cpu_.fault_address();
        const Vma* v = proc_.with_space([&](AddressSpace& t) { return t.find(far); });
        if (sig == 11 && v) code = sicode::kSegvAccerr;
        // A page of a file mapping that lies wholly past the file's end (it
        // was truncated after the map): Linux has no page to give, and that
        // is SIGBUS/BUS_ADRERR, not SIGSEGV.
        if (sig == 11 && v && past_file_end(far)) { sig = 7; code = sicode::kBusAdrerr; }

        // If the guest installed a handler, deliver the fault to it. The
        // frame must capture the FAULTING instruction (pc unchanged, not
        // advanced past it) so that returning from the handler retries the
        // access -- that is how a demand-paging or guard-page handler works.
        const LinuxSigaction act =
            proc_.with_signals([&](SignalDispositions& t) { return t.get(sig); });
        if (act.handler > 1 && !(task_.sig_mask & sigbit(sig))) {
            if (deliver_fault(sig, code, far)) return true;
        }

        // No handler (or the signal is blocked, which Linux treats as fatal
        // for a synchronous fault): die BY the signal, so the parent's wait
        // sees WIFSIGNALED (a shell's "Segmentation fault", Python's -11) --
        // an exit(139) is a different answer. Where it happened goes to
        // stderr only when debugging: Linux prints nothing.
        if (std::getenv("LINUXITY_DEBUG"))
            std::fprintf(stderr,
                "linuxity: guest %s at pc=%#llx addr=%#llx (%s) esr=%#llx\n",
                kind, static_cast<unsigned long long>(regs_.elr),
                static_cast<unsigned long long>(far),
                v ? "mapped" : "UNMAPPED",
                static_cast<unsigned long long>(regs_.esr));
        if (!is_namespace_init()) {
            // The host default for SIGSEGV/SIGBUS/SIGILL would also write a
            // crash report for LINUXITY; the guest's death needs only the
            // status, so leave via the signal with the core bit unset.
            kill_with(sig);
            return false;
        }
        std::fflush(nullptr);
        exited_ = true;
        code_ = 128 + sig;
        return false;
    }

    // Build an rt_sigframe for a SYNCHRONOUS fault and enter the handler.
    // Shares the layout rules with deliver_pending() but differs in two ways
    // that matter: siginfo carries si_addr (not a sender pid), and the saved
    // PC is the faulting instruction itself.
    [[nodiscard]] bool deliver_fault(int s, std::int32_t code, std::uint64_t addr) {
        const LinuxSigaction act =
            proc_.with_signals([&](SignalDispositions& t) { return t.get(s); });
        const HvfCpu::CpuState cpu = cpu_.save();
        std::uint64_t sp = cpu.sp_el0;
        // SIGSEGV from stack overflow can only be handled on an ALTERNATE
        // stack -- the normal one is what overflowed. This is the whole
        // reason sigaltstack exists.
        if ((act.flags & sigflag::kOnstack) && task_.alt_stack.ss_size &&
            !(sp > task_.alt_stack.ss_sp && sp <= task_.alt_stack.ss_sp + task_.alt_stack.ss_size))
            sp = task_.alt_stack.ss_sp + task_.alt_stack.ss_size;

        std::uint64_t ret = act.restorer;
        if (!(act.flags & sigflag::kRestorer) || !ret) ret = vdso::sigreturn_addr(machine_.mem_size());
        sp = (sp - sizeof(RtSigframe)) & ~std::uint64_t{15};
        const std::uint64_t frame_at = sp;

        RtSigframe frame{};
        LinuxSigfault fi{};
        fi.si_signo = s;
        fi.si_code  = code;
        fi.si_addr  = addr;
        std::memcpy(&frame.info, &fi, sizeof fi);
        frame.uc.uc_stack   = task_.alt_stack;
        frame.uc.uc_sigmask = task_.sig_mask;
        auto& mc = frame.uc.uc_mcontext;
        std::memcpy(mc.regs, cpu.x, sizeof mc.regs);
        mc.sp     = cpu.sp_el0;
        mc.pc     = regs_.elr;        // the FAULTING instruction, not past it
        // The exception was taken to our EL1 vector, so the live CPSR is the
        // stub's EL1h state; the interrupted EL0 PSTATE is in SPSR_EL1.
        mc.pstate = regs_.spsr;
        FpsimdContext fp{};
        fp.fpsr = static_cast<std::uint32_t>(cpu.fpsr);
        fp.fpcr = static_cast<std::uint32_t>(cpu.fpcr);
        std::memcpy(fp.vregs, cpu.q, sizeof fp.vregs);
        std::memcpy(mc.reserved, &fp, sizeof fp);

        // If the frame itself cannot be written the stack is unusable; let
        // the caller fall through to the fatal path rather than looping.
        if (!machine_.ram().put(frame_at, frame)) return false;

        HvfCpu::CpuState h = cpu;
        h.x[0]   = static_cast<std::uint64_t>(s);
        h.x[1]   = frame_at + offsetof(RtSigframe, info);
        h.x[2]   = frame_at + offsetof(RtSigframe, uc);
        h.x[30]  = ret;
        h.sp_el0 = sp;
        h.pc     = act.handler;
        h.cpsr   = 0;
        cpu_.load(h);

        task_.sig_mask |= act.mask;
        if (!(act.flags & sigflag::kNodefer)) task_.sig_mask |= sigbit(s);
        if (act.flags & sigflag::kResethand) route_host_signal(s, false);
        return true;
    }

    // -- The Darwin service routine ---------------------------------------
    // Dispatch is split by CONCERN rather than one long switch: memory, fd
    // I/O, and path operations have different inputs (the VMA map, a guest
    // fd, a translated host path) and different failure modes. Each handler
    // returns std::nullopt when the syscall isn't one of its own, so adding a
    // group never touches the others.
    [[nodiscard]] std::int64_t service(const std::string* path,
                                       const std::string* path2) {
        const auto sc = abi::decode(abi::Arch::aarch64, regs_.nr());
        // A call that may block, while vCPUs are scarce: give ours back for
        // the duration (VcpuBudget). Taken again before the result is
        // written, so nothing past this function ever sees it parked.
        const bool blocks = may_block(sc);
        // While we sleep in the host, a sibling's ptrace stop must still
        // report OUR registers (a debugger's every-thread backtrace, a crash
        // reporter's minidump): leave them where the process can read them.
        if (blocks) {
            for (int i = 0; i < 31; ++i) task_.blocked_regs[i] = regs_.x[static_cast<std::size_t>(i)];
            task_.blocked_regs[31] = cpu_.sp_el0();
            task_.blocked_regs[32] = regs_.elr;
            task_.blocked_regs[33] = regs_.spsr;
            task_.blocked.store(true, std::memory_order_release);
            // a stop that began just before we got here: its scan of blocked
            // threads may have missed us
            publish_blocked_regs();
        }
        struct Unblock { HvfTrap& self; bool on;
            ~Unblock() {
                if (!on) return;
                // still mid-syscall in the guest's eyes: report THESE regs if
                // a sibling's stop is waiting for us, then mark us running
                self.publish_blocked_regs();
                self.task_.blocked.store(false, std::memory_order_release);
            } }
            unblock{*this, blocks};
        ParkScope park{cpu_, blocks && park_allowed(sc) && g_vcpus.scarce()};
        return service_inner(sc, path, path2);
    }

    // LINUXITY_PARK=0 turns parking off; =N limits it to syscall N (debug).
    [[nodiscard]] static bool park_allowed(abi::Sysno sc) {
        static const int mode = [] {
            const char* p = std::getenv("LINUXITY_PARK");
            return p ? std::atoi(p) : -1;
        }();
        return mode < 0 || (mode > 0 && static_cast<int>(sc) == mode);
    }

    // Syscalls that can sleep in the host for a long time.
    [[nodiscard]] bool may_block(abi::Sysno sc) const {
        using S = abi::Sysno;
        switch (sc) {
            case S::futex: {
                const auto cmd = static_cast<std::uint32_t>(regs_.arg(1)) & kFutexCmdMask;
                return cmd == static_cast<std::uint32_t>(FutexOp::wait) ||
                       cmd == static_cast<std::uint32_t>(FutexOp::wait_bitset);
            }
            case S::clone:
                // a new thread waits for its vCPU; we must not hold one while
                // it does (at the limit, two threads would wait on each other)
                return CloneRequest{regs_.arg(0), 0, 0, 0, 0}.is_thread();
            case S::ppoll: case S::pselect6: case S::epoll_pwait: case S::epoll_pwait2:
            case S::nanosleep: case S::clock_nanosleep: case S::read: case S::readv:
            case S::recvfrom: case S::recvmsg: case S::accept: case S::accept4:
            case S::wait4: case S::waitid: case S::rt_sigsuspend: case S::rt_sigtimedwait:
            case S::msgrcv: case S::semtimedop:
                return true;
            default:
                return false;
        }
    }

    struct ParkScope {
        HvfCpu& cpu;
        bool parked{false};
        ParkScope(HvfCpu& c, bool want) : cpu(c) {
            if (!want || !cpu.live()) return;
            g_pending.unregister_cpu(cpu.handle());
            cpu.park();
            parked = true;
        }
        ~ParkScope() {
            if (!parked) return;
            if (!cpu.unpark()) {
                std::fputs("linuxity: the hypervisor refused a vCPU for a waking thread\n", stderr);
                ::_exit(70);
            }
            g_pending.register_cpu(cpu.handle());
        }
        ParkScope(const ParkScope&) = delete;
        ParkScope& operator=(const ParkScope&) = delete;
    };

    [[nodiscard]] std::int64_t service_inner(abi::Sysno sc, const std::string* path,
                                             const std::string* path2) {
        if (auto r = do_signal(sc))         return *r;
        if (auto r = do_ipc(sc))            return *r;
        if (auto r = do_lifecycle(sc))      return *r;
        if (auto r = do_process(sc))        return *r;
        if (auto r = do_memory(sc)) {
            // another process's /proc/<us>/stat and ps VSZ: the guest's
            // mappings, which only we can count
            if (using S = abi::Sysno; sc == S::mmap || sc == S::munmap || sc == S::mremap || sc == S::brk)
                pids_.set_vsize(tgid_, proc_.with_space([](AddressSpace& s) { return s.mapped_bytes(); }));
            return *r;
        }
        if (auto r = do_io(sc))             return *r;
        if (auto r = do_socket(sc))         return *r;
        if (auto r = do_path(sc, path, path2)) return *r;
        return -38;                                     // ENOSYS, honestly
    }

    using Maybe = std::optional<std::int64_t>;

    // -- Sockets -------------------------------------------------------------
    // The guest's network IS the host's: linuxity translates the ABI rather
    // than routing packets, so a guest gets the Mac's real connectivity
    // (including whatever VPN or resolver the host uses). See hvf_net.hpp
    // for why every field crossing this boundary is translated by name.
    [[nodiscard]] Maybe do_socket(abi::Sysno sc) {
        using S = abi::Sysno;
        const GuestRam ram = machine_.ram();
        const std::uint64_t a1 = regs_.arg(1), a2 = regs_.arg(2),
                            a3 = regs_.arg(3), a4 = regs_.arg(4);
        const auto gfd = static_cast<int>(regs_.arg(0));

        switch (sc) {
            case S::socket: {
                // AF_NETLINK + NETLINK_ROUTE: emulated (rtnetlink.hpp). The
                // guest's end is half of a datagram pair; we answer on the other.
                if (regs_.arg(0) == 16) {
                    const int type = static_cast<int>(a1 & ~(net::kSockNonblock | net::kSockCloexec));
                    if (a2 != 0) return -93;                         // EPROTONOSUPPORT: route only
                    if (type != SOCK_RAW && type != SOCK_DGRAM) return -94;
                    int p[2];
                    if (::socketpair(AF_UNIX, SOCK_DGRAM, 0, p) < 0) return darwin::fail();
                    finish_socket(p[0], a1);
                    ::fcntl(p[1], F_SETFD, FD_CLOEXEC);
                    // a dump datagram is up to 8 KiB, several queued at once
                    for (int e : p) {
                        int sz = 256 << 10;
                        (void)::setsockopt(e, SOL_SOCKET, SO_SNDBUF, &sz, sizeof sz);
                        (void)::setsockopt(e, SOL_SOCKET, SO_RCVBUF, &sz, sizeof sz);
                    }
                    net::mark_netlink(p[0]);
                    const auto g = install_socket(p[0], (a1 & net::kSockCloexec) != 0);
                    if (g < 0) { ::close(p[1]); return g; }
                    // requests written any way (write, writev, send...) are
                    // answered by the responder; sendto/sendmsg are still
                    // intercepted below for their sockaddr_nl
                    rtnl::Responder::get().adopt(p[1], static_cast<std::uint32_t>(tgid_));
                    return g;
                }
                const auto af = net::af_to_darwin(static_cast<std::uint16_t>(regs_.arg(0)));
                if (!af) return -97;                                 // EAFNOSUPPORT
                // Linux packs SOCK_NONBLOCK/SOCK_CLOEXEC into the type word;
                // Darwin has no such flags, so apply them with fcntl.
                const int type = static_cast<int>(a1 & ~(net::kSockNonblock | net::kSockCloexec));
                const int h = ::socket(*af, type, static_cast<int>(a2));
                if (h < 0) return darwin::fail();
                finish_socket(h, a1);
                return install_socket(h, (a1 & net::kSockCloexec) != 0);
            }
            case S::socketpair: {
                const auto af = net::af_to_darwin(static_cast<std::uint16_t>(regs_.arg(0)));
                if (!af) return -97;
                int type = static_cast<int>(a1 & ~(net::kSockNonblock | net::kSockCloexec));
                // Darwin has no SOCK_SEQPACKET for AF_UNIX. A socketpair is
                // connected from birth, so a DATAGRAM pair gives the same
                // contract: reliable, ordered, message edges kept (local
                // datagrams are never dropped). SO_TYPE still answers 5.
                const bool seqpacket = *af == AF_UNIX && type == 5;
                if (seqpacket) type = SOCK_DGRAM;
                int hp[2];
                if (::socketpair(*af, type, static_cast<int>(a2), hp) < 0)
                    return darwin::fail();
                for (int e : hp) finish_socket(e, a1);
                if (seqpacket)
                    for (int e : hp) net::mark_seqpacket(e);
                // Linux fixes a socketpair's peer credentials at creation:
                // both ends name the creating process for good, whoever holds
                // them later. Darwin's LOCAL_PEERPID follows the last user.
                for (int e : hp) pair_creator_[sock_ino(e)] = tgid_;
                const bool cx = (a1 & net::kSockCloexec) != 0;
                const auto g = proc_.with_fds([&](FdTable& t) {
                    return std::pair{t.install(hp[0], cx), t.install(hp[1], cx)};
                });
                if (g.first < 0 || g.second < 0) return -24;
                const std::int32_t pair[2] = {g.first, g.second};
                return ram.put(a3, pair) ? 0 : -14;
            }
            case S::listen: {
                const int h = host_fd(gfd);
                if (h < 0) return -9;
                const int backlog = static_cast<int>(a1);
                if (::listen(h, backlog) < 0) return darwin::fail();
                // Deeper than Darwin queues (it resets the overflow, Linux
                // holds it): pump the difference (darwin/accept_pump.hpp).
                if (backlog > AcceptPump::host_cap() || proc_.has_pumps())
                    proc_.with_pumps([&](ProcessState::Pumps& m) {
                        auto it = m.find(h);
                        if (it != m.end() && it->second->serves(h)) {
                            it->second->set_backlog(backlog);
                        } else if (backlog > AcceptPump::host_cap()) {
                            auto p = std::make_unique<AcceptPump>(h, backlog);
                            if (p->valid()) m[h] = std::move(p);
                            else m.erase(h);
                        }
                        proc_.note_pumps(!m.empty());
                        return 0;
                    });
                return 0;
            }
            case S::accept: case S::accept4: {
                const int h = host_fd(gfd);
                if (h < 0) return -9;
                ::sockaddr_storage ss{};
                socklen_t len = sizeof ss;
                int c = -1;
                if (proc_.has_pumps())
                    proc_.with_pumps([&](ProcessState::Pumps& m) {
                        if (auto it = m.find(h); it != m.end() && it->second->serves(h))
                            c = it->second->take();
                        return 0;
                    });
                if (c >= 0) {
                    if (::getpeername(c, reinterpret_cast<::sockaddr*>(&ss), &len) < 0)
                        len = 0;
                } else {
                    c = ::accept(h, reinterpret_cast<::sockaddr*>(&ss), &len);
                }
                if (c < 0) return darwin::fail();
                if (a1 && !write_sockaddr(ss, a1, a2)) { ::close(c); return -14; }
                const std::uint64_t flags = sc == S::accept4 ? a3 : 0;
                finish_socket(c, flags);
                return install_socket(c, (flags & net::kSockCloexec) != 0);
            }
            case S::getsockname: case S::getpeername: {
                const int h = host_fd(gfd);
                if (h < 0) return -9;
                if (net::is_netlink(h)) {
                    // struct sockaddr_nl { family 16, pad, pid, groups }
                    std::uint32_t want = 0;
                    if (!ram.get(a2, want)) return -14;
                    const std::uint32_t nl[3] = {16, sc == S::getsockname ? static_cast<std::uint32_t>(tgid_) : 0u, 0};
                    const std::uint32_t n = std::min<std::uint32_t>(want, 12);
                    auto w = ram.at(a1, n);
                    if (w.empty() && n) return -14;
                    std::memcpy(w.data(), nl, n);
                    return ram.put(a2, std::uint32_t{12}) ? 0 : -14;
                }
                ::sockaddr_storage ss{};
                socklen_t len = sizeof ss;
                const int rc = sc == S::getsockname
                    ? ::getsockname(h, reinterpret_cast<::sockaddr*>(&ss), &len)
                    : ::getpeername(h, reinterpret_cast<::sockaddr*>(&ss), &len);
                if (rc < 0) return darwin::fail();
                return write_sockaddr(ss, a1, a2) ? 0 : -14;
            }
            case S::shutdown: {
                const int h = host_fd(gfd);
                if (h < 0) return -9;
                return ::shutdown(h, static_cast<int>(a1)) < 0 ? darwin::fail() : 0;
            }
            case S::sendto: {
                const int h = host_fd(gfd);
                if (h < 0) return -9;
                auto buf = ram.clamp(a1, a2);
                if (buf.empty() && a2) return -14;
                if (net::is_netlink(h))
                    return rtnl_request(h, buf);
                ::sockaddr_storage ss{};
                socklen_t slen = 0;
                if (a4) {
                    auto addr = ram.at(a4, regs_.arg(5));
                    if (addr.empty()) return -14;
                    auto n = net::to_darwin(addr, ss);
                    if (!n) return -97;
                    slen = *n;
                }
                const auto n = ::sendto(h, buf.data(), buf.size(),
                                        net::msg_flags_to_darwin(a3),
                                        slen ? reinterpret_cast<::sockaddr*>(&ss) : nullptr,
                                        slen);
                // an emulated SEQPACKET peer that's gone: Darwin's datagram
                // pair says EDESTADDRREQ/ECONNRESET, Linux EPIPE
                if (n < 0 && (errno == EDESTADDRREQ || errno == ECONNRESET) && net::is_seqpacket(h))
                    return -32;
                return n < 0 ? darwin::fail() : n;
            }
            case S::recvfrom: {
                const int h = host_fd(gfd);
                if (h < 0) return -9;
                auto buf = ram.clamp(a1, a2);
                if (buf.empty() && a2) return -14;
                // MSG_TRUNC (0x20) on a datagram socket: return the
                // datagram's REAL length, however much fit. Darwin ignores
                // the flag, but SO_NREAD says the size of the first datagram.
                int real = -1;
                if (a3 & 0x20) {
                    int typ = 0; socklen_t tl = sizeof typ;
                    socklen_t nl = sizeof real;
                    if (::getsockopt(h, SOL_SOCKET, SO_TYPE, &typ, &tl) < 0 || typ != SOCK_DGRAM ||
                        ::getsockopt(h, SOL_SOCKET, SO_NREAD, &real, &nl) < 0)
                        real = -1;
                }
                ::sockaddr_storage ss{};
                socklen_t slen = sizeof ss;
                if (const auto eof = seqpacket_recv_gate(h, (a3 & 0x40) != 0)) return *eof;   // MSG_DONTWAIT
                const auto n = ::recvfrom(h, buf.data(), buf.size(),
                                          net::msg_flags_to_darwin(a3),
                                          a4 ? reinterpret_cast<::sockaddr*>(&ss) : nullptr,
                                          a4 ? &slen : nullptr);
                if (n < 0) {
                    // An emulated SEQPACKET pair (a Darwin datagram pair):
                    // the peer closing is ECONNRESET there, EOF on Linux.
                    if (errno == ECONNRESET && net::is_seqpacket(h)) return 0;
                    return darwin::fail();
                }
                if (a4 && !write_sockaddr(ss, a4, regs_.arg(5))) return -14;
                return real > n ? real : n;
            }
            case S::setsockopt: {
                const int h = host_fd(gfd);
                if (h < 0) return -9;
                const auto opt = net::opt_to_darwin(static_cast<int>(a1),
                                                    static_cast<int>(a2));
                // SO_PASSCRED (SOL_SOCKET, 16): recvmsg on this socket
                // reports the sender's SCM_CREDENTIALS. Darwin has no such
                // thing; remember it and synthesize them (see do_msg).
                if (a1 == 1 && a2 == 16) {
                    std::int32_t on = 0;
                    if (a4 < sizeof on || !ram.get(a3, on)) return -14;
                    if (on) passcred_.insert(sock_ino(h)); else passcred_.erase(sock_ino(h));
                    return 0;
                }
                // An unknown option is accepted silently rather than failed:
                // libcurl and openssl set a long tail of tuning options and
                // treat EINVAL as fatal, though none of them is required for
                // correctness.
                if (!opt) return 0;
                auto val = ram.at(a3, a4);
                if (val.empty() && a4) return -14;
                if (opt->val == net::Val::timeval) {
                    struct { std::int64_t sec, usec; } lt{};
                    if (a4 < sizeof lt) return -22;
                    std::memcpy(&lt, val.data(), sizeof lt);
                    if (lt.usec < 0 || lt.usec >= 1'000'000) return -33;     // EDOM
                    ::timeval tv{static_cast<time_t>(lt.sec), static_cast<suseconds_t>(lt.usec)};
                    if (lt.sec < 0) tv = {};                                  // Linux: 0 = forever
                    return ::setsockopt(h, opt->level, opt->name, &tv, sizeof tv) < 0 ? darwin::fail() : 0;
                }
                if (opt->val == net::Val::uchar) {
                    int v = 0;
                    if (a4 >= sizeof(int)) std::memcpy(&v, val.data(), sizeof v);
                    else if (a4 >= 1) v = std::to_integer<int>(val[0]);
                    else return -22;
                    const unsigned char c = static_cast<unsigned char>(v);
                    return ::setsockopt(h, opt->level, opt->name, &c, 1) < 0 ? darwin::fail() : 0;
                }
                if (::setsockopt(h, opt->level, opt->name, val.data(), static_cast<socklen_t>(a4)) == 0)
                    return 0;
                // Linux takes buffer sizes it then clamps; Darwin refuses
                // ones past its limit (ENOBUFS). Clamp ourselves and retry.
                if (errno == ENOBUFS && (opt->name == SO_SNDBUF || opt->name == SO_RCVBUF)) {
                    int v = 4 << 20;
                    return ::setsockopt(h, opt->level, opt->name, &v, sizeof v) < 0 ? darwin::fail() : 0;
                }
                return darwin::fail();
            }
            case S::getsockopt: {
                const int h = host_fd(gfd);
                if (h < 0) return -9;
                // SO_ACCEPTCONN (30): Darwin answers ENOPROTOOPT for AF_UNIX
                // sockets. Whether it listens is what a socket-activated
                // daemon checks on the fd it was handed (sd_is_socket;
                // dbus-daemon refused its session bus socket over this).
                // The listening flag is in the socket's state (SO_OPTIONS'
                // SO_ACCEPTCONN bit for every family Darwin supports).
                if (a1 == 1 && a2 == 30) {
                    int v = 0;
                    socklen_t vl = sizeof v;
                    if (::getsockopt(h, SOL_SOCKET, SO_ACCEPTCONN, &v, &vl) < 0) {
                        if (errno != ENOPROTOOPT) return darwin::fail();
                        // the kernel's own record of the socket: its options
                        // word carries SO_ACCEPTCONN once listen() succeeded
                        ::socket_fdinfo si{};
                        if (::proc_pidfdinfo(::getpid(), h, PROC_PIDFDSOCKETINFO, &si, sizeof si) != sizeof si)
                            return -92;
                        v = (si.psi.soi_options & SO_ACCEPTCONN) != 0;
                    }
                    const std::int32_t out = v ? 1 : 0;
                    if (!ram.put(a3, out)) return -14;
                    const std::uint32_t four = 4;
                    return (a4 == 0 || ram.put(a4, four)) ? 0 : -14;
                }
                if (a1 == 1 && a2 == 59) {                 // SO_PEERGROUPS: none (Linux's for no supplementary)
                    const std::uint32_t zero = 0;
                    return (a4 == 0 || ram.put(a4, zero)) ? 0 : -14;
                }
                // SO_TYPE of an emulated SEQPACKET pair, and SO_PASSCRED.
                // SO_PROTOCOL (38) and SO_DOMAIN (39): Darwin has no such
                // option. The family comes from the socket's own address; the
                // protocol is the family's default for the type.
                if (a1 == 1 && (a2 == 38 || a2 == 39)) {
                    ::sockaddr_storage ss{};
                    socklen_t sl = sizeof ss;
                    if (::getsockname(h, reinterpret_cast<::sockaddr*>(&ss), &sl) < 0) return darwin::fail();
                    int typ = 0; socklen_t tl = sizeof typ;
                    (void)::getsockopt(h, SOL_SOCKET, SO_TYPE, &typ, &tl);
                    const int fam = ss.ss_family == AF_INET6 ? 10 : ss.ss_family == AF_UNIX ? 1 : 2;
                    const int proto = fam == 1 ? 0 : typ == SOCK_STREAM ? 6 : typ == SOCK_DGRAM ? 17 : 0;
                    const std::int32_t v = a2 == 39 ? fam : proto;
                    std::uint32_t want = 0;
                    if (!ram.get(a4, want)) return -14;
                    if (want < sizeof v) return -22;
                    return ram.put(a3, v) && ram.put(a4, std::uint32_t{sizeof v}) ? 0 : -14;
                }
                if (a1 == 1 && (a2 == 3 || a2 == 16)) {
                    const auto ino = sock_ino(h);
                    const bool ours = a2 == 3 ? net::is_seqpacket(h) : true;
                    if (ours) {
                        const std::int32_t v = a2 == 3 ? 5 : (passcred_.count(ino) ? 1 : 0);
                        std::uint32_t want = 0;
                        if (!ram.get(a4, want)) return -14;
                        if (want < sizeof v) return -22;
                        return ram.put(a3, v) && ram.put(a4, std::uint32_t{sizeof v}) ? 0 : -14;
                    }
                }
                // SO_PEERCRED (SOL_SOCKET=1, 17): struct ucred {pid,uid,gid}.
                // Darwin has no such option, so the generic path said
                // ENOPROTOOPT and libassuan's get_peercred failed -- the
                // agent then dropped every client, gpg reported "can't
                // connect to the gpg-agent: End of file" and pacman-key
                // could not generate its master key. Build it from
                // LOCAL_PEERPID (host pid -> guest pid) and the guest's
                // single identity (root).
                if (a1 == 1 && a2 == 17) {
                    std::uint32_t want = 0;
                    if (!ram.get(a4, want)) return -14;
                    pid_t hpid = 0;
                    socklen_t pl = sizeof hpid;
                    // LOCAL_PEERPID can fail (ENOTCONN) on an accepted socket
                    // once the peer has written and the connect side's PCB
                    // detached, and on socketpair ends; the CREDENTIALS are
                    // still what the guest is asking about. Fall back to
                    // getpeereid(), and finally to "same process". Linux
                    // never fails SO_PEERCRED on a connected AF_UNIX socket,
                    // and libassuan treats any failure as a dead client.
                    if (::getsockopt(h, SOL_LOCAL, LOCAL_PEERPID, &hpid, &pl) < 0) {
                        uid_t u; gid_t gg;
                        int typ = 0; socklen_t tl = sizeof typ;
                        if (::getpeereid(h, &u, &gg) < 0 &&
                            ::getsockopt(h, SOL_SOCKET, SO_TYPE, &typ, &tl) < 0)
                            return darwin::fail();
                        hpid = ::getpid();
                    }
                    const std::int32_t g = pids_.guest_of(hpid);
                    std::int32_t gpid = hpid == ::getpid() ? tgid_ : (g > 0 ? g : 1);
                    if (auto pc = pair_creator_.find(sock_ino(h)); pc != pair_creator_.end()) gpid = pc->second;
                    // The guest credentials of whoever connected: ours, for a
                    // socketpair; the peer process's, as it last published
                    // them, otherwise.
                    std::int32_t uid = 0, gid = 0;
                    if (gpid == tgid_) {
                        if (const auto ids = proc_.ids()) {
                            uid = static_cast<std::int32_t>(ids->euid);
                            gid = static_cast<std::int32_t>(ids->egid);
                        }
                    } else if (const auto ids = pids_.ids_of(gpid)) {
                        uid = static_cast<std::int32_t>(ids->euid);
                        gid = static_cast<std::int32_t>(ids->egid);
                    }
                    const std::int32_t cred[3] = {gpid, uid, gid};
                    const std::uint32_t n = std::min<std::uint32_t>(want, sizeof cred);
                    auto val = ram.at(a3, n);
                    if (val.empty() && n) return -14;
                    std::memcpy(val.data(), cred, n);
                    return ram.put(a4, n) ? 0 : -14;
                }
                const auto opt = net::opt_to_darwin(static_cast<int>(a1),
                                                    static_cast<int>(a2));
                if (!opt) return -92;                                // ENOPROTOOPT
                std::uint32_t want = 0;
                if (!ram.get(a4, want)) return -14;
                auto val = ram.at(a3, want);
                if (val.empty() && want) return -14;
                socklen_t len = static_cast<socklen_t>(want);
                if (opt->val == net::Val::timeval) {
                    ::timeval tv{};
                    socklen_t tl = sizeof tv;
                    if (::getsockopt(h, opt->level, opt->name, &tv, &tl) < 0) return darwin::fail();
                    const std::int64_t lt[2] = {tv.tv_sec, tv.tv_usec};
                    const std::uint32_t n = std::min<std::uint32_t>(want, sizeof lt);
                    std::memcpy(val.data(), lt, n);
                    return ram.put(a4, n) ? 0 : -14;
                }
                if (opt->val == net::Val::uchar) {
                    unsigned char c = 0;
                    socklen_t cl = 1;
                    if (::getsockopt(h, opt->level, opt->name, &c, &cl) < 0) return darwin::fail();
                    if (want >= sizeof(int)) {
                        const int v = c;
                        std::memcpy(val.data(), &v, sizeof v);
                        return ram.put(a4, std::uint32_t{sizeof v}) ? 0 : -14;
                    }
                    if (want >= 1) val[0] = static_cast<std::byte>(c);
                    return ram.put(a4, std::uint32_t{1}) ? 0 : -14;
                }
                if (::getsockopt(h, opt->level, opt->name, val.data(), &len) < 0)
                    return darwin::fail();
                // the VALUE's encoding (net::Val), for an int-sized answer
                if (opt->val != net::Val::raw && len == sizeof(int)) {
                    int v = 0;
                    std::memcpy(&v, val.data(), sizeof v);
                    switch (opt->val) {
                        case net::Val::boolean:  v = v != 0; break;
                        case net::Val::errno_:   v = v ? darwin::errno_to_linux(v) : 0; break;
                        case net::Val::socktype: break;   // SOCK_STREAM/DGRAM/RAW/SEQPACKET agree
                        case net::Val::raw:      break;
                        case net::Val::timeval:  break;
                        case net::Val::uchar:    break;
                    }
                    std::memcpy(val.data(), &v, sizeof v);
                }
                return ram.put(a4, static_cast<std::uint32_t>(len)) ? 0 : -14;
            }
            case S::sendmsg: case S::recvmsg:
                return do_msg(sc == S::sendmsg, gfd, a1, a2);

            // -- sendmmsg/recvmmsg: a batch of msghdrs in one call, used by
            //    DNS resolvers and high-throughput servers. struct mmsghdr
            //    is { msghdr msg_hdr; unsigned msg_len; }, so the batch is
            //    a loop over do_msg -- which is also how Linux implements it
            //    when the driver has no batch path.
            case S::sendmmsg: case S::recvmmsg: {
                const bool sending = sc == S::sendmmsg;
                constexpr std::size_t kMmsgSize = 64;        // sizeof(struct mmsghdr)
                const auto n = std::min<std::uint64_t>(a2, 1024);
                std::int64_t done = 0;
                for (std::uint64_t i = 0; i < n; ++i) {
                    const std::uint64_t hdr = a1 + i * kMmsgSize;
                    const std::int64_t rc = do_msg(sending, gfd, hdr, a3);
                    if (rc < 0) return done ? done : rc;
                    // msg_len follows the msghdr: report what moved.
                    if (!ram.put(hdr + 56, static_cast<std::uint32_t>(rc)))
                        return done ? done : -14;
                    ++done;
                    if (!sending && rc == 0) break;          // peer closed
                }
                return done;
            }
            default:
                return std::nullopt;
        }
    }

    // Apply the Linux type-word flags Darwin's socket() doesn't take, and
    // make the socket behave like Linux's default: a write to a closed peer
    // must return EPIPE, not kill the process. Linux programs ask for that
    // per-call with MSG_NOSIGNAL; Darwin's equivalent is per-socket.
    void finish_socket(int h, std::uint64_t linux_type_flags) const noexcept {
        int on = 1;
        ::setsockopt(h, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof on);
        // Linux's default buffers (net.core.{w,r}mem_default, 212992).
        // Darwin's are tiny -- 2 KiB for a unix datagram, 9 KiB for UDP --
        // and on Darwin the SEND buffer is also the largest datagram, so a
        // 30000-byte socketpair message or a 60000-byte UDP packet was
        // EMSGSIZE where Linux sends it. Raising them only ever matches
        // Linux; a guest that sets its own still wins.
        int buf = 212992;
        (void)::setsockopt(h, SOL_SOCKET, SO_SNDBUF, &buf, sizeof buf);
        (void)::setsockopt(h, SOL_SOCKET, SO_RCVBUF, &buf, sizeof buf);
        if (linux_type_flags & net::kSockNonblock)
            ::fcntl(h, F_SETFL, ::fcntl(h, F_GETFL) | O_NONBLOCK);
        ::fcntl(h, F_SETFD, FD_CLOEXEC);      // the HOST fd is ours; never leak it
    }

    [[nodiscard]] int host_fd(int gfd) { return host_fd_of(gfd); }
    [[nodiscard]] std::int64_t install_socket(int h, bool cloexec) {
        const int g = proc_.with_fds([&](FdTable& t) { return t.install(h, cloexec); });
        if (g < 0) { ::close(h); return -24; }
        return g;
    }

    // Write a Darwin address back in Linux form. Linux reports the FULL
    // length even when the guest's buffer was too small (the address is
    // truncated, the length is not), which is what tells a caller to retry
    // with a bigger buffer.
    // Answer one rtnetlink request (rtnetlink.hpp): the request is passed on
    // through the guest's own end of the pair, where the responder answers
    // it like any other (a sendto/sendmsg carries a sockaddr_nl the host
    // socket can't take). The send "succeeds" with the request's length.
    [[nodiscard]] std::int64_t rtnl_request(int guest_end, std::span<const std::byte> req) {
        if (::send(guest_end, req.data(), req.size(), 0) < 0) return darwin::fail();
        return static_cast<std::int64_t>(req.size());
    }
    [[nodiscard]] bool write_sockaddr(const ::sockaddr_storage& ss,
                                      std::uint64_t addr_at, std::uint64_t len_at) {
        const GuestRam ram = machine_.ram();
        std::uint32_t cap = 0;
        if (len_at && !ram.get(len_at, cap)) return false;
        auto out = ram.clamp(addr_at, cap);
        std::size_t full = 0;
        if (const auto name = guest_unix_name(ss)) {
            // the guest's own spelling, NUL-terminated like Linux reports it
            std::array<std::byte, 2 + 108> la{};
            la[0] = std::byte{1};                          // AF_UNIX, little-endian
            const std::size_t n = std::min<std::size_t>(name->size(), 107);
            std::memcpy(la.data() + 2, name->data(), n);
            full = 2 + n + 1;
            std::memcpy(out.data(), la.data(), std::min(full, out.size()));
        } else {
            full = net::to_linux(ss, out);
        }
        return !len_at || ram.put(len_at, static_cast<std::uint32_t>(full));
    }

    // sendmsg/recvmsg: walk the guest msghdr. Ancillary data (SCM_RIGHTS fd
    // passing) is NOT translated -- the fd numbers inside would name host
    // fds, not guest ones -- so it is dropped, which is what a guest sees
    // from a peer that sends none.
    [[nodiscard]] std::int64_t do_msg(bool sending, int gfd,
                                      std::uint64_t msg_at, std::uint64_t flags) {
        const int h = host_fd(gfd);
        if (h < 0) return -9;
        struct LinuxMsghdr {
            std::uint64_t name; std::uint32_t namelen; std::uint32_t pad_;
            std::uint64_t iov; std::uint64_t iovlen;
            std::uint64_t control; std::uint64_t controllen;
            std::int32_t flags; std::uint32_t pad2_;
        };
        static_assert(sizeof(LinuxMsghdr) == 56);
        const GuestRam ram = machine_.ram();
        LinuxMsghdr m{};
        if (!ram.get(msg_at, m)) return -14;

        // Translate the iovec array into host pointers into guest RAM.
        constexpr std::uint64_t kIovMax = 1024;
        if (m.iovlen > kIovMax) return -22;
        std::vector<::iovec> hiov(m.iovlen);
        for (std::uint64_t i = 0; i < m.iovlen; ++i) {
            GuestIovec gi{};
            if (!ram.get(m.iov + i * sizeof(GuestIovec), gi)) return -14;
            auto win = ram.clamp(gi.base, gi.len);
            if (win.empty() && gi.len) return -14;
            hiov[i] = {win.data(), win.size()};
        }

        ::sockaddr_storage ss{};
        ::msghdr hm{};
        hm.msg_iov = hiov.data();
        hm.msg_iovlen = static_cast<int>(hiov.size());
        // An emulated rtnetlink socket: a request goes to the responder; a
        // reply read gets a sockaddr_nl from the kernel (pid 0).
        if (net::is_netlink(h)) {
                if (sending) {
                    std::string req;
                    for (const auto& v : hiov) req.append(static_cast<const char*>(v.iov_base), v.iov_len);
                    return rtnl_request(h, std::as_bytes(std::span{req.data(), req.size()}));
                }
                const auto n = ::recvmsg(h, &hm, net::msg_flags_to_darwin(flags));
                if (n < 0) return darwin::fail();
                if (m.name && m.namelen >= 12) {
                    const std::uint32_t nl[3] = {16, 0, 0};
                    auto w = ram.at(m.name, 12);
                    if (!w.empty()) std::memcpy(w.data(), nl, 12);
                }
                LinuxMsghdr back = m;
                back.namelen = m.name ? 12 : 0;
                back.controllen = 0;
                back.flags = (hm.msg_flags & MSG_TRUNC) ? 0x20 : 0;
                if (!ram.put(msg_at, back)) return -14;
                return n;
            }
        if (sending && m.name) {
            auto addr = ram.at(m.name, m.namelen);
            if (addr.empty()) return -14;
            auto n = net::to_darwin(addr, ss);
            if (!n) return -97;
            hm.msg_name = &ss;
            hm.msg_namelen = *n;
        } else if (!sending && m.name) {
            hm.msg_name = &ss;
            hm.msg_namelen = sizeof ss;
        }

        // -- Ancillary data: SCM_RIGHTS (fd passing) ----------------------
        // tmux's client sends its terminal to the server this way; so do
        // sshd's privsep, systemd-style socket activation, dbus, podman.
        // Dropping cmsgs made the tmux server "open terminal failed: not a
        // terminal". Linux cmsghdr is {u64 len; i32 level; i32 type} with
        // 8-byte alignment; Darwin's is {u32 len; i32 level; i32 type}, 4-
        // byte aligned -- re-encode, translating guest fds <-> host fds.
        // SOL_SOCKET is 1 on Linux, 0xffff on Darwin; SCM_RIGHTS is 1 on both.
        struct LinuxCmsg { std::uint64_t len; std::int32_t level, type; };
        constexpr std::size_t kLHdr = sizeof(LinuxCmsg);
        auto lalign = [](std::size_t n) { return (n + 7) & ~std::size_t{7}; };
        std::vector<std::byte> hctl;
        std::vector<int> fds_out;                // guest fds being sent
        if (sending && m.control && m.controllen >= kLHdr) {
            auto ctl = ram.at(m.control, m.controllen);
            if (ctl.empty()) return -14;
            for (std::size_t off = 0; off + kLHdr <= ctl.size();) {
                LinuxCmsg c{};
                std::memcpy(&c, ctl.data() + off, kLHdr);
                if (c.len < kLHdr || off + c.len > ctl.size()) break;
                if (c.level == 1 && c.type == 1) {
                    const std::size_t n = (c.len - kLHdr) / sizeof(std::int32_t);
                    for (std::size_t i = 0; i < n; ++i) {
                        std::int32_t gfdx = 0;
                        std::memcpy(&gfdx, ctl.data() + off + kLHdr + i * 4, 4);
                        const int hx = host_fd(gfdx);
                        if (hx < 0) return -9;
                        // the receiver may map it at once: our unflushed
                        // copy-fallback stores to that file go first
                        sync_shared_of_file(hx);
                        fds_out.push_back(hx);
                    }
                }
                off += lalign(c.len);
            }
            if (!fds_out.empty()) {
                hctl.resize(CMSG_SPACE(fds_out.size() * sizeof(int)));
                auto* hc = reinterpret_cast<::cmsghdr*>(hctl.data());
                hc->cmsg_len = static_cast<socklen_t>(CMSG_LEN(fds_out.size() * sizeof(int)));
                hc->cmsg_level = SOL_SOCKET;
                hc->cmsg_type = SCM_RIGHTS;
                std::memcpy(CMSG_DATA(hc), fds_out.data(), fds_out.size() * sizeof(int));
                hm.msg_control = hctl.data();
                hm.msg_controllen = static_cast<socklen_t>(hctl.size());
            }
        } else if (!sending && m.control && m.controllen >= kLHdr) {
            // Room for as many fds as the guest's buffer could take (Linux
            // caps one message at SCM_MAX_FD = 253); a fixed 64 truncated a
            // 200-fd message.
            const std::size_t room = std::max<std::size_t>(m.controllen / 4, 253);
            hctl.resize(CMSG_SPACE(room * sizeof(int)));
            hm.msg_control = hctl.data();
            hm.msg_controllen = static_cast<socklen_t>(hctl.size());
        }

        if (!sending)
            if (const auto eof = seqpacket_recv_gate(h, (flags & 0x40) != 0)) {   // MSG_DONTWAIT
                if (*eof == 0) {               // end of stream: no name, no control, no flags
                    LinuxMsghdr out = m;
                    out.controllen = 0;
                    out.flags = 0;
                    if (m.name) out.namelen = 0;
                    if (!ram.put(msg_at, out)) return -14;
                }
                return *eof;
            }
        const auto n = sending
            ? ::sendmsg(h, &hm, net::msg_flags_to_darwin(flags))
            : ::recvmsg(h, &hm, net::msg_flags_to_darwin(flags));
        if (n < 0 && !sending && errno == ECONNRESET && net::is_seqpacket(h)) return 0;
        if (n < 0) return darwin::fail();
        if (sending && !fds_out.empty()) inflight::Holder::get().sent(fds_out);
        if (!sending) {
            if (m.name && !write_sockaddr(ss, m.name, msg_at + offsetof(LinuxMsghdr, namelen)))
                return -14;
            // Re-encode received SCM_RIGHTS into the guest's control buffer,
            // installing each received host fd as a new guest fd.
            std::vector<std::byte> lctl;
            const bool cloexec = (flags & 0x40000000) != 0;   // MSG_CMSG_CLOEXEC
            if (hm.msg_controllen > 0) {
                for (::cmsghdr* hc = CMSG_FIRSTHDR(&hm); hc; hc = CMSG_NXTHDR(&hm, hc)) {
                    if (hc->cmsg_level != SOL_SOCKET || hc->cmsg_type != SCM_RIGHTS) continue;
                    const std::size_t cnt = (hc->cmsg_len - CMSG_LEN(0)) / sizeof(int);
                    std::vector<std::int32_t> g(cnt);
                    for (std::size_t i = 0; i < cnt; ++i) {
                        int hx = -1;
                        std::memcpy(&hx, CMSG_DATA(hc) + i * sizeof(int), sizeof(int));
                        ::fcntl(hx, F_SETFD, FD_CLOEXEC);      // host side is always private
                        inflight::Holder::received(hx);
                        const int gx = proc_.with_fds([&](FdTable& t) { return t.install(hx, cloexec); });
                        if (gx < 0) { ::close(hx); g[i] = -1; } else g[i] = gx;
                    }
                    const std::size_t len = kLHdr + cnt * 4;
                    const std::size_t at = lctl.size();
                    lctl.resize(at + lalign(len));
                    LinuxCmsg c{len, 1, 1};
                    std::memcpy(lctl.data() + at, &c, kLHdr);
                    std::memcpy(lctl.data() + at + kLHdr, g.data(), cnt * 4);
                }
            }
            // SO_PASSCRED: every message carries the sender's ucred. Darwin
            // has no SCM_CREDENTIALS, so build it from the peer's pid (the
            // guest's single identity owns every process: uid/gid are ours).
            if (passcred_.count(sock_ino(h))) {
                pid_t hpid = 0;
                socklen_t pl = sizeof hpid;
                if (::getsockopt(h, SOL_LOCAL, LOCAL_PEERPID, &hpid, &pl) < 0) hpid = ::getpid();
                const auto ids = proc_.ids();
                const std::int32_t g = hpid == ::getpid() ? tgid_ : pids_.guest_of(hpid);
                const std::int32_t cred[3] = {g > 0 ? g : 1,
                                              static_cast<std::int32_t>(ids ? ids->uid : 0),
                                              static_cast<std::int32_t>(ids ? ids->gid : 0)};
                const std::size_t at = lctl.size();
                lctl.resize(at + lalign(kLHdr + sizeof cred));
                LinuxCmsg c{kLHdr + sizeof cred, 1, 2};          // SOL_SOCKET, SCM_CREDENTIALS
                std::memcpy(lctl.data() + at, &c, kLHdr);
                std::memcpy(lctl.data() + at + kLHdr, cred, sizeof cred);
            }
            std::int32_t mflags = 0;
            if (lctl.size() > m.controllen) { lctl.resize(m.controllen); mflags |= 0x8; }  // MSG_CTRUNC
            if (!lctl.empty()) {
                auto dst = ram.at(m.control, lctl.size());
                if (dst.empty()) return -14;
                std::memcpy(dst.data(), lctl.data(), lctl.size());
            }
            if (hm.msg_flags & MSG_TRUNC) mflags |= 0x20;
            m.controllen = lctl.size();
            m.flags = mflags;
            (void)ram.put(msg_at, m);
        }
        return n;
    }
    // Linux clock id -> Darwin clock id.
    //
    // The table matters more than it looks: id 5 is CLOCK_REALTIME_COARSE, a
    // WALL clock, and an earlier mapping sent it to CLOCK_MONOTONIC (time
    // since boot). gpg reads the wall clock through the coarse id, saw
    // ~1970, and rejected every key as "created 16088 days in the future" --
    // so `pacman-key --populate` could not sign the distro's keys.
    //
    // Darwin has no COARSE variants or BOOTTIME; the precise clock of the
    // same KIND is a correct substitute (coarse only promises lower cost,
    // never a different epoch). Negative ids are per-process/thread CPU
    // clocks encoded by glibc (clock_getcpuclockid); report this process.
    [[nodiscard]] static std::optional<::clockid_t> linux_clock_to_darwin(std::int64_t id) noexcept {
        switch (id) {
            case 0:  return CLOCK_REALTIME;            // REALTIME
            case 5:  return CLOCK_REALTIME;            // REALTIME_COARSE  (wall clock!)
            case 8:  return CLOCK_REALTIME;            // REALTIME_ALARM
            case 11: return CLOCK_REALTIME;            // TAI (leap offset ignored)
            case 1:  return CLOCK_MONOTONIC;           // MONOTONIC
            case 6:  return CLOCK_MONOTONIC;           // MONOTONIC_COARSE
            case 4:  return CLOCK_MONOTONIC_RAW;       // MONOTONIC_RAW
            case 7:  return CLOCK_MONOTONIC;           // BOOTTIME (Darwin's counts sleep too)
            case 9:  return CLOCK_MONOTONIC;           // BOOTTIME_ALARM
            case 2:  return CLOCK_PROCESS_CPUTIME_ID;  // PROCESS_CPUTIME_ID
            case 3:  return CLOCK_THREAD_CPUTIME_ID;   // THREAD_CPUTIME_ID
            default:
                if (id < 0) return CLOCK_PROCESS_CPUTIME_ID;   // CPUCLOCK encodings
                return std::nullopt;
        }
    }

    // The physical core this host thread is running on, from the ARM
    // TPIDRRO-free source Darwin exposes to user space.
    [[nodiscard]] static std::uint32_t current_cpu() noexcept {
        std::uint64_t mpidr = 0;
        // Darwin publishes the CPU number in the low bits of TPIDRRO_EL0's
        // shadow via the commpage; fall back to 0 if unavailable.
        __asm__ volatile("mrs %0, TPIDRRO_EL0" : "=r"(mpidr));
        return static_cast<std::uint32_t>(mpidr & 0x7);
    }

    // TimerSet speaks std::chrono; the guest speaks struct itimerval /
    // itimerspec. Two small converters keep that boundary in one place.
    [[nodiscard]] static LinuxItimerval to_itimerval(const TimerSet::Interval& i) {
        using namespace std::chrono;
        return {{duration_cast<seconds>(i.interval).count(),
                 duration_cast<microseconds>(i.interval % seconds{1}).count()},
                {duration_cast<seconds>(i.value).count(),
                 duration_cast<microseconds>(i.value % seconds{1}).count()}};
    }
    [[nodiscard]] static LinuxItimerspec to_itimerspec(const TimerSet::Interval& i) {
        using namespace std::chrono;
        return {{duration_cast<seconds>(i.interval).count(),
                 (i.interval % seconds{1}).count()},
                {duration_cast<seconds>(i.value).count(),
                 (i.value % seconds{1}).count()}};
    }

    // -- SysV IPC and POSIX message queues ----------------------------------
    // Darwin is a BSD, so it has all three SysV families with the same
    // semantics; only the ABI differs (see hvf_ipc.hpp). PostgreSQL, X11 and
    // `ipcs` all depend on these.
    [[nodiscard]] Maybe do_ipc(abi::Sysno sc) {
        using S = abi::Sysno;
        using namespace ipc;
        const GuestRam ram = machine_.ram();
        const std::uint64_t a0 = regs_.arg(0), a1 = regs_.arg(1),
                            a2 = regs_.arg(2), a3 = regs_.arg(3);
        switch (sc) {
            // -- Semaphores.
            case S::semget:
                return ::semget(static_cast<key_t>(a0), static_cast<int>(a1),
                                static_cast<int>(a2)) < 0
                           ? darwin::fail()
                           : ::semget(static_cast<key_t>(a0), static_cast<int>(a1),
                                      static_cast<int>(a2));
            case S::semop: case S::semtimedop: {
                // struct sembuf { unsigned short sem_num; short sem_op, sem_flg; }
                // is the same 6 bytes on both kernels. semtimedop's timeout
                // has no Darwin form, so a timed wait degrades to a blocking
                // one -- which is the behaviour on a kernel without it.
                constexpr std::uint64_t kMaxOps = 256;
                if (a2 == 0 || a2 > kMaxOps) return -22;
                std::vector<struct ::sembuf> ops(a2);
                for (std::uint64_t i = 0; i < a2; ++i) {
                    struct { std::uint16_t num; std::int16_t op, flg; } b{};
                    if (!ram.get(a1 + i * 6, b)) return -14;
                    ops[i] = {b.num, b.op, b.flg};
                }
                return ::semop(static_cast<int>(a0), ops.data(), ops.size()) < 0
                           ? darwin::fail() : 0;
            }
            case S::semctl: {
                const int cmd = static_cast<int>(a2);
                switch (cmd) {
                    case kIpcRmid:
                        return ::semctl(static_cast<int>(a0), 0, IPC_RMID) < 0
                                   ? darwin::fail() : 0;
                    case kGetVal: case kGetPid: case kGetNcnt: case kGetZcnt: {
                        const int dcmd = cmd == kGetVal ? GETVAL
                                       : cmd == kGetPid ? GETPID
                                       : cmd == kGetNcnt ? GETNCNT : GETZCNT;
                        const int rc = ::semctl(static_cast<int>(a0),
                                                static_cast<int>(a1), dcmd);
                        return rc < 0 ? darwin::fail() : rc;
                    }
                    case kSetVal: {
                        ::semun u{};
                        u.val = static_cast<int>(a3);
                        return ::semctl(static_cast<int>(a0), static_cast<int>(a1),
                                        SETVAL, u) < 0 ? darwin::fail() : 0;
                    }
                    case kIpcStat: case kSemStat: {
                        struct ::semid_ds ds{};
                        ::semun u{};
                        u.buf = &ds;
                        if (::semctl(static_cast<int>(a0), 0, IPC_STAT, u) < 0)
                            return darwin::fail();
                        LinuxSemidDs out{};
                        out.sem_perm = perm_to_linux(ds.sem_perm);
                        out.sem_otime = ds.sem_otime;
                        out.sem_ctime = ds.sem_ctime;
                        out.sem_nsems = ds.sem_nsems;
                        return ram.put(a3, out) ? 0 : -14;
                    }
                    default:
                        return -22;
                }
            }

            // -- Message queues.
            case S::msgget: {
                const int rc = ::msgget(static_cast<key_t>(a0), static_cast<int>(a1));
                return rc < 0 ? darwin::fail() : rc;
            }
            case S::msgsnd: {
                // The message is { long mtype; char mtext[]; } in guest RAM.
                auto win = ram.clamp(a1, a2 + sizeof(long));
                if (win.empty()) return -14;
                return ::msgsnd(static_cast<int>(a0), win.data(),
                                static_cast<std::size_t>(a2), static_cast<int>(a3)) < 0
                           ? darwin::fail() : 0;
            }
            case S::msgrcv: {
                auto win = ram.clamp(a1, a2 + sizeof(long));
                if (win.empty()) return -14;
                const auto n = ::msgrcv(static_cast<int>(a0), win.data(),
                                        static_cast<std::size_t>(a2),
                                        static_cast<long>(a3),
                                        static_cast<int>(regs_.arg(4)));
                return n < 0 ? darwin::fail() : n;
            }
            case S::msgctl: {
                const int cmd = static_cast<int>(a1);
                if (cmd == kIpcRmid)
                    return ::msgctl(static_cast<int>(a0), IPC_RMID, nullptr) < 0
                               ? darwin::fail() : 0;
                if (cmd == kIpcStat || cmd == kMsgStat) {
                    struct ::msqid_ds ds{};
                    if (::msgctl(static_cast<int>(a0), IPC_STAT, &ds) < 0)
                        return darwin::fail();
                    LinuxMsqidDs out{};
                    out.msg_perm = perm_to_linux(ds.msg_perm);
                    out.msg_stime = ds.msg_stime;
                    out.msg_rtime = ds.msg_rtime;
                    out.msg_ctime = ds.msg_ctime;
                    out.msg_cbytes = ds.msg_cbytes;
                    out.msg_qnum = ds.msg_qnum;
                    out.msg_qbytes = ds.msg_qbytes;
                    out.msg_lspid = ds.msg_lspid;
                    out.msg_lrpid = ds.msg_lrpid;
                    return ram.put(a2, out) ? 0 : -14;
                }
                return -22;
            }

            // -- Shared memory. shmat must return a GUEST address the guest
            //    can dereference, so a segment is allocated inside guest RAM
            //    (via the VMA map) and backed by a Darwin shm segment only
            //    for cross-process sharing of its CONTENTS.
            case S::shmget: {
                const int rc = ::shmget(static_cast<key_t>(a0),
                                        static_cast<std::size_t>(a1),
                                        static_cast<int>(a2));
                return rc < 0 ? darwin::fail() : rc;
            }
            case S::shmat: {
                struct ::shmid_ds ds{};
                if (::shmctl(static_cast<int>(a0), IPC_STAT, &ds) < 0)
                    return darwin::fail();
                // The segment's CONTENTS live in a named host shm object
                // (one per segment id) that every attach maps MAP_SHARED, so
                // a fork child's or another process's attach really shares
                // the parent's pages. (They used to be copied in at shmat and
                // out at shmdt, so concurrent attaches never saw each other.)
                // The Darwin segment stays the authority for ids, keys,
                // permissions and IPC_STAT; holding a host attach for the
                // guest's keeps its nattch/lpid/atime honest.
                const std::uint64_t hp = HvfMachine::host_page();
                const std::uint64_t span = (ds.shm_segsz + hp - 1) / hp * hp;
                const bool rdonly = (a2 & 010000) != 0;         // SHM_RDONLY
                const GuestProt prot = rdonly ? GuestProt::read : GuestProt::read | GuestProt::write;
                if (a1 % hp) return -22;                        // (SHM_RND unsupported)
                if (const int obj = sysv_shm_object(static_cast<int>(a0), span); obj >= 0) {
                    const std::uint64_t at = proc_.with_space([&](AddressSpace& sp) {
                        return sp.map(a1, span, prot, a1 != 0, /*anonymous=*/true, hp);
                    });
                    if (at == AddressSpace::kFail) { ::close(obj); return -12; }
                    const bool ok = add_backing(at, span, obj, 0);
                    ::close(obj);
                    if (ok) {
                        if (rdonly) set_pte_prot(at, span, prot);
                        else reset_pte_prot(at, span);
                        void* host = ::shmat(static_cast<int>(a0), nullptr, rdonly ? SHM_RDONLY : 0);
                        shm_attached_[at] = {static_cast<int>(a0),
                                             static_cast<std::uint64_t>(ds.shm_segsz), span,
                                             host == reinterpret_cast<void*>(-1) ? nullptr : host};
                        return static_cast<std::int64_t>(at);
                    }
                    proc_.with_space([&](AddressSpace& sp) { sp.unmap(at, span); return 0; });
                }
                const std::uint64_t len = AddressSpace::page_up(ds.shm_segsz);
                const std::uint64_t at = proc_.with_space([&](AddressSpace& sp) {
                    return sp.map(a1, len, GuestProt::read | GuestProt::write,
                                  a1 != 0, /*anonymous=*/true);
                });
                if (at == AddressSpace::kFail) return -12;
                // No host object (shm_open refused): copy the segment's
                // current contents in, and write changes back at shmdt.
                if (void* p = ::shmat(static_cast<int>(a0), nullptr, SHM_RDONLY);
                    p != reinterpret_cast<void*>(-1)) {
                    auto win = machine_.ram().at(at, ds.shm_segsz);
                    if (!win.empty()) std::memcpy(win.data(), p, ds.shm_segsz);
                    ::shmdt(p);
                }
                shm_attached_[at] = {static_cast<int>(a0),
                                     static_cast<std::uint64_t>(ds.shm_segsz), 0, nullptr};
                return static_cast<std::int64_t>(at);
            }
            case S::shmdt: {
                auto it = shm_attached_.find(a0);
                if (it == shm_attached_.end()) return -22;
                if (it->second.span) {                         // a shared backing
                    drop_backings(a0, it->second.span);
                    proc_.with_space([&](AddressSpace& sp) { sp.unmap(a0, it->second.span); return 0; });
                    if (it->second.host) ::shmdt(it->second.host);
                    shm_attached_.erase(it);
                    return 0;
                }
                // Publish our changes before detaching.
                if (void* p = ::shmat(it->second.id, nullptr, 0);
                    p != reinterpret_cast<void*>(-1)) {
                    auto win = machine_.ram().at(a0, it->second.size);
                    if (!win.empty()) std::memcpy(p, win.data(), it->second.size);
                    ::shmdt(p);
                }
                proc_.with_space([&](AddressSpace& sp) {
                    sp.unmap(a0, AddressSpace::page_up(it->second.size));
                });
                shm_attached_.erase(it);
                return 0;
            }
            case S::shmctl: {
                const int cmd = static_cast<int>(a1);
                if (cmd == kIpcRmid) {
                    if (::shmctl(static_cast<int>(a0), IPC_RMID, nullptr) < 0)
                        return darwin::fail();
                    // Live attaches keep their mapping of the object; a new
                    // segment that reuses the id must start from zeros.
                    ::shm_unlink(sysv_shm_name(static_cast<int>(a0)).c_str());
                    return 0;
                }
                if (cmd == kIpcStat || cmd == kShmStat) {
                    struct ::shmid_ds ds{};
                    if (::shmctl(static_cast<int>(a0), IPC_STAT, &ds) < 0)
                        return darwin::fail();
                    LinuxShmidDs out{};
                    out.shm_perm = perm_to_linux(ds.shm_perm);
                    out.shm_segsz = ds.shm_segsz;
                    out.shm_atime = ds.shm_atime;
                    out.shm_dtime = ds.shm_dtime;
                    out.shm_ctime = ds.shm_ctime;
                    out.shm_cpid = ds.shm_cpid;
                    out.shm_lpid = ds.shm_lpid;
                    out.shm_nattch = ds.shm_nattch;
                    return ram.put(a2, out) ? 0 : -14;
                }
                return -22;
            }

            default:
                return std::nullopt;
        }
    }

    [[nodiscard]] Maybe do_signal(abi::Sysno sc) {
        using S = abi::Sysno;
        const std::uint64_t a0 = regs_.arg(0), a1 = regs_.arg(1),
                            a2 = regs_.arg(2), a3 = regs_.arg(3);
        const GuestRam ram = machine_.ram();
        switch (sc) {
            case S::rt_sigaction: {
                // rt_sigaction(sig, act*, oact*, sigsetsize)
                const int s = static_cast<int>(a0);
                if (s < 1 || s > kLinuxNsig || a3 != 8) return -22;
                if (a2 && !ram.put(a2, proc_.with_signals([&](SignalDispositions& t) { return t.get(s); }))) return -14;
                if (!a1) return 0;
                if (s == 9 || s == 19) return -22;              // KILL/STOP fixed
                LinuxSigaction act{};
                if (!ram.get(a1, act)) return -14;
                if (!proc_.with_signals([&](SignalDispositions& t) { return t.set(s, act); })) return -22;
                // Catch the host signal only while the guest has a handler,
                // ignores it, or BLOCKS it (then it must wait as pending);
                // otherwise leave the host default so a terminal Ctrl-C
                // kills us exactly like it kills a process.
                route_host_signal(s, act.handler != 0 || (task_.sig_mask & sigbit(s)));
                if (act.handler == 1) {                          // SIG_IGN
                    const int hs = signal_from_linux(s);
                    if (hs > 0 && hs != SIGKILL && hs != SIGSTOP) ::signal(hs, SIG_IGN);
                }
                return 0;
            }
            case S::rt_sigprocmask: {
                // rt_sigprocmask(how, set*, oset*, sigsetsize)
                if (a3 != 8) return -22;
                if (a2 && !ram.put(a2, task_.sig_mask)) return -14;
                if (!a1) return 0;
                std::uint64_t set = 0;
                if (!ram.get(a1, set)) return -14;
                set &= ~(sigbit(9) | sigbit(19));               // never blockable
                const std::uint64_t before = task_.sig_mask;
                switch (a0) {
                    case 0: task_.sig_mask |= set;  break;               // SIG_BLOCK
                    case 1: task_.sig_mask &= ~set; break;               // SIG_UNBLOCK
                    case 2: task_.sig_mask = set;   break;               // SIG_SETMASK
                    default: return -22;
                }
                // A BLOCKED signal must become pending, not act: with a
                // SIG_DFL disposition the host default would kill (or stop)
                // us the moment one arrived -- sigwait/sigtimedwait/signalfd
                // never saw it. So the host catches every signal the guest
                // blocks, and gets its default back when unblocked with no
                // handler (delivery then applies the guest's default).
                if (const std::uint64_t changed = before ^ task_.sig_mask) {
                    for (int s = 1; s <= kLinuxNsig; ++s) {
                        if (!(changed & sigbit(s)) || s == 9 || s == 19) continue;
                        const auto act = proc_.with_signals([&](SignalDispositions& t) { return t.get(s); });
                        if (act.handler != 0) continue;                  // caught or ignored already
                        const bool blocked = (task_.sig_mask & sigbit(s)) != 0;
                        // unblocked SIG_DFL: back to the host default -- but
                        // a default-IGNORED one (SIGCHLD, SIGWINCH...) stays
                        // caught: the host default would just drop it, and
                        // catching it costs nothing
                        if (!blocked && default_action(s) == Default::ignore) continue;
                        route_host_signal(s, blocked);
                    }
                }
                return 0;
            }
            case S::rt_sigpending:
                return ram.put(a0, std::uint64_t{
                    g_pending.bits.load(std::memory_order_relaxed) & task_.sig_mask}) ? 0 : -14;
            case S::rt_sigreturn:
                return do_sigreturn();
            case S::sigaltstack: {
                // sigaltstack(ss*, oss*): record it; delivery honours SA_ONSTACK.
                if (a1 && !ram.put(a1, task_.alt_stack)) return -14;
                if (a0) {
                    LinuxStack ss{};
                    if (!ram.get(a0, ss)) return -14;
                    task_.alt_stack = ss;
                }
                return 0;
            }
            case S::rt_sigsuspend: {
                // Replace the blocked mask, then WAIT until a signal we will
                // actually deliver becomes pending.
                //
                // The subtlety: this must genuinely block. A spin that keeps
                // returning EINTR turns `timeout 1 sleep 5` -- which loops
                // wait4(WNOHANG) + sigsuspend -- into a busy loop that burns
                // a core and never lets the alarm fire. Sleep on a condition
                // variable the signal path notifies instead, so the thread is
                // genuinely idle and wakes the instant a signal arrives.
                std::uint64_t tmp = 0;
                if (!ram.get(a0, tmp)) return -14;
                const std::uint64_t saved = task_.sig_mask;
                task_.sig_mask = tmp & ~(sigbit(9) | sigbit(19));
                g_pending.wait_for_signal(~task_.sig_mask);
                task_.suspend_restore = saved;
                return -4;                                       // EINTR, as Linux
            }
            default:
                return std::nullopt;
        }
    }

    // Deliver at most one unblocked pending signal by building an rt_sigframe
    // on the guest stack and redirecting the vCPU into the handler. Returns
    // true if the guest's state changed (a handler was entered, or it died).
    [[nodiscard]] bool deliver_pending() {
        drain_mail();
        feed_signalfds();
        // Signals pending for this thread specifically (tgkill) plus the
        // process-wide set (kill).
        const std::uint64_t pending = g_pending.bits.load(std::memory_order_relaxed)
                                    | task_.pending.load(std::memory_order_relaxed);
        const std::uint64_t ready = pending & ~task_.sig_mask;
        if (!ready) {
            // Nothing deliverable. If sigsuspend replaced the mask and no
            // signal arrived, restore it now -- but ONLY now: restoring
            // before this test would re-block the very signal sigsuspend
            // was waiting for, so the handler would never run and
            // `timeout 1 sleep 5` would spin forever.
            if (task_.suspend_restore) {
                task_.sig_mask = *task_.suspend_restore;
                task_.suspend_restore.reset();
            }
            return false;
        }
        int s = std::countr_zero(ready) + 1;
        PendingSignals::Info info{s, 0, 0, 0};
        if (task_.pending.load(std::memory_order_relaxed) & sigbit(s)) {
            task_.pending.fetch_and(~sigbit(s), std::memory_order_relaxed);   // thread-directed
        } else if (auto t = g_pending.take(sigbit(s))) {
            info = *t;
        }
        s = info.signo;
        // Traced: every signal (but SIGKILL) first becomes a signal-delivery
        // stop the tracer sees in wait; it decides what is delivered by the
        // signal it passes to PTRACE_CONT/SYSCALL (0: suppressed).
        if (s != 9 && traced() && !injecting_) {
            const std::int32_t wst = 0x7f | (s << 8);
            auto c = cpu_.save();
            publish_fp(c);
            std::uint64_t pub[34]{}, back[34]{};
            for (int i = 0; i < 31; ++i) pub[i] = c.x[i];
            pub[31] = c.sp_el0; pub[32] = c.pc; pub[33] = c.cpsr;
            const auto r = group_trace_stop(wst, pub, back);
            syscall_stops_ = r.cmd == 24;
            if (r.cmd == 8) kill_with(9);
            if (r.regs_changed) {
                for (int i = 0; i < 31; ++i) c.x[i] = back[i];
                c.sp_el0 = back[31]; c.pc = back[32];
                cpu_.load(c);
            }
            if (r.sig <= 0 || !traced()) return true;            // the tracer swallowed it
            s = r.sig;                                           // (or replaced it)
            injecting_ = true;
            struct Done { bool& f; ~Done() { f = false; } } done{injecting_};
            if (s == 19) { ::raise(SIGSTOP); return true; }      // a real stop, now untraced-style
        }
        // The sigsuspend mask covered exactly this delivery; the handler
        // runs with it, and the saved mask is what sigreturn restores.
        if (task_.suspend_restore) {
            task_.sig_mask = *task_.suspend_restore;
            task_.suspend_restore.reset();
        }
        LinuxSigaction act = proc_.with_signals([&](SignalDispositions& t) { return t.get(s); });

        if (act.handler == 1) return false;                      // SIG_IGN
        if (act.handler == 0 && is_namespace_init()) return false;  // init: SIG_DFL discarded
        if (act.handler == 0) {                                  // SIG_DFL
            switch (default_action(s)) {
                case Default::ignore: case Default::cont: return false;
                case Default::stop: {
                    // Stop BY the signal (SIGTSTP/SIGTTIN/SIGTTOU, not a
                    // stand-in SIGSTOP), so the parent's WSTOPSIG names it --
                    // shells print "Stopped (tty input)" from exactly that.
                    // Our host handler would catch it, so drop to SIG_DFL
                    // and unblock it just for the raise.
                    const int hs = signal_from_linux(s);
                    if (hs == SIGSTOP || hs <= 0) { ::raise(SIGSTOP); return false; }
                    struct ::sigaction dfl{}, old{};
                    dfl.sa_handler = SIG_DFL;
                    sigemptyset(&dfl.sa_mask);
                    ::sigaction(hs, &dfl, &old);
                    sigset_t m, om;
                    sigemptyset(&m); sigaddset(&m, hs);
                    ::pthread_sigmask(SIG_UNBLOCK, &m, &om);
                    ::raise(hs);                                 // stops here until SIGCONT
                    ::pthread_sigmask(SIG_SETMASK, &om, nullptr);
                    ::sigaction(hs, &old, nullptr);
                    return false;
                }
                case Default::term: case Default::core:
                    // Die BY the signal so the parent's wait sees WIFSIGNALED.
                    route_host_signal(s, false);
                    std::fflush(nullptr);
                    ::raise(signal_from_linux(s));
                    exited_ = true;                              // if it was masked
                    code_ = 128 + s;
                    return true;
            }
        }

        // -- Build the frame. The interrupted state is the vCPU's CURRENT
        // state: we are between guest instructions (after a syscall's result
        // was written, or after a kick out of hv_vcpu_run).
        const HvfCpu::CpuState cpu = cpu_.save();
        std::uint64_t sp = cpu.sp_el0;
        if ((act.flags & sigflag::kOnstack) && task_.alt_stack.ss_size &&
            !(sp > task_.alt_stack.ss_sp && sp <= task_.alt_stack.ss_sp + task_.alt_stack.ss_size))
            sp = task_.alt_stack.ss_sp + task_.alt_stack.ss_size;
        // Stack layout, top to bottom:  [trampoline (16)] [rt_sigframe] <- sp
        // rt_sigreturn finds the frame at the SP the handler returns with,
        // which is exactly where we entered it -- so the frame must be the
        // LOWEST thing pushed. (Pushing the trampoline after the frame put
        // it at sp, and sigreturn read the trampoline as a ucontext: PC 0.)
        std::uint64_t ret = act.restorer;
        // No SA_RESTORER (Go on arm64): return through the vDSO page's
        // rt_sigreturn, as Linux does. Code written onto the stack was
        // executed by THIS vCPU only after a cache publish; other threads'
        // stacks never saw one and faulted (instruction abort at the
        // trampoline) -- every Go program with signals died that way.
        if (!(act.flags & sigflag::kRestorer) || !ret) ret = vdso::sigreturn_addr(machine_.mem_size());
        sp = (sp - sizeof(RtSigframe)) & ~std::uint64_t{15};
        const std::uint64_t frame_at = sp;

        RtSigframe frame{};
        frame.info.si_signo = s;
        frame.info.si_code = info.code;                          // SI_USER / SI_QUEUE / ...
        frame.info.si_pid = info.pid;
        frame.info.si_uid = static_cast<std::int32_t>(proc_.ids() ? proc_.ids()->uid : 0);
        frame.uc.uc_stack = task_.alt_stack;
        frame.uc.uc_sigmask = task_.sig_mask;
        auto& mc = frame.uc.uc_mcontext;
        std::memcpy(mc.regs, cpu.x, sizeof mc.regs);
        mc.sp = cpu.sp_el0;
        mc.pc = cpu.pc;
        mc.pstate = cpu.cpsr;
        FpsimdContext fp{};
        fp.fpsr = static_cast<std::uint32_t>(cpu.fpsr);
        fp.fpcr = static_cast<std::uint32_t>(cpu.fpcr);
        std::memcpy(fp.vregs, cpu.q, sizeof fp.vregs);
        std::memcpy(mc.reserved, &fp, sizeof fp);                // then a zero terminator

        if (!machine_.ram().put(frame_at, frame)) { kill_with(11); return true; }

        // Enter the handler: x0 = signo, x1 = &info, x2 = &uc, lr = restorer.
        HvfCpu::CpuState h = cpu;
        h.x[0] = static_cast<std::uint64_t>(s);
        h.x[1] = frame_at + offsetof(RtSigframe, info);
        h.x[2] = frame_at + offsetof(RtSigframe, uc);
        h.x[30] = ret;
        h.sp_el0 = sp;
        h.pc = act.handler;
        h.cpsr = 0;
        cpu_.load(h);

        task_.sig_mask |= act.mask;
        if (!(act.flags & sigflag::kNodefer)) task_.sig_mask |= sigbit(s);
        if (act.flags & sigflag::kResethand) { act = {}; route_host_signal(s, false); }
        return true;
    }

    // rt_sigreturn: restore the frame the handler was entered with. The
    // handler may have MODIFIED it (that's how siglongjmp-free coroutine
    // libraries and some JITs work), so read it back from guest memory.
    [[nodiscard]] std::int64_t do_sigreturn() {
        RtSigframe frame{};
        if (!machine_.ram().get(cpu_.save().sp_el0, frame)) { kill_with(11); return 0; }
        HvfCpu::CpuState c = cpu_.save();
        const auto& mc = frame.uc.uc_mcontext;
        std::memcpy(c.x, mc.regs, sizeof c.x);
        c.sp_el0 = mc.sp;
        c.pc = mc.pc;
        c.cpsr = mc.pstate & 0xf0000000;                         // NZCV only: stay EL0
        FpsimdContext fp{};
        std::memcpy(&fp, mc.reserved, sizeof fp);
        if (fp.magic == 0x46508001) {
            c.fpsr = fp.fpsr;
            c.fpcr = fp.fpcr;
            std::memcpy(c.q, fp.vregs, sizeof c.q);
        }
        cpu_.load(c);
        task_.sig_mask = frame.uc.uc_sigmask & ~(sigbit(9) | sigbit(19));
        task_.in_sigreturn = true;           // resume() must not clobber x0/PC
        return 0;
    }

    void kill_with(int linux_sig) {
        if (std::getenv("LINUXITY_DEBUG"))
            std::fprintf(stderr, "linuxity: guest pid %d killed by signal %d\n", tgid_, linux_sig);
        route_host_signal(linux_sig, false);
        std::fflush(nullptr);
        // Dying by SIGSEGV/SIGABRT/... is the GUEST's death; without this
        // the host's crash reporter would file (and take time writing) a
        // report for linuxity itself. Unhooking the task's crash exception
        // ports leaves the signal -- and the wait status -- untouched.
        (void)::task_set_exception_ports(::mach_task_self(),
                                         EXC_MASK_CRASH | EXC_MASK_CORPSE_NOTIFY,
                                         MACH_PORT_NULL, EXCEPTION_DEFAULT, 0);
        {
            // the host thread may have it blocked (a tty shield): unblock
            sigset_t one;
            sigemptyset(&one);
            sigaddset(&one, signal_from_linux(linux_sig));
            ::pthread_sigmask(SIG_UNBLOCK, &one, nullptr);
        }
        pids_.reparent_children_of(tgid_);
        pids_.post_exit(tgid_, linux_sig & 0x7f);
        release_parent_from_tty_drain();
        ::raise(signal_from_linux(linux_sig));
        exited_ = true;
        code_ = 128 + linux_sig;
    }

    // vfork(2) ordering: block the parent until the child has exec'd or
    // exited. The child signals "exec'd" through the shared pid table (it
    // flips its slot's exec flag); exit is observed with a non-reaping
    // waitid(WNOWAIT), so the zombie stays for the parent's real wait4.
    void wait_for_exec(std::int32_t child) {
        auto host = pids_.host_of(child);
        if (!host) return;
        for (int spin = 0;; ++spin) {
            if (pids_.has_execed(child)) return;
            siginfo_t si{};
            if (::waitid(P_PID, static_cast<id_t>(*host), &si,
                         WEXITED | WNOHANG | WNOWAIT) == 0 && si.si_pid == *host)
                return;
            ::usleep(spin < 100 ? 50 : 500);
        }
    }

    // -- Process lifecycle: fork, exec, wait, signals ------------------------
    //
    // A guest process is a host process. The host kernel does the hard parts
    // (COW, scheduling, reaping); we translate numbering and flags.
    [[nodiscard]] Maybe do_lifecycle(abi::Sysno sc) {
        using S = abi::Sysno;
        const std::uint64_t a0 = regs_.arg(0), a1 = regs_.arg(1),
                            a2 = regs_.arg(2), a3 = regs_.arg(3);
        switch (sc) {
            // clone(flags, stack, ptid, tls, ctid). glibc's fork() is clone
            // with SIGCHLD and no CLONE_VM; that we implement exactly. A
            // clone that SHARES the address space (a pthread) needs a second
            // vCPU over the same RAM, which is a separate, larger feature --
            // refuse it honestly (EAGAIN is what pthread_create reports when
            // a thread can't be made, and callers handle it).
            case S::clone: {
                const CloneRequest req{a0, a1, a2, a3, regs_.arg(4)};
                if (req.is_thread()) return do_clone_thread(req);
                const std::int64_t child = do_fork(req);
                // vfork: the parent must not run until the child has exec'd
                // or exited. posix_spawn reads an error the child writes
                // into what it believes is shared memory; waiting for exec
                // keeps the observable ordering identical.
                if (req.is_vfork() && child > 0)
                    wait_for_exec(static_cast<std::int32_t>(child));
                return child;
            }
            case S::clone3: return -38;     // glibc falls back to clone

            case S::wait4:  return do_wait4(static_cast<std::int32_t>(a0), a1,
                                            static_cast<int>(a2), a3);

            case S::kill: case S::tkill: case S::tgkill: {
                // One implementation, in deliver_signal: it keeps group and
                // broadcast signals inside the guest's process tree instead
                // of letting them reach linuxity's host process group.
                const bool tg = sc == S::tgkill;
                const auto target = static_cast<std::int32_t>(tg ? a1 : a0);
                const auto sig = static_cast<std::int32_t>(tg ? a2 : a1);
                // A thread of this process (another than the caller): the
                // signal is that thread's alone (ProcessState::signal_thread).
                if (sc != S::kill && target != task_.tid && target != tgid_ && target > 0) {
                    if (sig < 0 || sig > kLinuxNsig) return -22;
                    if (tg && static_cast<std::int32_t>(a0) != tgid_) return deliver_signal(target, sig);
                    if (sig != 9 && sig != 19 && proc_.signal_thread(target, sig)) return 0;
                }
                return deliver_signal(target, sig);
            }

            // Identity: pid/tid/ppid are this backend's own task facts (the
            // shared answers in abi/identity.hpp). The CREDENTIAL calls are
            // not here: the portable dispatcher owns them (abi/creds.hpp),
            // and ig_after_dispatch republishes them for the in-guest table.
            case S::getpid: case S::gettid: case S::getppid:
                if (in_child_pidns_) return std::nullopt;        // the core's local numbers
                if (auto a = abi::identity_answer(sc, task_identity()))
                    return *a;
                return -38;                                  // ENOSYS

            // -- Process groups and sessions --------------------------------
            // Every guest process is a real host process, so the HOST
            // kernel's groups and sessions are the one truth -- the same
            // ones the terminal driver uses to deliver ^C/^Z and to stop a
            // background reader. Keeping a second copy in the shared table
            // made getpgrp (table) and tcgetpgrp (host) disagree whenever the
            // two calls of a setpgid race (parent and child each set it, as
            // POSIX shells do) -- a job spun forever waiting to be in the
            // foreground. The table only translates pids (a group id is its
            // leader's pid); its pgid/sid fields are a published copy for
            // other processes' /proc.
            case S::setpgid: {
                const std::int32_t pid = a0 ? static_cast<std::int32_t>(a0) : task_.tid;
                const std::int32_t pgid = a1 ? static_cast<std::int32_t>(a1) : pid;
                const auto hp = host_pid_of(pid);
                const auto hg = pgid == pid ? hp : host_pid_of(pgid);
                if (!hp) return -3;                                  // ESRCH
                if (!hg) return -1;                                  // EPERM: no such group
                if (::setpgid(*hp, *hg) < 0) {
                    // Darwin: EACCES for a child that has exec'd, and every
                    // HVF child has (on the host) -- but the GUEST child has
                    // not unless execed() says so. Then the child moves
                    // itself: post the group, kick it, wait until it took it.
                    if (errno != EACCES || pid == task_.tid || pids_.has_execed(pid)) return darwin::fail();
                    // Already there (the child set its own group first, as
                    // a job-control child does): nothing to do, as on Linux.
                    if (::getpgid(*hp) == *hg) { pids_.set_pgid(pid, pgid); return 0; }
                    pids_.post_pgid(pid, pgid);
                    // Kick it only once it can take a kick: before its first
                    // trap it is still starting up (SIGEMT's default kills),
                    // and it reads the post at that first trap anyway.
                    if (pids_.ready(pid)) (void)::kill(*hp, kKickSignal);
                    // until it took it, or is in that group by its own hand,
                    // or has died: getpgid fails for a zombie on Darwin, but
                    // Linux still lets a parent set an unreaped child's
                    // group, so a gone child is success (its group no longer
                    // matters to anyone).
                    while (pids_.pgid_posted(pid) && ::getpgid(*hp) > 0 && ::getpgid(*hp) != *hg)
                        ::usleep(200);
                    (void)pids_.take_pgid(pid);
                    const pid_t now = ::getpgid(*hp);
                    if (now > 0 && now != *hg) return -1;
                }
                pids_.set_pgid(pid, pgid);
                return 0;
            }
            case S::getpgid: {
                const std::int32_t pid = a0 ? static_cast<std::int32_t>(a0) : task_.tid;
                const auto hp = host_pid_of(pid);
                if (!hp) return -3;
                const pid_t g = ::getpgid(*hp);
                return g < 0 ? darwin::fail() : guest_pid_of(g);
            }
            case S::getpgrp:
                return guest_pid_of(::getpgrp());
            case S::setsid: {
                // Linux: EPERM if the caller already leads a process group.
                const pid_t s = ::setsid();
                if (s < 0) return darwin::fail();
                pids_.set_sid(task_.tid, task_.tid);
                pids_.set_pgid(task_.tid, task_.tid);
                return task_.tid;
            }
            case S::getsid: {
                const std::int32_t pid = a0 ? static_cast<std::int32_t>(a0) : task_.tid;
                const auto hp = host_pid_of(pid);
                if (!hp) return -3;
                const pid_t s = ::getsid(*hp);
                return s < 0 ? darwin::fail() : guest_pid_of(s);
            }
            default:                         return std::nullopt;
        }
    }

    // A host pointer to a 4-byte guest word, for the futex primitives.
    // Guest RAM is a shared mapping, so this address is valid in every
    // thread AND every forked process -- which is what makes a shared
    // (non-private) futex work across a guest's whole process tree.
    [[nodiscard]] void* futex_ptr(std::uint64_t gaddr) const noexcept {
        if (gaddr % 4) return nullptr;                   // Linux requires 4-byte alignment
        auto win = machine_.ram().at(gaddr, 4);
        return win.empty() ? nullptr : win.data();
    }

    // clone(CLONE_VM|CLONE_THREAD|...): a new thread in THIS process.
    //
    // The new thread gets a host thread of its own, which creates its own
    // vCPU over the same guest RAM -- so guest threads are scheduled by XNU
    // across the physical cores and genuinely run in parallel. Everything
    // the Linux flags say is shared (address space, fd table, signal
    // dispositions, pid) lives in ProcessState; everything per-thread
    // (stack, TLS, tid, blocked mask) is the new TaskState.
    [[nodiscard]] std::int64_t do_clone_thread(const CloneRequest& req) {
        // A second thread means gettid is no longer a process constant, and
        // the in-guest table can't tell threads apart: give it back to the
        // trap path, for every thread, permanently.
        threaded_ = true;
        machine_.clear_guest_answer(178);
        if (!spawn_thread_) return -38;
        if (!req.stack) return -22;                      // a thread needs a stack
        // A thread's tid lives in the SAME number space as every pid in the
        // guest (Linux: tids and pids are one namespace, and a process's pid
        // IS its main thread's tid). So it is allocated from the SHARED pid
        // table, never from a per-process counter.
        //
        // A per-process counter starting at 1 is exactly the bug this
        // replaces: a fork child (pid 2) handed its first thread tid 1 --
        // the PARENT's pid -- and tid 2 -- its OWN pid. A later
        // tgkill/exit/futex aimed at "tid 1" then hit the wrong task, and
        // `pacman -Sy` was killed by a SIGTERM no guest had sent.
        const std::int32_t tid = pids_.allocate(::getpid());
        if (tid < 0) return -11;                         // EAGAIN: namespace full
        pids_.set_group(tid, tgid_);
        inherit_sched(task_.tid, tid);

        // The child resumes at the same PC as the parent (right after the
        // svc) with x0 = 0 and its own stack/TLS -- exactly what the kernel
        // hands a cloned thread.
        ThreadStart start;
        start.cpu = cpu_.save();
        start.cpu.x[0] = 0;
        start.cpu.pc = regs_.elr;
        start.cpu.cpsr = regs_.spsr;
        start.cpu.sp_el0 = req.stack;
        if (req.flags & clone_flag::settls) start.cpu.tpidr_el0 = req.tls;
        start.tid = tid;
        start.tgid = tgid_;                     // same process, new thread
        start.sig_mask = task_.sig_mask;        // inherited, per POSIX
        start.clear_child_tid =
            (req.flags & clone_flag::child_cleartid) ? req.child_tid_addr : 0;

        if (req.flags & clone_flag::child_settid)
            (void)machine_.ram().put(req.child_tid_addr, std::int32_t{tid});
        if (req.flags & clone_flag::parent_settid)
            (void)machine_.ram().put(req.parent_tid_addr, std::int32_t{tid});
        // The new thread reports its vCPU before running a single guest
        // instruction; no vCPU, no thread: EAGAIN.
        auto started = start.started->get_future();
        bool ok = spawn_thread_(std::move(start));
        if (ok) {
            try { ok = started.get(); } catch (const std::future_error&) { ok = false; }
        }
        if (!ok) {
            pids_.release(tid);
            return -11;                                   // EAGAIN
        }
        return tid;
    }

    // Guest fork, the macOS way (see runtime/darwin/fork.hpp for why fork(2) of
    // linuxity itself is not an option). The parent:
    //   1. pre-allocates the child's GUEST pid (so the return value is known
    //      before the child exists -- no race, no spinning),
    //   2. serializes everything that isn't RAM into a ForkImage,
    //   3. hands RAM (COW snapshot) + image to the embedder's spawn hook,
    //      which starts a fresh linuxity that resumes the guest with x0 = 0.
    [[nodiscard]] std::int64_t do_fork(const CloneRequest& req) {
        if (!pids_.valid() || !spawn_) return -38;
        // The child is another process: anything it maps from a file must
        // see our MAP_SHARED stores, so the copy-fallback ones go to their
        // files now (kept mapped). Firefox fills a sealed memfd, forks its
        // helpers and hands them the fd; they read zeros otherwise and die
        // in MOZ_RELEASE_ASSERT(GetHeader().mMagic == kSharedStringMapMagic).
        sync_shared(0, ~std::uint64_t{0} >> 1, /*drop=*/false);
        const auto fstart = std::chrono::steady_clock::now();
        const std::int32_t child = pids_.allocate(0);   // placeholder host pid
        if (child < 0) return -11;                       // EAGAIN
        inherit_sched(task_.tid, child);

        ForkImage img;
        img.cpu = cpu_.save();
        img.cpu.x[0] = 0;                                // fork() returns 0 in the child
        img.cpu.pc = regs_.elr;                          // resume after the svc
        img.cpu.cpsr = regs_.spsr;
        if (req.stack) img.cpu.sp_el0 = req.stack;
        if (req.flags & clone_flag::settls) img.cpu.tpidr_el0 = req.tls;
        img.self = child;
        img.parent = task_.tid;
        img.child_settid =
            (req.flags & clone_flag::child_settid) ? req.child_tid_addr : 0;
        img.clear_child_tid =
            (req.flags & clone_flag::child_cleartid) ? req.child_tid_addr : 0;
        img.umask = proc_.umask.load(std::memory_order_relaxed);
        img.sig_mask = task_.sig_mask;
        img.altstack = task_.alt_stack;
        img.rlimits = proc_.rlimits;
        img.environ = proc_.environ();
        img.auxv = proc_.auxv();
        img.cmdline = proc_.cmdline();
        proc_.with_names([&](auto& v) {
            for (const auto& r : v)
                img.range_names += std::to_string(r.begin) + " " + std::to_string(r.end) + " " +
                                   r.name + "\n";
            return 0;
        });
        proc_.with_space([&](AddressSpace& sp) {
            img.vmas = sp.vmas();
            img.brk = sp.brk();
            img.arena = sp.arena();
        });
        // What the child inherits must stay what it is until spawn_ is done:
        // the open files are held (keep_files) so a sibling thread's close()
        // can't free a host fd number under posix_spawn (it failed EBADF and
        // Firefox's fork() saw EAGAIN), and the mmap lock keeps munmap from
        // closing a shared backing's fd. No duplicates: on macOS closing
        // any fd of a file drops the process's POSIX locks on it.
        const auto mm_lock = proc_.mmap_lock();
        // The memory the child gets: the address space as of NOW, under the
        // lock, so no sibling's mmap/munmap lands between choosing the
        // extents and the snapshot the forker takes of them.
        img.extents = fork_extents();
        if (std::getenv("LINUXITY_PROFILE_FORK"))
            std::fprintf(stderr, "[do_fork] extents %zu, %lld us since start\n", img.extents.size(),
                         static_cast<long long>(std::chrono::duration_cast<std::chrono::microseconds>(
                             std::chrono::steady_clock::now() - fstart).count()));
        std::vector<std::shared_ptr<HostFd>> keep_files;
        {
            auto ex = proc_.with_fds([&](FdTable& t) { return t.export_table(); });
            img.fds = std::move(ex.entries);
            img.fd_hosts = std::move(ex.host_fds);
            keep_files = std::move(ex.keep);
        }
        // Shared backings ride as extra fd groups after the table's own: the
        // child maps the SAME objects, so writes on either side are seen by
        // the other, as MAP_SHARED promises across fork.
        proc_.with_backings([&](auto& v) {
            for (const auto& b : v) {
                img.backings.push_back({b.at, b.len, b.off, static_cast<std::int32_t>(img.fd_hosts.size())});
                img.fd_hosts.push_back(b.fd);
            }
            return 0;
        });
        proc_.with_signals([&](SignalDispositions& d) {
            img.sig_actions = d.table();
        });

        std::fflush(nullptr);
        static const bool fprof = std::getenv("LINUXITY_PROFILE_FORK") != nullptr;
        const auto f0 = std::chrono::steady_clock::now();
        const pid_t host = spawn_(img);
        if (fprof) std::fprintf(stderr, "[do_fork] spawn_ %lld us\n",
            static_cast<long long>(std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::steady_clock::now() - f0).count()));
        if (host < 0) { pids_.release(child); return -11; }
        pids_.bind(child, host);
        // A forked child inherits its parent's process group and session,
        // which is what makes a shell's pipeline one killable unit.
        pids_.set_pgid(child, pids_.pgid_of(task_.tid));
        pids_.set_sid(child, pids_.sid_of(task_.tid));
        pids_.set_exe(child, pids_.exe_of(task_.tid));   // same image until it execs
        pids_.set_comm(child, pids_.comm_of(task_.tid));
        pids_.set_ppid(child, task_.tid);
        if (req.flags & clone_flag::parent_settid)
            (void)machine_.ram().put(req.parent_tid_addr, std::int32_t{child});
        children_.push_back({child, host});
        if (fprof) std::fprintf(stderr, "[do_fork] total %lld us\n",
            static_cast<long long>(std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::steady_clock::now() - fstart).count()));
        return child;
    }

public:
    // Everything a fork child needs that isn't guest RAM. Plain data: the
    // embedder serializes it into the handoff message.
    struct ForkImage {
        HvfCpu::CpuState cpu{};
        std::int32_t self{}, parent{};
        std::uint64_t child_settid{}, clear_child_tid{};
        std::uint32_t umask{022};
        std::vector<Vma> vmas;
        std::uint64_t brk{};
        AddressSpace::Arena arena{};
        std::vector<FdTable::Exported> fds;
        std::vector<int> fd_hosts;        // parent-side host fd per open-file group
        SignalDispositions::Table sig_actions{};
        std::uint64_t sig_mask{};
        LinuxStack altstack{};
        std::string namespace_state;    // Kernel::export_fork: creds, cwd, fd paths
        std::array<ProcessState::Rlim, 16> rlimits{};
        std::string environ;            // /proc/<pid>/environ, until exec
        std::string auxv;               // /proc/<pid>/auxv, until exec
        std::string cmdline;            // /proc/<pid>/cmdline, until exec
        std::string range_names;        // "begin end name\n"..., for maps
        struct Backed { std::uint64_t at, len; std::int64_t off; std::int32_t group; };
        std::vector<Backed> backings;   // shared host pages; `group` indexes fd_hosts
        std::vector<HvfMachine::Extent> extents;   // the memory snapshots, in message order
    };
    using SpawnFork = std::function<pid_t(ForkImage&)>;
    void set_fork_spawner(SpawnFork f) { spawn_ = std::move(f); }

    // What a new guest THREAD needs: its starting CPU state plus the
    // per-thread fields. The embedder turns this into a host thread that
    // creates its own vCPU and runs its own Cpu loop.
    struct ThreadStart {
        HvfCpu::CpuState cpu{};
        std::int32_t tid{};
        std::int32_t tgid{};            // the process this thread belongs to
        std::uint64_t sig_mask{};
        std::uint64_t clear_child_tid{};
        // The new thread says whether it got a vCPU (HVF allows 64 per VM)
        // before clone returns: a thread that can never run must be clone's
        // EAGAIN, as on Linux -- otherwise the guest waits forever on it.
        std::shared_ptr<std::promise<bool>> started{std::make_shared<std::promise<bool>>()};
    };
    using SpawnThread = std::function<bool(ThreadStart)>;
    void set_thread_spawner(SpawnThread f) { spawn_thread_ = std::move(f); }

    // Arm the timer wheel. A fire marks the signal pending and kicks the
    // vCPUs, so it is delivered at the next trap boundary through the SAME
    // path as any other signal -- never as a host signal interrupting
    // linuxity's own work.
    void start_timers() {
        // SIGCHLD from a dying guest child arrives as a host SIGCHLD; route
        // it so `timeout`, `wait` and job control see it.
        route_host_signal(17, true);
        timers_.start([](int linux_sig) {
            if (linux_sig > 0 && linux_sig <= kLinuxNsig) {
                g_pending.bits.fetch_or(sigbit(linux_sig), std::memory_order_relaxed);
                g_pending.kick_all();
            }
        });
    }

    // This thread is done but the process may live on (exit(2) vs
    // exit_group(2)); the embedder uses this to join rather than tear down.
    [[nodiscard]] bool thread_exited() const noexcept { return thread_exited_; }

    // Child side: become the forked process described by `img`. The VM is
    // already up over the snapshot RAM; restore everything else.
    void resume_fork_child(const ForkImage& img, const std::vector<int>& host_fds) {
        cpu_.load(img.cpu);
        task_.tid = img.self;
        parent_ = img.parent;
        tgid_ = img.self;             // a fork child is its own thread group
        // fork(2) puts the child in the parent's process group as it is
        // NOW. A pre-spawned spare inherited its creator's group from back
        // when it was spawned, and the parent may have moved since (a
        // job-control shell's setpgid, a pty child's setsid); join it. Only
        // the child may: Darwin refuses a parent's setpgid of an exec'd
        // process. (The session cannot move: the forker never hands over a
        // spare from another session.)
        if (const auto hp = pids_.host_of(img.parent))
            if (const pid_t g = ::getpgid(*hp); g > 0 && g != ::getpgrp()) (void)::setpgid(0, g);
        refresh_guest_answers();          // new pid/ppid for this process
        proc_.umask = img.umask;
        ::umask(static_cast<mode_t>(img.umask));
        proc_.with_space([&](AddressSpace& t) { return t.restore(img.vmas, img.brk, img.arena); });
        proc_.with_fds([&](FdTable& t) { return t.import_table(img.fds, host_fds); });
        for (const auto& b : img.backings) {
            const auto gi = static_cast<std::size_t>(b.group);
            if (gi >= host_fds.size()) continue;
            // The snapshot COPIED these pages; map the shared object back.
            if (add_backing(b.at, b.len, host_fds[gi], b.off)) {}
        }
        // The extra groups are ours alone (the fd table never names them).
        for (const auto& b : img.backings)
            if (static_cast<std::size_t>(b.group) < host_fds.size()) ::close(host_fds[static_cast<std::size_t>(b.group)]);
        proc_.rlimits = img.rlimits;
        proc_.with_fds([&](FdTable& t) { t.set_limit(static_cast<std::size_t>(proc_.rlimits[7].cur)); return 0; });
        proc_.set_environ(img.environ);
        proc_.set_auxv(img.auxv);
        proc_.set_cmdline(img.cmdline);
        for (std::size_t at = 0; at < img.range_names.size();) {
            const std::size_t nl = std::min(img.range_names.find('\n', at), img.range_names.size());
            unsigned long long b = 0, e = 0;
            int used = 0;
            const std::string line = img.range_names.substr(at, nl - at);
            if (std::sscanf(line.c_str(), "%llu %llu %n", &b, &e, &used) == 2)
                proc_.name(b, e, line.substr(static_cast<std::size_t>(used)));
            at = nl + 1;
        }
        // fork(2): the child inherits handlers, mask and alt stack verbatim.
        proc_.with_signals([&](SignalDispositions& d) {
            d.set_table(img.sig_actions);
        });
        task_.sig_mask = img.sig_mask;
        task_.alt_stack = img.altstack;
        for (int s = 1; s <= kLinuxNsig; ++s) {
            const auto h = proc_.with_signals([&](SignalDispositions& t) { return t.get(s); }).handler;
            if (h == 1) { const int hs = signal_from_linux(s);
                          if (hs > 0 && hs != SIGKILL && hs != SIGSTOP) ::signal(hs, SIG_IGN); }
            else if (h) route_host_signal(s, true);
            // blocked with SIG_DFL: caught, so it waits as pending (see
            // rt_sigprocmask) instead of acting on the host
            else if (task_.sig_mask & sigbit(s)) route_host_signal(s, true);
        }
        if (img.child_settid) (void)machine_.ram().put(img.child_settid, std::int32_t{task_.tid});
        task_.clear_child_tid = img.clear_child_tid;
        regs_.elr = img.cpu.pc;
        regs_.spsr = img.cpu.cpsr;
    }
    [[nodiscard]] PidSpace& pids() noexcept { return pids_; }

private:

    // wait4(pid, status*, options, rusage*). Linux and Darwin share WNOHANG=1
    // and WUNTRACED=2, but Linux's WCONTINUED is 8 and Darwin's 0x10 --
    // dropping it made waitpid(pid, WCONTINUED) sleep until the child EXITED.
    // The STATUS is re-encoded so signal numbers match the guest's.
    //
    // "Any child" (-1) and "any in my group" (0, -pgid) mean the GUEST's
    // children. The host process also parents its warm zygotes, which never
    // exit while it lives -- so a host waitpid(-1) in a guest with no children
    // left blocked forever instead of answering ECHILD (busybox xargs calls
    // wait4(-1) after reaping its command, and hung every time). So: no guest
    // children is ECHILD at once; otherwise sleep in one kevent on exactly
    // those pids (EVFILT_PROC/NOTE_EXIT), which a signal interrupts with
    // EINTR the same way it interrupts waitpid.
    [[nodiscard]] std::int64_t do_wait4(std::int32_t gpid, std::uint64_t status,
                                        int options, std::uint64_t rusage) {
        int st = 0;
        pid_t got = 0;
        if (options & ~(1 | 2 | 8 | 0x01000000 | 0x20000000 | 0x40000000 | static_cast<int>(0x80000000u)))
            return -22;                                   // EINVAL: unknown option
        const int hopts = (options & (WNOHANG | WUNTRACED)) | ((options & 8) ? WCONTINUED : 0);
        // A tracee of ours in a ptrace stop (Linux reports these without
        // WUNTRACED). They're our children, so look before host waiting.
        auto trace_stop_for = [&](std::int32_t g) -> std::int64_t {
            if (pids_.tracer_of(g) != tgid_ || !pids_.take_stop_report(g)) return 0;
            if (status) (void)machine_.ram().put(status, pids_.stop_of(g));
            return g;
        };
        // A child that said PTRACE_TRACEME made us its tracer without our
        // asking: learn of it here, where its stops are reported -- and keep
        // looking while we wait, since the child may do it after we start.
        auto discover = [&] {
            for (const Child& c : children_)
                if (!tracees_.count(c.guest) && pids_.tracer_of(c.guest) == tgid_) tracees_.insert(c.guest);
        };
        discover();
        // waitpid(tid) on a thread we attached to (another thread of a
        // tracee): it is stopped along with its process; report that stop.
        if (gpid > 0 && attached_threads_.count(gpid)) {
            const std::int32_t g = pids_.group_of(gpid);
            if (g && pids_.tracer_of(g) == tgid_ && pids_.stop_of(g)) {
                if (status) (void)machine_.ram().put(status, pids_.stop_of(g));
                return gpid;
            }
            return -10;                                       // ECHILD: it went
        }
        // A child whose exit is final in the table though its host process
        // lingers (a session leader the host holds until its tty drains:
        // release_parent_from_tty_drain) is reaped from the table.
        auto reap_final = [&](std::int32_t g) -> std::int64_t {
            if (!pids_.exit_final(g)) return 0;
            const auto ws = pids_.exit_of(g);
            if (!ws) return 0;
            if (options & 0x01000000) return g;              // WNOWAIT: leave it
            if (status) (void)machine_.ram().put(status, std::int32_t{*ws});
            for (const Child& c : children_)
                if (c.guest == g) lingering_.push_back(c.host);
            pids_.release(g);
            std::erase_if(children_, [g](const Child& c) { return c.guest == g; });
            return g;
        };
        // their host processes, once the tty drained: no host zombies
        std::erase_if(lingering_, [](pid_t h) { int s; return ::waitpid(h, &s, WNOHANG) != 0; });
        if (gpid > 0)
            if (const auto r = reap_final(gpid)) return r;
        // A specific child that's traced -- or could yet be (TRACEME after
        // we started waiting) -- is polled, so its stop is seen; a blocking
        // host waitpid would never return for a ptrace stop.
        const bool poll_it = gpid > 0 && (tracees_.count(gpid) ||
            std::any_of(children_.begin(), children_.end(), [&](const Child& c) { return c.guest == gpid; }));
        if (!tracees_.empty() || poll_it) {
            for (;;) {
                discover();
                for (const std::int32_t g : tracees_)
                    if ((gpid <= 0 || gpid == g) && (gpid >= -1 || pids_.pgid_of(g) == -gpid ||
                                                     (gpid == 0 && pids_.pgid_of(g) == guest_pid_of(::getpgrp()))))
                        if (const auto r = trace_stop_for(g)) return r;
                int s2 = 0;
                pid_t got2 = 0;
                if (gpid > 0) {
                    if (const auto r = reap_final(gpid)) return r;
                    if (auto h = pids_.host_of(gpid)) got2 = ::waitpid(*h, &s2, WNOHANG | (hopts & (WUNTRACED | WCONTINUED)));
                    if (got2 > 0) { st = s2; got = got2; break; }
                    if (got2 < 0 && errno == ECHILD) {
                        // A tracee that is not our child (attached to, not
                        // forked -- Breakpad's dump child attaches to the
                        // process it was cloned from): its stops come through
                        // the table; its end is the end of the tracing.
                        if (!tracees_.count(gpid)) return -10;
                        const auto h = pids_.host_of(gpid);
                        if (!h || (::kill(*h, 0) != 0 && errno == ESRCH)) {
                            tracees_.erase(gpid);
                            return -10;
                        }
                        if (hopts & WNOHANG) return 0;
                        if (signal_aware_poll_ms(5) == -4) return poll_interrupted();   // EINTR or restart
                        continue;
                    }
                } else {
                    break;                          // the general path polls on a tick below
                }
                if (hopts & WNOHANG) return 0;
                // Sleep until the child exits or one of its trace stops kicks
                // us (trace_stop sends SIGCHLD; TRACEME too): no busy tick.
                if (!tracees_.count(gpid)) {
                    const int kq = ::kqueue();
                    if (kq < 0) return darwin::fail();
                    struct ::kevent ev{}, out{};
                    const auto h = pids_.host_of(gpid);
                    if (!h) { ::close(kq); return -10; }
                    EV_SET(&ev, static_cast<uintptr_t>(*h), EVFILT_PROC, EV_ADD | EV_ONESHOT, NOTE_EXIT, 0, nullptr);
                    const int wk = g_pending.wake_rd;
                    struct ::kevent ev2{};
                    int nev = 1;
                    if (wk >= 0) { EV_SET(&ev2, static_cast<uintptr_t>(wk), EVFILT_READ, EV_ADD, 0, 0, nullptr); nev = 2; }
                    struct ::kevent evs[2] = {ev, ev2};
                    const struct ::timespec tick{0, 200'000'000};
                    // registered first, THEN checked: a child that exited before
                    // the kqueue saw it (EV_ADD on a dead pid fails) is reaped
                    // by the non-blocking look, never waited on forever
                    const int reg = ::kevent(kq, evs, nev, nullptr, 0, nullptr);
                    int s3 = 0;
                    const pid_t g3 = ::waitpid(*h, &s3, WNOHANG | (hopts & (WUNTRACED | WCONTINUED)));
                    if (g3 > 0) { ::close(kq); st = s3; got = g3; break; }
                    if (reg == 0 && !pids_.take_stop_report_peek(gpid))
                        (void)::kevent(kq, nullptr, 0, &out, 1, &tick);
                    ::close(kq);
                    // signals that come by mail (real-time ones, a tracer's
                    // SIGSTOP) only become pending once collected
                    g_pending.drain_wake();
                    drain_mail();
                    if (const std::uint64_t ready = (g_pending.bits.load(std::memory_order_relaxed) |
                                                     task_.pending.load(std::memory_order_relaxed)) & ~task_.sig_mask;
                        ready & ~sigbit(17))
                        return poll_interrupted();  // a signal other than our own SIGCHLD kick
                    continue;
                }
                // untraced and not yet TRACEME'd: a cheap poll, a few ms
                std::vector<struct ::pollfd> none;
                if (signal_aware_poll(none, 2) == -4) return poll_interrupted();
            }
        }
        if (got > 0) {
            // fell out of the tracee loop with a real status
        } else if (gpid > 0) {
            auto h = pids_.host_of(gpid);
            if (!h) return -10;
            got = ::waitpid(*h, &st, hopts);
            if (got < 0) return darwin::fail();
        } else {
            // -1: every child; 0: our group; < -1: that group.
            std::optional<std::int32_t> want_pgid;
            if (gpid == 0) want_pgid = guest_pid_of(::getpgrp());
            else if (gpid < -1) want_pgid = -gpid;
            for (;;) {
                std::vector<pid_t> hs;
                for (const Child& c : children_)
                    if (!want_pgid || pids_.pgid_of(c.guest) == *want_pgid) hs.push_back(c.host);
                // Orphans adopted by us (we're their subreaper, or init):
                // not our HOST children, so they're reaped from the status
                // they posted when they ended (PidSpace::post_exit).
                std::vector<std::int32_t> adopted;
                for (const std::int32_t g : pids_.children_of(tgid_)) {
                    if (std::any_of(children_.begin(), children_.end(),
                                    [g](const Child& c) { return c.guest == g; })) continue;
                    if (want_pgid && pids_.pgid_of(g) != *want_pgid) continue;
                    if (const auto ws = pids_.exit_of(g)) {
                        if (status) (void)machine_.ram().put(status, std::int32_t{*ws});
                        pids_.release(g);
                        return g;
                    }
                    adopted.push_back(g);
                }
                if (hs.empty() && adopted.empty()) return -10;  // ECHILD
                for (std::size_t i = 0; i < children_.size(); ++i) {
                    const std::int32_t g = children_[i].guest;
                    if (want_pgid && pids_.pgid_of(g) != *want_pgid) continue;
                    if (const auto r = reap_final(g)) return r;
                }
                for (pid_t h : hs) {
                    got = ::waitpid(h, &st, WNOHANG | (hopts & (WUNTRACED | WCONTINUED)));
                    if (got > 0) break;
                    if (got < 0 && errno == ECHILD)            // reaped elsewhere
                        std::erase_if(children_, [h](const Child& c) { return c.host == h; });
                }
                if (got > 0) break;
                for (const std::int32_t g : tracees_)
                    if (!want_pgid || pids_.pgid_of(g) == *want_pgid)
                        if (const auto r = trace_stop_for(g)) return r;
                if (hopts & WNOHANG) return 0;
                // Sleep until one of them exits (or stops, for WUNTRACED: a
                // stop raises no NOTE_EXIT, so bound the sleep and re-poll).
                const int kq = ::kqueue();
                if (kq < 0) return darwin::fail();
                std::vector<struct ::kevent> evs(hs.size());
                for (std::size_t i = 0; i < hs.size(); ++i)
                    EV_SET(&evs[i], static_cast<uintptr_t>(hs[i]), EVFILT_PROC,
                           EV_ADD | EV_ONESHOT, NOTE_EXIT, 0, nullptr);
                for (const std::int32_t g : adopted)
                    if (const auto h = pids_.host_of(g)) {
                        struct ::kevent ev{};
                        EV_SET(&ev, static_cast<uintptr_t>(*h), EVFILT_PROC, EV_ADD | EV_ONESHOT, NOTE_EXIT, 0, nullptr);
                        evs.push_back(ev);
                    }
                // the kick of a child whose exit went final (no NOTE_EXIT yet)
                const int wk = g_pending.wake_rd;
                if (wk >= 0) {
                    struct ::kevent ev{};
                    EV_SET(&ev, static_cast<uintptr_t>(wk), EVFILT_READ, EV_ADD, 0, 0, nullptr);
                    evs.push_back(ev);
                }
                struct ::kevent out{};
                const struct ::timespec tick{0, 50'000'000};
                // an adopted orphan posts its status a moment before its host
                // process ends: re-poll on a tick rather than trust one event
                const int n = ::kevent(kq, evs.data(), static_cast<int>(evs.size()), &out, 1,
                                       (hopts & (WUNTRACED | WCONTINUED)) || !adopted.empty() || !tracees_.empty()
                                           ? &tick : nullptr);
                const int e = errno;
                ::close(kq);
                if (n < 0 && e == EINTR) return -4;             // EINTR, as Linux
                if (n > 0 && wk >= 0 && out.filter == EVFILT_READ && out.ident == static_cast<uintptr_t>(wk)) {
                    g_pending.drain_wake();
                    drain_mail();
                    if (const std::uint64_t ready = (g_pending.bits.load(std::memory_order_relaxed) |
                                                     task_.pending.load(std::memory_order_relaxed)) & ~task_.sig_mask;
                        ready & ~sigbit(17))
                        return poll_interrupted();              // a real signal for the guest
                }
                // n > 0: an exit (or an EV_ERROR for a pid already gone --
                // either way the WNOHANG sweep above now finds it).
            }
        }
        if (got == 0) return 0;                                   // WNOHANG
        std::int32_t g = pids_.guest_of(got);
        if (status) (void)machine_.ram().put(status, std::int32_t{wstatus_to_linux(st)});
        if (rusage) {
            // struct rusage: utime, stime (timevals), then 14 longs. Reaped
            // children's totals are what the host accounts after the wait.
            struct ::rusage ru{};
            (void)::getrusage(RUSAGE_CHILDREN, &ru);
            std::int64_t lr[18]{};
            lr[0] = ru.ru_utime.tv_sec; lr[1] = ru.ru_utime.tv_usec;
            lr[2] = ru.ru_stime.tv_sec; lr[3] = ru.ru_stime.tv_usec;
            lr[4] = ru.ru_maxrss / 1024;                          // Darwin: bytes; Linux: KiB
            lr[9] = ru.ru_minflt; lr[10] = ru.ru_majflt;
            lr[16] = ru.ru_nvcsw; lr[17] = ru.ru_nivcsw;
            (void)machine_.ram().put(rusage, lr);
        }
        if (WIFEXITED(st) || WIFSIGNALED(st)) {
            pids_.release(g);
            std::erase_if(children_, [got](const Child& c) { return c.host == got; });
        }
        return g < 0 ? 0 : g;
    }

    // execve's recoverable failures, checked against the HOST file before any
    // guest state is destroyed. Follows #! and PT_INTERP so a script whose
    // interpreter is missing fails with ENOENT, as on Linux.
    [[nodiscard]] static std::int64_t exec_precheck(
            const std::function<std::string(const std::string&)>& resolve,
            std::string guest) {
        for (int depth = 0; depth < 4; ++depth) {
            const std::string host = resolve(guest);
            if (host.empty()) return -2;                             // ENOENT
            struct ::stat st{};
            if (::stat(host.c_str(), &st) < 0) return darwin::fail();
            if (S_ISDIR(st.st_mode)) return -13;                     // EACCES
            if (::access(host.c_str(), X_OK) < 0) return -13;
            if (auto sh = loader::read_shebang(host); !sh.interp.empty()) {
                guest = sh.interp;
                continue;
            }
            if (loader::read_elf_machine(host) == loader::ForeignArch::foreign) return -8;
            {
                // Neither #! nor ELF: ENOEXEC before the old image is gone
                // (execvp then runs it with /bin/sh, as POSIX says).
                unsigned char mag[4]{};
                std::FILE* f = std::fopen(host.c_str(), "rb");
                const std::size_t got = f ? std::fread(mag, 1, 4, f) : 0;
                if (f) std::fclose(f);
                if (got < 4 || mag[0] != 0x7f || mag[1] != 'E' || mag[2] != 'L' || mag[3] != 'F')
                    return -8;                                       // ENOEXEC
            }
            if (auto in = loader::read_elf_interp(host); !in.empty()) {
                if (resolve(in).empty()) return -2;
            }
            return 0;
        }
        return -40;                                                  // ELOOP
    }

    // execve(path, argv, envp): REPLACE this process's image, in place.
    //
    // On Linux the kernel does this; here it is our job, and the order is the
    // whole subtlety. Read argv/envp out of guest RAM FIRST -- the reset that
    // follows destroys them -- then wipe the address space, load the new
    // program (and its PT_INTERP loader, and resolve #! chains), and point
    // the vCPU at the new entry. Nothing of the old image may survive except
    // what POSIX says does: the pid, the fd table minus FD_CLOEXEC, and cwd.
    [[nodiscard]] std::int64_t do_execve(const std::string& host_path) {
        const GuestRam ram = machine_.ram();
        // argv and envp in full: Linux bounds them by size (a quarter of
        // RLIMIT_STACK, 2 MiB here), not by count -- a 4096-entry cap cut
        // `xargs`-sized command lines short. Past the limit is E2BIG, and so
        // is one string over MAX_ARG_STRLEN (32 pages).
        constexpr std::uint64_t kArgMax = ExecArena::stack_reserve / 4;
        constexpr std::size_t kStrMax = 32 * 4096;
        std::uint64_t total = 0;
        bool too_big = false;
        auto read_vec = [&](std::uint64_t at) {
            std::vector<std::string> v;
            for (std::size_t i = 0; at && !too_big; ++i) {
                std::uint64_t p = 0;
                if (!ram.get(at + i * 8, p) || p == 0) break;
                std::string s = ram.cstr(p, kStrMax + 1);
                total += s.size() + 1 + 8;
                if (s.size() > kStrMax || total > kArgMax) { too_big = true; break; }
                v.push_back(std::move(s));
            }
            return v;
        };
        std::string guest_path = ram.cstr(regs_.arg(0));
        std::vector<std::string> argv = read_vec(regs_.arg(1));
        std::vector<std::string> envp = read_vec(regs_.arg(2));
        if (too_big) return -7;                                      // E2BIG
        if (argv.empty()) argv.push_back(guest_path);
        if (!resolve_) return -38;

        // The dispatcher already translated the program path; let the exec
        // resolver use that answer for the program itself and the namespace
        // for everything it chains to (interpreters, #! targets).
        auto resolve = [&](const std::string& g) {
            return g == guest_path ? host_path : resolve_(g);
        };

        // Everything that can fail with an ordinary errno is checked BEFORE
        // the old image is touched, exactly like the kernel's execve: missing
        // file, not executable, not an ELF/script, missing interpreter. This
        // is load-bearing, not pedantry -- execvp() and posix_spawnp() probe
        // each $PATH entry in turn and rely on ENOENT/EACCES to move to the
        // next one. Treating the first miss as fatal broke xargs, find -exec
        // and every program that runs a command by name.
        if (const std::int64_t e = exec_precheck(resolve, guest_path); e < 0) return e;
        // Point of no return: from here a failure cannot return to the old
        // image, which is gone. Linux kills the process in that case too.
        //
        // Zero only what the old image MAPPED, not all of guest RAM. The
        // VMA map knows exactly which ranges were ever handed out; clearing
        // the whole 2 GiB instead cost ~170 ms per exec, because a fork
        // child's RAM is a COW snapshot and every page written -- even with
        // zeros -- is a page fault plus a page copy. Untouched pages are
        // already zero (fresh anonymous memory) or stale-but-unmapped, and
        // the loader zeroes every segment and .bss it places.
        static const bool eprof = std::getenv("LINUXITY_PROFILE_EXEC") != nullptr;
        const auto e0 = std::chrono::steady_clock::now();
        auto emark = [&](const char* w) {
            if (eprof) std::fprintf(stderr, "[exec %d] %-8s %6lld us\n", task_.tid, w,
                static_cast<long long>(std::chrono::duration_cast<std::chrono::microseconds>(
                    std::chrono::steady_clock::now() - e0).count()));
        };
        // Shared objects leave the address space FIRST, so their pages are
        // written back and released, not discarded with the window.
        drop_backings(0, ~std::uint64_t{0} >> 1);
        // Then the whole old image goes at once: every range it could have
        // touched becomes fresh memory (one Mach entry each, microseconds
        // whatever it held) and no chunk stays in the VM. On a fork child
        // that also drops its COW snapshot without copying a page.
        // argv/envp were copied out before this point.
        machine_.reset_space(fork_extents());
        cpu_.flush_tlb_on_entry();
        emark("zero");
        auto ex = hvf_exec(machine_, resolve, guest_path, argv, envp);
        emark("load");
        if (!ex) {
            std::fprintf(stderr, "linuxity: execve %s failed (errno %d)\n",
                         guest_path.c_str(), static_cast<int>(ex.error()));
            exited_ = true;
            code_ = 127;
            return 0;
        }
        set_arena(ex->brk_base, ExecArena::mmap_top(machine_.mem_size()));
        for (const auto& sg : ex->segments)
            adopt(sg.begin, sg.end, prot_from_elf(sg.flags));
        note_image(*ex);                          // before the stack names itself
        adopt_stack(ex->sp, machine_.mem_size());
        for (int g : proc_.with_fds([&](FdTable& t) { return t.cloexec_fds(); })) fd_gone(g);
        proc_.with_fds([&](FdTable& t) { return t.on_exec(); });
        dirs_.clear();
        // execve(2): caught signals revert to SIG_DFL (the handler code is
        // gone); ignored stay ignored; the blocked mask is preserved; the
        // alt stack is cleared.
        for (int s = 1; s <= kLinuxNsig; ++s)
            if (proc_.with_signals([&](SignalDispositions& t) { return t.get(s); }).handler > 1)
                route_host_signal(s, (task_.sig_mask & sigbit(s)) != 0);   // blocked: still pending-able
        proc_.with_signals([&](SignalDispositions& t) { return t.on_exec(); });
        task_.alt_stack = {};
        // The new image starts fresh: clear every GPR (no state may leak from
        // the old program into the new one), then enter.
        for (int i = 0; i < 31; ++i) cpu_.set_x(i, 0);
        cpu_.set_tls(0);
        regs_.elr = ex->entry;
        regs_.spsr = 0;
        cpu_.set_sp(ex->sp);
        execed_ = true;
        tgid_ = task_.tid;            // exec collapses the thread group to us
        threaded_ = false;            // ...and kills every other thread
        refresh_guest_answers();          // same pid, but a fresh image
        pids_.set_exe(task_.tid, exe_path_of(host_path, guest_path));
        // Linux's comm is the basename of the path execve was GIVEN, not of
        // the image it resolved to: `/bin/sh` running busybox is "sh".
        const std::string comm = guest_path.substr(guest_path.find_last_of('/') + 1).substr(0, 15);
        pids_.set_comm(task_.tid, comm);
        ::pthread_setname_np(comm.c_str());
        pids_.mark_execed(task_.tid);           // releases a vfork parent
        // The kernel side of execve (set-ID credentials, SysV detach) is the
        // shared loop's: report the exec like any backend would.
        proc_events_.push_back({ProcEvent::exec, tgid_, parent_, {}, {}});
        pids_.set_vsize(tgid_, proc_.with_space([](AddressSpace& s) { return s.mapped_bytes(); }));
        // Traced: the new image stops with SIGTRAP before its first
        // instruction (PTRACE_EVENT_EXEC with TRACEEXEC; plain SIGTRAP else).
        if (traced()) {
            regs_.x[0] = 0;
            const bool ev = pids_.trace_opts(tgid_) & 0x10;   // PTRACE_O_TRACEEXEC
            trace_point(0x7f | (5 << 8) | (ev ? (4 << 16) : 0));
        }
        return 0;
    }

    // The path /proc/<pid>/exe should name: the real binary, with symlinks
    // resolved (`/bin/bash` -> `/usr/bin/bash`), as the kernel reports it.
    // A #! script's exe is its INTERPRETER, which hvf_exec followed for us;
    // the guest path we have is the script, so resolve via the host image.
    [[nodiscard]] std::string exe_path_of(const std::string& host,
                                          const std::string& guest, int depth = 0) const {
        if (host.empty() || !unresolve_ || depth > 4) return guest;
        char real[PATH_MAX];
        if (!::realpath(host.c_str(), real)) return guest;
        std::string g = unresolve_(real);
        // A shebang script: report the interpreter, as Linux does.
        if (FILE* f = std::fopen(real, "rb")) {
            char hdr[256]{};
            const std::size_t n = std::fread(hdr, 1, sizeof hdr - 1, f);
            std::fclose(f);
            if (n > 2 && hdr[0] == '#' && hdr[1] == '!') {
                std::string_view l{hdr + 2, n - 2};
                l = l.substr(0, l.find('\n'));
                while (!l.empty() && (l.front() == ' ' || l.front() == '\t')) l.remove_prefix(1);
                l = l.substr(0, l.find_first_of(" \t"));
                if (!l.empty() && resolve_) {
                    const std::string ig{l};
                    return exe_path_of(resolve_(ig), ig, depth + 1);
                }
            }
        }
        return g.empty() ? guest : g;
    }

    [[nodiscard]] Maybe do_process(abi::Sysno sc) {
        using S = abi::Sysno;
        const std::uint64_t a0 = regs_.arg(0), a1 = regs_.arg(1),
                            a2 = regs_.arg(2), a3 = regs_.arg(3);
        const GuestRam ram = machine_.ram();
        switch (sc) {
            case S::exit:
                // exit(2) ends THIS THREAD. With siblings alive the process
                // lives on, so this thread just unwinds: clear its
                // clear_child_tid word and wake anyone joining on it (that
                // is precisely how pthread_join learns the thread is gone),
                // then stop running it.
                if (task_.clear_child_tid) {
                    (void)machine_.ram().put(task_.clear_child_tid, std::int32_t{0});
                    if (auto* p = futex_ptr(task_.clear_child_tid))
                        (void)Futex::wake(p, 1, true);
                }
                exited_ = true;
                code_ = static_cast<int>(a0 & 0xff);
                thread_exited_ = true;
                return 0;
            case S::exit_group:
                // exit_group(2) ends every thread, NOW -- including ones
                // blocked in host calls (futex, poll, read) that a vCPU kick
                // cannot reach. Linux tears them down wherever they stand,
                // and _exit gives exactly that: all threads stop, all fds
                // close (so a parent reading our pipes sees EOF), and the
                // parent's wait sees this status. Waiting for siblings
                // instead hung pacman's download child -- see run() in
                // src/run_darwin.cpp for the whole story.
                end_process(static_cast<int>(a0 & 0xff));

            // Thread/signal state libc installs at startup. There is no host
            // task to carry it and nothing reads it back on this backend.
            case S::set_tid_address: case S::rt_sigaction:
            case S::rt_sigprocmask:  case S::sigaltstack:
                return 0;

            // -- getrandom(buf, len, flags). glibc's startup REQUIRES this
            //    for its stack guard and malloc's randomization; an ENOSYS
            //    here aborts the program. Darwin has arc4random_buf, which
            //    is the same cryptographic contract.
            case S::getrandom: {
                auto win = ram.clamp(a0, a1);
                if (win.empty()) return -14;
                (void)host::random_bytes(win.data(), win.size());
                return static_cast<std::int64_t>(win.size());
            }

            // -- clock_gettime(clkid, timespec*). Both kernels agree on the
            //    struct (two 64-bit words); the clock IDs need mapping.
            case S::clock_gettime: case S::clock_getres: {
                const auto id = linux_clock_to_darwin(static_cast<std::int64_t>(a0));
                if (!id) return -22;                             // EINVAL: no such clock
                struct ::timespec ts{};
                const int rc = sc == S::clock_gettime ? ::clock_gettime(*id, &ts)
                                                      : ::clock_getres(*id, &ts);
                if (rc < 0) return darwin::fail();
                if (!a1) return 0;                               // clock_getres(id, NULL)
                const LinuxTimespec out{ts.tv_sec, ts.tv_nsec};
                return ram.put(a1, out) ? 0 : -14;
            }

            // -- prlimit64(pid, res, new*, old*). The limits are this
            //    process's own table (inherited across fork and exec): a set
            //    reads back, a raise past the hard limit is EPERM only for
            //    the unprivileged, and NOFILE's hard cap is the fd table's.
            case S::prlimit64: {
                if (a0 != 0 && static_cast<std::int32_t>(a0) != tgid_) {
                    if (!pids_.host_of(static_cast<std::int32_t>(a0))) return -3;   // ESRCH
                }
                return rlimit(a1, a2, regs_.arg(3));
            }

            // -- futex(uaddr, op, val, timeout/val2, uaddr2, val3).
            //
            // THE threading primitive: every pthread mutex, condvar,
            // semaphore, barrier, once-flag and join bottoms out here.
            // macOS 14's os_sync_wait_on_address has the same contract
            // (compare-and-sleep atomically, wake by address) including
            // cross-process SHARED support, so this is a real futex rather
            // than an approximation -- see hvf_futex.hpp.
            case S::futex: {
                const std::uint32_t cmd = static_cast<std::uint32_t>(a1) & kFutexCmdMask;
                const bool shared = (static_cast<std::uint32_t>(a1) & kFutexPrivate) == 0;
                void* p = futex_ptr(a0);
                if (!p) return -14;                                  // EFAULT
                switch (static_cast<FutexOp>(cmd)) {
                    case FutexOp::wait:
                    case FutexOp::wait_bitset: {
                        // The bitset is ignored: Linux permits spurious
                        // wakeups, so a waiter whose bit did not match
                        // rechecks and sleeps again.
                        //
                        // The TIMEOUT KIND differs between the two ops, and
                        // getting it wrong is what produced glibc's "futex
                        // facility returned an unexpected error code":
                        //   FUTEX_WAIT         -- RELATIVE timeout.
                        //   FUTEX_WAIT_BITSET  -- ABSOLUTE deadline, against
                        //                         CLOCK_REALTIME if the
                        //                         FUTEX_CLOCK_REALTIME bit
                        //                         is set, else CLOCK_MONOTONIC.
                        // pthread_cond_timedwait uses the second form.
                        std::uint64_t ns = 0;
                        if (a3) {
                            struct { std::int64_t sec, nsec; } ts{};
                            if (!machine_.ram().get(a3, ts)) return -14;
                            const bool absolute =
                                static_cast<FutexOp>(cmd) == FutexOp::wait_bitset;
                            const auto want = static_cast<std::uint64_t>(ts.sec) * 1'000'000'000ull
                                            + static_cast<std::uint64_t>(ts.nsec);
                            if (absolute) {
                                const bool realtime =
                                    (static_cast<std::uint32_t>(a1) & kFutexClockRealtime) != 0;
                                struct ::timespec now{};
                                ::clock_gettime(realtime ? CLOCK_REALTIME : CLOCK_MONOTONIC, &now);
                                const auto cur = static_cast<std::uint64_t>(now.tv_sec) * 1'000'000'000ull
                                               + static_cast<std::uint64_t>(now.tv_nsec);
                                if (want <= cur) return -110;      // already expired
                                ns = want - cur;
                            } else {
                                ns = want;
                            }
                            if (ns == 0) ns = 1;        // 0 would mean "forever"
                        }
                        return Futex::wait(p, static_cast<std::uint32_t>(a2), ns, shared);
                    }
                    case FutexOp::wake:
                    case FutexOp::wake_bitset:
                        return Futex::wake(p, static_cast<std::uint32_t>(a2), shared);

                    case FutexOp::requeue:
                    case FutexOp::cmp_requeue: {
                        // Requeue exists to avoid a thundering herd, never
                        // for correctness: waking both addresses is a valid
                        // (if less efficient) implementation.
                        if (cmd == static_cast<std::uint32_t>(FutexOp::cmp_requeue)) {
                            std::uint32_t cur = 0;
                            if (!machine_.ram().get(a0, cur)) return -14;
                            if (cur != static_cast<std::uint32_t>(regs_.arg(5))) return -11;
                        }
                        std::int64_t woke = Futex::wake(p, static_cast<std::uint32_t>(a2), shared);
                        if (void* p2 = futex_ptr(regs_.arg(4)))
                            woke += Futex::wake(p2, ~0u, shared);
                        return woke;
                    }
                    case FutexOp::wake_op: {
                        // FUTEX_WAKE_OP: atomically apply an op to *uaddr2,
                        // wake val waiters on uaddr, and wake val2 on uaddr2
                        // if the OLD value satisfies the comparison.
                        void* p2 = futex_ptr(regs_.arg(4));
                        if (!p2) return -14;
                        const auto spec = WakeOpSpec::decode(
                            static_cast<std::uint32_t>(regs_.arg(5)));
                        // The guest word is plain shared memory; atomic_ref
                        // gives it atomic semantics without copying it.
                        std::atomic_ref<std::uint32_t> ref{
                            *static_cast<std::uint32_t*>(p2)};
                        std::uint32_t old = ref.load(std::memory_order_relaxed);
                        while (!ref.compare_exchange_weak(old, spec.apply(old),
                                                          std::memory_order_acq_rel,
                                                          std::memory_order_relaxed)) {}
                        std::int64_t woke = Futex::wake(p, static_cast<std::uint32_t>(a2), shared);
                        if (spec.compare(old))
                            woke += Futex::wake(p2, static_cast<std::uint32_t>(a3), shared);
                        return woke;
                    }
                    default:
                        // Priority-inheritance futexes need a real PI mutex
                        // in the kernel. glibc only uses them for
                        // PTHREAD_PRIO_INHERIT mutexes and falls back on
                        // ENOSYS, so that answer is correct HERE -- but any
                        // OTHER unknown op must be EINVAL, because glibc
                        // treats an unexpected errno from futex as fatal
                        // ("The futex facility returned an unexpected error
                        // code") rather than retrying.
                        switch (static_cast<FutexOp>(cmd)) {
                            case FutexOp::lock_pi: case FutexOp::unlock_pi:
                            case FutexOp::trylock_pi:
                            case FutexOp::wait_requeue_pi:
                            case FutexOp::cmp_requeue_pi:
                                return -38;                      // ENOSYS
                            default:
                                return -22;                      // EINVAL
                        }
                }
            }

            case S::set_robust_list:
                return 0;
            case S::rseq:
                return -38;       // glibc disables rseq when registration fails
            case S::membarrier: {
                // membarrier(cmd, flags, cpu_id). QUERY must list what we
                // support: answering 0 ("nothing") made SpiderMonkey refuse to
                // start its JIT on arm64 (it needs PRIVATE_EXPEDITED_SYNC_CORE
                // to make other threads drop stale instructions after it
                // writes code), and Firefox died at startup.
                //
                // The expedited commands: every sibling thread must pass a
                // full barrier -- and for SYNC_CORE a context-synchronizing
                // event -- before we return. Kicking each sibling vCPU out of
                // the guest does both (the VM exit, and the exception return
                // when it re-enters); the global form is a fence on top, as
                // guest threads are host threads on coherent cores.
                constexpr std::uint64_t kQuery = 0, kGlobal = 1, kGlobalExpedited = 2,
                                        kRegGlobalExpedited = 4, kPrivExpedited = 8,
                                        kRegPrivExpedited = 16, kPrivSyncCore = 32,
                                        kRegPrivSyncCore = 64;
                constexpr std::uint64_t kSupported = kGlobal | kGlobalExpedited | kRegGlobalExpedited |
                                                     kPrivExpedited | kRegPrivExpedited | kPrivSyncCore |
                                                     kRegPrivSyncCore;
                switch (a0) {
                    case kQuery: return static_cast<std::int64_t>(kSupported);
                    case kRegGlobalExpedited: case kRegPrivExpedited: case kRegPrivSyncCore: return 0;
                    case kGlobal: case kGlobalExpedited: case kPrivExpedited: case kPrivSyncCore:
                        std::atomic_thread_fence(std::memory_order_seq_cst);
                        proc_.kick_others(task_.tid);
                        return 0;
                    default: return -22;
                }
            }
            case S::sched_yield:
                ::sched_yield();
                return 0;

            // -- futex2 (Linux 6.7+). glibc still prefers the classic futex,
            //    but newer runtimes probe these. Same semantics, different
            //    argument shapes.
            case S::futex_wake: {
                void* p = futex_ptr(a0);
                if (!p) return -14;
                return Futex::wake(p, static_cast<std::uint32_t>(a2), /*shared=*/true);
            }
            case S::futex_wait: {
                void* p = futex_ptr(a0);
                if (!p) return -14;
                std::uint64_t ns = 0;
                if (a3) {
                    struct { std::int64_t sec, nsec; } ts{};
                    if (!ram.get(a3, ts)) return -14;
                    ns = static_cast<std::uint64_t>(ts.sec) * 1'000'000'000ull
                       + static_cast<std::uint64_t>(ts.nsec);
                    if (!ns) ns = 1;
                }
                return Futex::wait(p, static_cast<std::uint32_t>(a1), ns, true);
            }
            case S::futex_requeue: {
                // Wake on the first address, then on the second -- the same
                // conservative lowering the classic FUTEX_REQUEUE uses here.
                void* p = futex_ptr(a0);
                if (!p) return -14;
                std::int64_t woke = Futex::wake(p, 1, true);
                if (void* p2 = futex_ptr(a1)) woke += Futex::wake(p2, ~0u, true);
                return woke;
            }
            case S::futex_waitv: {
                // Wait on up to 128 futexes at once. Without a multi-address
                // primitive on Darwin, poll each in turn: if ANY has already
                // changed we return its index (the common fast path), and
                // otherwise wait on the first with the caller's timeout.
                constexpr std::uint64_t kMaxWaiters = 128;
                const auto n = a1;
                if (n == 0 || n > kMaxWaiters) return -22;
                struct Waiter { std::uint64_t val, uaddr; std::uint32_t flags, pad_; };
                for (std::uint64_t i = 0; i < n; ++i) {
                    Waiter w{};
                    if (!ram.get(a0 + i * sizeof(Waiter), w)) return -14;
                    std::uint32_t cur = 0;
                    if (!ram.get(w.uaddr, cur)) return -14;
                    if (cur != static_cast<std::uint32_t>(w.val))
                        return static_cast<std::int64_t>(i);   // already differs
                }
                Waiter first{};
                if (!ram.get(a0, first)) return -14;
                void* p = futex_ptr(first.uaddr);
                if (!p) return -14;
                const std::int64_t rc = Futex::wait(p, static_cast<std::uint32_t>(first.val),
                                                    1'000'000, /*shared=*/true);
                return rc == -110 ? -110 : 0;
            }
            case S::rseq_slice_yield:
                ::sched_yield();
                return 0;

            // -- process_vm_readv/writev: read or write ANOTHER process's
            //    memory. Each guest process has its OWN guest RAM (a fork
            //    is copy-on-write), so another pid's is asked of that pid's
            //    linuxity through its memory service (memsvc.hpp); our own
            //    is a plain copy. The remote vector is walked in step with
            //    the local one, splitting where their lengths differ.
            case S::process_vm_readv: case S::process_vm_writev: {
                const auto target = static_cast<std::int32_t>(a0);
                if (!pids_.host_of(target) && target != task_.tid && target != tgid_) return -3;   // ESRCH
                if (regs_.arg(5)) return -22;                                 // flags must be 0
                const bool reading = sc == S::process_vm_readv;
                const bool self = target == tgid_ || target == task_.tid ||
                                  pids_.host_of(target).value_or(0) == ::getpid();
                const std::string svc = self ? std::string{} : memsvc_path(target);
                std::vector<GuestIovec> lv(a2), rv(regs_.arg(4));
                for (std::uint64_t i = 0; i < a2; ++i)
                    if (!ram.get(a1 + i * sizeof(GuestIovec), lv[i])) return -14;
                for (std::uint64_t j = 0; j < rv.size(); ++j)
                    if (!ram.get(regs_.arg(3) + j * sizeof(GuestIovec), rv[j])) return -14;
                std::uint64_t moved = 0;
                std::size_t li = 0, ri = 0;
                std::uint64_t lo = 0, ro = 0;
                while (li < lv.size() && ri < rv.size()) {
                    const std::uint64_t n = std::min(lv[li].len - lo, rv[ri].len - ro);
                    if (n) {
                        auto mine = ram.at(lv[li].base + lo, n);
                        if (mine.empty()) return moved ? static_cast<std::int64_t>(moved) : -14;
                        std::int64_t got;
                        if (self) {
                            auto theirs = ram.at(rv[ri].base + ro, n);
                            if (theirs.empty()) return moved ? static_cast<std::int64_t>(moved) : -14;
                            std::memmove(reading ? mine.data() : theirs.data(),
                                         reading ? theirs.data() : mine.data(), n);
                            got = static_cast<std::int64_t>(n);
                        } else {
                            got = memsvc::transfer(svc, !reading, rv[ri].base + ro, mine);
                        }
                        if (got <= 0) return moved ? static_cast<std::int64_t>(moved) : got;
                        moved += static_cast<std::uint64_t>(got);
                        if (static_cast<std::uint64_t>(got) < n) break;
                    }
                    lo += n; ro += n;
                    if (lo == lv[li].len) { ++li; lo = 0; }
                    if (ro == rv[ri].len) { ++ri; ro = 0; }
                }
                return static_cast<std::int64_t>(moved);
            }

            // -- Memory protection keys. Darwin has no MPK, and the WHOLE
            //    point of a pkey is that it enforces something; pretending
            //    to allocate one would make a guest believe memory is
            //    protected when it is not. pkey_mprotect with the "no key"
            //    sentinel is just mprotect, so that case is honoured.
            case S::pkey_alloc: case S::pkey_free:
                return -38;
            case S::pkey_mprotect:
                if (static_cast<std::int32_t>(a3) != -1) return -22;   // a real key
                return proc_.with_space([&](AddressSpace& sp) {
                    return sp.protect(a0, a1, prot_from_linux(a2)) ? 0 : -12;
                });

            // -- NUMA. One node exists, so the answers are exact rather
            //    than approximate: binding to "all nodes" succeeds, asking
            //    where a page lives always says node 0.
            case S::mbind: case S::set_mempolicy: case S::set_mempolicy_home_node:
                return 0;
            case S::get_mempolicy: {
                if (a0 && !ram.put(a0, std::int32_t{0})) return -14;   // MPOL_DEFAULT
                if (a1 && !ram.put(a1, std::uint64_t{1})) return -14;  // node 0 only
                return 0;
            }
            case S::migrate_pages:
                return 0;              // one node: nothing to migrate
            case S::move_pages: {
                // Report every page as resident on node 0.
                const auto n = a1;
                for (std::uint64_t i = 0; i < n; ++i)
                    if (regs_.arg(4) && !ram.put(regs_.arg(4) + i * 4, std::int32_t{0}))
                        return -14;
                return 0;
            }
            case S::process_madvise:
                return 0;              // advice for another process: a hint
            case S::process_mrelease:
                return 0;              // reclaim a dying process's memory
            case S::cachestat: {
                // Page-cache residency for a range. Guest RAM is always
                // resident, so report everything cached -- which is true.
                struct Cachestat {
                    std::uint64_t cache, dirty, writeback, evicted, recently_evicted;
                };
                struct Range { std::uint64_t off, len; };
                Range r{};
                if (!ram.get(a1, r)) return -14;
                const std::uint64_t pages = (r.len + 4095) / 4096;
                const Cachestat out{pages, 0, 0, 0, 0};
                return ram.put(a2, out) ? 0 : -14;
            }
            case S::mseal:
                return -38;            // sealing a mapping: no Darwin analogue
            case S::map_shadow_stack:
                return -38;            // needs hardware shadow-stack support
            case S::remap_file_pages:
                return -38;            // removed from Linux itself

            // -- Operations a kernel reserves for itself. linuxity is not
            //    the host kernel and takes no host privilege, so these
            //    CANNOT be honoured -- and faking success would be a lie
            //    about something a caller is entitled to rely on. EPERM is
            //    the answer an unprivileged Linux process gets, which is
            //    exactly our situation; ENOSYS is reserved for features the
            //    kernel genuinely lacks.
            case S::init_module: case S::finit_module: case S::delete_module:
            case S::kexec_load: case S::kexec_file_load:
            case S::nfsservctl: case S::quotactl_fd:
            case S::lookup_dcookie:
                return -1;             // EPERM

            // -- Kernel subsystems with no userspace-reconstructible form.
            //    bpf and perf_event_open need in-kernel program loading and
            //    hardware counters; userfaultfd needs the page-fault path
            //    (which on this backend belongs to the hypervisor);
            //    io_uring and aio need an in-kernel submission queue. Every
            //    caller probes these and has a fallback -- that is WHY they
            //    probe -- so ENOSYS routes them to it.
            case S::bpf: case S::perf_event_open: case S::userfaultfd:
            case S::io_setup: case S::io_destroy: case S::io_submit:
            case S::io_cancel: case S::io_getevents: case S::io_pgetevents:
            case S::io_uring_setup: case S::io_uring_enter: case S::io_uring_register:
                return -38;            // ENOSYS

            // -- The kernel keyring. A real implementation needs kernel-side
            //    key storage with its own permission model; gnome-keyring
            //    and ssh-agent use userspace agents instead (and that is
            //    what works here).
            case S::add_key: case S::request_key: case S::keyctl:
                return -38;

            // -- LSM query interface (Linux 6.8+). There is no LSM to
            //    describe, and claiming one exists would mislead a caller
            //    into believing policy is enforced.
            case S::lsm_get_self_attr: case S::lsm_set_self_attr:
            case S::lsm_list_modules:
                return -38;
            case S::fanotify_init:
                // Whole-filesystem event notification with permission
                // decisions; inotify (implemented above) covers the watch
                // use case that programs actually fall back to.
                return -38;

            // -- Namespaces. unshare/setns create or enter kernel
            //    namespaces; the guest ALREADY lives in linuxity's own
            //    namespace (its pid space, its mount table, its uid 0), and
            //    a nested one would need kernel support we do not have.
            //    Accepting a no-op unshare is right where it asks for what
            //    the guest already has.
            case S::unshare: {
                constexpr std::uint64_t kNewns = 0x00020000, kNewuser = 0x10000000,
                                        kNewpid = 0x20000000, kNewnet = 0x40000000,
                                        kNewipc = 0x08000000, kNewuts = 0x04000000,
                                        kNewcgroup = 0x02000000, kFiles = 0x00000400;
                constexpr std::uint64_t already_ours =
                    kNewns | kNewuser | kNewpid | kNewipc | kNewuts | kNewcgroup | kFiles;
                if (a0 & kNewnet) return -1;        // a separate network: EPERM
                return (a0 & ~already_ours) ? -22 : 0;
            }
            case S::setns: case S::listns:
                return -38;

            // -- The *at xattr forms (Linux 6.13+) and the file attribute
            //    pair (6.14+). The core owns extended attributes (they are
            //    how it stores guest uid/mode), so these route through it
            //    once it grows the *at spellings; until then the non-at
            //    forms it already handles are what libc uses.
            case S::setxattrat: case S::getxattrat:
            case S::listxattrat: case S::removexattrat:
            case S::file_getattr: case S::file_setattr:
            case S::open_tree_attr:
                return -38;
            case S::fspick:
                return -38;            // new mount API; the core handles mount()
            case S::ptrace:
                // Guest ptrace between guest processes (each its own
                // linuxity): stops and requests travel through the shared
                // pid table, memory through the tracee's memory service.
                return do_guest_ptrace();
            case S::epoll_pwait2: {
                // epoll_pwait with a timespec instead of milliseconds.
                std::shared_ptr<EpollSet> set;
                {
                    std::lock_guard l{fdo_->mu};
                    auto it = epolls_.find(static_cast<int>(a0));
                    if (it == epolls_.end()) return -22;
                    set = it->second;
                }
                int timeout_ms = -1;
                if (a3) {
                    struct { std::int64_t sec, nsec; } ts{};
                    if (!ram.get(a3, ts)) return -14;
                    timeout_ms = static_cast<int>(ts.sec * 1000 + ts.nsec / 1'000'000);
                }
                std::vector<LinuxEpollEvent> ready;
                const auto n = with_wait_mask(regs_.arg(4), regs_.arg(5), [&]() -> std::int64_t {
                    return epoll_wait_guest(*set, ready, static_cast<int>(a2), timeout_ms);
                });
                if (n < 0) return n;
                for (std::size_t i = 0; i < ready.size(); ++i)
                    if (!ram.put(a1 + i * sizeof(LinuxEpollEvent), ready[i])) return -14;
                return n;
            }

            // -- POSIX message queues. Darwin has no mq_* at all. Unlike the
            //    SysV families (which Darwin shares), there is no primitive
            //    to translate to -- a faithful implementation means building
            //    priority queues with blocking send/receive from scratch,
            //    which is a feature in its own right rather than an ABI
            //    translation. glibc reports ENOSYS as "mqueue not supported",
            //    which is the truth.
            // -- POSIX message queues: Darwin has no mq_* at all, so they are
            //    files in the env's shared shm directory (runtime/darwin/
            //    mqueue.hpp). The guest's descriptor is the queue file.
            case S::mq_open: {
                const std::string name = ram.cstr(a0, 256);
                if (name.empty() || name.size() > 255 || name.find('/') != std::string::npos)
                    return name.empty() ? -2 : (name.size() > 255 ? -36 : -13);   // ENOENT/ENAMETOOLONG/EACCES
                const std::string host = mq_path(name);
                if (host.empty()) return -38;
                const int acc = static_cast<int>(a1 & 3);
                const bool creat = a1 & 0100, excl = a1 & 0200;
                int hfl = (acc == 0 ? O_RDONLY : acc == 1 ? O_WRONLY : O_RDWR) | O_CLOEXEC;
                // the queue file must be readable and writable by us whatever
                // the guest asked, so open RDWR and keep the guest's mode
                // in the descriptor's own flags below
                hfl = O_RDWR | O_CLOEXEC;
                if (creat) hfl |= O_CREAT;
                if (creat && excl) hfl |= O_EXCL;
                const int fd = ::open(host.c_str(), hfl, static_cast<mode_t>(a2 & 0777) | 0600);
                if (fd < 0) return darwin::fail();
                struct ::stat st{};
                (void)::fstat(fd, &st);
                if (st.st_size == 0) {
                    if (!creat) { ::close(fd); return -2; }
                    struct { std::int64_t flags, maxmsg, msgsize, curmsgs, pad[4]; } attr{};
                    if (a3 && !ram.get(a3, attr)) { ::close(fd); return -14; }
                    if (a3 && (attr.maxmsg <= 0 || attr.msgsize <= 0 || attr.maxmsg > 65536 ||
                               attr.msgsize > (16 << 20))) { ::close(fd); ::unlink(host.c_str()); return -22; }
                    if (!mq::init(fd, a3 ? static_cast<std::uint32_t>(attr.maxmsg) : 10,
                                  a3 ? static_cast<std::uint32_t>(attr.msgsize) : 8192)) {
                        ::close(fd); return -12;
                    }
                }
                const int g = proc_.with_fds([&](FdTable& t) { return t.install(fd, (a1 & abi::wire::kOCloexec) != 0); });
                if (g < 0) { ::close(fd); return -24; }
                mq_mode_[sock_ino(fd)] = acc;
                if (a1 & 04000) mq_nonblock_.insert(g);                 // O_NONBLOCK
                return g;
            }
            case S::mq_unlink: {
                const std::string name = ram.cstr(a0, 256);
                const std::string host = name.empty() ? std::string{} : mq_path(name);
                if (host.empty()) return -2;
                return ::unlink(host.c_str()) < 0 ? darwin::fail() : 0;
            }
            case S::mq_timedsend: case S::mq_timedreceive: {
                const int g = static_cast<int>(a0);
                const int h = host_fd(g);
                if (h < 0) return -9;
                mq::Header hd{};
                if (!mq::read_header(h, hd)) return -9;
                const int acc = mq_mode_.count(sock_ino(h)) ? mq_mode_[sock_ino(h)] : 2;
                const bool sending = sc == S::mq_timedsend;
                if (sending ? acc == 0 : acc == 1) return -9;          // EBADF: wrong direction
                // the deadline: an absolute CLOCK_REALTIME timespec, or none
                bool has_deadline = false;
                std::chrono::system_clock::time_point deadline{};
                if (regs_.arg(4)) {
                    struct { std::int64_t sec, nsec; } ts{};
                    if (!ram.get(regs_.arg(4), ts)) return -14;
                    if (ts.nsec < 0 || ts.nsec >= 1'000'000'000) return -22;
                    has_deadline = true;
                    deadline = std::chrono::system_clock::time_point{std::chrono::duration_cast<std::chrono::system_clock::duration>(
                        std::chrono::seconds{ts.sec} + std::chrono::nanoseconds{ts.nsec})};
                }
                const bool nb = mq_nonblock_.count(g) != 0;
                for (;;) {
                    std::int64_t r;
                    if (sending) {
                        auto win = ram.clamp(a1, a2);
                        if (win.empty() && a2) return -14;
                        if (a3 >= 32768) return -22;                       // MQ_PRIO_MAX
                        const int e = mq::try_send(h, win.data(), win.size(), static_cast<std::uint32_t>(a3));
                        r = e ? -e : 0;
                    } else {
                        auto win = ram.clamp(a1, a2);
                        if (win.empty() && a2) return -14;
                        std::uint32_t prio = 0;
                        r = mq::try_receive(h, win.data(), win.size(), &prio);
                        if (r >= 0 && a3 && !ram.put(a3, prio)) return -14;
                    }
                    if (r != -EAGAIN) return r < 0 ? -static_cast<std::int64_t>(darwin::errno_to_linux(static_cast<int>(-r))) : r;
                    if (nb) return -11;
                    if (has_deadline && std::chrono::system_clock::now() >= deadline) return -110;   // ETIMEDOUT
                    // wait a moment, or for a signal
                    std::vector<struct ::pollfd> none;
                    if (signal_aware_poll(none, 5) == -4) return poll_interrupted() == -4 ? -4 : kRestartSys;
                }
            }
            case S::mq_getsetattr: {
                const int g = static_cast<int>(a0);
                const int h = host_fd(g);
                if (h < 0) return -9;
                mq::Header hd{};
                if (!mq::read_header(h, hd)) return -9;
                struct { std::int64_t flags, maxmsg, msgsize, curmsgs, pad[4]; } attr{};
                if (a2) {
                    attr.flags = mq_nonblock_.count(g) ? 04000 : 0;
                    attr.maxmsg = hd.maxmsg; attr.msgsize = hd.msgsize; attr.curmsgs = hd.count;
                    if (!ram.put(a2, attr)) return -14;
                }
                if (a1) {
                    if (!ram.get(a1, attr)) return -14;
                    if (attr.flags & 04000) mq_nonblock_.insert(g); else mq_nonblock_.erase(g);
                }
                return 0;
            }
            case S::mq_notify:
                return 0;                    // registered, never fires (no one asks for it yet)

            case S::nanosleep: case S::clock_nanosleep: {
                // nanosleep(req, rem) / clock_nanosleep(clk, flags, req, rem).
                const bool clk = sc == S::clock_nanosleep;
                struct LinuxTimespec { std::int64_t sec; std::int64_t nsec; };
                LinuxTimespec req{};
                if (!ram.get(clk ? a2 : a0, req)) return -14;
                struct ::timespec ts{static_cast<time_t>(req.sec),
                                     static_cast<long>(req.nsec)};
                constexpr std::uint64_t kTimerAbstime = 1;
                if (clk && (a1 & kTimerAbstime)) {
                    const auto id = linux_clock_to_darwin(static_cast<std::int64_t>(a0));
                    if (!id) return -22;
                    struct ::timespec now{};
                    ::clock_gettime(*id, &now);
                    std::int64_t d = (req.sec - now.tv_sec) * 1'000'000'000LL +
                                     (req.nsec - now.tv_nsec);
                    if (d <= 0) return 0;
                    ts = {static_cast<time_t>(d / 1'000'000'000LL),
                          static_cast<long>(d % 1'000'000'000LL)};
                }
                // Sleep until the deadline or a deliverable guest signal --
                // whichever is first. Linux's nanosleep is interruptible
                // (never restarted, even under SA_RESTART): EINTR, with the
                // time left in `rem`, and the handler runs before the guest
                // sees it. A plain host nanosleep held every signal until
                // the whole sleep ended (100s of SIGALRMs became 4).
                const auto deadline = std::chrono::steady_clock::now() +
                    std::chrono::seconds{ts.tv_sec} + std::chrono::nanoseconds{ts.tv_nsec};
                for (;;) {
                    const auto left = deadline - std::chrono::steady_clock::now();
                    if (left <= std::chrono::nanoseconds::zero()) return 0;
                    const auto ms = std::chrono::ceil<std::chrono::milliseconds>(left).count();
                    std::vector<struct ::pollfd> none;
                    const int rc = signal_aware_poll(none, static_cast<int>(std::min<std::int64_t>(ms, INT32_MAX)));
                    if (rc != -4) continue;                        // timed out (or spurious): recheck
                    const std::uint64_t remp = clk ? regs_.arg(3) : a1;
                    const auto rem = std::max(std::chrono::nanoseconds::zero(),
                                              std::chrono::duration_cast<std::chrono::nanoseconds>(
                                                  deadline - std::chrono::steady_clock::now()));
                    if (remp && !(clk && (a1 & kTimerAbstime))) {
                        const LinuxTimespec r{rem.count() / 1'000'000'000LL, rem.count() % 1'000'000'000LL};
                        if (!ram.put(remp, r)) return -14;
                    }
                    return -4;                                     // EINTR
                }
            }

            case S::umask: {
                // Every create below is a HOST create, so the guest's mask has
                // to be the host's: tracking it alone left files made under
                // umask 027 at 0755 (the host's 022 applied instead).
                const auto m = static_cast<std::uint32_t>(a0 & 0777);
                ::umask(static_cast<mode_t>(m));
                return proc_.umask.exchange(m, std::memory_order_relaxed);
            }
            // -- Resource limits and accounting -----------------------------
            case S::getrlimit: case S::setrlimit: {
                // The legacy 2-arg forms of prlimit64, on the same table.
                return sc == S::setrlimit ? rlimit(a0, a1, 0) : rlimit(a0, 0, a1);
            }
            case S::times: {
                // times(struct tms*) -> clock ticks since an arbitrary epoch.
                // Linux's CLK_TCK is 100, so report centiseconds.
                struct ::rusage ru{};
                ::getrusage(RUSAGE_SELF, &ru);
                struct LinuxTms { std::int64_t utime, stime, cutime, cstime; };
                auto ticks = [](const struct ::timeval& tv) {
                    return static_cast<std::int64_t>(tv.tv_sec) * 100 + tv.tv_usec / 10'000;
                };
                struct ::rusage ch{};
                ::getrusage(RUSAGE_CHILDREN, &ch);
                const LinuxTms out{ticks(ru.ru_utime), ticks(ru.ru_stime),
                                   ticks(ch.ru_utime), ticks(ch.ru_stime)};
                if (a0 && !ram.put(a0, out)) return -14;
                struct ::timespec up{};
                ::clock_gettime(CLOCK_MONOTONIC, &up);
                return up.tv_sec * 100 + up.tv_nsec / 10'000'000;
            }
            case S::getrusage: {
                // struct rusage: the two timevals plus the counters programs
                // actually read (maxrss, faults, context switches).
                struct LinuxRusage {
                    std::int64_t utime_sec, utime_usec, stime_sec, stime_usec;
                    std::int64_t maxrss, ixrss, idrss, isrss;
                    std::int64_t minflt, majflt, nswap, inblock, oublock;
                    std::int64_t msgsnd, msgrcv, nsignals, nvcsw, nivcsw;
                };
                static_assert(sizeof(LinuxRusage) == 144);
                const int who = static_cast<int>(a0) == -1 ? RUSAGE_CHILDREN : RUSAGE_SELF;
                struct ::rusage ru{};
                if (::getrusage(who, &ru) < 0) return darwin::fail();
                LinuxRusage out{};
                out.utime_sec  = ru.ru_utime.tv_sec;
                out.utime_usec = ru.ru_utime.tv_usec;
                out.stime_sec  = ru.ru_stime.tv_sec;
                out.stime_usec = ru.ru_stime.tv_usec;
                // Darwin reports maxrss in BYTES, Linux in kilobytes.
                out.maxrss  = ru.ru_maxrss / 1024;
                out.minflt  = ru.ru_minflt;
                out.majflt  = ru.ru_majflt;
                out.inblock = ru.ru_inblock;
                out.oublock = ru.ru_oublock;
                out.nsignals = ru.ru_nsignals;
                out.nvcsw   = ru.ru_nvcsw;
                out.nivcsw  = ru.ru_nivcsw;
                return ram.put(a1, out) ? 0 : -14;
            }

            case S::getgroups:
                return 0;           // root, no supplementary groups

            // -- waitid(idtype, id, infop, options, rusage). The modern
            //    wait; systemd and Go's os/exec use it. Both kernels share
            //    the idtype values (P_ALL=0, P_PID=1, P_PGID=2).
            case S::waitid: {
                ::idtype_t idt = P_ALL;
                ::id_t id = 0;
                if (a0 == 1) {                               // P_PID
                    auto h = pids_.host_of(static_cast<std::int32_t>(a1));
                    if (!h) return -10;                      // ECHILD
                    idt = P_PID;
                    id = static_cast<::id_t>(*h);
                } else if (a0 == 2) {                        // P_PGID
                    auto h = pids_.host_of(static_cast<std::int32_t>(a1));
                    if (!h) return -10;
                    idt = P_PGID;
                    id = static_cast<::id_t>(*h);
                }
                siginfo_t si{};
                // The option BITS differ: Linux WSTOPPED=2, WCONTINUED=8,
                // WNOWAIT=0x01000000; Darwin 0x08, 0x10, 0x20 (WEXITED=4 and
                // WNOHANG=1 agree). Passing Linux's straight through dropped
                // WNOWAIT -- the "peek" reaped the zombie -- and turned
                // WSTOPPED into WUNTRACED.
                const std::uint64_t lo = a3;
                const int opts = ((lo & 1) ? WNOHANG : 0) | ((lo & 2) ? WSTOPPED : 0)
                               | ((lo & 4) ? WEXITED : 0) | ((lo & 8) ? WCONTINUED : 0)
                               | ((lo & 0x01000000) ? WNOWAIT : 0);
                const bool nowait = (lo & 0x01000000) != 0;
                if (::waitid(idt, id, &si, opts) < 0) return darwin::fail();
                if (a2) {
                    // The guest's siginfo_t: signo/errno/code then the
                    // pid/uid/status union, which is what callers read.
                    struct LinuxSiginfoWait {
                        std::int32_t si_signo, si_errno, si_code, pad_;
                        std::int32_t si_pid, si_uid, si_status;
                        std::uint8_t rest[100];
                    };
                    LinuxSiginfoWait out{};
                    out.si_signo = 17;                       // SIGCHLD
                    out.si_code = si.si_code;
                    out.si_pid = si.si_pid ? pids_.guest_of(si.si_pid) : 0;
                    out.si_status = si.si_status;
                    if (!ram.put(a2, out)) return -14;
                }
                if (si.si_pid && (si.si_code == CLD_EXITED || si.si_code == CLD_KILLED
                                  || si.si_code == CLD_DUMPED)) {
                    const auto g = pids_.guest_of(si.si_pid);
                    if (g > 0 && !nowait) {
                        int st = 0;
                        ::waitpid(si.si_pid, &st, 0);        // actually reap
                        pids_.release(g);
                        std::erase_if(children_,
                                      [&](const Child& c) { return c.host == si.si_pid; });
                    }
                }
                return 0;
            }

            // -- Queued signals. rt_sigqueueinfo(pid, sig, info*) carries
            //    si_code (SI_QUEUE, -1) and a value; they travel in the
            //    target's mailbox with the signal, so the receiver's
            //    siginfo (sigwaitinfo, SA_SIGINFO, signalfd) shows them.
            case S::rt_sigqueueinfo: case S::rt_tgsigqueueinfo: {
                const bool tg = sc == S::rt_tgsigqueueinfo;
                const auto pid = static_cast<std::int32_t>(a0);       // tgid for the tg form
                const auto sig = static_cast<std::int32_t>(tg ? a2 : a1);
                const std::uint64_t ip = tg ? a3 : a2;
                struct { std::int32_t signo, errno_, code, pad_; std::int32_t pid, uid, value; } li{};
                if (!ram.get(ip, li)) return -14;
                if (li.code >= 0 && pid != tgid_) return -1;        // EPERM: only negative codes
                if (sig < 1 || sig > kLinuxNsig) return -22;
                if (pid == tgid_) {
                    g_pending.enqueue({sig, tgid_, li.code, li.value});
                    g_pending.kick_all(); g_pending.notify_waiters();
                    return 0;
                }
                const auto h = pids_.host_of(pid);
                if (!h) return -3;
                if (!pids_.post_signal(pid, {sig, tgid_, li.code, li.value})) return -11;
                if (pids_.ready(pid)) (void)::kill(*h, kKickSignal);
                return 0;
            }

            // -- rt_sigtimedwait(set, info, timeout, size): synchronous
            //    signal reception, how a program waits for SIGCHLD or a
            //    timer without a handler.
            case S::rt_sigtimedwait: {
                std::uint64_t set = 0;
                if (!ram.get(a0, set)) return -14;
                std::uint64_t deadline_ns = 0;
                const bool timed = a2 != 0;          // a {0,0} timeout POLLS: EAGAIN at once
                if (a2) {
                    struct { std::int64_t sec, nsec; } ts{};
                    if (!ram.get(a2, ts)) return -14;
                    deadline_ns = static_cast<std::uint64_t>(ts.sec) * 1'000'000'000ull
                                + static_cast<std::uint64_t>(ts.nsec);
                }
                const auto start = std::chrono::steady_clock::now();
                for (;;) {
                    drain_mail();
                    std::optional<PendingSignals::Info> got;
                    if (const std::uint64_t mine = task_.pending.load(std::memory_order_relaxed) & set) {
                        const int s = std::countr_zero(mine) + 1;
                        task_.pending.fetch_and(~sigbit(s), std::memory_order_relaxed);
                        got = PendingSignals::Info{s, 0, -6 /*SI_TKILL*/, 0};
                    } else {
                        got = g_pending.take(set);
                    }
                    if (got) {
                        if (a1) {
                            LinuxSiginfo si{};
                            si.si_signo = got->signo;
                            si.si_code = got->code;
                            si.si_pid = got->pid;
                            si.si_uid = static_cast<std::int32_t>(proc_.ids() ? proc_.ids()->uid : 0);
                            std::memcpy(si.rest, &got->value, sizeof got->value);   // si_value
                            if (!ram.put(a1, si)) return -14;
                        }
                        return got->signo;
                    }
                    if (timed) {
                        const auto spent = std::chrono::duration_cast<std::chrono::nanoseconds>(
                            std::chrono::steady_clock::now() - start).count();
                        if (static_cast<std::uint64_t>(spent) >= deadline_ns) return -11;  // EAGAIN
                    }
                    // Sleep until one of `set` -- or any signal the guest
                    // would take, which interrupts the wait (EINTR).
                    const std::uint64_t wake = set | ~task_.sig_mask;
                    if (timed) {
                        const auto spent = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
                            std::chrono::steady_clock::now() - start).count());
                        g_pending.wait_for_signal(wake, deadline_ns > spent ? deadline_ns - spent : 0);
                    } else {
                        g_pending.wait_for_signal(wake);
                    }
                    drain_mail();
                    if ((g_pending.bits.load(std::memory_order_relaxed) & set) == 0 &&
                        (g_pending.bits.load(std::memory_order_relaxed) & ~task_.sig_mask) != 0)
                        return -4;                                                       // EINTR
                }
            }
            case S::get_robust_list:
                // The head is per-thread state we accept but never walk
                // (robust-list cleanup only matters when a thread dies
                // holding a lock). Report an empty list.
                if (a1 && !ram.put(a1, std::uint64_t{0})) return -14;
                if (a2 && !ram.put(a2, std::uint64_t{24})) return -14;   // sizeof head
                return 0;

            // -- Identity of the machine. The core owns the hostname (it is
            //    part of MachineSpec and uname reports it), so a guest may
            //    not change it out from under /proc.
            case S::sethostname: case S::setdomainname:
                return -1;                                   // EPERM
            case S::personality:
                // Only the default Linux personality exists here; a guest
                // asking for it back gets 0, asking to CHANGE it gets EINVAL
                // rather than a silent lie.
                return (a0 == 0 || a0 == 0xffffffff) ? 0 : -22;
            case S::capset:
                return 0;                                    // uid 0 holds everything
            case S::restart_syscall:
                // Only the kernel issues this, after a signal interrupted a
                // restartable call. We complete calls before delivering, so
                // it can only arrive spuriously.
                return -4;                                   // EINTR
            case S::vhangup: case S::reboot:
                return -1;                                   // EPERM
            case S::syslog:
                // klogctl: there is no kernel ring buffer to read.
                return a0 == 9 || a0 == 10 ? 0 : -1;         // size queries -> 0
            case S::adjtimex: case S::clock_adjtime:
                return -1;                                   // EPERM: not our clock
            case S::ioprio_get:
                return 4 << 13;                              // IOPRIO_CLASS_BE, level 4
            case S::ioprio_set:
                return 0;
            case S::sched_rr_get_interval: {
                struct { std::int64_t sec, nsec; } ts{0, 10'000'000};   // 10 ms
                return ram.put(a1, ts) ? 0 : -14;
            }
            case S::sched_getattr: case S::sched_setattr:
                // The extended scheduler interface; SCHED_OTHER with no
                // deadline parameters is all this backend offers, and
                // sched_getscheduler already reports that.
                return sc == S::sched_setattr ? 0 : -22;
            case S::kcmp:
                // Compare two processes' resources. Only KCMP_FILE is used in
                // practice (by sandboxes checking fd identity); without the
                // other process's table we cannot answer, and a WRONG answer
                // is worse than a refusal.
                return -38;

            // -- Scheduling. Guest threads are host threads, so the honest
            //    answer for every query comes from the host.
            case S::sched_setaffinity: {
                // Darwin has no hard CPU pinning; XNU places threads itself.
                // The mask is still the guest's: kept per task in the shared
                // table, it reads back, is inherited, and applies by pid.
                const auto pid = static_cast<std::int32_t>(a0);
                const std::int32_t t = pid ? pid : task_.tid;
                if (pid && !pids_.host_of(t)) return -3;              // ESRCH
                std::uint64_t m = 0;
                auto win = ram.at(a2, std::min<std::uint64_t>(a1, 8));
                if (win.empty() && a1) return -14;
                std::memcpy(&m, win.data(), win.size());
                const long ncpu = std::max(1L, ::sysconf(_SC_NPROCESSORS_ONLN));
                const std::uint64_t all = ncpu >= 64 ? ~0ull : (1ull << ncpu) - 1;
                m &= all;
                if (!m) return -22;                                   // EINVAL: no CPU
                pids_.set_affinity(t, m == all ? 0 : m);
                return 0;
            }
            // Policies: SCHED_OTHER(0), BATCH(3) and IDLE(5) take priority 0
            // and are the guest's to choose; FIFO(1)/RR(2) take 1..99 and
            // need CAP_SYS_NICE, which root has -- XNU won't run them, but
            // the guest sees what it set. Kept per task, tree-wide.
            case S::sched_getscheduler: {
                const auto pid = static_cast<std::int32_t>(a0);
                if (static_cast<std::int64_t>(a0) < 0) return -22;
                const std::int32_t t = pid ? pid : task_.tid;
                if (pid && !pids_.host_of(t)) return -3;
                return pids_.policy_of(t) & 0x7f;
            }
            case S::sched_setscheduler: case S::sched_setparam: {
                const auto pid = static_cast<std::int32_t>(a0);
                if (static_cast<std::int64_t>(a0) < 0) return -22;
                const std::int32_t t = pid ? pid : task_.tid;
                if (pid && !pids_.host_of(t)) return -3;
                const std::uint64_t pp = sc == S::sched_setscheduler ? a2 : a1;
                std::int32_t prio = 0;
                if (!pp || !ram.get(pp, prio)) return pp ? -14 : -22;
                const int pol = sc == S::sched_setscheduler
                    ? static_cast<int>(a1 & ~0x40000000ull)            // minus SCHED_RESET_ON_FORK
                    : (pids_.policy_of(t) & 0x7f);
                const bool rt = pol == 1 || pol == 2;
                if (pol != 0 && pol != 1 && pol != 2 && pol != 3 && pol != 5) return -22;
                if (rt ? (prio < 1 || prio > 99) : prio != 0) return -22;
                if (rt) {
                    const auto ids = proc_.ids();
                    if (ids && ids->euid != 0) return -1;              // EPERM
                }
                pids_.set_policy(t, pol);
                rt_prio_[t] = rt ? prio : 0;
                return 0;
            }
            case S::sched_getparam: {
                const auto pid = static_cast<std::int32_t>(a0);
                const std::int32_t t = pid ? pid : task_.tid;
                if (pid && !pids_.host_of(t)) return -3;
                const auto it = rt_prio_.find(t);
                return ram.put(a1, std::int32_t{it == rt_prio_.end() ? 0 : it->second}) ? 0 : -14;
            }
            case S::sched_get_priority_max: case S::sched_get_priority_min:
                // SCHED_FIFO/RR (1/2) span 1..99 on Linux; SCHED_OTHER is 0.
                return (a0 == 1 || a0 == 2) ? (sc == S::sched_get_priority_max ? 99 : 1) : 0;
            case S::getcpu: {
                // getcpu(cpu*, node*, cache*). Report the core this host
                // thread is on right now -- what the guest is actually doing.
                if (a0 && !ram.put(a0, std::uint32_t{current_cpu()})) return -14;
                if (a1 && !ram.put(a1, std::uint32_t{0})) return -14;   // one NUMA node
                return 0;
            }

            // -- prctl(option, ...). A grab-bag; these are the options real
            //    programs depend on.
            case S::prctl: {
                constexpr std::uint64_t kSetName = 15, kGetName = 16,
                                        kSetNoNewPrivs = 38, kGetNoNewPrivs = 39,
                                        kSetDumpable = 4, kGetDumpable = 3,
                                        kSetPdeathsig = 1, kGetPdeathsig = 2,
                                        kSetSeccomp = 22, kGetSeccomp = 21,
                                        kCapbsetRead = 23, kSetChildSubreaper = 36;
                switch (a0) {
                    case kSetName: {
                        // The thread name; /proc/self/comm reads it back.
                        auto name = ram.cstr(a1, 16);
                        ::pthread_setname_np(name.c_str());
                        if (task_.tid == tgid_) pids_.set_comm(tgid_, name);
                        return 0;
                    }
                    case kGetName: {
                        char buf[16]{};
                        ::pthread_getname_np(::pthread_self(), buf, sizeof buf);
                        auto win = ram.at(a1, sizeof buf);
                        if (win.empty()) return -14;
                        std::memcpy(win.data(), buf, sizeof buf);
                        return 0;
                    }
                    // PR_SET_NO_NEW_PRIVS is a one-way latch that only
                    // RESTRICTS: nothing in linuxity's world grants
                    // privilege anyway (there is no setuid execution), so
                    // honouring it is exact, not a pretence. pacman 7's
                    // download sandbox sets it and aborts if it fails --
                    // which is why `pacman -Sy` died here.
                    case kSetNoNewPrivs:
                        no_new_privs_ = a1 != 0;
                        return 0;
                    case kGetNoNewPrivs:
                        return no_new_privs_ ? 1 : 0;
                    case kSetDumpable: case kGetDumpable:
                        return a0 == kGetDumpable ? 1 : 0;
                    case 0x59616d61: {      // PR_SET_PTRACER (Yama)
                        // who may trace us though not our ancestor: Breakpad
                        // lets its dump child (a CLONE of the crashing
                        // process, so not an ancestor) attach this way
                        const auto who = static_cast<std::int64_t>(a1);
                        if (who == -1) { pids_.set_ptracer(tgid_, -1); return 0; }   // PR_SET_PTRACER_ANY
                        if (who == 0) { pids_.set_ptracer(tgid_, 0); return 0; }
                        if (who < 0 || !pids_.host_of(static_cast<std::int32_t>(who))) return -22;
                        pids_.set_ptracer(tgid_, static_cast<std::int32_t>(who));
                        return 0;
                    }
                    case kSetPdeathsig: {
                        // The signal to send this process when its parent
                        // dies. The parent is another host process (each
                        // guest process is one), so watch it: a thread
                        // sleeps in one kevent(EVFILT_PROC, NOTE_EXIT) and
                        // raises the signal for us, at most once. Clearing
                        // (0) disarms it; the generation drops a stale one.
                        if (a1 > static_cast<std::uint64_t>(kLinuxNsig)) return -22;
                        pdeathsig_ = static_cast<int>(a1);
                        const auto gen = ++pdeath_gen_;
                        const auto ph = parent_ > 0 ? pids_.host_of(parent_) : std::nullopt;
                        if (pdeathsig_ && ph && *ph > 0) {
                            const int sig = pdeathsig_;
                            const pid_t watch = *ph;
                            std::thread([this, sig, watch, gen] {
                                const int kq = ::kqueue();
                                struct ::kevent ev{};
                                EV_SET(&ev, static_cast<uintptr_t>(watch), EVFILT_PROC, EV_ADD | EV_ONESHOT, NOTE_EXIT, 0, nullptr);
                                struct ::kevent out{};
                                // ESRCH from registering: it already died
                                const bool gone = kq < 0 || ::kevent(kq, &ev, 1, nullptr, 0, nullptr) < 0 ||
                                                  ::kevent(kq, nullptr, 0, &out, 1, nullptr) >= 0;
                                if (kq >= 0) ::close(kq);
                                if (gone && pdeath_gen_.load() == gen) {
                                    g_pending.enqueue({sig, 0, 0 /*SI_USER*/, 0});
                                    g_pending.kick_all();
                                    g_pending.notify_waiters();
                                }
                            }).detach();
                        }
                        return 0;
                    }
                    case kGetPdeathsig:
                        return ram.put(a1, std::int32_t{pdeathsig_}) ? 0 : -14;
                    case kSetSeccomp:
                        // PR_SET_SECCOMP(SECCOMP_MODE_STRICT=1) is enforced;
                        // a filter (2) is accepted, see S::seccomp below.
                        if (a1 == 1) enter_seccomp_strict();
                        else if (a1 == 2) seccomp_mode_ = 2;
                        else return -22;
                        return 0;
                    case kGetSeccomp:
                        return seccomp_mode_;
                    case kCapbsetRead:
                        return 1;               // uid 0: every bound capability
                    case kSetChildSubreaper:
                        pids_.set_subreaper(tgid_, a1 != 0);   // see PidSpace: orphans
                        return 0;
                    case 37: {                                   // PR_GET_CHILD_SUBREAPER
                        const std::int32_t v = pids_.is_subreaper(tgid_) ? 1 : 0;
                        return ram.put(a1, v) ? 0 : -14;
                    }
                    default:
                        // An unknown prctl is EINVAL, not ENOSYS: the
                        // SYSCALL exists, the option doesn't. libc branches
                        // on exactly that difference.
                        return -22;
                }
            }

            // -- seccomp(op, flags, args). linuxity is not a sandbox (see
            //    doc/ROADMAP.md): a filter is ACCEPTED and not enforced,
            //    which is the same contract as the Linux ptrace backend.
            //    The alternative is worse than useless -- pacman, systemd,
            //    OpenSSH and Chrome all treat a seccomp failure as fatal,
            //    so ENOSYS turns "no extra hardening" into "cannot run".
            case S::seccomp: {
                constexpr std::uint64_t kSetModeStrict = 0,
                                        kSetModeFilter = 1,
                                        kGetActionAvail = 2;
                switch (a0) {
                    case kSetModeStrict: if (a1 || a2) return -22; enter_seccomp_strict(); return 0;
                    case kSetModeFilter: seccomp_mode_ = 2; return 0;
                    case kGetActionAvail: return 0;    // every action "available"
                    default: return -22;
                }
            }

            // -- capget/capset: uid 0 holds everything, and nothing here
            //    drops privilege, so report a full set.
            case S::capget: {
                struct CapData { std::uint32_t effective, permitted, inheritable; };
                if (a1) {
                    const CapData full{~0u, ~0u, ~0u};
                    const CapData sets[2] = {full, full};   // two 32-bit chunks
                    if (!ram.put(a1, sets)) return -14;
                }
                return 0;
            }

            // (Credentials -- set*id, setgroups -- are the portable
            //  dispatcher's: abi/creds.hpp's rules over per-process state.)

            // -- Time of day. gettimeofday is the single most-called syscall
            //    in a shell session (every prompt, every `date`, every log
            //    line), and the core forwards it here.
            case S::gettimeofday: {
                struct ::timeval tv{};
                if (::gettimeofday(&tv, nullptr) < 0) return darwin::fail();
                if (a0) {
                    const LinuxTimeval out{tv.tv_sec, tv.tv_usec};
                    if (!ram.put(a0, out)) return -14;
                }
                if (a1) {                        // struct timezone: obsolete, zeros
                    const std::int32_t tz[2] = {0, 0};
                    if (!ram.put(a1, tz)) return -14;
                }
                return 0;
            }
            case S::clock_settime: case S::settimeofday:
                return -1;                       // EPERM: the host clock is not ours

            // -- Interval timers (alarm, SIGALRM timeouts). See hvf_timer.hpp.
            case S::setitimer: {
                const int which = static_cast<int>(a0);
                if (!TimerSet::valid_itimer(which)) return -22;
                TimerSet::Interval next{};
                if (a1) {
                    LinuxItimerval v{};
                    if (!ram.get(a1, v)) return -14;
                    next.value = std::chrono::seconds{v.value.sec}
                               + std::chrono::microseconds{v.value.usec};
                    next.interval = std::chrono::seconds{v.interval.sec}
                                  + std::chrono::microseconds{v.interval.usec};
                }
                const auto prev = timers_.set_interval(which, next);
                if (a2 && !ram.put(a2, to_itimerval(prev))) return -14;
                return 0;
            }
            case S::getitimer: {
                const int which = static_cast<int>(a0);
                if (!TimerSet::valid_itimer(which)) return -22;
                return ram.put(a1, to_itimerval(timers_.get_interval(which))) ? 0 : -14;
            }

            // -- POSIX timers (timer_create and friends).
            case S::timer_create: {
                // sigevent { sigval, signo, notify, ... }: we need signo and
                // notify. SIGEV_THREAD is implemented as SIGEV_SIGNAL --
                // glibc itself builds SIGEV_THREAD on a helper thread plus a
                // signal, so the observable behaviour is a signal either way.
                int signo = 14, notify = kSigevSignal;
                if (a1) {
                    struct LinuxSigevent {
                        std::uint64_t value;
                        std::int32_t signo, notify;
                    } ev{};
                    if (!ram.get(a1, ev)) return -14;
                    signo = ev.signo;
                    notify = ev.notify;
                }
                const int id = timers_.create(signo, notify);
                return ram.put(a2, std::int32_t{id}) ? 0 : -14;
            }
            case S::timer_settime: {
                constexpr std::uint64_t kAbstime = 1;
                LinuxItimerspec v{};
                if (a2 && !ram.get(a2, v)) return -14;
                TimerSet::Interval next{
                    std::chrono::seconds{v.value.sec} + std::chrono::nanoseconds{v.value.nsec},
                    std::chrono::seconds{v.interval.sec} + std::chrono::nanoseconds{v.interval.nsec}};
                const auto prev = timers_.set_posix(static_cast<int>(a0), next,
                                                    (a1 & kAbstime) != 0);
                if (!prev) return -22;           // EINVAL: no such timer
                if (a3 && !ram.put(a3, to_itimerspec(*prev))) return -14;
                return 0;
            }
            case S::timer_gettime: {
                const auto cur = timers_.get_posix(static_cast<int>(a0));
                if (!cur) return -22;
                return ram.put(a1, to_itimerspec(*cur)) ? 0 : -14;
            }
            case S::timer_getoverrun: {
                const auto n = timers_.overrun(static_cast<int>(a0));
                return n ? *n : -22;
            }
            case S::timer_delete:
                return timers_.erase(static_cast<int>(a0)) ? 0 : -22;

            default:
                return std::nullopt;
        }
    }

public:
    // Write back and forget EVERY shared file mapping: the address space is
    // going away (exec, exit) and the guest's stores must not go with it.
    void sync_all_shared() { sync_shared(0, ~std::uint64_t{0} >> 1, /*drop=*/true); }

    // The ONE way this process ends, from exit_group or the end of the
    // main loop: every thread stops (Linux does not wait for them, and one
    // blocked in a host call can't be kicked), shared mappings reach their
    // files, the embedder's exit hooks run (zygote VM budget), stdio
    // flushes, and _exit. Never returns.
    using ExitHook = std::function<void()>;
    void on_exit(ExitHook h) { exit_hooks_.push_back(std::move(h)); }
    // What this process answers, through its memory service, about its own
    // /proc entries that only it knows (maps, auxv, environ...): another
    // guest process reading /proc/<us>/maps -- a debugger, a crash reporter
    // -- has no host /proc to ask.
    void set_own_facts(memsvc::FactFn f) { own_facts_ = std::move(f); }
    // ...and asking another process for one of its own.
    [[nodiscard]] std::optional<std::string> fact_of(std::int32_t g, std::string_view leaf) {
        const std::string p = memsvc_path(g);
        if (p.empty() || g == tgid_) return std::nullopt;
        return memsvc::fact(p, leaf);
    }
    // XNU's exit makes a SESSION LEADER wait, with no timeout, until its
    // controlling tty's output has drained (proc_exit -> ttywait), and a
    // leader can't drop the tty first (TIOCNOTTY is EINVAL). Linux exits at
    // once and leaves the bytes buffered for the master. So a parent that
    // waits for the child before reading the pty (pexpect, test harnesses)
    // deadlocked: the shell's "exit" echo was never read, so it never ended.
    // Here the posted status is made final and the parent kicked: it reaps
    // us from the table, and the host process ends whenever the reader
    // drains the tty -- the output is kept, as on Linux.
    void release_parent_from_tty_drain() noexcept {
        if (::getsid(0) != ::getpid()) return;
        const int t = ::open("/dev/tty", O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
        if (t < 0) return;
        int q = 0;
        const bool pending = ::ioctl(t, TIOCOUTQ, &q) == 0 && q > 0;
        ::close(t);
        if (!pending) return;
        pids_.mark_exit_final(tgid_);
        ::kill(::getppid(), SIGCHLD);
    }

    [[noreturn]] void end_process(int status) {
        if (fault_prof())
            std::fprintf(stderr, "[faults %d] %llu repaired, %llu us, %zu chunks\n", tgid_,
                         static_cast<unsigned long long>(g_fault_n.load()),
                         static_cast<unsigned long long>(g_fault_ns.load() / 1000), machine_.populated());
        if (std::getenv("LINUXITY_DEBUG") && (status & 0xff))
            std::fprintf(stderr, "linuxity: guest pid %d exits %d\n", tgid_, status & 0xff);
        if (!tracees_.empty()) pids_.detach_all_of(tgid_);   // Linux's exit_ptrace
        pids_.reparent_children_of(tgid_);
        pids_.post_exit(tgid_, (status & 0xff) << 8);
        proc_.request_group_exit(status);
        sync_all_shared();
        for (auto& h : exit_hooks_) h();
        std::fflush(nullptr);
        release_parent_from_tty_drain();
        ::_exit(status);
    }
private:

    // Write back every copy-fallback shared map of the file `fd` names
    // (same device and inode), keeping them mapped.
    void sync_shared_of_file(int fd) {
        struct ::stat want{};
        if (::fstat(fd, &want) != 0) return;
        std::vector<std::pair<std::uint64_t, std::uint64_t>> ranges;
        proc_.with_shared_maps([&](auto& v) {
            for (const auto& m : v) {
                struct ::stat st{};
                if (::fstat(m.fd, &st) == 0 && st.st_dev == want.st_dev && st.st_ino == want.st_ino)
                    ranges.emplace_back(m.at, m.len);
            }
            return 0;
        });
        for (const auto& [at, len] : ranges) sync_shared(at, len, /*drop=*/false);
    }

    // Write the shared file mappings overlapping [at, at+len) back to their
    // files; with `drop`, the range is going away, so forget the covered
    // mappings (a partial unmap keeps the rest registered). The ONE place a
    // MAP_SHARED store reaches its file: munmap, MAP_FIXED, msync, exit.
    void sync_shared(std::uint64_t at, std::uint64_t len, bool drop) {
        struct Job { std::uint64_t from, n; int fd; std::int64_t off; bool close; };
        std::vector<Job> jobs;
        proc_.with_shared_maps([&](auto& v) {
            for (auto it = v.begin(); it != v.end();) {
                const std::uint64_t lo = std::max(at, it->at);
                const std::uint64_t hi = std::min(at + len, it->at + it->len);
                if (lo >= hi) { ++it; continue; }
                const bool whole = drop && lo <= it->at && hi >= it->at + it->len;
                jobs.push_back({lo, hi - lo, it->fd,
                                it->off + static_cast<std::int64_t>(lo - it->at), whole});
                if (whole) { it = v.erase(it); continue; }
                if (drop && lo == it->at) {           // unmapped a head
                    it->off += static_cast<std::int64_t>(hi - it->at);
                    it->len -= hi - it->at;
                    it->at = hi;
                } else if (drop && hi == it->at + it->len) {   // ... a tail
                    it->len = lo - it->at;
                }
                ++it;
            }
            return 0;
        });
        const auto ram = machine_.ram();
        for (const Job& j : jobs) {
            // Never write past the file's end: the mapping can be longer
            // than the file (its tail reads as zeros and does not exist).
            struct ::stat st{};
            std::uint64_t n = j.n;
            if (::fstat(j.fd, &st) == 0) {
                const auto size = static_cast<std::int64_t>(st.st_size);
                n = j.off >= size ? 0 : std::min<std::uint64_t>(n, static_cast<std::uint64_t>(size - j.off));
            }
            const auto win = n ? ram.at(j.from, n) : decltype(ram.at(0, 0)){};
            for (std::uint64_t done = 0; done < win.size();) {
                const ::ssize_t w = ::pwrite(j.fd, win.data() + done, win.size() - done,
                                             static_cast<off_t>(j.off) + static_cast<off_t>(done));
                if (w <= 0) break;
                done += static_cast<std::uint64_t>(w);
            }
            if (j.close) ::close(j.fd);
        }
    }

    // -- Page protection: the guest's page tables are a cache ----------------
    // What a guest page may do is decided by ONE thing, fill_prot below: the
    // VMA map, the brk heap, and the end of a mapped file. The stage-1
    // entries are computed from it when a chunk enters the VM
    // (HvfMachine::populate) and recomputed here whenever it changes; a
    // fault re-asks it (repair_fault), so an entry that is stale or missing
    // costs a refault, never a wrong answer.
    void fill_prot(std::uint64_t lo, std::uint64_t hi, std::uint8_t* out) {
        constexpr std::uint64_t P = AddressSpace::kPageSize;
        const std::uint64_t n = (hi - lo) / P;
        std::memset(out, 0, n);
        auto paint = [&](std::uint64_t b, std::uint64_t e, std::uint8_t p) {
            b = std::max(b, lo);
            e = std::min(e, hi);
            for (std::uint64_t a = b; a < e; a += P) out[(a - lo) / P] = p;
        };
        proc_.with_space([&](AddressSpace& t) {
            const auto& v = t.vmas();
            auto it = std::upper_bound(v.begin(), v.end(), lo,
                                       [](std::uint64_t a, const Vma& m) { return a < m.end; });
            for (; it != v.end() && it->begin < hi; ++it)
                paint(it->begin, it->end, static_cast<std::uint8_t>(it->prot));
            // the brk heap is not a VMA: [base, break) is read/write
            const std::uint64_t base = t.arena().brk_base, top = AddressSpace::page_up(t.brk());
            if (top > base)
                paint(base, top, static_cast<std::uint8_t>(GuestProt::read | GuestProt::write));
            return 0;
        });
        // A file mapping's pages at or past the file's end have nothing
        // behind them: SIGBUS on Linux (report_fault, past_file_end). The
        // host maps whole 16 KiB pages and would show zeros there instead.
        proc_.with_backings([&](auto& bs) {
            for (const auto& b : bs) {
                if (b.at >= hi || b.at + b.len <= lo) continue;
                struct ::stat st{};
                if (::fstat(b.fd, &st) != 0) continue;
                const auto size = static_cast<std::uint64_t>(st.st_size);
                const auto off = static_cast<std::uint64_t>(b.off);
                const std::uint64_t live = size <= off ? 0 : AddressSpace::page_up(size - off);
                if (live < b.len) paint(b.at + live, b.at + b.len, 0);
            }
            return 0;
        });
    }
    [[nodiscard]] std::uint8_t prot_at(std::uint64_t va) {
        std::uint8_t p = 0;
        const std::uint64_t pg = AddressSpace::page_down(va);
        fill_prot(pg, pg + AddressSpace::kPageSize, &p);
        return p;
    }
    // The truth changed over [at, at+len): recompute the entries that are in
    // the VM. Other threads may hold old translations: the stub's tlbi is
    // broadcast (inner-shareable), so this vCPU running it before the
    // syscall returns drops them for every vCPU of the VM.
    void sync_pte(std::uint64_t at, std::uint64_t len) {
        if (!len) return;
        if (machine_.refresh(at, len, [this](std::uint64_t lo, std::uint64_t hi, std::uint8_t* o) {
                fill_prot(lo, hi, o);
            }))
            cpu_.flush_tlb_on_entry();
    }
    // (The protection is already in the VMA map by the time these run; the
    // argument documents the call site's intent.)
    void set_pte_prot(std::uint64_t at, std::uint64_t len, GuestProt) { sync_pte(at, len); }
    void reset_pte_prot(std::uint64_t at, std::uint64_t len) { sync_pte(at, len); }

    // A guest abort the truth does not explain: a chunk not in the VM yet,
    // an entry older than the map, a slot evicted under a stale TLB entry,
    // a chunk mid-swap in back_shared. Fix it and retry the instruction;
    // false means it is a real fault (a signal). A fault that keeps coming
    // back at the same pc and address after "repairs" is treated as real
    // rather than looping forever.
    [[nodiscard]] bool repair_fault() {
        if (!fault_prof()) return repair_fault_();
        const auto t0 = std::chrono::steady_clock::now();
        const bool r = repair_fault_();
        if (r) {
            g_fault_n.fetch_add(1);
            g_fault_ns.fetch_add(static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::steady_clock::now() - t0).count()));
        }
        return r;
    }
    static bool fault_prof() {
        static const bool on = std::getenv("LINUXITY_PROFILE_FAULTS") != nullptr;
        return on;
    }
    static inline std::atomic<std::uint64_t> g_fault_n{0}, g_fault_ns{0};
    [[nodiscard]] bool repair_fault_() {
        const std::uint64_t ec = regs_.ec();
        if (ec != 0x24 && ec != 0x20) return false;
        const std::uint64_t va = cpu_.fault_address() & 0x00ff'ffff'ffff'ffffull;   // TBI0
        if (va >= machine_.mem_size() || va < HvfLayout::floor) return false;
        if (va == last_fault_va_ && regs_.elr == last_fault_pc_) {
            // The same fault again right after a repair. Rarely legitimate
            // more than a few times (an eviction racing the retry), so after
            // many it is a fault the tables can't fix -- report it rather
            // than loop forever.
            if (++fault_repeats_ > 64) {
                fault_repeats_ = 0;
                if (std::getenv("LINUXITY_DEBUG"))
                    std::fprintf(stderr, "linuxity: fault at %#llx keeps recurring after repair (prot %d, esr %#llx, s2 %d)\n",
                                 static_cast<unsigned long long>(va), prot_at(va),
                                 static_cast<unsigned long long>(regs_.esr), cpu_.stage2_ipa().has_value());
                return false;
            }
        } else {
            last_fault_va_ = va;
            last_fault_pc_ = regs_.elr;
            fault_repeats_ = 0;
        }
        const std::uint64_t iss = regs_.esr & 0x1ffffff;
        const bool write = ec == 0x24 && (iss >> 6 & 1) && !(iss >> 8 & 1);   // WnR, not a CM op
        const std::uint8_t need = ec == 0x20 ? 4 : write ? 2 : 1;
        const std::uint8_t have = prot_at(va);
        if (!(have & need) && !(need == 1 && (have & 2))) return false;
        if (cpu_.stage2_ipa()) {
            if (past_file_end(va)) return false;
            machine_.settle();                    // a swap in progress: wait it out
            cpu_.flush_tlb_on_entry();            // a stale VA->slot entry
            return true;
        }
        auto perms = [this](std::uint64_t lo, std::uint64_t hi, std::uint8_t* o) { fill_prot(lo, hi, o); };
        switch (machine_.populate(va, perms)) {
            case HvfMachine::Populate::mapped: return true;
            case HvfMachine::Populate::busy: cpu_.flush_tlb_on_entry(); return true;
            case HvfMachine::Populate::present:
                (void)machine_.refresh(va, AddressSpace::kPageSize, perms);
                cpu_.flush_tlb_on_entry();
                return true;
            case HvfMachine::Populate::failed: break;
        }
        if (std::getenv("LINUXITY_DEBUG"))
            std::fprintf(stderr, "linuxity: cannot bring guest memory %#llx into the VM (%zu/%zu chunks)\n",
                         static_cast<unsigned long long>(va), machine_.populated(), machine_.slots());
        return false;
    }

    // What a fork must carry: every mapping and the brk heap, on host pages,
    // with near neighbours merged (each extent is one Mach memory entry).
    // Everything else in the window is unmapped and reads as zero anyway.
    [[nodiscard]] std::vector<HvfMachine::Extent> fork_extents() {
        const std::uint64_t hp = HvfMachine::host_page();
        std::vector<HvfMachine::Extent> r;
        proc_.with_space([&](AddressSpace& t) {
            r.reserve(t.vmas().size() + 1);
            for (const Vma& v : t.vmas()) r.push_back({v.begin, v.end});
            const std::uint64_t base = t.arena().brk_base, top = AddressSpace::page_up(t.brk());
            if (top > base) r.push_back({base, top});
            return 0;
        });
        for (auto& e : r) { e.lo &= ~(hp - 1); e.hi = (e.hi + hp - 1) & ~(hp - 1); }
        std::sort(r.begin(), r.end(), [](const auto& a, const auto& b) { return a.lo < b.lo; });
        std::vector<HvfMachine::Extent> out;
        constexpr std::uint64_t kMergeGap = 1ull << 20;
        for (const auto& e : r) {
            if (e.hi <= e.lo) continue;
            if (!out.empty() && e.lo <= out.back().hi + kMergeGap) out.back().hi = std::max(out.back().hi, e.hi);
            else out.push_back(e);
        }
        // only what may hold data: a COW snapshot costs per byte covered
        return machine_.touched_extents(out);
    }

    // munmap'd memory goes back to the host, unless a shared object still
    // backs part of the range (its pages are the object's, not ours).
    void release_pages(std::uint64_t at, std::uint64_t len) {
        const bool shared = proc_.with_backings([&](auto& bs) {
            for (const auto& b : bs)
                if (b.at < at + len && b.at + b.len > at) return true;
            return false;
        });
        if (!shared) machine_.discard(at, len);
    }
    // A file this process maps shared changed size (truncate/ftruncate).
    // The host maps whole 16 KiB pages, so a page of the file that is now
    // past EOF but shares a host page with one that isn't still reads as
    // zeros on the host -- where Linux, with 4 KiB pages, raises SIGBUS. So
    // the GUEST's page tables say what the file can back: no access past
    // EOF (the abort becomes SIGBUS in report_fault, see past_file_end),
    // the mapping's own protection where it grew back.
    void file_resized(int fd) {
        struct ::stat fs{};
        if (::fstat(fd, &fs) != 0) return;
        const auto size = static_cast<std::uint64_t>(fs.st_size);
        std::vector<std::pair<std::uint64_t, std::uint64_t>> dead, live;
        proc_.with_backings([&](auto& v) {
            for (const auto& b : v) {
                struct ::stat bs{};
                if (::fstat(b.fd, &bs) != 0 || bs.st_ino != fs.st_ino || bs.st_dev != fs.st_dev) continue;
                const auto off = static_cast<std::uint64_t>(b.off);
                // first guest page of the mapping that starts at or past EOF
                const std::uint64_t cut = size <= off ? 0
                    : std::min<std::uint64_t>(b.len, AddressSpace::page_up(size - off));
                if (cut < b.len) dead.emplace_back(b.at + cut, b.len - cut);
                if (cut) live.emplace_back(b.at, cut);
            }
            return 0;
        });
        for (const auto& [at, n] : dead) set_pte_prot(at, n, GuestProt::none);
        for (const auto& [at, n] : live) set_pte_prot(at, n, GuestProt::none);
    }
    // -- memfd seals ---------------------------------------------------------
    // A write a seal forbids is EPERM. Only memfds carry seals, and checking
    // is a host xattr read, so it runs only once this process has seen one
    // (created, inherited or received: an unlinked regular file is the
    // cheap tell, and a memfd is always unlinked).
    [[nodiscard]] std::int64_t seal_denies(int h, std::int64_t at, std::size_t n) {
        if (!memfds_) {
            struct ::stat st{};
            if (::fstat(h, &st) != 0 || st.st_nlink != 0 || !S_ISREG(st.st_mode)) return 0;
            memfds_ = true;
        }
        const auto s = memfd_seals(h);
        if (!s) return 0;
        if (*s & (kSealWrite | kSealFutureWrite)) return -1;          // EPERM
        if ((*s & kSealGrow) && n) {
            struct ::stat st{};
            (void)::fstat(h, &st);
            const std::int64_t from = at >= 0 ? at : ::lseek(h, 0, SEEK_CUR);
            if (from + static_cast<std::int64_t>(n) > st.st_size) return -1;
        }
        return 0;
    }

    // -- Real shared pages ---------------------------------------------------
    // Drop the shared backings inside [at, at+len): the guest range goes back
    // to private zero memory (munmap, MAP_FIXED over it, exec). A backing
    // only PARTLY covered stays shared whole: its host pages are bigger
    // than the guest's, and the guest still maps the rest of them.
    void drop_backings(std::uint64_t at, std::uint64_t len) {
        std::vector<ProcessState::Backing> gone;
        proc_.with_backings([&](auto& v) {
            for (auto it = v.begin(); it != v.end();) {
                if (it->at < at || it->at + it->len > at + len) { ++it; continue; }
                gone.push_back(*it);
                it = v.erase(it);
            }
            return 0;
        });
        for (const auto& b : gone) {
            (void)machine_.back_shared(b.at, b.len, -1, 0);
            ::close(b.fd);
        }
    }
    // Back [at, at+len) with `fd` at `off`, shared, and remember it. The
    // backing takes its own reference to the object.
    [[nodiscard]] bool add_backing(std::uint64_t at, std::uint64_t len, int fd, std::int64_t off) {
        const int own = ::fcntl(fd, F_DUPFD_CLOEXEC, 3);
        if (own < 0) return false;
        if (!machine_.back_shared(at, len, own, off)) { ::close(own); return false; }
        proc_.with_backings([&](auto& v) { v.push_back({at, len, own, off}); return 0; });
        return true;
    }
    // A fresh object for MAP_SHARED|MAP_ANONYMOUS: an unlinked shm object
    // of `len` bytes. Fork children map the same one, so the memory is
    // shared the way Linux shares it (and not merely copied at fork).
    [[nodiscard]] static int anon_shared_object(std::uint64_t len) {
        static std::atomic<unsigned> seq{0};
        char name[64];
        std::snprintf(name, sizeof name, "/lx%d.%u", ::getpid(), seq.fetch_add(1));
        const int fd = ::shm_open(name, O_RDWR | O_CREAT | O_EXCL, 0600);
        if (fd < 0) return -1;
        ::shm_unlink(name);
        if (::ftruncate(fd, static_cast<off_t>(len)) < 0) { ::close(fd); return -1; }
        return fd;
    }

    [[nodiscard]] Maybe do_memory(abi::Sysno sc) {
        using S = abi::Sysno;
        switch (sc) {
            case S::brk: case S::mmap: case S::munmap: case S::mprotect: case S::mremap: break;
            default: return do_memory_locked(sc);
        }
        const auto lock = proc_.mmap_lock();   // see ProcessState::mmap_lock
        return do_memory_locked(sc);
    }

    [[nodiscard]] Maybe do_memory_locked(abi::Sysno sc) {
        using S = abi::Sysno;
        const std::uint64_t a0 = regs_.arg(0), a1 = regs_.arg(1),
                            a2 = regs_.arg(2), a3 = regs_.arg(3);
        switch (sc) {
            case S::brk: {
                // Pages the break newly covers must read as zero, as fresh
                // kernel pages do: glibc's calloc skips clearing memory that
                // just came from sbrk. Guest RAM here is one flat region that
                // outlives exec and is copied on fork, so the bytes above the
                // old break were the PREVIOUS image's heap -- apt's http method
                // built libtasn1 trees out of apt-get's leftover strings and
                // crashed on every download.
                std::uint64_t before = 0, now = 0;
                proc_.with_space([&](AddressSpace& t) {
                    before = t.set_brk(0);
                    now = t.set_brk(a0);
                    return 0;
                });
                const std::uint64_t lo = AddressSpace::page_up(before), hi = AddressSpace::page_up(now);
                if (hi > lo) {
                    machine_.zero(lo, hi - lo);
                    reset_pte_prot(lo, hi - lo);       // the heap may grow over an unmapped hole
                } else if (lo > hi) {
                    set_pte_prot(hi, lo - hi, GuestProt::none);   // shrunk: the old top is gone
                }
                return static_cast<std::int64_t>(now);
            }
            case S::mmap: {
                // Guest MAP_* bits come from abi/wire/mmap.hpp. These used to be
                // redeclared inline right here (`kFixed = 0x10, kAnon = 0x20`),
                // which is how a constant ends up with no single place to fix.
                const bool anon = abi::wire::is_anonymous(a3);
                const std::uint64_t len = AddressSpace::page_up(a1);
                if (a1 == 0) return -22;
                // RLIMIT_AS: the whole address space (every VMA) may not
                // pass the soft limit -- ENOMEM, as mm/mmap.c may_expand_vm.
                if (const auto as = proc_.rlimits[9].cur; as != ProcessState::kInf) {
                    const std::uint64_t used = proc_.with_space([&](AddressSpace& t) {
                        std::uint64_t n = 0;
                        for (const Vma& v : t.vmas()) n += v.end - v.begin;
                        return n;
                    });
                    if (used + len > as) return -12;
                }
                // MAP_FIXED_NOREPLACE: the address is pinned, but an overlap
                // is EEXIST -- it must never replace what is there.
                if (abi::wire::fixed_must_not_replace(a3)) {
                    if (a0 & (AddressSpace::kPageSize - 1)) return -22;
                    const bool used = proc_.with_space([&](AddressSpace& t) {
                        for (const Vma& v : t.vmas())
                            if (v.begin < a0 + len && v.end > a0) return true;
                        return false;
                    });
                    if (used) return -17;                          // EEXIST
                }
                // A MAP_FIXED map replaces whatever was there: a shared file
                // map it covers must reach its file first.
                if (abi::wire::wants_fixed(a3)) {
                    sync_shared(a0, len, /*drop=*/true);
                    drop_backings(a0, len);
                }
                const bool shared = abi::wire::has_map(a3, abi::wire::MapFlag::shared);
                const std::uint64_t hp = HvfMachine::host_page();
                // A shared map gets REAL shared pages, which the host only
                // has at its own page size: place it on a host page, and
                // round its span up (the tail is the object's, unseen). A file
                // offset inside a host page (4 KiB-aligned, as Linux allows)
                // is backed from the host page that holds it, with the guest's
                // window starting `lead` bytes in -- so the pages are still the
                // file's own, coherent with write() and every other mapper.
                const std::uint64_t lead0 = (shared && !anon) ? regs_.arg(5) % hp : 0;
                const bool host_shared = shared && (anon || lead0 % AddressSpace::kPageSize == 0) &&
                                         (!abi::wire::wants_fixed(a3) || (a0 - lead0) % hp == 0);
                const std::uint64_t lead = host_shared ? lead0 : 0;
                const std::uint64_t span = host_shared ? (lead + len + hp - 1) / hp * hp : len;
                std::uint64_t base = proc_.with_space([&](AddressSpace& t) {
                    return t.map(abi::wire::wants_fixed(a3) && host_shared ? a0 - lead : a0,
                                 host_shared ? span : a1, prot_from_linux(a2),
                                 abi::wire::wants_fixed(a3), anon,
                                 host_shared ? hp : AddressSpace::kPageSize); });
                if (base == AddressSpace::kFail) return -12;          // ENOMEM
                if (host_shared && lead) {
                    // the bytes before the window belong to no guest mapping
                    proc_.with_space([&](AddressSpace& t) { return t.unmap(base, lead); });
                    set_pte_prot(base, lead, GuestProt::none);
                }
                std::uint64_t at = base + (host_shared ? lead : 0);
                {
                    // the new range's permissions, enforced (the range may
                    // also carry a narrower one from an earlier mapping)
                    const GuestProt np = prot_from_linux(a2);
                    const GuestProt rwx = GuestProt::read | GuestProt::write | GuestProt::exec;
                    if (np != rwx) set_pte_prot(at, span - lead, np);
                    else reset_pte_prot(at, span - lead);
                }
                // (a shared map's host-page tail is part of its VMA: what
                // lies past the object's end faults there, as past EOF)
                proc_.unname(at, at + len);
                // Bounds only: the backing slabs are mapped when something
                // touches them, not for a reservation that may never be used.
                if (at < HvfLayout::floor || at >= machine_.mem_size() || len > machine_.mem_size() - at)
                    return -12;

                if (anon) {
                    if (host_shared) {
                        const int obj = anon_shared_object(span);
                        const bool ok = obj >= 0 && add_backing(at, span, obj, 0);
                        if (obj >= 0) ::close(obj);
                        if (ok) {
                            proc_.name(at, at + len, "/dev/zero (deleted)");
                            return static_cast<std::int64_t>(at);
                        }
                    }
                    // A fresh anonymous mapping must read as zero -- and for
                    // an ANON map the guest asked for the whole page span, so
                    // clearing to the page-rounded end is correct here.
                    machine_.zero(at, len);
                    return static_cast<std::int64_t>(at);
                }

                // File-backed. Read what the file actually has, then zero the
                // remainder of the mapping.
                //
                // The zeroing is NOT optional, and it is the subtlety that
                // cost the most debugging here. ld.so loads a library in
                // layers: first one big PROT_NONE reservation, then each
                // PT_LOAD MAP_FIXED over it with a length rounded up to the
                // segment's MEMORY size -- which exceeds its FILE size
                // whenever the segment has a .bss tail. Linux satisfies the
                // excess with zero-filled pages; a backend that just preads
                // leaves whatever the previous layer wrote there. For glibc's
                // libc.so.6 that means the text map's bytes stay visible in
                // the data segment's tail, and the guest loads an ELF header
                // where a GOT pointer belongs -- faulting on 0x...464c4587,
                // which is "\x7fELF" read as an address.
                //
                // Note `a1` (the requested length), not `len` (page-rounded):
                // segments SHARE pages. libc's data segment starts at vaddr
                // 0x1bd090, 0x90 bytes into a page the text segment already
                // covers, so rounding up here would wipe a neighbour.
                const int ffd = proc_.with_fds([&](FdTable& t) { return t.host(static_cast<int>(regs_.arg(4))); }).value_or(-1);
                if (ffd < 0) return -9;                              // EBADF
                // Another copy-fallback MAP_SHARED view of this same file in
                // this process holds stores the file hasn't seen yet: write
                // them back before this mapping reads it -- by either path
                // below, the real host mapping or the copy. Firefox writes a
                // /dev/shm block through one fd's mapping and maps it again
                // through a second, read-only fd (MOZ_RELEASE_ASSERT(
                // GetHeader().mMagic == kSharedStringMapMagic)).
                sync_shared_of_file(ffd);
                const auto foff = static_cast<off_t>(regs_.arg(5));
                if (shared) {
                    // A shared WRITABLE map needs a writable file (EACCES),
                    // and a memfd sealed against writing refuses it (EPERM).
                    const int fl = ::fcntl(ffd, F_GETFL);
                    if (abi::wire::has_prot(a2, abi::wire::Prot::write) && fl >= 0 &&
                        (fl & O_ACCMODE) == O_RDONLY) return -13;
                    if (abi::wire::has_prot(a2, abi::wire::Prot::write) && memfds_)
                        if (const auto s = memfd_seals(ffd); s && (*s & (kSealWrite | kSealFutureWrite)))
                            return -1;
                }
                if (char fp[PATH_MAX]; ::fcntl(ffd, F_GETPATH, fp) == 0)
                    proc_.name(at, at + len, unresolve_ ? unresolve_(fp) : std::string{fp},
                               static_cast<std::uint64_t>(foff), shared);
                if (host_shared) {
                    // The file's own pages: coherent with read()/write() and
                    // every other process mapping it -- and with another
                    // mapping of it here (a JIT's RW view and RX view). Past
                    // EOF the host faults; the guest sees that as SIGBUS.
                    if (add_backing(base, span, ffd, foff - static_cast<off_t>(lead))) {
                        if (has(prot_from_linux(a2), GuestProt::exec)) machine_.publish_code(at, span - lead);
                        // The host maps 16 KiB pages, so guest 4 KiB pages
                        // wholly past EOF but inside the host's last page
                        // read zeros; on Linux they are SIGBUS. Fence them
                        // now, as a later truncate would (file_resized).
                        file_resized(ffd);
                        return static_cast<std::int64_t>(at);
                    }
                }
                auto win = machine_.ram().at(at, len);
                if (win.size() < a1) return -12;
                auto n = ::pread(ffd, win.data(), a1, foff);
                if (n < 0) return darwin::fail();
                machine_.note_touched(at, static_cast<std::uint64_t>(n));
                const auto got = static_cast<std::uint64_t>(n);
                if (got < a1) {
                    auto tail = machine_.ram().at(at + got, a1 - got);
                    if (!tail.empty()) std::memset(tail.data(), 0, tail.size());
                }
                // The mapping may be an executable segment written through the
                // host's data view; publish it to the instruction stream.
                if (has(prot_from_linux(a2), GuestProt::exec))
                    machine_.publish_code(at, len);
                // Writable and shared: remember it, so the guest's stores
                // are written back to the file (see ProcessState::SharedMap).
                if (abi::wire::has_map(a3, abi::wire::MapFlag::shared) &&
                    abi::wire::has_prot(a2, abi::wire::Prot::write)) {
                    const int own = ::fcntl(ffd, F_DUPFD_CLOEXEC, 3);
                    if (own >= 0)
                        proc_.with_shared_maps([&](auto& v) {
                            v.push_back({at, a1, own, static_cast<std::int64_t>(foff)});
                            return 0;
                        });
                }
                return static_cast<std::int64_t>(at);
            }
            case S::munmap: {
                // EINVAL for an unaligned start or an empty range (mm/mmap.c)
                if ((a0 & (AddressSpace::kPageSize - 1)) || a1 == 0) return -22;
                std::uint64_t len = AddressSpace::page_up(a1);
                proc_.lock_pages(a0, len, false);        // unmapped memory isn't locked
                // A shared map's VMA spans whole host pages; unmapping the
                // part the guest asked for (its own length) releases them all.
                proc_.with_backings([&](auto& v) {
                    for (const auto& b : v)
                        if (b.at == a0 && b.len > len && b.len - len < HvfMachine::host_page()) len = b.len;
                    return 0;
                });
                sync_shared(a0, len, /*drop=*/true);
                drop_backings(a0, len);
                proc_.with_space([&](AddressSpace& t) { return t.unmap(a0, len); });
                proc_.unname(a0, a0 + len);
                // Gone means gone: a later touch faults (SIGSEGV), as on
                // Linux, and the memory goes back to the host.
                set_pte_prot(a0, len, GuestProt::none);
                release_pages(a0, len);
                return 0;
            }
            case S::mprotect: {
                // ENFORCED: the VMA map records it (/proc/self/maps) and the
                // guest's stage-1 entries carry it (AP/UXN), so a write to a
                // read-only page, any touch of PROT_NONE and a jump into
                // non-executable memory fault -- SIGSEGV, as on Linux. Code
                // flipped to executable is published to the I-cache.
                if (a0 % AddressSpace::kPageSize) return -22;
                const GuestProt p = prot_from_linux(a2);
                if (!proc_.with_space([&](AddressSpace& t) { return t.protect(a0, a1, p); })) return -12;
                set_pte_prot(a0, AddressSpace::page_up(a1), p);
                if (has(p, GuestProt::exec)) machine_.publish_code(a0, AddressSpace::page_up(a1));
                return 0;
            }
            // -- mlock family. Guest RAM is a single host mapping that
            //    linuxity already keeps resident, so locking a guest range
            //    means locking the host pages behind it -- which is exactly
            //    what a caller like gpg-agent wants (key material that can't
            //    be paged out). If the host refuses (RLIMIT_MEMLOCK), report
            //    ENOMEM/EPERM as Linux would, never ENOSYS: gpg treats ENOSYS
            //    as "this kernel can't protect memory" and degrades silently.
            case S::mlock: case S::munlock: case S::mlock2: {
                auto win = machine_.ram().clamp(a0, a1);
                if (win.empty() && a1) return -12;               // ENOMEM: unmapped
                const int rc = sc == S::munlock ? ::munlock(win.data(), win.size())
                                                : ::mlock(win.data(), win.size());
                if (rc < 0) return darwin::fail();
                proc_.lock_pages(a0, a1, sc != S::munlock);
                return 0;
            }
            case S::mlockall: case S::munlockall:
                // The whole guest is one mapping; locking all of it would pin
                // every byte of guest RAM. Accept: Linux grants mlockall to
                // root, and pinning is an optimisation the guest can't observe.
                return 0;
            case S::mincore: {
                // mincore(addr, len, vec): one byte per page, bit 0 =
                // resident. Guest RAM is a live host mapping, so ask the host.
                const std::uint64_t pages = AddressSpace::page_up(a1) / AddressSpace::kPageSize;
                auto vec = machine_.ram().clamp(a2, pages);
                if (vec.empty() && pages) return -14;
                if (!proc_.with_space([&](AddressSpace& sp) { return sp.find(a0) != nullptr; }))
                    return -12;                                  // ENOMEM: not mapped
                std::memset(vec.data(), 1, vec.size());          // resident
                return 0;
            }
            case S::msync: {
                // msync(addr, len, flags): write a shared file mapping's
                // pages back to its file (they live in guest RAM, not in the
                // host's page cache). Validate the range like Linux.
                if (a0 % AddressSpace::kPageSize) return -22;    // EINVAL
                if (!proc_.with_space([&](AddressSpace& sp) { return sp.find(a0) != nullptr; }))
                    return -12;
                sync_shared(a0, AddressSpace::page_up(a1), /*drop=*/false);
                return 0;
            }
            case S::madvise: {
                // Only MADV_DONTNEED changes visible state: anonymous pages
                // must read back as zero afterwards. glibc's malloc relies
                // on it when trimming. Every other advice is a hint.
                constexpr std::uint64_t kDontNeed = 4;
                if (a2 == kDontNeed) {
                    const Vma* v = proc_.with_space([&](AddressSpace& t) { return t.find(a0); });
                    // (a shared object keeps its contents: DONTNEED only
                    // drops OUR view of them, which then reads them back)
                    const bool backed = proc_.with_backings([&](auto& bv) {
                        for (const auto& b : bv) if (a0 >= b.at && a0 < b.at + b.len) return true;
                        return false;
                    });
                    if (v && v->anonymous && !backed) machine_.zero(a0, AddressSpace::page_up(a1));
                }
                return 0;
            }
            case S::mremap: {
                // mremap(old, old_len, new_len, flags, new_addr). Grow or
                // move by allocating fresh space and copying: guest RAM is
                // one flat region, so a copy IS the remap. MREMAP_MAYMOVE
                // must be set for a move (else ENOMEM, as Linux does).
                constexpr std::uint64_t kMayMove = 1;
                const std::uint64_t old_len = AddressSpace::page_up(a1);
                const std::uint64_t new_len = AddressSpace::page_up(a2);
                const Vma* v = proc_.with_space([&](AddressSpace& t) { return t.find(a0); });
                if (!v) return -14;
                if (new_len <= old_len) {
                    proc_.with_space([&](AddressSpace& t) { return t.unmap(a0 + new_len, old_len - new_len); });
                    set_pte_prot(a0 + new_len, old_len - new_len, GuestProt::none);
                    return static_cast<std::int64_t>(a0);
                }
                if (!(a3 & kMayMove)) return -12;
                const GuestProt prot = v->prot;
                const bool anon = v->anonymous;
                std::uint64_t to = proc_.with_space([&](AddressSpace& t) { return t.map(0, new_len, prot, false, anon); });
                if (to == AddressSpace::kFail) return -12;
                // Copy only what may hold data: untouched pages of the old
                // range read as zero, and so does the fresh new range.
                machine_.zero(to, new_len);
                for (const auto& e : machine_.touched_extents({{a0, a0 + old_len}})) {
                    auto src = machine_.ram().at(e.lo, e.hi - e.lo);
                    auto dst = machine_.ram().at(to + (e.lo - a0), e.hi - e.lo);
                    if (src.empty() || dst.size() < src.size()) return -14;
                    std::memmove(dst.data(), src.data(), src.size());
                }
                proc_.with_space([&](AddressSpace& t) { return t.unmap(a0, old_len); });
                set_pte_prot(a0, old_len, GuestProt::none);
                set_pte_prot(to, new_len, prot);
                release_pages(a0, old_len);
                return static_cast<std::int64_t>(to);
            }
            default:
                return std::nullopt;
        }
    }

    // One eventfd read or write (see do_io). The pipe holds the counter as
    // a run of 8-byte deltas; reading drains them into one sum.
    [[nodiscard]] std::int64_t eventfd_io(const FdTable::EventFdEnds& ev, bool reading,
                                          std::uint64_t buf, std::uint64_t len) {
        const GuestRam ram = machine_.ram();
        if (len < 8) return -22;                                         // EINVAL
        if (!reading) {
            std::uint64_t add = 0;
            if (!ram.get(buf, add)) return -14;
            if (add == ~std::uint64_t{0}) return -22;
            if (add == 0) return 8;
            return ::write(ev.write, &add, sizeof add) < 0 ? darwin::fail() : 8;
        }
        // Block (or EAGAIN) until there is a delta, like the pipe would.
        std::uint64_t first = 0;
        const ::ssize_t n = ::read(ev.read, &first, sizeof first);
        if (n < 0) return darwin::fail();
        if (n != 8) return -5;
        const int fl = ::fcntl(ev.read, F_GETFL);
        (void)::fcntl(ev.read, F_SETFL, fl | O_NONBLOCK);
        std::uint64_t sum = first, d = 0;
        while (::read(ev.read, &d, sizeof d) == 8) sum += d;
        std::uint64_t give = sum;
        if (ev.semaphore) {
            give = 1;
            const std::uint64_t rest = sum - 1;
            if (rest) (void)::write(ev.write, &rest, sizeof rest);
        }
        (void)::fcntl(ev.read, F_SETFL, fl);
        return ram.put(buf, give) ? 8 : -14;
    }

    [[nodiscard]] Maybe do_io(abi::Sysno sc) {
        using S = abi::Sysno;
        const auto gfd = static_cast<int>(regs_.arg(0));
        const std::uint64_t a0 = regs_.arg(0), a1 = regs_.arg(1),
                            a2 = regs_.arg(2), a3 = regs_.arg(3);
        const GuestRam ram = machine_.ram();

        // fd-object syscalls of this process, one at a time (the maps are
        // shared by its threads, FdObjects). Waits take their object out
        // under the lock and block outside it.
        auto fdo_lock = lock_fd_objects_for(sc);
        // /proc/<pid>/mem: positional access to a guest's memory
        if (!mem_fds_.empty()) {
            std::unique_lock ml{fdo_->mu};
            if (auto it = mem_fds_.find(gfd); it != mem_fds_.end()) {
                if (sc == S::close) { mem_fds_.erase(it); }
                else if (auto r = mem_io(sc, it->second)) return r;
            }
        }

        // /dev/full (emulated over host /dev/zero): every write is ENOSPC.
        if (sc == S::write || sc == S::pwrite64 || sc == S::writev ||
            sc == S::pwritev || sc == S::pwritev2)
            if (proc_.with_fds([&](FdTable& t) { return t.kind(gfd) == HostFd::Kind::full; }))
                return std::int64_t{-28};

        // fd-table operations first: they don't need a resolved host fd.
        switch (sc) {
            case S::close: {
                const int rc = proc_.with_fds([&](FdTable& t) { return t.close(gfd); });
                if (rc == 0) fd_gone(gfd);
                // A pumped listener whose last guest fd just went: stop the
                // pump, refusing what it still holds (as Linux would).
                if (proc_.has_pumps())
                    proc_.with_pumps([&](ProcessState::Pumps& m) {
                        for (auto it = m.begin(); it != m.end();)
                            it = it->second->serves(it->first) ? std::next(it) : m.erase(it);
                        proc_.note_pumps(!m.empty());
                        return 0;
                    });
                return rc;
            }
            case S::dup:   return proc_.with_fds([&](FdTable& t) { return t.dup(gfd, std::nullopt, false); });
            case S::dup3: {
                if (static_cast<int>(a1) == gfd) return -22;          // EINVAL
                // dup3 onto an open fd closes it first: forget what it was
                if (proc_.with_fds([&](FdTable& t) { return t.open(static_cast<int>(a1)) && t.open(gfd); }))
                    fd_gone(static_cast<int>(a1));
                return proc_.with_fds([&](FdTable& t) { return t.dup(gfd, static_cast<int>(a1), (a2 & abi::wire::kOCloexec) != 0); });
            }
            case S::fcntl: return do_fcntl(gfd, a1, a2);
            case S::ioctl: {
                auto h = proc_.with_fds([&](FdTable& t) { return t.host(gfd); });
                if (!h) return -9;
                return do_ioctl(*h, a1, a2);
            }
            case S::ppoll:
                return with_wait_mask(regs_.arg(3), regs_.arg(4), [&] { return do_ppoll(regs_.arg(0), a1, a2); });
            case S::pselect6: {
                // the 6th argument is {const sigset_t* ss; size_t ss_len}
                struct { std::uint64_t ss, len; } sig{};
                if (regs_.arg(5) && !machine_.ram().get(regs_.arg(5), sig)) return -14;
                return with_wait_mask(sig.ss, sig.len,
                                      [&] { return do_pselect(regs_.arg(0), a1, a2, a3, regs_.arg(4)); });
            }

            // eventfd2(initval, flags): a counter you can poll. curl, glib
            // and every event loop uses one as a wakeup channel, and curl
            // reports a failure here as "Out of memory". Darwin has no
            // eventfd, but a pipe has the property that matters -- it is
            // pollable and can be written from another thread -- and the
            // counter semantics only have to be consistent, since nothing
            // but the owner interprets the bytes.
            case S::eventfd2: {
                int p[2];
                if (::pipe(p) < 0) return darwin::fail();
                for (int e : p) {
                    ::fcntl(e, F_SETFD, FD_CLOEXEC);
                    if (a1 & abi::wire::kONonblock)
                        ::fcntl(e, F_SETFL, ::fcntl(e, F_GETFL) | O_NONBLOCK);
                }
                // One guest fd, both pipe ends: a read drains, a write
                // signals. The write end is kept alive by the EventFd record
                // so the read end never sees EOF.
                const int g = proc_.with_fds([&](FdTable& t) {
                    return t.install_eventfd(p[0], p[1], (a1 & abi::wire::kOCloexec) != 0,
                                             (a1 & 1u) /*EFD_SEMAPHORE*/ ? HostFd::Kind::eventfd_sem
                                                                        : HostFd::Kind::eventfd);
                });
                if (g < 0) { ::close(p[0]); ::close(p[1]); return -24; }
                if (a0) {
                    const std::uint64_t init = a0;
                    (void)::write(p[1], &init, sizeof init);
                }
                return g;
            }
            case S::sync:  ::sync(); return 0;

            // -- Kernel objects that are file descriptors. Linux exposes a
            //    lot of state as "an fd you can poll"; Darwin has the same
            //    capabilities in other shapes. See hvf_fdobj.hpp.
            case S::memfd_create: {
                // An anonymous, growable, mappable file. Used for shared
                // buffers and for passing an fd instead of a path.
                const std::string name = ram.cstr(a0, 251);
                if (name.size() > 249) return -22;                    // EINVAL: name too long
                if (a1 & ~0x7ull) return -22;                         // CLOEXEC|ALLOW_SEALING|HUGETLB
                const int h = make_memfd(name, (a1 & 2) != 0);       // MFD_ALLOW_SEALING
                memfds_ = true;
                if (h < 0) return darwin::fail();
                // MFD_CLOEXEC is 1, NOT O_CLOEXEC's 0x80000. memfd_create has
                // its own tiny flag space; using the open-flag bit here
                // silently fails to set close-on-exec and the fd leaks
                // through every later exec.
                return install_or_close(h, (a1 & abi::wire::kMfdCloexec) != 0);
            }
            case S::memfd_secret:
                // Memory no other process (not even the kernel) can map.
                // Darwin has no equivalent, and faking it would be a LIE
                // about a security property, so refuse as a kernel without
                // the feature does.
                return -38;
            case S::timerfd_create: {
                // A timer you can poll. The expiration count is delivered
                // through a pipe fed by the process timer wheel.
                int p[2];
                if (::pipe(p) < 0) return darwin::fail();
                for (int e : p) ::fcntl(e, F_SETFD, FD_CLOEXEC);
                if (a1 & abi::wire::kONonblock)
                    ::fcntl(p[0], F_SETFL, ::fcntl(p[0], F_GETFL) | O_NONBLOCK);
                const int g = proc_.with_fds([&](FdTable& t) {
                    // a counter, read as a sum: a timerfd's read returns every
                    // expiration since the last one (the eventfd arithmetic)
                    return t.install_eventfd(p[0], p[1], (a1 & 1) != 0, HostFd::Kind::eventfd);
                });
                if (g < 0) { ::close(p[0]); ::close(p[1]); return -24; }
                // Each fire writes one u64 to the pipe, so a read yields the
                // count exactly as timerfd promises.
                const int write_end = p[1];
                timerfds_[g] = timers_.create(0, kSigevNone);
                timers_.set_notifier(timerfds_[g], [write_end] {
                    const std::uint64_t one = 1;
                    (void)::write(write_end, &one, sizeof one);
                });
                return g;
            }
            case S::timerfd_settime: {
                auto it = timerfds_.find(gfd);
                if (it == timerfds_.end()) return -22;
                constexpr std::uint64_t kAbstime = 1;        // TFD_TIMER_ABSTIME
                LinuxItimerspec v{};
                if (a2 && !ram.get(a2, v)) return -14;
                TimerSet::Interval next{
                    std::chrono::seconds{v.value.sec} + std::chrono::nanoseconds{v.value.nsec},
                    std::chrono::seconds{v.interval.sec} + std::chrono::nanoseconds{v.interval.nsec}};
                const auto prev = timers_.set_posix(it->second, next, (a1 & kAbstime) != 0);
                if (!prev) return -22;
                if (a3 && !ram.put(a3, to_itimerspec(*prev))) return -14;
                return 0;
            }
            case S::timerfd_gettime: {
                auto it = timerfds_.find(gfd);
                if (it == timerfds_.end()) return -22;
                const auto cur = timers_.get_posix(it->second);
                if (!cur) return -22;
                return ram.put(a1, to_itimerspec(*cur)) ? 0 : -14;
            }
            case S::signalfd4: {
                // Signals delivered as readable records, so a program can
                // select() on them instead of using a handler.
                std::uint64_t set = 0;
                if (a1 && !ram.get(a1, set)) return -14;
                if (gfd >= 0 && signalfds_.contains(gfd)) {   // re-arm an existing fd
                    signalfds_[gfd].mask = set;
                    return gfd;
                }
                int p[2];
                if (::pipe(p) < 0) return darwin::fail();
                for (int e : p) ::fcntl(e, F_SETFD, FD_CLOEXEC);
                if (a3 & abi::wire::kONonblock)
                    ::fcntl(p[0], F_SETFL, ::fcntl(p[0], F_GETFL) | O_NONBLOCK);
                const int g = proc_.with_fds([&](FdTable& t) {
                    return t.install_eventfd(p[0], p[1], (a3 & 1) != 0);
                });
                if (g < 0) { ::close(p[0]); ::close(p[1]); return -24; }
                signalfds_[g] = {set, p[1]};
                return g;
            }
            case S::inotify_init1: {
                if (!hub_) return -38;
                auto in = std::make_shared<InotifyFd>(*hub_);
                if (!in->valid()) return darwin::fail();
                const int rd = ::dup(in->read_end());        // the guest's pollable fd
                if (rd < 0) return darwin::fail();
                const auto g = install_or_close(rd, (a0 & 1) != 0);
                if (g < 0) return g;
                inotifies_[static_cast<int>(g)] = std::move(in);
                return g;
            }
            case S::inotify_add_watch: {
                auto it = inotifies_.find(gfd);
                if (it == inotifies_.end()) return -22;
                // The path arrives translated via the dispatcher's REDIRECT;
                // do_io has no path, so resolve it here.
                if (!resolve_) return -38;
                const std::string host = resolve_(ram.cstr(a1));
                if (host.empty()) return -2;
                const std::string guest = unresolve_ ? unresolve_(host) : ram.cstr(a1);
                return it->second->add_watch(guest, host, static_cast<std::uint32_t>(a2));
            }
            case S::inotify_rm_watch: {
                auto it = inotifies_.find(gfd);
                if (it == inotifies_.end()) return -22;
                return it->second->rm_watch(static_cast<int>(a1));
            }
            case S::pidfd_open: {
                auto h = pids_.host_of(static_cast<std::int32_t>(a0));
                if (!h) return -3;                           // ESRCH
                int fd = make_pidfd(*h);
                // ESRCH from an EXITING process: its status is posted before
                // its host exit begins, so ask now (not before the attach)
                if (fd < 0 && errno == ESRCH && pids_.exit_of(static_cast<std::int32_t>(a0)))
                    fd = make_pidfd(*h, /*guest_exited=*/true);
                if (fd < 0) return darwin::fail();
                const auto g = install_or_close(fd, true);
                if (g >= 0) pidfds_[static_cast<int>(g)] = static_cast<std::int32_t>(a0);
                return g;
            }
            case S::pidfd_send_signal: {
                auto it = pidfds_.find(gfd);
                if (it == pidfds_.end()) return -9;
                return deliver_signal(it->second, static_cast<std::int32_t>(a1));
            }
            case S::pidfd_getfd:
                // Steal an fd from another process's table. We would have to
                // reach into a sibling linuxity's FdTable; refuse rather
                // than hand back something that isn't that fd.
                return -38;
            case S::pipe2: {
                // pipe2(int fds[2], flags): a real Darwin pipe, installed
                // into the guest's table. Host ends are CLOEXEC regardless.
                int p[2];
                if (::pipe(p) < 0) return darwin::fail();
                for (int e : p) {
                    ::fcntl(e, F_SETFD, FD_CLOEXEC);
                    if (a1 & abi::wire::kONonblock)
                        ::fcntl(e, F_SETFL, ::fcntl(e, F_GETFL) | O_NONBLOCK);
                }
                const bool cx = (a1 & abi::wire::kOCloexec) != 0;
                // BOTH ends in ONE locked section. Two separate install()
                // calls would also be correct here, but doing it atomically
                // keeps the guest's fd numbering deterministic when another
                // thread is opening files concurrently -- pipe(2) promises
                // the two lowest free descriptors.
                const auto g = proc_.with_fds([&](FdTable& t) {
                    return std::pair{t.install(p[0], cx), t.install(p[1], cx)};
                });
                if (g.first < 0 || g.second < 0) return -24;         // EMFILE
                const std::int32_t pair[2] = {g.first, g.second};
                return ram.put(regs_.arg(0), pair) ? 0 : -14;
            }
            default: break;
        }

        const auto hfd = proc_.with_fds([&](FdTable& t) { return t.host(gfd); });
        // An eventfd is one guest fd over a pipe PAIR: reads drain the read
        // end, writes signal the write end.
        const auto wfd = proc_.with_fds([&](FdTable& t) { return t.write_host(gfd); });
        auto need_fd = [&]() -> bool { return hfd.has_value(); };
        // eventfd(2): a 64-bit counter over a pipe of 8-byte deltas. A read
        // takes the whole counter (or 1, under EFD_SEMAPHORE) and resets it
        // (or decrements it); a write adds; reads and writes of anything
        // but 8 bytes are EINVAL. The pipe gives poll/epoll and blocking for
        // free; the arithmetic is here. Passing the pipe's bytes straight
        // through made `write 5, write 7, read` return 5, not 12.
        if (sc == S::read || sc == S::write)
            if (const auto ev = proc_.with_fds([&](const FdTable& t) { return t.eventfd(gfd); })) {
                if (sc == S::write && [&] { std::lock_guard l{fdo_->mu}; return timerfds_.count(gfd) != 0; }())
                    return -22;   // a timerfd takes no writes
                return eventfd_io(*ev, sc == S::read, a1, a2);
            }
        switch (sc) {
            case S::read: {
                if (!need_fd()) return -9;                          // EBADF
                auto win = ram.clamp(a1, a2);
                if (win.empty() && a2) return -14;                  // EFAULT
                // An inotify fd: records from linuxity's own fsnotify (see
                // InotifyFd); block like Linux unless the fd is nonblocking.
                // (A raw read on the kqueue would be ENXIO.)
                std::shared_ptr<InotifyFd> in;
                {
                    std::lock_guard l{fdo_->mu};
                    if (auto it = inotifies_.find(gfd); it != inotifies_.end()) in = it->second;
                }
                if (in) {
                    const bool nb = (::fcntl(*hfd, F_GETFL) & O_NONBLOCK) != 0;
                    for (;;) {
                        const long n = in->drain(win);
                        if (n != 0) return n;                                  // records, or -EINVAL
                        if (nb) return -11;                                    // EAGAIN
                        pollfd p{*hfd, POLLIN, 0};
                        if (::poll(&p, 1, -1) < 0 && errno == EINTR) return -4;
                    }
                }
                if (const auto j = tty_job_control(*hfd, false)) return j;  // background reader
                if (const auto w = wait_ready(*hfd, POLLIN)) return w;    // a signal came first
                if (const auto eof = seqpacket_recv_gate(*hfd, true)) return *eof;
                auto n = ::read(*hfd, win.data(), win.size());
                if (n < 0 && errno == ECONNRESET && net::is_seqpacket(*hfd))
                    return 0;                                          // SEQPACKET: the peer left
                return n < 0 ? darwin::fail() : n;
            }
            case S::write: {
                if (!need_fd()) return -9;
                auto win = ram.clamp(a1, a2);
                if (win.empty() && a2) return -14;
                if (const auto e = seal_denies(*hfd, 0, win.size())) return e;
                if (const auto j = tty_job_control(*wfd, true)) return j;   // background writer, TOSTOP
                if (const auto w = wait_ready(*wfd, POLLOUT)) return w;
                auto n = ::write(*wfd, win.data(), win.size());
                return n < 0 ? darwin::fail() : n;
            }
            case S::pread64: {
                if (!need_fd()) return -9;
                auto win = ram.clamp(a1, a2);
                if (win.empty() && a2) return -14;
                auto n = ::pread(*hfd, win.data(), win.size(), static_cast<off_t>(a3));
                return n < 0 ? darwin::fail() : n;
            }
            case S::pwrite64: {
                if (!need_fd()) return -9;
                auto win = ram.clamp(a1, a2);
                if (win.empty() && a2) return -14;
                if (const auto e = seal_denies(*hfd, static_cast<std::int64_t>(a3), win.size())) return e;
                if (static_cast<std::int64_t>(a3) < 0) return -22;
                // Linux: pwrite on an O_APPEND fd appends, whatever the
                // offset (pwrite(2) BUGS); Darwin writes at the offset.
                const int fl = ::fcntl(*wfd, F_GETFL);
                auto n = (fl >= 0 && (fl & O_APPEND)) ? ::write(*wfd, win.data(), win.size())
                                                     : ::pwrite(*wfd, win.data(), win.size(), static_cast<off_t>(a3));
                return n < 0 ? darwin::fail() : n;
            }
            case S::readv: case S::writev:
                if (!need_fd()) return -9;
                return do_vector(sc == S::writev, sc == S::writev ? *wfd : *hfd, a1, a2);

            // -- Positional vectored I/O. preadv/pwritev take an offset;
            //    the v2 forms add a flags word whose bits (RWF_HIPRI,
            //    RWF_DSYNC, RWF_NOWAIT) are all hints we can honour by
            //    ignoring, except RWF_NOWAIT which we approximate by letting
            //    the fd's own O_NONBLOCK decide.
            case S::preadv: case S::pwritev:
            case S::preadv2: case S::pwritev2: {
                if (!need_fd()) return -9;
                const bool writing = sc == S::pwritev || sc == S::pwritev2;
                // The offset is split across two registers on 32-bit ABIs;
                // on both of ours it is a single argument.
                auto off = static_cast<off_t>(a3);
                if (writing && off >= 0) {                     // O_APPEND: appends (see pwrite64)
                    const int fl = ::fcntl(*wfd, F_GETFL);
                    if (fl >= 0 && (fl & O_APPEND)) off = -1;
                }
                return do_vector_at(writing, writing ? *wfd : *hfd, a1, a2, off);
            }

            // -- sendfile(out, in, off*, count). A copy the kernel can do
            //    without bouncing through user space; Darwin's sendfile only
            //    works socket-bound, so use the same pread/pwrite loop as
            //    copy_file_range -- which is what Linux falls back to across
            //    filesystems anyway.
            case S::sendfile: {
                const int out = host_fd(gfd);
                const int in = host_fd(static_cast<int>(a1));
                if (out < 0 || in < 0) return -9;
                std::int64_t off = -1;
                if (a2) { std::int64_t v{}; if (!ram.get(a2, v)) return -14; off = v; }
                const std::int64_t moved = copy_between(in, out, off, -1, a3);
                if (moved < 0) return moved;
                if (a2 && !ram.put(a2, off + moved)) return -14;
                return moved;
            }

            // -- splice/tee/vmsplice: zero-copy pipe plumbing. The OBSERVABLE
            //    contract is "move N bytes between these descriptors", which
            //    a read/write loop satisfies; only the copy-avoidance is
            //    lost. Refusing instead breaks `tar | ssh`-style pipelines
            //    and Go's io.Copy fast path.
            case S::splice: {
                const int in = host_fd(gfd);
                const int out = host_fd(static_cast<int>(a2));
                if (in < 0 || out < 0) return -9;
                std::int64_t in_off = -1, out_off = -1;
                if (a1) { std::int64_t v{}; if (!ram.get(a1, v)) return -14; in_off = v; }
                if (a3) { std::int64_t v{}; if (!ram.get(a3, v)) return -14; out_off = v; }
                const std::int64_t moved = copy_between(in, out, in_off, out_off,
                                                        regs_.arg(4));
                if (moved < 0) return moved;
                if (a1 && in_off >= 0 && !ram.put(a1, in_off + moved)) return -14;
                if (a3 && out_off >= 0 && !ram.put(a3, out_off + moved)) return -14;
                return moved;
            }
            case S::tee: {
                // tee duplicates without consuming, which needs a peek we
                // cannot do on a pipe. Report 0 ("nothing copied"), the same
                // answer a caller gets from an empty pipe, so it falls back
                // to read/write rather than failing.
                return 0;
            }
            case S::vmsplice: {
                // Guest pages -> pipe. A plain writev to the pipe has the
                // same effect.
                if (!need_fd()) return -9;
                return do_vector(/*writing=*/true, *wfd, a1, a2);
            }

            // -- Allocation and flushing.
            case S::fallocate: {
                // fallocate(fd, mode, offset, len). Darwin's F_PREALLOCATE
                // reserves space and F_PUNCHHOLE frees it; the size change
                // is ours. Modes: 0 allocate and extend, KEEP_SIZE (1)
                // allocate only, PUNCH_HOLE (2, needs KEEP_SIZE) zero and
                // free. Collapse/zero/insert ranges have no host primitive.
                if (!need_fd()) return -9;
                constexpr std::uint64_t kKeepSize = 1, kPunchHole = 2;
                const auto off = static_cast<std::int64_t>(a2), len = static_cast<std::int64_t>(a3);
                if (off < 0 || len <= 0) return -22;
                if (a1 & ~(kKeepSize | kPunchHole)) return -95;   // EOPNOTSUPP
                if ((a1 & kPunchHole) && !(a1 & kKeepSize)) return -95;
                struct ::stat s{};
                if (::fstat(*hfd, &s) != 0) return darwin::fail();
                if (S_ISDIR(s.st_mode)) return -21;
                if (S_ISFIFO(s.st_mode)) return -29;               // ESPIPE
                if (!S_ISREG(s.st_mode)) return -19;               // ENODEV
                const int acc = ::fcntl(*hfd, F_GETFL) & O_ACCMODE;
                if (acc == O_RDONLY) return -9;
                if (a1 & kPunchHole) {
                    // Only inside the file; the block-aligned middle is
                    // freed, the ragged edges are written as zeros.
                    const std::int64_t end = std::min<std::int64_t>(off + len, s.st_size);
                    if (off >= end) return 0;
                    const std::int64_t bs = s.st_blksize > 0 ? s.st_blksize : 4096;
                    const std::int64_t lo = (off + bs - 1) / bs * bs, hi = end / bs * bs;
                    auto zero = [&](std::int64_t from, std::int64_t to) -> bool {
                        static const std::vector<char> z(1 << 16, 0);
                        while (from < to) {
                            const auto n = ::pwrite(*hfd, z.data(),
                                static_cast<std::size_t>(std::min<std::int64_t>(to - from, 1 << 16)), from);
                            if (n <= 0) return false;
                            from += n;
                        }
                        return true;
                    };
                    if (lo < hi) {
                        ::fpunchhole_t ph{0, 0, lo, hi - lo};
                        if (::fcntl(*hfd, F_PUNCHHOLE, &ph) < 0 && !zero(lo, hi)) return darwin::fail();
                        if (!zero(off, lo) || !zero(hi, end)) return darwin::fail();
                    } else if (!zero(off, end)) {
                        return darwin::fail();
                    }
                    return 0;
                }
                ::fstore_t st{};
                st.fst_flags = F_ALLOCATECONTIG | F_ALLOCATEALL;
                st.fst_posmode = F_PEOFPOSMODE;
                st.fst_offset = 0;
                st.fst_length = static_cast<off_t>(len);
                (void)::fcntl(*hfd, F_PREALLOCATE, &st);   // best effort
                if (!(a1 & kKeepSize)) {                   // extend the size
                    const auto want = static_cast<off_t>(off + len);
                    if (want > s.st_size && ::ftruncate(*hfd, want) < 0)
                        return darwin::fail();
                }
                return 0;
            }
            case S::syncfs:
                if (!need_fd()) return -9;
                ::sync();                                  // Darwin syncs all
                return 0;
            case S::sync_file_range:
                if (!need_fd()) return -9;
                return ::fsync(*hfd) < 0 ? darwin::fail() : 0;
            case S::readahead:
                return 0;                                  // advisory
            case S::lseek: {
                if (!need_fd()) return -9;
                // SEEK_DATA/SEEK_HOLE: Linux 3/4, Darwin 4/3 -- swapped.
                int wh = static_cast<int>(a2);
                if (wh == 3) wh = SEEK_DATA;
                else if (wh == 4) wh = SEEK_HOLE;
                else if (wh > 4 || wh < 0) return -22;
                auto off = ::lseek(*hfd, static_cast<off_t>(a1), wh);
                return off < 0 ? darwin::fail() : off;
            }
            case S::fsetxattr: case S::fgetxattr:
            case S::flistxattr: case S::fremovexattr:
                if (!need_fd()) return -9;
                return xattr_op(sc, *hfd, nullptr, false, 1);
            case S::fstat: {
                if (!need_fd()) return -9;
                struct ::stat st{};
                if (::fstat(*hfd, &st) < 0) return darwin::fail();
                auto ls = darwin::to_linux(st);
                if (S_ISSOCK(st.st_mode))
                    ls.st_ino = net::socket_inode(*hfd, static_cast<std::uint64_t>(st.st_ino));
                return ram.put(a1, ls) ? 0 : -14;
            }
            case S::ftruncate:
                if (!need_fd()) return -9;
                if (memfds_) {
                    if (const auto s = memfd_seals(*hfd)) {
                        struct ::stat st{};
                        (void)::fstat(*hfd, &st);
                        const auto want = static_cast<off_t>(a1);
                        if ((*s & kSealShrink) && want < st.st_size) return -1;   // EPERM
                        if ((*s & kSealGrow) && want > st.st_size) return -1;
                    }
                }
                if (::ftruncate(*hfd, static_cast<off_t>(a1)) < 0) return darwin::fail();
                file_resized(*hfd);
                return 0;
            case S::fsync: case S::fdatasync:
                if (!need_fd()) return -9;
                return ::fsync(*hfd) < 0 ? darwin::fail() : 0;
            case S::fstatfs: {
                if (!need_fd()) return -9;
                struct ::statfs s{};
                if (::fstatfs(*hfd, &s) < 0) return darwin::fail();
                return ram.put(a1, darwin::statfs_to_linux(s)) ? 0 : -14;
            }
            case S::fchdir:
                // The core maps the fd back to its guest path and updates the
                // namespace cwd; we only check the fd is a real directory.
                if (!need_fd()) return -9;
                {
                    struct ::stat st{};
                    if (::fstat(*hfd, &st) < 0) return darwin::fail();
                    if (!S_ISDIR(st.st_mode)) return -20;
                }
                return 0;
            case S::flock:
                if (!need_fd()) return -9;
                return ::flock(*hfd, static_cast<int>(a1)) < 0 ? darwin::fail() : 0;
            // -- epoll. Every modern Linux event loop (systemd, nginx, Go's
            //    netpoller, libuv, asyncio) waits here and has no fallback,
            //    so this is implemented on kqueue rather than refused. See
            //    hvf_epoll.hpp for the level/edge and per-filter differences.
            case S::epoll_create1: {
                auto set = std::make_shared<EpollSet>();
                if (!set->valid()) return darwin::fail();
                // The guest holds an ordinary fd; /dev/null backs it so that
                // close(), dup() and the fd table need no special case.
                const int placeholder = ::open("/dev/null", O_RDWR | O_CLOEXEC);
                if (placeholder < 0) return darwin::fail();
                const int g = proc_.with_fds([&](FdTable& t) {
                    return t.install(placeholder, (a0 & abi::wire::kOCloexec) != 0);
                });
                if (g < 0) { ::close(placeholder); return -24; }
                epolls_[g] = std::move(set);
                return g;
            }
            case S::epoll_ctl: {
                auto it = epolls_.find(gfd);
                if (it == epolls_.end()) return -22;            // EINVAL: not an epoll fd
                const int target = static_cast<int>(a2);
                int target_host = host_fd(target);
                if (target_host < 0) return -9;
                if (target == gfd) return -22;                  // EINVAL: itself
                // An epoll inside an epoll: the inner set's guest fd is a
                // placeholder; its kqueue is what turns readable when the inner
                // set has events (a kqueue is pollable by another kqueue).
                if (auto inner = epolls_.find(target); inner != epolls_.end())
                    target_host = inner->second->fd();
                std::uint32_t mask = 0;
                std::uint64_t token = 0;
                if (static_cast<int>(a1) != kEpollCtlDel) {
                    LinuxEpollEvent ev{};
                    if (!ram.get(a3, ev)) return -14;
                    mask = ev.events;
                    token = ev.data;
                }
                return it->second->ctl(static_cast<int>(a1), target_host, target, mask, token);
            }
            case S::epoll_pwait: {
                std::shared_ptr<EpollSet> set;
                {
                    std::lock_guard l{fdo_->mu};
                    auto it = epolls_.find(gfd);
                    if (it == epolls_.end()) return -22;
                    set = it->second;
                }
                std::vector<LinuxEpollEvent> ready;
                const auto n = with_wait_mask(regs_.arg(4), regs_.arg(5), [&]() -> std::int64_t {
                    return epoll_wait_guest(*set, ready, static_cast<int>(a2),
                                            static_cast<int>(static_cast<std::int32_t>(a3)));
                });
                if (n < 0) return n;
                for (std::size_t i = 0; i < ready.size(); ++i)
                    if (!ram.put(a1 + i * sizeof(LinuxEpollEvent), ready[i])) return -14;
                return n;
            }

            case S::getdents64:
                if (!need_fd()) return -9;
                return do_getdents(gfd, *hfd, a1, a2);

            // -- copy_file_range(fd_in, off_in*, fd_out, off_out*, len, flags)
            //    coreutils' `cp` and `install` prefer it; Darwin has no
            //    equivalent that takes explicit offsets, so do it with
            //    pread/pwrite -- which is precisely the fallback Linux itself
            //    uses when the filesystems differ.
            case S::copy_file_range: {
                const int in = host_fd(gfd);
                const int out = host_fd(static_cast<int>(a2));
                if (in < 0 || out < 0) return -9;
                std::int64_t off_in = -1, off_out = -1;
                if (a1) { std::int64_t v{}; if (!ram.get(a1, v)) return -14; off_in = v; }
                if (a3) { std::int64_t v{}; if (!ram.get(a3, v)) return -14; off_out = v; }
                std::uint64_t remaining = regs_.arg(4), done = 0;
                std::vector<std::byte> buf(std::min<std::uint64_t>(remaining, 1u << 20));
                while (remaining) {
                    const auto want = std::min<std::uint64_t>(remaining, buf.size());
                    const auto got = off_in < 0
                        ? ::read(in, buf.data(), want)
                        : ::pread(in, buf.data(), want, static_cast<off_t>(off_in));
                    if (got < 0) return done ? static_cast<std::int64_t>(done) : darwin::fail();
                    if (got == 0) break;                       // EOF
                    const auto put = off_out < 0
                        ? ::write(out, buf.data(), static_cast<std::size_t>(got))
                        : ::pwrite(out, buf.data(), static_cast<std::size_t>(got),
                                   static_cast<off_t>(off_out));
                    if (put < 0) return done ? static_cast<std::int64_t>(done) : darwin::fail();
                    done += static_cast<std::uint64_t>(put);
                    remaining -= static_cast<std::uint64_t>(put);
                    if (off_in >= 0) off_in += put;
                    if (off_out >= 0) off_out += put;
                    if (put < got) break;
                }
                if (a1 && off_in >= 0 && !ram.put(a1, off_in)) return -14;
                if (a3 && off_out >= 0 && !ram.put(a3, off_out)) return -14;
                return static_cast<std::int64_t>(done);
            }
            case S::fadvise64: {
                // Purely advisory (Darwin's F_RDAHEAD differs), but its
                // errors are not: a bad fd, a pipe, a bad advice value.
                if (!need_fd()) return -9;
                struct ::stat s{};
                if (::fstat(*hfd, &s) == 0 && S_ISFIFO(s.st_mode)) return -29;   // ESPIPE
                if (a3 > 5) return -22;
                if (static_cast<std::int64_t>(a2) < 0) return -22;
                return 0;
            }
            // close_range(first, last, flags): libc's closefrom(), used by
            // every spawn helper right before exec.
            case S::close_range: {
                const auto lo = static_cast<int>(a0);
                const auto hi = static_cast<int>(std::min<std::uint64_t>(a1, FdTable::kMaxFds - 1));
                proc_.with_fds([&](FdTable& t) {
                    for (int fd = lo; fd <= hi; ++fd)
                        if (t.close(fd) == 0) fd_gone(fd);
                });
                return 0;
            }
            default:
                return std::nullopt;
        }
    }

    // getdents64(fd, buf, len): Darwin's on-disk record format differs from
    // linux_dirent64, so read entries with readdir(3) and re-encode.
    //
    // The DIR* is opened ONCE per guest fd over a dup of the host fd and kept
    // until close: getdents is called repeatedly until it returns 0, and the
    // stream position must persist across calls. An entry that doesn't fit
    // the guest's buffer is held back (`pending`) for the next call rather
    // than skipped -- dropping it is the classic getdents bug that makes `ls`
    // silently lose files in large directories.
    [[nodiscard]] std::int64_t do_getdents(int gfd, int hfd, std::uint64_t buf,
                                           std::uint64_t cap) {
        DirStream& ds = dirs_[gfd];
        if (!ds.dir) {
            int d = ::dup(hfd);
            if (d < 0) return darwin::fail();
            ds.dir = ::fdopendir(d);
            if (!ds.dir) { ::close(d); return darwin::fail(); }
        }
        auto out = machine_.ram().clamp(buf, cap);
        if (out.empty()) return -14;
        std::size_t used = 0;
        for (;;) {
            if (!ds.pending) {
                errno = 0;
                struct ::dirent* e = ::readdir(ds.dir);
                if (!e) { if (errno) return used ? std::int64_t(used) : darwin::fail(); break; }
                ds.pending = Entry{e->d_ino, e->d_type, e->d_name};
            }
            const Entry& e = *ds.pending;
            const std::size_t rec = abi::wire::dirent_reclen(e.name.size());
            if (used + rec > out.size()) {
                if (used == 0) return -22;           // EINVAL: buffer too small
                break;
            }
            // One encoder for every host (abi/wire/dirent64.hpp): d_ino and
            // d_type come straight from readdir, so this backend supplies
            // values and never touches the layout.
            const abi::wire::Dirent de{
                e.ino,
                static_cast<std::int64_t>(++ds.index),
                static_cast<abi::wire::DType>(e.type),   // DT_* values agree
                e.name,
            };
            const std::size_t n = abi::wire::encode_dirent64(
                std::span{out}.subspan(used, rec), de);
            if (n == 0) { if (used == 0) return -22; break; }
            used += n;
            ds.pending.reset();
        }
        return static_cast<std::int64_t>(used);
    }

    // fcntl: the descriptor-flag and dup commands live in OUR table (they're
    // properties of the guest fd, not the host file); status flags pass
    // through to the host file description.
    [[nodiscard]] std::int64_t do_fcntl(int gfd, std::uint64_t cmd, std::uint64_t arg) {
        using abi::wire::Fcntl;
        constexpr std::uint64_t kDupfd = abi::wire::bits(Fcntl::dupfd), kGetfd = abi::wire::bits(Fcntl::getfd),
                                kSetfd = abi::wire::bits(Fcntl::setfd), kGetfl = abi::wire::bits(Fcntl::getfl),
                                kSetfl = abi::wire::bits(Fcntl::setfl),
                                kDupfdCloexec = abi::wire::bits(Fcntl::dupfd_cloexec);
        constexpr std::uint64_t kFdCloexec = abi::wire::kFdCloexec;

        // The descriptor-flag and dup commands are properties of the GUEST
        // fd, so they are decided entirely inside the table -- one locked
        // section, no nested locking.
        switch (cmd) {
            case kDupfd:
            case kDupfdCloexec:
                return proc_.with_fds([&](FdTable& t) -> std::int64_t {
                    if (!t.host(gfd)) return -9;                     // EBADF
                    // Lowest free guest fd at or above `arg`.
                    for (int to = static_cast<int>(arg); to < FdTable::kMaxFds; ++to)
                        if (!t.host(to)) return t.dup(gfd, to, cmd == kDupfdCloexec);
                    return -24;                                      // EMFILE
                });
            case kGetfd:
                return proc_.with_fds([&](FdTable& t) -> std::int64_t {
                    if (!t.host(gfd)) return -9;
                    return t.cloexec(gfd) ? static_cast<std::int64_t>(kFdCloexec) : 0;
                });
            case kSetfd:
                return proc_.with_fds([&](FdTable& t) -> std::int64_t {
                    if (!t.host(gfd)) return -9;
                    t.set_cloexec(gfd, (arg & kFdCloexec) != 0);
                    return 0;
                });
            default:
                break;
        }

        // The rest act on the host file description. Resolve the fd, release
        // the lock, then do the blocking-capable host call outside it.
        const int h = proc_.with_fds([&](FdTable& t) { return t.host(gfd).value_or(-1); });
        if (h < 0) return -9;

        // -- Record locks. F_SETLKW can BLOCK (that is the point: it waits
        //    for the holder to release), so it must run with no lock of ours
        //    held -- which is why the fd was resolved first.
        constexpr std::uint64_t kGetlk = abi::wire::bits(Fcntl::getlk), kSetlk = abi::wire::bits(Fcntl::setlk),
                                kSetlkw = abi::wire::bits(Fcntl::setlkw);
        constexpr std::uint64_t kOfdGetlk = abi::wire::bits(Fcntl::ofd_getlk),
                                kOfdSetlk = abi::wire::bits(Fcntl::ofd_setlk),
                                kOfdSetlkw = abi::wire::bits(Fcntl::ofd_setlkw);
        if (cmd == kGetlk || cmd == kSetlk || cmd == kSetlkw ||
            cmd == kOfdGetlk || cmd == kOfdSetlk || cmd == kOfdSetlkw) {
            const GuestRam ram = machine_.ram();
            darwin::LinuxFlock lf{};
            if (!ram.get(arg, lf)) return -14;
            auto df = darwin::flock_to_darwin(lf);
            if (!df) return -22;
            // Darwin has OFD locks too (F_OFD_*: owned by the open file
            // description, so two opens of one file conflict even in one
            // process, and closing another fd doesn't drop them).
            const bool get = cmd == kGetlk || cmd == kOfdGetlk;
            const bool wait = cmd == kSetlkw || cmd == kOfdSetlkw;
            const bool ofd = cmd == kOfdGetlk || cmd == kOfdSetlk || cmd == kOfdSetlkw;
            int dcmd = get ? F_GETLK : (wait ? F_SETLKW : F_SETLK);
#if defined(F_OFD_SETLK)
            if (ofd) dcmd = get ? F_OFD_GETLK : (wait ? F_OFD_SETLKW : F_OFD_SETLK);
#endif
            if (ofd && lf.l_pid != 0) return -22;                     // Linux: must be 0
            if (::fcntl(h, dcmd, &*df) < 0) return darwin::fail();
            if (get) {
                // F_GETLK reports the CONFLICTING lock, or l_type=F_UNLCK if
                // the range is free -- with the holder's pid as the GUEST
                // numbers it (the host gives its own), and -1 for an OFD
                // query, which Linux reports for open-file-description locks.
                auto out = darwin::flock_to_linux(*df);
                if (df->l_type != F_UNLCK) {
                    const std::int32_t g = df->l_pid == ::getpid() ? tgid_ : pids_.guest_of(df->l_pid);
                    out.l_pid = (cmd == kOfdGetlk) ? -1 : (g > 0 ? g : 0);
                }
                return ram.put(arg, out) ? 0 : -14;
            }
            return 0;
        }

        switch (cmd) {
            case 1033: {                         // F_ADD_SEALS
                // sealing freezes the contents others will map: flush ours
                sync_shared_of_file(h);
                const auto s = memfd_seals(h);
                if (!s) return -22;              // EINVAL: not a memfd
                if (*s & kSealSeal) return -1;   // EPERM: sealing is sealed
                const auto add = static_cast<std::uint32_t>(arg);
                if (add & ~0x1fu) return -22;
                // F_SEAL_WRITE needs no writable shared mapping to exist
                // (EBUSY); a mapping of it here is a backing on this inode.
                if (add & kSealWrite) {
                    struct ::stat st{};
                    (void)::fstat(h, &st);
                    const bool mapped = proc_.with_backings([&](auto& v) {
                        for (const auto& b : v) {
                            struct ::stat bs{};
                            if (::fstat(b.fd, &bs) == 0 && bs.st_ino == st.st_ino && bs.st_dev == st.st_dev)
                                return true;
                        }
                        return false;
                    });
                    if (mapped) return -16;      // EBUSY
                }
                memfds_ = true;
                return set_memfd_seals(h, *s | add) ? 0 : darwin::fail();
            }
            case 1034: {                         // F_GET_SEALS
                const auto s = memfd_seals(h);
                return s ? static_cast<std::int64_t>(*s) : -22;
            }
            case 1031: case 1032: {              // F_SETPIPE_SZ / F_GETPIPE_SZ
                struct ::stat st{};
                if (::fstat(h, &st) != 0 || !S_ISFIFO(st.st_mode)) return -9;   // EBADF: not a pipe
                const std::uint64_t ino = static_cast<std::uint64_t>(st.st_ino);
                if (cmd == 1032) {
                    auto it = pipe_size_.find(ino);
                    return it == pipe_size_.end() ? 65536 : it->second;
                }
                // Linux rounds up to a power-of-two number of pages, at least
                // one page; past /proc/sys/fs/pipe-max-size (1 MiB) only
                // CAP_SYS_RESOURCE may go. Darwin's pipe is fixed at 64 KiB, so
                // the size is the guest's, for F_GETPIPE_SZ to report back.
                std::uint64_t want = std::max<std::uint64_t>(arg, 4096), sz = 4096;
                while (sz < want) sz <<= 1;
                if (sz > (1u << 20) && !privileged_resource()) return -1;      // EPERM
                if (sz > (1u << 30)) return -22;
                pipe_size_[ino] = static_cast<std::int64_t>(sz);
                return static_cast<std::int64_t>(sz);
            }
            case kGetfl: {
                const int fl = ::fcntl(h, F_GETFL);
                return fl < 0 ? darwin::fail() : darwin::open_flags_to_linux(fl);
            }
            case kSetfl: {
                int cur = ::fcntl(h, F_GETFL);
                if (cur < 0) return darwin::fail();
                cur &= ~(O_APPEND | O_NONBLOCK);
                cur |= darwin::open_flags(arg) & (O_APPEND | O_NONBLOCK);
                return ::fcntl(h, F_SETFL, cur) < 0 ? darwin::fail() : 0;
            }
            default:
                return -22;                                          // EINVAL
        }
    }

    // ioctl(fd, req, arg). Terminals are the whole story for an interactive
    // shell; see hvf_tty.hpp for why every field is translated by name.
    [[nodiscard]] std::int64_t do_ioctl(int hfd, std::uint64_t req64, std::uint64_t arg) {
        // ioctl(2)'s request is `unsigned int` in the kernel: only the low 32
        // bits exist. musl passes it as an int, so on a 64-bit register a
        // request with bit 31 set (every _IOR, e.g. TIOCGPTN 0x80045430)
        // arrives sign-extended; comparing all 64 bits made it ENOTTY, and
        // openpty() reported "out of pty devices".
        const std::uint32_t req = static_cast<std::uint32_t>(req64);
        const GuestRam ram = machine_.ram();
        // A PTY MASTER: Linux applies termios and window-size requests to
        // the slave's line discipline; Darwin refuses them on the master
        // (ENOTTY). apt/dpkg, script(1), tmux and expect all size and
        // configure the terminal they allocated through the master, so
        // every apt run printed "Setting TIOCSWINSZ for master fd failed".
        // Do it on the slave, which is the same terminal.
        struct SlaveFd {
            int fd{-1};
            ~SlaveFd() { if (fd >= 0) ::close(fd); }
        } slave;
        if (tty::is_termios_request(req)) {
            // a master is what ptsname answers for (Darwin's isatty() says
            // yes for a master too, yet refuses most requests on it)
            char name[128];
            if (::ptsname_r(hfd, name, sizeof name) == 0) {
                slave.fd = ::open(name, O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
                // Still locked: Linux sizes a master's terminal before
                // unlockpt (foot sets TIOCSWINSZ in the parent while its
                // child unlocks), Darwin can't reach the slave until then.
                // Unlock it now -- the guest's own unlockpt follows anyway
                // and is then a no-op, as it is on Linux once unlocked.
                if (slave.fd < 0 && ::grantpt(hfd) == 0 && ::unlockpt(hfd) == 0)
                    slave.fd = ::open(name, O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
            }
            if (slave.fd >= 0) hfd = slave.fd;
        }
        using namespace tty;
        switch (req) {
            case L_TCGETS: case L_TCGETS2: {
                struct ::termios t{};
                if (::tcgetattr(hfd, &t) < 0) return darwin::fail();   // ENOTTY: not a tty
                if (req == L_TCGETS) return ram.put(arg, from_darwin(t)) ? 0 : -14;
                LinuxTermios2 t2{from_darwin(t), static_cast<std::uint32_t>(::cfgetispeed(&t)),
                                 static_cast<std::uint32_t>(::cfgetospeed(&t))};
                return ram.put(arg, t2) ? 0 : -14;
            }
            case L_TCSETS: case L_TCSETSW: case L_TCSETSF:
            case L_TCSETS2: case L_TCSETSW2: case L_TCSETSF2: {
                // termios2 starts with a plain termios plus explicit speeds.
                const bool v2 = req == L_TCSETS2 || req == L_TCSETSW2 || req == L_TCSETSF2;
                LinuxTermios2 l2{};
                if (v2 ? !ram.get(arg, l2) : !ram.get(arg, l2.base)) return -14;
                struct ::termios t{};
                if (::tcgetattr(hfd, &t) < 0) return darwin::fail();
                to_darwin(l2.base, t);
                if (v2 && (l2.base.c_cflag & kCbaud) == 0010000 /*BOTHER*/) {
                    ::cfsetispeed(&t, l2.c_ispeed);
                    ::cfsetospeed(&t, l2.c_ospeed);
                }
                int when = (req == L_TCSETS || req == L_TCSETS2)   ? TCSANOW
                         : (req == L_TCSETSW || req == L_TCSETSW2) ? TCSADRAIN
                                                                   : TCSAFLUSH;
                // On a PTY, Linux's "drain" is done once output is in the line
                // discipline; Darwin's waits until the MASTER has read it all
                // (see TCSBRK below). readline restores its modes with
                // TCSADRAIN after echoing a command line, so a shell whose
                // terminal reader wasn't reading at that instant -- a test, a
                // script(1), an expect -- froze before running the command.
                // Drop the drain on a pty; TCSAFLUSH keeps its input flush.
                if (when != TCSANOW) {
                    char name[128];
                    if (::ttyname_r(hfd, name, sizeof name) == 0 && lx::vfs::pty_slave_number(name) >= 0) {
                        if (when == TCSAFLUSH) (void)::tcflush(hfd, TCIFLUSH);
                        when = TCSANOW;
                    }
                }
                return ::tcsetattr(hfd, when, &t) < 0 ? darwin::fail() : 0;
            }
            // TCSBRK(0) is tcsendbreak, TCSBRK(nonzero) is tcdrain; TCSBRKP is
            // the POSIX tcsendbreak with a duration. On a PTY Linux has no
            // transmitter: drain returns once output is in the line
            // discipline, and a break is nothing to send. Darwin's pty drain
            // instead waits until the MASTER has read everything -- so a
            // program that drains before its reader reads (any test of
            // output, `script`, expect) hung forever, deaf to signals. A real
            // serial line keeps the host's semantics.
            case L_TCSBRK: case L_TCSBRKP: {
                char name[128];
                const bool pty = ::ttyname_r(hfd, name, sizeof name) == 0 &&
                                 lx::vfs::pty_slave_number(name) >= 0;
                if (pty) return ::isatty(hfd) ? 0 : -25;
                if (req == L_TCSBRK && arg != 0) return ::tcdrain(hfd) < 0 ? darwin::fail() : 0;
                return ::tcsendbreak(hfd, req == L_TCSBRKP ? static_cast<int>(arg) : 0) < 0
                           ? darwin::fail() : 0;
            }
            case L_TIOCGWINSZ: {
                struct ::winsize w{};
                if (::ioctl(hfd, TIOCGWINSZ, &w) < 0) return darwin::fail();
                LinuxWinsize l{w.ws_row, w.ws_col, w.ws_xpixel, w.ws_ypixel};
                return ram.put(arg, l) ? 0 : -14;
            }
            case L_TIOCSWINSZ: {
                LinuxWinsize l{};
                if (!ram.get(arg, l)) return -14;
                struct ::winsize w{l.row, l.col, l.xpixel, l.ypixel};
                return ::ioctl(hfd, TIOCSWINSZ, &w) < 0 ? darwin::fail() : 0;
            }
            case L_FIONREAD: {
                int n = 0;
                if (::ioctl(hfd, FIONREAD, &n) < 0) return darwin::fail();
                return ram.put(arg, std::int32_t{n}) ? 0 : -14;
            }
            case L_FIONBIO: {
                std::int32_t on = 0;
                if (!ram.get(arg, on)) return -14;
                int fl = ::fcntl(hfd, F_GETFL);
                return ::fcntl(hfd, F_SETFL, on ? fl | O_NONBLOCK : fl & ~O_NONBLOCK) < 0
                           ? darwin::fail() : 0;
            }
            case L_TCFLSH:
                return ::tcflush(hfd, arg == 0 ? TCIFLUSH : arg == 1 ? TCOFLUSH : TCIOFLUSH) < 0
                           ? darwin::fail() : 0;
            // The controlling terminal is the host's (this guest process is
            // a real host process with a real session): claim or drop it
            // for real, so the host's job control -- ^C to the foreground
            // group, SIGHUP on hangup, tcgetpgrp -- works on it.
            case L_TIOCSCTTY:
                return ::ioctl(hfd, TIOCSCTTY, static_cast<int>(arg)) < 0 ? darwin::fail() : 0;
            case L_TIOCNOTTY:
                return ::ioctl(hfd, TIOCNOTTY) < 0 ? darwin::fail() : 0;
            case L_TCXONC: {
                // Linux TCOOFF 0, TCOON 1, TCIOFF 2, TCION 3 -> tcflow's
                constexpr int kAct[] = {TCOOFF, TCOON, TCIOFF, TCION};
                if (arg > 3) return -22;
                return ::tcflow(hfd, kAct[arg]) < 0 ? darwin::fail() : 0;
            }
            // -- Job control: tcgetpgrp/tcsetpgrp/tcgetsid -----------------
            // The terminal's foreground process group, in GUEST pids. bash
            // hands each foreground job the terminal (tcsetpgrp) and takes
            // it back; with ENOTTY job control silently degraded, and
            // Ctrl-C/Ctrl-Z reached the wrong group. Translate through the
            // shared pid space (a process group id is its leader's pid).
            case L_TIOCGPGRP: {
                const pid_t h = ::tcgetpgrp(hfd);
                if (h < 0) return darwin::fail();
                return ram.put(arg, guest_pid_of(h)) ? 0 : -14;
            }
            case L_TIOCSPGRP: {
                std::int32_t g = 0;
                if (!ram.get(arg, g)) return -14;
                const auto h = host_pid_of(g);
                if (!h) return -3;                                   // ESRCH
                // POSIX: tcsetpgrp from a BACKGROUND group raises SIGTTOU
                // unless the caller blocks/ignores it -- and bash does, in
                // the GUEST's mask. The host kernel only sees our host mask,
                // so the forked job stopped itself the instant it took the
                // terminal (^Z then froze the session; `cat` showed as
                // Stopped). Honour the guest's disposition on the host for
                // the duration of the call.
                const LinuxSigaction ttou =
                    proc_.with_signals([&](SignalDispositions& t) { return t.get(22); });
                const bool guest_shields = (task_.sig_mask & sigbit(22)) || ttou.handler == 1;
                sigset_t blk, old;
                sigemptyset(&blk); sigaddset(&blk, SIGTTOU);
                if (guest_shields) ::pthread_sigmask(SIG_BLOCK, &blk, &old);
                const int rc = ::tcsetpgrp(hfd, *h);
                const int e = errno;
                if (guest_shields) ::pthread_sigmask(SIG_SETMASK, &old, nullptr);
                errno = e;
                return rc < 0 ? darwin::fail() : 0;
            }
            case L_TIOCGSID: {
                const pid_t h = ::tcgetsid(hfd);
                if (h < 0) return darwin::fail();
                return ram.put(arg, guest_pid_of(h)) ? 0 : -14;
            }
            // -- Guest-created ptys (tmux, script, expect, Python's pty) ----
            // glibc's posix_openpt opens /dev/ptmx (the host's), then
            // unlockpt = TIOCSPTLCK(0) and ptsname = TIOCGPTN, and opens
            // "/dev/pts/<N>". Darwin has the same master but names the
            // slave /dev/ttysNNN, so: unlock with the host call, report the
            // number N from the host ptsname, and devfs maps /dev/pts/N to
            // /dev/ttysNNN. Without these, ENOTTY made every guest program
            // that needs its own terminal fail ("out of pty devices").
            case L_TIOCSPTLCK: {
                std::int32_t lock = 0;
                if (!ram.get(arg, lock)) return -14;
                if (lock) return 0;                      // relocking: harmless no-op
                return (::grantpt(hfd) < 0 || ::unlockpt(hfd) < 0) ? darwin::fail() : 0;
            }
            case L_TIOCGPTN: {
                char name[128];
                if (::ptsname_r(hfd, name, sizeof name) != 0) return -25;
                // "/dev/ttys012" -> 12
                const char* d = name + std::strlen(name);
                while (d > name && d[-1] >= '0' && d[-1] <= '9') --d;
                if (!*d) return -25;
                return ram.put(arg, static_cast<std::uint32_t>(std::atoi(d))) ? 0 : -14;
            }
            case L_TIOCGPTPEER: {
                // Open the slave of this master directly (O_NOCTTY etc. in arg).
                char name[128];
                if (::ptsname_r(hfd, name, sizeof name) != 0) return -25;
                const int s = ::open(name, O_RDWR | O_NOCTTY | O_CLOEXEC);
                if (s < 0) return darwin::fail();
                const int g = proc_.with_fds([&](FdTable& t) { return t.install(s, (arg & abi::wire::kOCloexec) != 0); });
                if (g < 0) { ::close(s); return -24; }
                return g;
            }
            default:
                return -25;                                          // ENOTTY
        }
    }

    // A blocking host poll that a guest SIGNAL must interrupt: the guest's
    // deliverable signals are checked first (EINTR without sleeping), and
    // the handler's self-pipe rides along in the set, so a signal landing
    // after the check still wakes it. Returns poll's answer with the wake
    // fd's own readiness removed, or -EINTR.
    // Linux's tty job control (n_tty's job_control / tty_check_change): a
    // read from our controlling terminal by a BACKGROUND process group
    // signals the whole group SIGTTIN and restarts once it is continued; a
    // write does the same with SIGTTOU when the terminal has TOSTOP. If the
    // guest blocks or ignores the signal, a read is EIO and a write simply
    // proceeds. The host kernel would do this inside read(2), but
    // wait_ready's poll comes first and a poll never stops anyone -- so a
    // background `read` blocked forever instead of stopping. 0 = go ahead.
    [[nodiscard]] std::int64_t tty_job_control(int h, bool write) {
        if (!::isatty(h)) return 0;
        const pid_t fg = ::tcgetpgrp(h);
        const pid_t me = ::getpgrp();
        if (fg <= 0 || fg == me) return 0;
        if (::tcgetsid(h) != ::getsid(0)) return 0;          // not OUR controlling tty
        const int sig = write ? 22 : 21;                     // SIGTTOU : SIGTTIN
        if (write) {
            struct ::termios t{};
            if (::tcgetattr(h, &t) != 0 || !(t.c_lflag & TOSTOP)) return 0;
        }
        const LinuxSigaction a =
            proc_.with_signals([&](SignalDispositions& d) { return d.get(sig); });
        if ((task_.sig_mask & sigbit(sig)) || a.handler == 1)
            return write ? 0 : -5;                           // EIO
        if (pids_.pgrp_orphaned(guest_pid_of(me)))           // nobody could resume it
            return -5;
        (void)deliver_signal(-guest_pid_of(me), sig);
        // -ERESTARTSYS: a handler without SA_RESTART turns it into EINTR
        return a.handler > 1 && !(a.flags & sigflag::kRestart) ? -4 : kRestartSys;
    }

    // Before a call that may BLOCK on host fd `h` (read on an empty pipe,
    // write to a full one): wait until it's ready or a guest signal comes,
    // as Linux's would. A plain host read() slept through every signal the
    // guest's own timers raised -- `alarm(1); read(pipe)` never returned.
    // 0 = go ahead. A signal with a handler lacking SA_RESTART makes it
    // EINTR; any other (SA_RESTART, or ignored / default) is a RESTART: the
    // guest re-issues the call once the signal has been dealt with, as the
    // kernel's -ERESTARTSYS does. A non-blocking fd never waits here.
    // A receive on an emulated SEQPACKET socket (a Darwin datagram pair):
    // once its peer has closed, a blocking host recv() sleeps forever where
    // Linux returns 0 -- XNU neither wakes it nor fails it. So wait as Linux
    // would (seqpacket_aware_poll: a signal, data, or the peer's close ends
    // it), then answer end-of-stream ourselves when the peer is gone and
    // nothing is queued. nullopt: not such a socket, or data is there -- go on.
    [[nodiscard]] std::optional<std::int64_t> seqpacket_recv_gate(int h, bool dontwait) {
        if (!net::is_seqpacket(h)) return std::nullopt;
        if (!dontwait)
            if (const auto w = wait_ready(h, POLLIN)) return w;
        if (!net::peer_gone(h)) return std::nullopt;
        int queued = 0;
        socklen_t n = sizeof queued;
        if (::getsockopt(h, SOL_SOCKET, SO_NREAD, &queued, &n) == 0 && queued == 0) return 0;
        return std::nullopt;
    }

    [[nodiscard]] std::int64_t wait_ready(int h, short events) {
        const int fl = ::fcntl(h, F_GETFL);
        if (fl < 0 || (fl & O_NONBLOCK)) return 0;
        // An fd not open for this direction (write to a pipe's read end)
        // fails at once with EBADF; poll would wait for it forever.
        const int acc = fl & O_ACCMODE;
        if ((events & POLLOUT) ? acc == O_RDONLY : acc == O_WRONLY) return 0;
        // A terminal in non-canonical mode with VMIN/VTIME times its own
        // reads (VMIN=0: return after VTIME even with nothing): a poll that
        // waits for data first would block the 0.2s read forever. Leave
        // those to the host's tty driver, which implements exactly that.
        if ((events & POLLIN) && ::isatty(h)) {
            struct ::termios t{};
            if (::tcgetattr(h, &t) == 0 && !(t.c_lflag & ICANON) && (t.c_cc[VMIN] == 0 || t.c_cc[VTIME] != 0))
                return 0;
        }
        std::vector<struct ::pollfd> p{{h, events, 0}};
        if (signal_aware_poll(p, -1) != -4) return 0;
        const std::uint64_t ready = (g_pending.bits.load(std::memory_order_relaxed)
                                     | task_.pending.load(std::memory_order_relaxed)) & ~task_.sig_mask;
        bool eintr = false;
        proc_.with_signals([&](const SignalDispositions& d) {
            for (int s = 1; s <= kLinuxNsig; ++s)
                if (ready & sigbit(s)) {
                    const auto a = d.get(s);
                    if (a.handler > 1 && !(a.flags & sigflag::kRestart)) eintr = true;
                }
            return 0;
        });
        return eintr ? -4 : kRestartSys;
    }

    // What a poll-family wait (poll, ppoll, pselect, epoll_wait) returns when
    // a signal ended it: EINTR if a HANDLER will run (never restarted, even
    // under SA_RESTART -- signal(7)), otherwise a transparent restart
    // (-ERESTARTNOHAND): an ignored or handler-less signal, like a default
    // SIGCHLD, must not surface. Returning EINTR for those failed ninja
    // ("poll: Interrupted system call") every time a compiler exited.
    [[nodiscard]] std::int64_t poll_interrupted() {
        const std::uint64_t ready = (g_pending.bits.load(std::memory_order_relaxed)
                                     | task_.pending.load(std::memory_order_relaxed)) & ~task_.sig_mask;
        bool handler = false;
        proc_.with_signals([&](const SignalDispositions& d) {
            for (int s = 1; s <= kLinuxNsig; ++s)
                if ((ready & sigbit(s)) && d.get(s).handler > 1) handler = true;
            return 0;
        });
        return handler ? -4 : kRestartSys;
    }
    // resume(kRestartSys): re-execute the svc after the signal is handled.
    static constexpr std::int64_t kRestartSys = -512;   // the kernel's ERESTARTSYS

    // epoll_wait as the guest sees it. The wait happens in
    // signal_aware_poll on the kqueue's own fd (readable while an event
    // is pending) plus every FIFO armed for input, so (1) a guest signal
    // interrupts it with EINTR -- epoll_wait is never restarted, even under
    // SA_RESTART -- where a bare kevent() slept through it, and (2) a
    // FIFO's hangup, which kqueue never reports on macOS, comes back as the
    // POLLHUP signal_aware_poll derives from select(). Then the events are
    // collected without blocking.
    [[nodiscard]] std::int64_t epoll_wait_guest(EpollSet& set, std::vector<LinuxEpollEvent>& out,
                                                int max, int timeout_ms) {
        if (max <= 0) return -22;
        // A wake with nothing to report (a signal blocked or ignored, a
        // kevent filtered out after the kqueue fd turned readable) must not
        // surface as 0 events before the timeout: Linux never does that,
        // and libuv asserts it (uv__io_poll: timeout != -1).
        using clock = std::chrono::steady_clock;
        const auto deadline = clock::now() + std::chrono::milliseconds{std::max(timeout_ms, 0)};
        for (;;) {
            int left = timeout_ms;
            if (timeout_ms > 0) {
                const auto ms = std::chrono::ceil<std::chrono::milliseconds>(deadline - clock::now()).count();
                left = static_cast<int>(std::max<std::int64_t>(ms, 0));
            }
            const auto fifos = set.input_fifos();
            std::vector<struct ::pollfd> p{{set.fd(), POLLIN, 0}};
            for (const auto& f : fifos) p.push_back({f.second, POLLIN, 0});
            const int rc = signal_aware_poll(p, left);
            if (rc == -4) return poll_interrupted();                // EINTR, or restart
            std::vector<int> hups;
            for (std::size_t i = 0; i < fifos.size(); ++i)
                if (p[i + 1].revents & POLLHUP) hups.push_back(fifos[i].first);
            const std::int64_t n = set.wait(out, max, 0, hups);
            if (n != 0 || timeout_ms == 0) return n;
            if (timeout_ms > 0 && clock::now() >= deadline) return 0;
        }
    }

    // macOS poll() and kqueue never report a FIFO's last writer going away:
    // no POLLHUP, no EV_EOF, where a pipe gets both. A reader waiting there
    // (cat on a FIFO, a shell's `read < fifo`, an event loop) slept forever
    // through the EOF read() would return at once. select() DOES see it --
    // it calls the FIFO readable -- so a wait that includes a FIFO opened
    // for input blocks in select(), then a zero-timeout poll() supplies the
    // exact revents, and a FIFO select calls readable that poll says holds
    // no data has hung up: POLLHUP, as Linux's pipe_poll reports it.
    [[nodiscard]] static bool is_fifo(int h) noexcept {
        struct ::stat st{};
        return ::fstat(h, &st) == 0 && S_ISFIFO(st.st_mode);
    }
    [[nodiscard]] int fifo_aware_poll(std::vector<struct ::pollfd>& p, int timeout,
                                      const std::vector<bool>& fifo, int wfd,
                                      const auto& deliverable) {
        using clock = std::chrono::steady_clock;
        const auto deadline = clock::now() + std::chrono::milliseconds{timeout < 0 ? 0 : timeout};
        for (;;) {
            ::fd_set rd, wr;
            FD_ZERO(&rd); FD_ZERO(&wr);
            int top = wfd;
            for (const auto& e : p) {
                if (e.fd < 0) continue;
                if (e.events & (POLLIN | POLLPRI | POLLRDNORM)) FD_SET(e.fd, &rd);
                if (e.events & (POLLOUT | POLLWRNORM)) FD_SET(e.fd, &wr);
                top = std::max(top, e.fd);
            }
            if (wfd >= 0) FD_SET(wfd, &rd);
            ::timeval tv{}, *tvp = nullptr;
            if (timeout >= 0) {
                const auto left = std::max(clock::duration::zero(), deadline - clock::now());
                const auto us = std::chrono::duration_cast<std::chrono::microseconds>(left).count();
                tv = {static_cast<time_t>(us / 1'000'000), static_cast<suseconds_t>(us % 1'000'000)};
                tvp = &tv;
            }
            const int rc = ::select(top + 1, &rd, &wr, nullptr, tvp);
            if (rc < 0 && errno == EINTR) return -4;
            // rc < 0 otherwise is EBADF: poll() names the bad fd (POLLNVAL)
            for (auto& e : p) e.revents = 0;
            if (::poll(p.data(), static_cast<nfds_t>(p.size()), 0) < 0)
                return static_cast<int>(darwin::fail());
            int n = 0;
            for (std::size_t i = 0; i < p.size(); ++i) {
                auto& e = p[i];
                // select said ready but poll found nothing: for a FIFO that
                // is the hangup; for anything else, believe select (rather
                // than spin on a disagreement).
                if (rc > 0 && e.fd >= 0 && !e.revents) {
                    if (FD_ISSET(e.fd, &rd)) e.revents |= fifo[i] ? POLLHUP : (e.events & (POLLIN | POLLRDNORM | POLLPRI));
                    if (FD_ISSET(e.fd, &wr)) e.revents |= e.events & (POLLOUT | POLLWRNORM);
                } else if (rc > 0 && fifo[i] && FD_ISSET(e.fd, &rd) && !(e.revents & POLLIN)) {
                    e.revents |= POLLHUP;
                }
                if (e.revents) ++n;
            }
            if (n || rc < 0) return n;
            if (rc == 0) return 0;                               // timed out
            if (wfd >= 0 && FD_ISSET(wfd, &rd)) {
                if (deliverable()) return -4;
                g_pending.drain_wake();                          // a wake for nothing we take
            }
        }
    }

    // poll/ppoll/select's wait, with Linux's meaning of POLLPRI. Darwin's
    // poll reports POLLPRI (and POLLRDBAND) for ANY readable fd when asked
    // -- a pipe with a byte in it -- where Linux reports it only for urgent
    // data. Firefox polls its wakeup pipe for POLLIN|POLLPRI, took the bogus
    // POLLPRI as an exception, "repaired" the pipe and spun forever, so its
    // content processes never answered. The host is never asked for them;
    // a socket that was asked gets them only with an urgent byte waiting.
    [[nodiscard]] int signal_aware_poll(std::vector<struct ::pollfd>& p, int timeout) {
        constexpr short kPri = POLLPRI | POLLRDBAND;
        std::vector<short> asked(p.size());
        bool any = false;
        for (std::size_t i = 0; i < p.size(); ++i) {
            asked[i] = p[i].events;
            if (p[i].events & kPri) {
                any = true;
                p[i].events = static_cast<short>(p[i].events & ~kPri);
            }
        }
        const int rc = seqpacket_aware_poll(p, timeout);
        if (!any) return rc;
        int n = 0;
        for (std::size_t i = 0; i < p.size(); ++i) {
            auto& e = p[i];
            e.revents = static_cast<short>(e.revents & ~kPri);
            if ((asked[i] & POLLPRI) && e.fd >= 0 && urgent_waiting(e.fd)) e.revents |= POLLPRI;
            e.events = asked[i];
            if (e.revents) ++n;
        }
        return rc < 0 ? rc : n;
    }

    // An emulated SEQPACKET socket (a Darwin datagram pair, see
    // net::mark_seqpacket) whose peer closes: Linux wakes the waiter with
    // POLLIN|POLLHUP; XNU wakes nobody. Firefox's crash-helper daemon waits
    // on exactly that for the browser to go, so every browser left it behind
    // forever, holding a VM. A wait involving one is therefore cut into
    // slices (20 ms, doubling to 250 ms) with the peer asked after each.
    [[nodiscard]] int seqpacket_aware_poll(std::vector<struct ::pollfd>& p, int timeout) {
        std::vector<std::size_t> seq;
        for (std::size_t i = 0; i < p.size(); ++i)
            if (p[i].fd >= 0 && (p[i].events & (POLLIN | POLLRDNORM)) && net::is_seqpacket(p[i].fd))
                seq.push_back(i);
        if (seq.empty()) return signal_aware_poll_raw(p, timeout);
        using Clock = std::chrono::steady_clock;
        const auto deadline = timeout >= 0 ? Clock::now() + std::chrono::milliseconds(timeout)
                                           : Clock::time_point::max();
        auto hangups = [&] {
            std::vector<std::size_t> gone;
            for (std::size_t i : seq)
                if (net::peer_gone(p[i].fd)) gone.push_back(i);
            return gone;
        };
        for (int step = 20;; step = std::min(step * 2, 250)) {
            if (const auto gone = hangups(); !gone.empty()) {
                const int rc = signal_aware_poll_raw(p, 0);        // whatever else is ready
                if (rc < 0) return rc;
                for (std::size_t i : gone) p[i].revents |= POLLIN | POLLHUP;
                return static_cast<int>(std::count_if(p.begin(), p.end(),
                                                      [](const auto& e) { return e.revents != 0; }));
            }
            int slice = step;
            if (timeout >= 0) {
                const auto ms = std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now()).count();
                slice = static_cast<int>(std::clamp<std::int64_t>(ms, 0, step));
            }
            const int rc = signal_aware_poll_raw(p, slice);
            if (rc != 0) return rc;
            if (timeout >= 0 && Clock::now() >= deadline) return hangups().empty() ? 0 : seqpacket_aware_poll(p, 0);
        }
    }

    // Sleep up to `ms`, cut short by a deliverable signal (-4).
    [[nodiscard]] int signal_aware_poll_ms(int ms) {
        std::vector<struct ::pollfd> none;
        return signal_aware_poll(none, ms);
    }
    // A socket with TCP urgent (out-of-band) data waiting: what POLLPRI means.
    [[nodiscard]] static bool urgent_waiting(int fd) {
        struct ::stat st{};
        if (::fstat(fd, &st) != 0 || !S_ISSOCK(st.st_mode)) return false;
        char c;
        return ::recv(fd, &c, 1, MSG_OOB | MSG_PEEK | MSG_DONTWAIT) > 0;
    }

    [[nodiscard]] int signal_aware_poll_raw(std::vector<struct ::pollfd>& p, int timeout) {
        g_pending.drain_wake();
        drain_mail();
        // A sibling's trace stop pokes us; the poke may be what drain_wake
        // just ate (waits come in short ticks), so answer it here too.
        publish_for_trace_stop();
        auto deliverable = [&] {
            return ((g_pending.bits.load(std::memory_order_relaxed)
                     | task_.pending.load(std::memory_order_relaxed)) & ~task_.sig_mask) != 0;
        };
        if (deliverable()) return -4;
        const int wfd = g_pending.wake_rd;
        {
            std::vector<bool> fifo(p.size(), false);
            bool any = false, fits = wfd < FD_SETSIZE;
            for (std::size_t i = 0; i < p.size(); ++i) {
                if (p[i].fd >= FD_SETSIZE) fits = false;
                if (p[i].fd >= 0 && (p[i].events & (POLLIN | POLLRDNORM)) && is_fifo(p[i].fd))
                    fifo[i] = any = true;
            }
            if (any && fits) return fifo_aware_poll(p, timeout, fifo, wfd, deliverable);
        }
        if (wfd >= 0) p.push_back({wfd, POLLIN, 0});
        // The wake pipe fires for any signal to the process -- a SIGCHLD
        // that is ignored, one another thread takes. That wake delivers
        // nothing to THIS thread, and returning its 0 made select/poll
        // report a timeout after a few ms of a 5 s wait (asyncio's pidfd
        // watcher saw a child "never" exit). Linux sleeps on: so do we,
        // until the caller's deadline.
        using Clock = std::chrono::steady_clock;
        const auto deadline = timeout >= 0 ? Clock::now() + std::chrono::milliseconds(timeout)
                                           : Clock::time_point::max();
        int rc = 0;
        bool woke = false;
        for (int left = timeout;;) {
            for (auto& e : p) e.revents = 0;
            rc = ::poll(p.data(), static_cast<nfds_t>(p.size()), left);
            woke = wfd >= 0 && (p.back().revents & POLLIN);
            if (rc < 0 || rc != (woke ? 1 : 0) || !woke || deliverable()) break;
            g_pending.drain_wake();
            drain_mail();
            publish_for_trace_stop();
            if (deliverable()) break;
            if (timeout >= 0) {
                const auto now = Clock::now();
                if (now >= deadline) { rc = 0; woke = false; break; }
                left = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                            deadline - now).count()) + 1;
            }
        }
        if (wfd >= 0) p.pop_back();
        if (rc < 0) return errno == EINTR ? -4 : static_cast<int>(darwin::fail());
        const int n = rc - (woke ? 1 : 0);
        if (n == 0 && woke && deliverable()) return -4;          // a signal, nothing else
        return n;
    }

    // ppoll(fds, nfds, timeout*, sigmask*) / pselect6: block on real Darwin
    // fds. struct pollfd and the POLL* bits agree between the two kernels for
    // everything but POLLRDHUP, which Darwin lacks and we drop. Guest fds are
    // translated in place and translated BACK, so revents land on the guest
    // numbers the program asked about.
    [[nodiscard]] std::int64_t do_ppoll(std::uint64_t fds_at, std::uint64_t n,
                                        std::uint64_t ts_at) {
        struct LinuxPollfd { std::int32_t fd; std::int16_t events, revents; };
        constexpr std::uint64_t kMax = FdTable::kMaxFds;
        if (n > kMax) return -22;
        const GuestRam ram = machine_.ram();
        std::vector<LinuxPollfd> g(n);
        std::vector<struct ::pollfd> h(n);
        for (std::uint64_t i = 0; i < n; ++i) {
            if (!ram.get(fds_at + i * sizeof(LinuxPollfd), g[i])) return -14;
            auto hfd = g[i].fd < 0 ? std::nullopt : proc_.with_fds([&](FdTable& t) { return t.host(g[i].fd); });
            h[i].fd = hfd ? *hfd : -1;
            h[i].events = static_cast<short>(g[i].events & 0x3f);   // drop POLLRDHUP
            h[i].revents = 0;
        }
        int timeout = -1;
        if (ts_at) {
            struct { std::int64_t sec, nsec; } ts{};
            if (!ram.get(ts_at, ts)) return -14;
            timeout = static_cast<int>(ts.sec * 1000 + ts.nsec / 1'000'000);
        }
        std::vector<struct ::pollfd> hv(h.begin(), h.end());
        // An mqueue descriptor (a queue file) is readable when it holds a
        // message and writable when it has room -- decided here, since the
        // host calls any regular file always ready. Its entries leave the
        // host poll; if one is ready now, nobody waits.
        int mq_ready = 0;
        std::vector<bool> is_mq(n, false);
        if (!mq_mode_.empty())
            for (std::uint64_t i = 0; i < n; ++i) {
                mq::Header hd{};
                if (hv[i].fd < 0 || !mq_mode_.count(sock_ino(hv[i].fd)) || !mq::read_header(hv[i].fd, hd)) continue;
                is_mq[i] = true;
                short r = 0;
                if ((hv[i].events & POLLIN) && hd.count > 0) r |= POLLIN;
                if ((hv[i].events & POLLOUT) && hd.count < hd.maxmsg) r |= POLLOUT;
                h[i].revents = r;
                if (r) ++mq_ready;
                hv[i].fd = -1;
            }
        if (mq_ready) timeout = 0;
        const int rc0 = signal_aware_poll(hv, timeout);
        if (rc0 == -4) return poll_interrupted();
        if (rc0 < 0) return rc0;
        for (std::uint64_t i = 0; i < n; ++i)
            if (!is_mq[i]) h[i].revents = hv[i].revents;
        const int rc = rc0 + mq_ready;
        for (std::uint64_t i = 0; i < n; ++i) {
            // An fd the guest named that we don't know is POLLNVAL, per POSIX.
            g[i].revents = h[i].fd < 0 && g[i].fd >= 0 ? 0x20 : h[i].revents;
            // A pipe's WRITE end with no reader left: Linux says POLLERR
            // (pipe_poll), Darwin POLLHUP.
            if ((g[i].revents & POLLHUP) && h[i].fd >= 0 && (h[i].events & POLLOUT)) {
                struct ::stat st{};
                const int acc = ::fcntl(h[i].fd, F_GETFL) & O_ACCMODE;
                if (acc == O_WRONLY && ::fstat(h[i].fd, &st) == 0 && S_ISFIFO(st.st_mode))
                    g[i].revents = static_cast<std::int16_t>((g[i].revents & ~POLLHUP) | POLLERR);
            }
            if (!ram.put(fds_at + i * sizeof(LinuxPollfd), g[i])) return -14;
        }
        return rc;
    }

    // pselect6(nfds, rd*, wr*, ex*, timeout*, sigmask*): rebuild as poll so
    // there's one blocking implementation. fd_set is a bitmap of guest fds.
    [[nodiscard]] std::int64_t do_pselect(std::uint64_t nfds, std::uint64_t rd,
                                          std::uint64_t wr, std::uint64_t ex,
                                          std::uint64_t ts_at) {
        if (nfds > FdTable::kMaxFds) return -22;
        const GuestRam ram = machine_.ram();
        const std::size_t bytes = (nfds + 7) / 8;
        std::vector<std::uint8_t> sets[3];
        const std::uint64_t at[3] = {rd, wr, ex};
        for (int s = 0; s < 3; ++s) {
            sets[s].assign(bytes, 0);
            if (at[s]) {
                auto win = ram.at(at[s], bytes);
                if (win.empty() && bytes) return -14;
                std::memcpy(sets[s].data(), win.data(), bytes);
            }
        }
        std::vector<struct ::pollfd> p;
        std::vector<int> guest;
        for (std::uint64_t fd = 0; fd < nfds; ++fd) {
            short ev = 0;
            if (sets[0][fd / 8] & (1u << (fd % 8))) ev |= POLLIN;
            if (sets[1][fd / 8] & (1u << (fd % 8))) ev |= POLLOUT;
            if (sets[2][fd / 8] & (1u << (fd % 8))) ev |= POLLPRI;
            if (!ev) continue;
            auto h = proc_.with_fds([&](FdTable& t) { return t.host(static_cast<int>(fd)); });
            if (!h) return -9;                                        // EBADF
            p.push_back({*h, ev, 0});
            guest.push_back(static_cast<int>(fd));
        }
        int timeout = -1;
        if (ts_at) {
            struct { std::int64_t sec, nsec; } ts{};
            if (!ram.get(ts_at, ts)) return -14;
            timeout = static_cast<int>(ts.sec * 1000 + ts.nsec / 1'000'000);
        }
        const int rc = signal_aware_poll(p, timeout);
        if (rc == -4) return poll_interrupted();
        if (rc < 0) return rc;
        for (auto& s : sets) std::fill(s.begin(), s.end(), 0);
        int ready = 0;
        for (std::size_t i = 0; i < p.size(); ++i) {
            const auto fd = static_cast<std::size_t>(guest[i]);
            const auto bit = static_cast<std::uint8_t>(1u << (fd % 8));
            if (p[i].revents & (POLLIN | POLLHUP | POLLERR)) { sets[0][fd / 8] |= bit; ++ready; }
            if (p[i].revents & POLLOUT) { sets[1][fd / 8] |= bit; ++ready; }
            if (p[i].revents & POLLPRI) { sets[2][fd / 8] |= bit; ++ready; }
        }
        for (int s = 0; s < 3; ++s)
            if (at[s] && bytes) std::memcpy(ram.at(at[s], bytes).data(), sets[s].data(), bytes);
        return ready;
    }

    // ppoll / pselect6 / epoll_pwait(2): wait with the guest's temporary
    // signal mask in force, as one atomic step -- the whole point of the
    // p-variants. Programs keep SIGCHLD (or SIGWINCH, SIGINT...) blocked and
    // open it only inside the wait, so the signal can't land between a
    // check and the sleep. Ignoring the mask left those signals blocked for
    // good: foot never heard its shell exit and its window hung forever.
    // Linux's rule: on EINTR the temporary mask stays until the handler has
    // run (sigsuspend's suspend_restore does exactly that), otherwise the
    // old mask is back at once.
    template <class Wait>
    [[nodiscard]] std::int64_t with_wait_mask(std::uint64_t mask_at, std::uint64_t size, Wait&& wait) {
        if (!mask_at) return wait();
        if (size != sizeof(std::uint64_t)) return -22;
        std::uint64_t tmp = 0;
        if (!machine_.ram().get(mask_at, tmp)) return -14;
        const std::uint64_t saved = task_.sig_mask;
        task_.sig_mask = tmp & ~(sigbit(9) | sigbit(19));
        const std::int64_t rc = wait();
        if (rc == -4) task_.suspend_restore = saved;
        else task_.sig_mask = saved;
        return rc;
    }

    // The fd-object syscalls that never block run whole under the
    // process's FdObjects lock; everything else (reads, writes, waits)
    // locks only its lookups, so a blocked read can't stall other threads.
    [[nodiscard]] std::unique_lock<std::recursive_mutex> lock_fd_objects_for(abi::Sysno sc) {
        using S = abi::Sysno;
        switch (sc) {
            case S::epoll_create1: case S::epoll_ctl:
            case S::timerfd_create: case S::timerfd_settime: case S::timerfd_gettime:
            case S::signalfd4: case S::inotify_init1: case S::inotify_add_watch: case S::inotify_rm_watch:
            case S::pidfd_open: case S::pidfd_send_signal: case S::getdents64:
                return std::unique_lock{fdo_->mu};
            default:
                return std::unique_lock{fdo_->mu, std::defer_lock};
        }
    }

    // Install a host fd into the guest table, closing it if the table is
    // full so the descriptor never leaks.
    [[nodiscard]] std::int64_t install_or_close(int h, bool cloexec) {
        const int g = proc_.with_fds([&](FdTable& t) { return t.install(h, cloexec); });
        if (g < 0) { ::close(h); return -24; }               // EMFILE
        return g;
    }

    // Guest fd `g` is gone (close, close_range, dup3 over it, exec of a
    // close-on-exec fd): forget everything this process keyed by its
    // number. Fd numbers are reused at once -- the lowest free one -- so
    // stale state is not a leak but a wrong answer: a timerfd's entry left
    // behind made the NEXT fd with that number refuse writes with EINVAL
    // (foot's shutdown eventfd: "failed to send terminal shutdown event",
    // then a window that never closes), and its timer kept firing into a
    // pipe nobody owned.
    void fd_gone(int g) {
        std::lock_guard l{fdo_->mu};
        dirs_.erase(g);
        epolls_.erase(g);
        if (const auto it = timerfds_.find(g); it != timerfds_.end()) {
            (void)timers_.erase(it->second);
            timerfds_.erase(it);
        }
        signalfds_.erase(g);
        inotifies_.erase(g);
        pidfds_.erase(g);
        mem_fds_.erase(g);
    }

    // readv/writev: one Darwin call per entry. Building a host iovec array
    // would need every guest base translated and bounds-checked anyway, and
    // real vectors are short (musl's stdio uses two).
    [[nodiscard]] std::int64_t do_vector(bool writing, int fd,
                                         std::uint64_t vec, std::uint64_t cnt) {
        return do_vector_at(writing, fd, vec, cnt, -1);
    }

    // The same walk, optionally at an explicit offset (preadv/pwritev).
    [[nodiscard]] std::int64_t do_vector_at(bool writing, int fd, std::uint64_t vec,
                                            std::uint64_t cnt, off_t off) {
        const GuestRam ram = machine_.ram();
        std::int64_t total = 0;
        constexpr std::uint64_t kIovMax = 1024;
        for (std::uint64_t i = 0; i < std::min(cnt, kIovMax); ++i) {
            GuestIovec iov{};
            if (!ram.get(vec + i * sizeof(GuestIovec), iov)) return total ? total : -14;
            if (iov.len == 0) continue;
            auto win = ram.clamp(iov.base, iov.len);
            if (win.empty()) return total ? total : -14;
            const auto n = off < 0
                ? (writing ? ::write(fd, win.data(), win.size())
                           : ::read(fd, win.data(), win.size()))
                : (writing ? ::pwrite(fd, win.data(), win.size(), off + total)
                           : ::pread(fd, win.data(), win.size(), off + total));
            if (n < 0) return total ? total : darwin::fail();
            total += n;
            if (static_cast<std::uint64_t>(n) < win.size()) break;  // short
        }
        return total;
    }

    // Move up to `len` bytes between two host fds, honouring explicit
    // offsets (-1 = use the fd's own position). Shared by sendfile, splice
    // and copy_file_range -- all three promise only that the bytes move.
    // Move up to `len` bytes, Linux-style: block only until SOME data is
    // available, then return what was moved. Looping until `len` (or EOF)
    // deadlocked pipelines: GNU cat splices 128 KiB from a pipe, got the
    // writer's few bytes, then blocked in read() again for the rest -- so it
    // never returned to write them out or notice the writer's exit, and
    // `echo x | cat` (and every `cmd | cat` / `| less`) hung forever. Only a
    // positional (pread) regular-file source keeps going, because a file
    // read never blocks and sendfile on a file is expected to move it all.
    [[nodiscard]] std::int64_t copy_between(int in, int out, std::int64_t& in_off,
                                            std::int64_t out_off, std::uint64_t len) {
        std::vector<std::byte> buf(std::min<std::uint64_t>(len, 1u << 20));
        struct ::stat st{};
        const bool stream = in_off < 0 &&
            (::fstat(in, &st) != 0 || !S_ISREG(st.st_mode));
        std::uint64_t done = 0;
        while (done < len) {
            const auto want = std::min<std::uint64_t>(len - done, buf.size());
            const auto got = in_off < 0
                ? ::read(in, buf.data(), want)
                : ::pread(in, buf.data(), want, static_cast<off_t>(in_off));
            if (got < 0) return done ? static_cast<std::int64_t>(done) : darwin::fail();
            if (got == 0) break;
            const auto put = out_off < 0
                ? ::write(out, buf.data(), static_cast<std::size_t>(got))
                : ::pwrite(out, buf.data(), static_cast<std::size_t>(got),
                           static_cast<off_t>(out_off + static_cast<std::int64_t>(done)));
            if (put < 0) return done ? static_cast<std::int64_t>(done) : darwin::fail();
            done += static_cast<std::uint64_t>(put);
            if (in_off >= 0) in_off += put;
            if (put < got) break;
            if (stream) break;          // pipe/socket/tty: one transfer, like Linux
        }
        return static_cast<std::int64_t>(done);
    }

    // "/proc/self/fd/7" (or thread-self) -> 7.
    [[nodiscard]] static std::optional<int> proc_fd_number(std::string_view p) {
        for (std::string_view pre : {"/proc/self/fd/", "/proc/thread-self/fd/"}) {
            if (!p.starts_with(pre)) continue;
            p.remove_prefix(pre.size());
            int n = 0;
            auto [end, ec] = std::from_chars(p.data(), p.data() + p.size(), n);
            if (ec == std::errc{} && end == p.data() + p.size()) return n;
        }
        return std::nullopt;
    }

    // What readlink("/proc/self/fd/N") shows, in the GUEST's namespace:
    //   a terminal  -> its device path, which main() binds into the guest at
    //                  the same name, so glibc's ttyname() check -- stat(path)
    //                  must match fstat(fd) -- passes;
    //   a pipe      -> "pipe:[inode]", the Linux spelling programs parse;
    //   a file      -> the host path, reverse-mapped into the guest tree.
    [[nodiscard]] std::string describe_fd(int hfd) const {
        if (::isatty(hfd)) {
            if (const char* n = ::ttyname(hfd)) {
                // A pty slave is /dev/ttysNNN on Darwin but /dev/pts/N on
                // Linux, and glibc's ttyname() readlinks /proc/self/fd/N then
                // stat-compares the result: a Darwin name doesn't exist in
                // the guest, so `tty` printed "not a tty" inside script(1)
                // and tmux. Report the Linux name; devfs maps it back.
                std::string_view s{n};
                if (s.starts_with("/dev/ttys")) {
                    const std::string_view num = s.substr(9);
                    if (!num.empty() && num.find_first_not_of("0123456789") == std::string_view::npos)
                        return "/dev/pts/" + std::to_string(std::atoi(std::string{num}.c_str()));
                }
                return n;
            }
        }
        struct ::stat st{};
        if (::fstat(hfd, &st) == 0) {
            if (S_ISFIFO(st.st_mode)) return "pipe:[" + std::to_string(st.st_ino) + "]";
            if (S_ISSOCK(st.st_mode))
                return "socket:[" + std::to_string(net::socket_inode(hfd, static_cast<std::uint64_t>(st.st_ino))) + "]";
        }
        char buf[PATH_MAX];
        if (const auto mn = memfd_name(hfd)) return "/memfd:" + *mn + " (deleted)";
        if (::fcntl(hfd, F_GETPATH, buf) == 0) {
            std::string g = unresolve_ ? unresolve_(buf) : std::string{buf};
            // An unlinked file keeps its last name; Linux marks it.
            if (st.st_nlink == 0 && S_ISREG(st.st_mode)) g += " (deleted)";
            return g;
        }
        return "anon_inode:[unknown]";
    }

    // One xattr call, Linux arguments (from argument `first` on: name, value,
    // size, flags -- or buf, size for list), on a path (fd < 0) or an fd.
    [[nodiscard]] std::int64_t xattr_op(abi::Sysno sc, int fd, const char* path,
                                        bool nofollow, int first) {
        using S = abi::Sysno;
        const GuestRam ram = machine_.ram();
        const auto arg = [&](int i) { return regs_.arg(static_cast<std::size_t>(first + i)); };
        int opt = nofollow ? XATTR_NOFOLLOW : 0;
        auto fail = [] {
            const int e = errno;
            if (e == ENOATTR) return std::int64_t{-61};                   // ENODATA
            if (e == ENOTSUP) return std::int64_t{-95};                   // EOPNOTSUPP
            return darwin::fail();
        };
        // Linux knows four namespaces; anything else is EOPNOTSUPP. Darwin
        // takes any name. user.* is the guest's own, and a user xattr on a
        // symlink is EPERM (user xattrs are only for files and dirs).
        if (sc != S::listxattr && sc != S::llistxattr && sc != S::flistxattr) {
            const std::string name = ram.cstr(arg(0), 256);
            const bool known = name.starts_with("user.") || name.starts_with("trusted.") ||
                               name.starts_with("security.") || name.starts_with("system.");
            if (!known) return -95;
            if (name.starts_with("user.") && nofollow && path && fd < 0 &&
                (sc == S::lsetxattr || sc == S::lremovexattr)) {
                struct ::stat st{};
                if (::lstat(path, &st) == 0 && S_ISLNK(st.st_mode)) return -1;
            }
        }
        switch (sc) {
            case S::listxattr: case S::llistxattr: case S::flistxattr: {
                auto buf = ram.clamp(arg(0), arg(1));
                if (buf.empty() && arg(1)) return -14;
                const ssize_t n = fd >= 0
                    ? ::flistxattr(fd, buf.empty() ? nullptr : reinterpret_cast<char*>(buf.data()), buf.size(), opt)
                    : ::listxattr(path, buf.empty() ? nullptr : reinterpret_cast<char*>(buf.data()), buf.size(), opt);
                if (n < 0) return errno == ERANGE ? -34 : fail();
                return n;
            }
            case S::getxattr: case S::lgetxattr: case S::fgetxattr: {
                const std::string name = ram.cstr(arg(0), 256);
                auto buf = ram.clamp(arg(1), arg(2));
                if (buf.empty() && arg(2)) return -14;
                const ssize_t n = fd >= 0
                    ? ::fgetxattr(fd, name.c_str(), buf.empty() ? nullptr : buf.data(), buf.size(), 0, opt)
                    : ::getxattr(path, name.c_str(), buf.empty() ? nullptr : buf.data(), buf.size(), 0, opt);
                if (n < 0) return errno == ERANGE ? -34 : fail();
                return n;
            }
            case S::setxattr: case S::lsetxattr: case S::fsetxattr: {
                const std::string name = ram.cstr(arg(0), 256);
                auto val = ram.at(arg(1), arg(2));
                if (val.empty() && arg(2)) return -14;
                const std::uint64_t lf = arg(3);           // XATTR_CREATE 1, XATTR_REPLACE 2
                if (lf & ~3ull) return -22;
                if (lf & 1) opt |= XATTR_CREATE;
                if (lf & 2) opt |= XATTR_REPLACE;
                const int rc = fd >= 0
                    ? ::fsetxattr(fd, name.c_str(), val.data(), val.size(), 0, opt)
                    : ::setxattr(path, name.c_str(), val.data(), val.size(), 0, opt);
                return rc < 0 ? fail() : 0;
            }
            case S::removexattr: case S::lremovexattr: case S::fremovexattr: {
                const std::string name = ram.cstr(arg(0), 256);
                const int rc = fd >= 0 ? ::fremovexattr(fd, name.c_str(), opt)
                                       : ::removexattr(path, name.c_str(), opt);
                return rc < 0 ? fail() : 0;
            }
            default: return -38;
        }
    }

    [[nodiscard]] Maybe do_path(abi::Sysno sc, const std::string* path,
                                const std::string* path2) {
        if (auto r = do_path_inner(sc, path, path2); r && *r == -36 && path &&
            path->size() >= host::kHostPathMax && (!path2 || path2->size() < host::kHostPathMax))
            return long_path_retry(sc, *path);
        else
            return r;
    }
    // A guest path deeper than Darwin's 1024-byte PATH_MAX (Linux: 4096):
    // the same call relative to the parent directory, reached a component at
    // a time. Covers what deep trees are made and taken apart with.
    [[nodiscard]] std::int64_t long_path_retry(abi::Sysno sc, const std::string& p) {
        using S = abi::Sysno;
        const std::uint64_t a2 = regs_.arg(2), a3 = regs_.arg(3);
        std::int64_t rc = -36;
        const bool walked = host::at_long_parent(p, [&](int dfd, const char* leaf) {
            int r = -1;
            struct ::stat st{};
            switch (sc) {
                case S::mkdirat:   r = ::mkdirat(dfd, leaf, static_cast<mode_t>(a2)); break;
                case S::unlinkat:  r = ::unlinkat(dfd, leaf, (a2 & 0x200) ? AT_REMOVEDIR : 0); break;
                case S::newfstatat: case S::statx: {
                    const std::uint64_t fl = sc == S::statx ? a2 : a3;
                    r = ::fstatat(dfd, leaf, &st, abi::wire::has_at(fl, abi::wire::AtFlag::symlink_nofollow)
                                                       ? AT_SYMLINK_NOFOLLOW : 0);
                    if (r == 0) {
                        const bool ok = sc == S::statx
                            ? machine_.ram().put(regs_.arg(4), darwin::statx_from_darwin(st))
                            : machine_.ram().put(a2, darwin::to_linux(st));
                        rc = ok ? 0 : -14;
                        return true;
                    }
                    break;
                }
                case S::faccessat: case S::faccessat2:
                    r = ::faccessat(dfd, leaf, static_cast<int>(a2), 0); break;
                case S::openat: {
                    const int fd = ::openat(dfd, leaf, darwin::open_flags(a2) | O_CLOEXEC,
                                            static_cast<mode_t>(a3));
                    if (fd < 0) break;
                    rc = proc_.with_fds([&](FdTable& t) { return t.install(fd, (a2 & abi::wire::kOCloexec) != 0); });
                    return true;
                }
                default: errno = ENAMETOOLONG; return false;
            }
            if (r == 0) { rc = 0; return true; }
            return false;
        });
        if (!walked && rc == -36) rc = errno == ENAMETOOLONG ? -36 : darwin::fail();
        return rc;
    }

    [[nodiscard]] Maybe do_path_inner(abi::Sysno sc, const std::string* path,
                                      const std::string* path2) {
        using S = abi::Sysno;
        // /proc/self/fd/N: the portable procfs forwards these to the HOST's
        // /proc (on Linux the guest is a real process, so that is exact).
        // macOS has no /proc, so answer from the guest fd table here.
        proc_fd_host_ = -1;
        if (path) {
            if (auto g = proc_fd_number(*path)) {
                auto h = proc_.with_fds([&](FdTable& t) { return t.host(*g); });
                if (!h) return -2;                                   // ENOENT
                proc_fd_host_ = *h;
                if (sc == S::readlinkat) {
                    const std::string target = describe_fd(*h);
                    auto win = machine_.ram().clamp(regs_.arg(2), regs_.arg(3));
                    if (win.empty()) return -14;
                    const std::size_t n = std::min(win.size(), target.size());
                    std::memcpy(win.data(), target.data(), n);
                    return static_cast<std::int64_t>(n);             // no NUL, like Linux
                }
                // open/stat of /proc/self/fd/N reopen the SAME file. Linux
                // makes a NEW open file description (its own offset and
                // flags); Darwin's /dev/fd/K dups K instead, sharing the
                // offset -- so a regular file that still has a name reopens
                // by that name, and only the nameless (unlinked, pipes,
                // sockets) fall back to /dev/fd.
                fd_path_storage_ = "/dev/fd/" + std::to_string(*h);
                {
                    struct ::stat st{};
                    char p[PATH_MAX];
                    const bool reg = ::fstat(*h, &st) == 0 && S_ISREG(st.st_mode);
                    if (reg && st.st_nlink > 0 && ::fcntl(*h, F_GETPATH, p) == 0) {
                        fd_path_storage_ = p;
                    } else if (reg && (sc == S::openat || sc == S::open) &&
                               ::fgetxattr(*h, kMemfdNameXattr, nullptr, 0, 0, 0) >= 0) {
                        // A memfd: shared memory by definition. The reopen
                        // must BE that file -- Firefox writes a memfd, then
                        // reopens /proc/self/fd/N read-only and hands that
                        // out as the shared view; a snapshot read zeros
                        // (MOZ_RELEASE_ASSERT(mMagic == kSharedStringMapMagic)).
                        // /dev/fd/K reaches it (sharing the offset, which
                        // mapping users never notice).
                    } else if (reg && (sc == S::openat || sc == S::open)) {
                        // Unlinked: no name to reopen. A READ-ONLY reopen
                        // (the common one: read what a deleted temp held)
                        // gets a copy-on-write clone of the content, opened
                        // and unlinked at once -- its own offset, as Linux.
                        const std::uint64_t fl = sc == S::openat ? regs_.arg(2) : regs_.arg(1);
                        if ((fl & 3) == 0) {
                            // A clone can't cross volumes, and an env's files
                            // live on their own APFS volume: put it beside
                            // the file's last name (F_GETPATH still knows it).
                            std::string dir = "/tmp";
                            if (::fcntl(*h, F_GETPATH, p) == 0) {
                                dir = p;
                                dir.erase(dir.find_last_of('/'));
                                if (dir.empty() || ::access(dir.c_str(), W_OK) != 0) dir = "/tmp";
                            }
                            std::string tmpl_s = dir + "/.linuxity-reopen-XXXXXX";
                            std::vector<char> tmpl(tmpl_s.begin(), tmpl_s.end());
                            tmpl.push_back('\0');
                            if (const int t = ::mkstemp(tmpl.data()); t >= 0) {
                                ::close(t);
                                ::unlink(tmpl.data());
                                // a clone copies what is ON DISK: flush the
                                // writes still in the page cache first
                                (void)::fsync(*h);
                                if (::fclonefileat(*h, AT_FDCWD, tmpl.data(), 0) == 0) {
                                    fd_path_storage_ = tmpl.data();
                                    unlink_after_open_ = true;
                                }
                            }
                        }
                    }
                }
                path = &fd_path_storage_;
            }
        }
        const GuestRam ram = machine_.ram();
        const std::uint64_t a2 = regs_.arg(2), a3 = regs_.arg(3);
        switch (sc) {
            case S::open: case S::openat: case S::openat2: {
                if (!path) return -2;                               // ENOENT
                const bool at = sc != S::open;
                std::uint64_t lflags = at ? a2 : regs_.arg(1);
                std::uint64_t lmode  = at ? a3 : a2;
                // openat2(dirfd, path, &how, size): the core already walked
                // RESOLVE_* in the guest's tree and handed us the path; the
                // flags and mode are the first two u64s of `struct open_how`.
                if (sc == S::openat2) {
                    struct { std::uint64_t flags, mode; } how{};
                    if (!ram.get(a2, how)) return -14;
                    lflags = how.flags;
                    lmode = how.mode;
                }
                // Open CLOEXEC on the host side unconditionally: the host fd
                // belongs to linuxity, and must never leak into a process we
                // spawn. The GUEST's O_CLOEXEC is tracked in the fd table.
                using OF = abi::wire::OpenFlag;
                constexpr auto A = abi::Arch::aarch64;
                int hflags = darwin::open_flags(lflags) | O_CLOEXEC;
                // O_TMPFILE: an unnamed file IN the directory named. Darwin
                // has no such open, so make one there and unlink it at once;
                // linkat("/proc/self/fd/N") later can still name it (a
                // clone of its content).
                const std::uint64_t tmpf = abi::wire::open_flag_for(A, OF::tmpfile);
                if ((lflags & tmpf) == tmpf) {
                    if ((lflags & 3) == 0) return -22;                // needs O_WRONLY/O_RDWR
                    std::string tmpl = *path + "/.lx-tmpfile-XXXXXX";
                    const int fd = ::mkstemp(tmpl.data());
                    if (fd < 0) return darwin::fail();
                    ::unlink(tmpl.c_str());
                    ::fchmod(fd, static_cast<mode_t>(lmode & 07777 & ~proc_.umask.load()));
                    ::fcntl(fd, F_SETFD, FD_CLOEXEC);
                    return proc_.with_fds([&](FdTable& t) { return t.install(fd, (lflags & abi::wire::kOCloexec) != 0); });
                }
                // O_PATH: a handle on the NAME, no I/O. With O_NOFOLLOW on a
                // symlink it is the link itself (Darwin: O_SYMLINK); on a
                // file or directory, open for lookup only.
                if (abi::wire::has_for(A, lflags, OF::path)) {
                    struct ::stat lst{};
                    const bool link = ::lstat(path->c_str(), &lst) == 0 && S_ISLNK(lst.st_mode);
                    if (link && abi::wire::has_for(A, lflags, OF::nofollow)) {
                        hflags = O_SYMLINK | O_RDONLY | O_CLOEXEC;
                    } else {
                        struct ::stat st{};
                        if (::stat(path->c_str(), &st) != 0) return darwin::fail();
                        hflags = (S_ISDIR(st.st_mode) ? O_SEARCH | O_DIRECTORY : O_RDONLY) | O_CLOEXEC;
                        if (!S_ISDIR(st.st_mode) && ::access(path->c_str(), R_OK) != 0)
                            hflags = O_EXEC | O_CLOEXEC;
                        if (abi::wire::has_for(A, lflags, OF::directory) && !S_ISDIR(st.st_mode)) return -20;
                    }
                }
                int fd = ::open(path->c_str(), hflags, static_cast<mode_t>(lmode));
                // /proc/<pid>/mem (procfs's marker): a placeholder fd whose
                // reads/writes at an offset are guest memory of that pid
                std::int32_t mem_pid = 0;
                if (fd >= 0 && *path == "/dev/null")
                    if (const auto mp = proc_.pending_mem_pid.exchange(0, std::memory_order_relaxed)) mem_pid = mp;
                // /dev/full: macOS has none. /dev/zero reads the same; the
                // fd is marked so its writes fail with ENOSPC.
                const bool dev_full = fd < 0 && errno == ENOENT && *path == "/dev/full";
                if (dev_full) fd = ::open("/dev/zero", hflags & ~O_CREAT);
                if (fd < 0 && errno == ENAMETOOLONG && path->size() >= host::kHostPathMax) {
                    // a guest path deeper than Darwin's 1024-byte PATH_MAX
                    // (Linux allows 4096): walk to the parent a step at a time
                    (void)host::at_long_parent(*path, [&](int dfd, const char* leaf) {
                        fd = ::openat(dfd, leaf, hflags, static_cast<mode_t>(lmode));
                        return fd >= 0;
                    });
                }
                if (std::exchange(unlink_after_open_, false)) ::unlink(path->c_str());
                if (fd < 0) return darwin::fail();
                return proc_.with_fds([&](FdTable& t) {
                    const int g = t.install(fd, (lflags & abi::wire::kOCloexec) != 0);
                    if (dev_full && g >= 0) t.set_kind(g, HostFd::Kind::full);
                    if (mem_pid && g >= 0) mem_fds_[g] = {mem_pid, 0};
                    return g;
                });
            }
            case S::newfstatat: {
                if (!path) return -2;
                struct ::stat st{};
                int rc = abi::wire::has_at(a3, abi::wire::AtFlag::symlink_nofollow) ? ::lstat(path->c_str(), &st)
                                          : ::stat(path->c_str(), &st);
                if (rc < 0) return darwin::fail();
                return ram.put(a2, darwin::to_linux(st)) ? 0 : -14;
            }
            case S::statx: {
                // statx(dirfd, path, flags, mask, buf). AT_EMPTY_PATH with an
                // empty path means "stat the fd itself" -- there is no
                // fstatat spelling for that, which is why refusing statx
                // breaks callers outright rather than making them fall back.
                struct ::stat st{};
                int rc;
                if (abi::wire::has_at(a2, abi::wire::AtFlag::empty_path) && (!path || path->empty())) {
                    const int h = host_fd(static_cast<int>(regs_.arg(0)));
                    if (h < 0) return -9;
                    rc = ::fstat(h, &st);
                } else if (path) {
                    rc = abi::wire::has_at(a2, abi::wire::AtFlag::symlink_nofollow) ? ::lstat(path->c_str(), &st)
                                          : ::stat(path->c_str(), &st);
                } else {
                    return -2;
                }
                if (rc < 0) return darwin::fail();
                return ram.put(regs_.arg(4), darwin::statx_from_darwin(st)) ? 0 : -14;
            }
            case S::faccessat: case S::faccessat2:
                if (!path) return -2;
                return ::access(path->c_str(), static_cast<int>(a2)) < 0
                           ? darwin::fail() : 0;
            case S::readlinkat: {
                if (!path) return -2;
                auto win = ram.clamp(a2, a3);
                if (win.empty()) return -14;
                auto n = ::readlink(path->c_str(),
                                    reinterpret_cast<char*>(win.data()), win.size());
                return n < 0 ? darwin::fail() : n;
            }
            case S::mkdirat:
                if (!path) return -2;
                return ::mkdir(path->c_str(), static_cast<mode_t>(a2)) < 0
                           ? darwin::fail() : 0;
            case S::mknodat: {
                // mknodat(dirfd, path, mode, dev). FIFOs and regular files
                // are real on Darwin; device nodes need privilege we don't
                // take, and a guest's /dev is synthesized by the core
                // anyway, so report EPERM for those exactly as an
                // unprivileged Linux kernel does.
                if (!path) return -2;
                constexpr std::uint64_t kIfmt = 0170000, kIfifo = 0010000,
                                        kIfreg = 0100000, kIfsock = 0140000;
                const std::uint64_t fmt = a2 & kIfmt;
                const auto mode = static_cast<mode_t>(a2 & abi::wire::kPermMask);
                if (fmt == kIfifo)
                    return ::mkfifo(path->c_str(), mode) < 0 ? darwin::fail() : 0;
                if (fmt == 0 || fmt == kIfreg) {
                    const int fd = ::open(path->c_str(),
                                          O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, mode);
                    if (fd < 0) return darwin::fail();
                    ::close(fd);
                    return 0;
                }
                if (fmt == kIfsock) {
                    // A bound AF_UNIX socket creates its own node; mknod of
                    // one is vanishingly rare and needs no device number.
                    const int s = ::socket(AF_UNIX, SOCK_STREAM, 0);
                    if (s < 0) return darwin::fail();
                    const int rc = net::unix_path_call(s, *path, true);
                    const std::int64_t e = rc < 0 ? darwin::fail() : 0;
                    ::close(s);
                    return e;
                }
                return -1;                                       // EPERM: device node
            }
            case S::unlinkat: {
                if (!path) return -2;
                const bool dir = abi::wire::has_at(a2, abi::wire::AtFlag::removedir);
                if ((dir ? ::rmdir(path->c_str()) : ::unlink(path->c_str())) == 0) return 0;
                const std::int64_t e = darwin::fail();
                // Darwin says EPERM for unlink(dir); Linux, EISDIR.
                struct ::stat st{};
                if (!dir && e == -1 && ::lstat(path->c_str(), &st) == 0 && S_ISDIR(st.st_mode)) return -21;
                return e;
            }
            case S::renameat: case S::renameat2: {
                if (!path || !path2) return -2;
                // renameat2's NOREPLACE (1) / EXCHANGE (2) are Darwin's
                // renamex_np RENAME_EXCL / RENAME_SWAP. Ignoring them made
                // NOREPLACE silently clobber the target. WHITEOUT (4) has
                // no host equivalent.
                const std::uint64_t fl = sc == S::renameat2 ? regs_.arg(4) : 0;
                if (fl & ~std::uint64_t{3} || fl == 3) return -22;   // EINVAL
                if (fl) {
                    const unsigned hf = (fl & 1) ? RENAME_EXCL : RENAME_SWAP;
                    return ::renamex_np(path->c_str(), path2->c_str(), hf) < 0
                               ? darwin::fail() : 0;
                }
                return ::rename(path->c_str(), path2->c_str()) < 0
                           ? darwin::fail() : 0;
            }
            case S::linkat: {
                if (!path || !path2) return -2;
                // Linux links a symlink ITSELF unless AT_SYMLINK_FOLLOW
                // (0x400); Darwin's link() follows it.
                const bool follow = sc == S::linkat && (regs_.arg(4) & 0x400);
                // linkat("/proc/self/fd/N", name, AT_SYMLINK_FOLLOW) gives an
                // UNLINKED file (O_TMPFILE, a deleted temp) a name again.
                // Darwin can't link an inode with no name; a clone of its
                // content (flushed first) is the closest thing.
                if (follow && proc_fd_host_ >= 0) {
                    struct ::stat st{};
                    if (::fstat(proc_fd_host_, &st) == 0 && st.st_nlink == 0 && S_ISREG(st.st_mode)) {
                        (void)::fsync(proc_fd_host_);
                        if (::fclonefileat(proc_fd_host_, AT_FDCWD, path2->c_str(), 0) == 0) return 0;
                        return errno == EEXIST ? -17 : darwin::fail();
                    }
                }
                // The core resolves a FOLLOW source itself (see path_mut2), so
                // the path here is already the right object: link it exactly.
                return ::linkat(AT_FDCWD, path->c_str(), AT_FDCWD, path2->c_str(), 0) < 0
                           ? darwin::fail() : 0;
            }
            case S::symlinkat:
                // symlinkat(target, newdirfd, linkpath): only the LINK PATH
                // is translated (it's the dispatcher's path_arg); the target
                // is stored verbatim -- it's resolved later in the guest's
                // namespace, exactly as Linux stores it.
                if (!path) return -2;
                return ::symlink(ram.cstr(regs_.arg(0)).c_str(),
                                 (path2 ? *path2 : *path).c_str()) < 0
                           ? darwin::fail() : 0;
            case S::utimensat: {
                // utimensat(dirfd, path, times[2], flags). A NULL path with
                // a real fd is futimens(); times may be NULL (= now) and each
                // entry may be UTIME_NOW/UTIME_OMIT -- the same encoding on
                // both kernels except the magic values.
                struct LinuxTs { std::int64_t sec, nsec; };
                constexpr std::int64_t kNowL = (1l << 30) - 1, kOmitL = (1l << 30) - 2;
                struct ::timespec ts[2] = {{0, UTIME_NOW}, {0, UTIME_NOW}};
                if (a2) {
                    LinuxTs l[2]{};
                    if (!ram.get(a2, l)) return -14;
                    for (int i = 0; i < 2; ++i) {
                        ts[i].tv_sec = l[i].sec;
                        ts[i].tv_nsec = l[i].nsec == kNowL ? UTIME_NOW
                                      : l[i].nsec == kOmitL ? UTIME_OMIT : l[i].nsec;
                    }
                }
                if (!path) {
                    auto h = proc_.with_fds([&](FdTable& t) { return t.host(static_cast<int>(regs_.arg(0))); });
                    if (!h) return -9;
                    return ::futimens(*h, ts) < 0 ? darwin::fail() : 0;
                }
                return ::utimensat(AT_FDCWD, path->c_str(), ts,
                                   abi::wire::has_at(a3, abi::wire::AtFlag::symlink_nofollow) ? AT_SYMLINK_NOFOLLOW : 0) < 0
                           ? darwin::fail() : 0;
            }
            case S::statfs: {
                if (!path) return -2;
                struct ::statfs s{};
                if (::statfs(path->c_str(), &s) < 0) return darwin::fail();
                return ram.put(regs_.arg(1), darwin::statfs_to_linux(s)) ? 0 : -14;
            }
            case S::chdir:
                // The NAMESPACE already moved the guest's cwd (the core
                // tracks it per process); only validate the target exists.
                if (!path) return -2;
                {
                    struct ::stat st{};
                    if (::stat(path->c_str(), &st) < 0) return darwin::fail();
                    if (!S_ISDIR(st.st_mode)) return -20;          // ENOTDIR
                }
                return 0;
            case S::fchmodat:
                if (!path) return -2;
                return ::chmod(path->c_str(), static_cast<mode_t>(a2)) < 0
                           ? darwin::fail() : 0;
            case S::fchmodat2: {
                // fchmodat2(dirfd, path, mode, flags) -- fchmodat with real
                // flag support. AT_SYMLINK_NOFOLLOW means "change the LINK's
                // mode, not its target's", which Darwin spells lchmod.
                //
                // Refusing this is not harmless: libarchive calls it for
                // every symlink it extracts, and `pacman -S git` turned the
                // ENOSYS into "warning ... (Can't set permissions to 0777)"
                // for each one and then failed the whole transaction.
                if (!path) return -2;
                const auto mode = static_cast<mode_t>(a2);
                const int rc = abi::wire::has_at(a3, abi::wire::AtFlag::symlink_nofollow) ? ::lchmod(path->c_str(), mode)
                                                : ::chmod(path->c_str(), mode);
                return rc < 0 ? darwin::fail() : 0;
            }
            case S::truncate: {
                if (!path) return -2;
                if (::truncate(path->c_str(), static_cast<off_t>(regs_.arg(1))) < 0) return darwin::fail();
                if (const int h = ::open(path->c_str(), O_RDONLY | O_CLOEXEC); h >= 0) {
                    file_resized(h);
                    ::close(h);
                }
                return 0;
            }
            // -- Extended attributes, on the translated path. Darwin has the
            //    same four calls with an extra `position` and its own flag
            //    bits (XATTR_NOFOLLOW is an option, not a separate l* call),
            //    and says ENOATTR where Linux says ENODATA.
            case S::setxattr: case S::lsetxattr:
            case S::getxattr: case S::lgetxattr:
            case S::listxattr: case S::llistxattr:
            case S::removexattr: case S::lremovexattr: {
                if (!path) return -2;
                const bool nf = sc == S::lsetxattr || sc == S::lgetxattr ||
                                sc == S::llistxattr || sc == S::lremovexattr;
                return xattr_op(sc, -1, path->c_str(), nf, 1);
            }
            case S::bind: case S::connect: {
                // The CORE decides these: for AF_UNIX it translates the
                // sockaddr_un path into the rootfs (so a guest's
                // /run/foo.sock is a real file under the rootfs), which is
                // why they arrive here as a path syscall rather than in
                // do_socket. `path` is that translated path, or null for an
                // IP address the guest supplied directly.
                const int h = host_fd(static_cast<int>(regs_.arg(0)));
                if (h < 0) return -9;
                // an emulated netlink socket: binding to sockaddr_nl (any
                // pid, no groups) or connecting to the kernel just works
                if (net::is_netlink(h)) return 0;
                ::sockaddr_storage ss{};
                socklen_t slen = 0;
                if (path) {
                    // a filesystem socket, of any length (net::unix_path_call)
                    if (net::unix_path_call(h, *path, sc == S::bind) == 0) return 0;
                    if (errno == ENOTSOCK && sc == S::connect) return -111;
                    return darwin::fail();
                } else {
                    auto addr = ram.at(regs_.arg(1), regs_.arg(2));
                    if (addr.empty()) return -14;
                    // bind(fd, {AF_UNIX}, 2): Linux AUTOBINDS an abstract name
                    // of five hex digits.
                    std::array<std::byte, 8> autoname{};
                    if (sc == S::bind && addr.size() == 2 &&
                        std::to_integer<int>(addr[0]) == 1 && std::to_integer<int>(addr[1]) == 0) {
                        char nm[8];
                        std::snprintf(nm, sizeof nm, "%05x",
                                      static_cast<unsigned>((static_cast<unsigned>(::getpid()) * 2654435761u + sock_ino(h)) & 0xfffff));
                        autoname[0] = std::byte{1};
                        std::memcpy(autoname.data() + 3, nm, 5);
                        addr = {autoname.data(), autoname.size()};
                    }
                    auto n = net::to_darwin(addr, ss);
                    if (!n) return -97;
                    slen = *n;
                    // An abstract name lives only as long as its socket. Ours
                    // are nodes in a shared directory, which outlive a dead
                    // owner: a bind that finds one nobody answers on takes it.
                    const auto* sun = reinterpret_cast<const ::sockaddr_un*>(&ss);
                    if (sc == S::bind && ss.ss_family == AF_UNIX &&
                        std::string_view(sun->sun_path).starts_with(net::abstract_dir())) {
                        // Probe with the OTHER socket type: a live socket says
                        // EPROTOTYPE, a dead node ECONNREFUSED, and nothing
                        // lands in a live listener's backlog.
                        int typ = SOCK_STREAM; socklen_t tl = sizeof typ;
                        (void)::getsockopt(h, SOL_SOCKET, SO_TYPE, &typ, &tl);
                        const int probe = ::socket(AF_UNIX, typ == SOCK_DGRAM ? SOCK_STREAM : SOCK_DGRAM, 0);
                        if (probe >= 0) {
                            const bool dead = ::connect(probe, reinterpret_cast<const ::sockaddr*>(&ss), slen) < 0 &&
                                              errno == ECONNREFUSED;
                            ::close(probe);
                            if (dead) ::unlink(sun->sun_path);
                        }
                    }
                }
                const int rc = sc == S::bind
                    ? ::bind(h, reinterpret_cast<::sockaddr*>(&ss), slen)
                    : ::connect(h, reinterpret_cast<::sockaddr*>(&ss), slen);
                // an abstract name we just took: record our landlock domain
                // beside it, for a scoped peer's connect (ll_abstract_scope)
                if (rc == 0 && sc == S::bind && ss.ss_family == AF_UNIX) {
                    const auto* sun = reinterpret_cast<const ::sockaddr_un*>(&ss);
                    const std::string hp{sun->sun_path, ::strnlen(sun->sun_path, sizeof sun->sun_path)};
                    if (net::abstract_name_of(hp) || hp.starts_with(net::abstract_dir())) {
                        const std::string side = hp + ".ll";
                        if (ll_chain_.empty()) (void)::unlink(side.c_str());
                        else if (std::FILE* f = std::fopen(side.c_str(), "we")) {
                            for (const auto id : ll_chain_) std::fprintf(f, "%llu\n", static_cast<unsigned long long>(id));
                            std::fclose(f);
                        }
                    }
                }
                if (rc == 0) return 0;
                // Darwin: connecting to a path that is not a socket says
                // ENOTSOCK (about the ADDRESS); Linux, ECONNREFUSED.
                if (errno == ENOTSOCK && sc == S::connect && path)
                    return -111;
                return darwin::fail();
            }
            default:
                return std::nullopt;
        }
    }

    HvfMachine& machine_;
    HvfCpu& cpu_;
    ProcessState& proc_;
    TaskState& task_;
    PidSpace& pids_;
    mutable std::int32_t parent_{0};      // current_parent() refreshes it
    // The thread-group id: this process's pid, i.e. its MAIN thread's tid.
    // A cloned thread keeps it while task_.tid becomes its own.
    std::int32_t tgid_{1};
    memsvc::FactFn own_facts_;
    bool threaded_{false};        // a clone(CLONE_THREAD) has happened
    struct Child { std::int32_t guest; pid_t host; };
    std::vector<Child> children_;
    std::vector<pid_t> lingering_;   // reaped from the table, host process not yet gone
    std::vector<ProcEvent> proc_events_;
    std::vector<ExitHook> exit_hooks_;
    // AF_UNIX: the guest's spelling of each path it bound, by translated
    // host path (so the listener, its accepted sockets and a datagram's
    // sender all read back the same), and the sockets that asked for
    // SO_PASSCRED / are emulated SEQPACKET, by host socket inode.
    std::unordered_map<std::string, std::string> bound_paths_;
    std::unordered_set<std::uint64_t> passcred_;
    // emulated rtnetlink sockets: the guest end's inode -> our (far) end
    // socketpair ends this process made (or inherited): inode -> creator pid
    std::unordered_map<std::uint64_t, std::int32_t> pair_creator_;
    std::unordered_map<std::uint64_t, std::int64_t> pipe_size_;   // F_SETPIPE_SZ, by pipe inode
    // POSIX mqueues: each open queue's guest access mode (by file inode) and
    // the guest fds opened (or set) O_NONBLOCK
    std::unordered_map<std::uint64_t, int> mq_mode_;
    std::unordered_set<int> mq_nonblock_;
    // A queue's host file: "/name" -> <shm dir>/.mq.name, beside /dev/shm's.
    // Guest pid `g`'s memory service socket (memsvc.hpp), beside the queues.
    [[nodiscard]] std::string memsvc_path(std::int32_t g) const {
        if (!resolve_) return {};
        const std::string dir = resolve_("/dev/shm");
        return dir.empty() ? std::string{} : memsvc::sock_path(dir, g);
    }
    // Serve this process's guest RAM to other guest processes, once per
    // process (a fork child serves its own copy under its new pid).
    void start_memsvc() {
        if (memsvc_pid_ == tgid_) return;
        const std::string p = memsvc_path(tgid_);
        if (p.empty()) return;
        memsvc_pid_ = tgid_;
        HvfMachine* m = &machine_;
        ProcessState* pr = &proc_;
        memsvc::serve(p, [m](std::uint64_t addr, std::uint64_t len) -> std::span<std::byte> {
            return m->ram().at(addr, len);
        }, [m, pr] { return guest_resident(*m, *pr); }, own_facts_);
    }
    // The guest's resident set: its own mappings' pages the host has in core
    // (the host task's RSS also counts linuxity's binary, heap and threads).
    // Only chunks that were ever touched can be resident, so only those are
    // asked: mincore over a process's whole map walked Firefox's 176 GiB of
    // PROT_NONE reservations -- 26 s per read of /proc/self/statm, which
    // Python reads on every fork.
    [[nodiscard]] static std::uint64_t guest_resident(HvfMachine& m, ProcessState& pr) {
        std::vector<HvfMachine::Extent> live;
        pr.with_space([&](AddressSpace& s) {
            for (const Vma& v : s.vmas()) live.push_back({v.begin, v.end});
            const std::uint64_t base = s.arena().brk_base, top = AddressSpace::page_up(s.brk());
            if (top > base) live.push_back({base, top});
        });
        std::sort(live.begin(), live.end(), [](const auto& a, const auto& b) { return a.lo < b.lo; });
        std::vector<std::span<std::byte>> ranges;
        for (const auto& e : m.touched_extents(live))
            if (auto w = m.ram().at(e.lo, e.hi - e.lo); !w.empty()) ranges.push_back(w);
        return memsvc::resident_bytes(ranges);
    }
public:
    // /proc/<g>'s resident set, for procinfo: ours directly, another guest
    // process's from its memory service. 0 = not known (the caller falls
    // back to the host task's count).
    [[nodiscard]] std::uint64_t resident_of(std::int32_t g) {
        if (g == tgid_) return guest_resident(machine_, proc_);
        const std::string p = memsvc_path(g);
        if (p.empty()) return 0;
        const std::int64_t r = memsvc::resident(p);
        return r > 0 ? static_cast<std::uint64_t>(r) : 0;
    }
private:
    std::int32_t memsvc_pid_{0};
    struct MemFd;
    [[nodiscard]] Maybe mem_io(abi::Sysno sc, MemFd& m) {
        using S = abi::Sysno;
        const GuestRam ram = machine_.ram();
        const bool self = m.pid == tgid_;
        auto xfer = [&](bool writing, std::uint64_t addr, std::span<std::byte> buf) -> std::int64_t {
            if (self) {
                auto there = ram.at(addr, buf.size());
                if (there.size() != buf.size()) return -5;                // EIO: unmapped
                std::memcpy(writing ? there.data() : buf.data(), writing ? buf.data() : there.data(), buf.size());
                return static_cast<std::int64_t>(buf.size());
            }
            const std::int64_t r = memsvc::transfer(memsvc_path(m.pid), writing, addr, buf);
            return r == -EFAULT ? -5 : r < 0 ? -static_cast<std::int64_t>(darwin::errno_to_linux(static_cast<int>(-r))) : r;
        };
        switch (sc) {
            case S::read: case S::write: case S::pread64: case S::pwrite64: {
                const bool writing = sc == S::write || sc == S::pwrite64;
                const bool positional = sc == S::pread64 || sc == S::pwrite64;
                auto win = ram.clamp(regs_.arg(1), regs_.arg(2));
                if (win.empty() && regs_.arg(2)) return -14;
                const std::uint64_t at = positional ? regs_.arg(3) : m.off;
                const std::int64_t n = xfer(writing, at, win);
                if (n > 0 && !positional) m.off += static_cast<std::uint64_t>(n);
                return n;
            }
            case S::lseek: {
                const auto o = static_cast<std::int64_t>(regs_.arg(1));
                const int wh = static_cast<int>(regs_.arg(2));
                if (wh == SEEK_SET) m.off = static_cast<std::uint64_t>(o);
                else if (wh == SEEK_CUR) m.off += static_cast<std::uint64_t>(o);
                else return -22;
                return static_cast<std::int64_t>(m.off);
            }
            default: return std::nullopt;
        }
    }
    [[nodiscard]] std::string mq_path(const std::string& name) const {
        if (!resolve_) return {};
        std::string dir = resolve_("/dev/shm");
        if (dir.empty()) return {};
        return dir + "/.mq." + (name.front() == '/' ? name.substr(1) : name);
    }
    // CAP_SYS_RESOURCE, as the dispatcher last published it: euid 0.
    [[nodiscard]] bool privileged_resource() const {
        const auto ids = proc_.ids();
        return !ids || ids->euid == 0;
    }
    bool ready_announced_{false};   // PidSpace::ready: the kick handler is in
    Resolver resolve_;
    Resolver unresolve_;
    kernel::fsnotify::Hub* hub_{nullptr};
    std::function<void(std::int64_t)> on_result_;
    std::string fd_path_storage_;
    int proc_fd_host_{-1};            // the host fd a /proc/self/fd/N path named, this call
    bool unlink_after_open_{false};   // fd_path_storage_ is a reopen clone
    bool memfds_{false};              // a memfd has been seen: check seals
    std::unordered_map<std::int32_t, std::int32_t> rt_prio_;   // sched_param of FIFO/RR tasks
    SpawnFork spawn_;
    SpawnThread spawn_thread_;
    std::vector<std::string> env_;
    bool execed_{false};
    bool thread_exited_{false};
    bool no_new_privs_{false};
    int pdeathsig_{0};
    std::atomic<std::uint64_t> pdeath_gen_{0};   // see kSetPdeathsig
    std::int64_t seccomp_mode_{0};
    bool in_child_pidns_{false};        // identity calls are the core's (see ig_after_dispatch)

    // -- Guest ptrace (PidSpace's trace slots carry it between processes) --
    // Tracer side: the guest pids we trace (for wait). Tracee side: whether
    // we're traced, and which syscall boundary the tracer wants us to stop
    // at next (PTRACE_SYSCALL).
    std::unordered_set<std::int32_t> tracees_;
    // non-leader threads of tracees we attached to: waitpid(tid) reports
    // their process's stop (see do_guest_ptrace)
    std::unordered_set<std::int32_t> attached_threads_;
    bool syscall_stops_{false};        // PTRACE_SYSCALL in force
    bool injecting_{false};            // delivering a signal the tracer passed on
    std::vector<std::uint64_t> ll_chain_;   // our landlock domain chain (ig_after_dispatch)
    std::function<void(std::int64_t)> before_resume_;   // see run_in_guest
    bool in_syscall_stop_{false};      // between the entry stop and the exit stop
    [[nodiscard]] bool traced() const noexcept { return pids_.tracer_of(tgid_) != 0; }
    // A trace stop holds the WHOLE process, as on Linux where every thread
    // of a tracee stops: this thread posts the stop, and every sibling is
    // kicked out of the guest to park (park_for_trace_stop) with its own
    // registers published -- what a debugger's `thread apply all bt` or a
    // crash reporter's minidump reads, one thread at a time.
    PidSpace::Resume group_trace_stop(std::int32_t wst, const std::uint64_t (&pub)[34], std::uint64_t (&back)[34]) {
        pids_.set_stop_tid(tgid_, task_.tid);
        // siblings asleep in the host: their registers are where they left
        // them (service); the rest are kicked out of the guest and publish
        // themselves on the way back in (park_for_trace_stop)
        const std::uint32_t gen = pids_.resume_gen(tgid_);
        proc_.for_each_thread([&](std::int32_t tid, const TaskState* t) {
            if (tid == task_.tid || !t || !t->blocked.load(std::memory_order_acquire)) return;
            std::uint64_t r[34];
            std::memcpy(r, t->blocked_regs, sizeof r);
            pids_.publish_thread_regs(tid, r, gen);
        });
        proc_.kick_others(task_.tid);
        g_pending.poke();               // siblings blocked in a host wait publish from there
        const auto r = pids_.trace_stop(tgid_, wst, pub, back, [this] { return traced() && !exited_; });
        pids_.set_stop_tid(tgid_, 0);
        return r;
    }
    // Registers of `tid` in process g's stop: the stopping thread's are the
    // stop's own (writable); a sibling's are the snapshot it published for
    // THIS stop -- it was kicked, so give it a moment to arrive.
    [[nodiscard]] std::uint64_t* regs_of_thread(std::int32_t g, std::int32_t tid) {
        const std::int32_t holder = pids_.stop_tid(g);
        if (tid == holder || holder == 0) return pids_.trace_regs(g);
        const std::uint32_t gen = pids_.resume_gen(g);
        for (int i = 0; i < 5000 && !pids_.thread_published(tid, gen) && pids_.stop_tid(g); ++i) ::usleep(200);
        if (!pids_.thread_published(tid, gen) && std::getenv("LINUXITY_DEBUG"))
            std::fprintf(stderr, "linuxity: ptrace: thread %d of %d (stop held by %d) never published its registers\n",
                         tid, g, holder);
        return pids_.thread_regs(tid);           // its own, if possibly from an earlier stop
    }
    void publish_blocked_regs() {
        const std::int32_t holder = pids_.stop_tid(tgid_);
        if (!holder || holder == task_.tid) return;
        const std::uint32_t gen = pids_.resume_gen(tgid_);
        if (pids_.thread_published(task_.tid, gen)) return;
        std::uint64_t r[34];
        std::memcpy(r, task_.blocked_regs, sizeof r);
        pids_.publish_thread_regs(task_.tid, r, gen);
    }
    // A sibling's half. Another thread of this process holds a trace stop:
    // publish our registers for it (once per stop), from wherever we are --
    // about to enter the guest, or blocked in a host wait (a thread in a
    // syscall, which is where Linux shows it too: pc after the svc).
    void publish_for_trace_stop(bool in_syscall = true) {
        const std::int32_t holder = pids_.stop_tid(tgid_);
        if (!holder || holder == task_.tid || !traced()) return;
        const std::uint32_t gen = pids_.resume_gen(tgid_);
        if (pids_.thread_published(task_.tid, gen)) return;
        const auto c = cpu_.save();
        std::uint64_t pub[34]{};
        for (int i = 0; i < 31; ++i) pub[i] = c.x[i];
        pub[31] = c.sp_el0; pub[32] = c.pc; pub[33] = c.cpsr;
        if (in_syscall) {                         // mid-syscall: the guest's view is the trap frame
            for (int i = 0; i < 31; ++i) pub[i] = regs_.x[static_cast<std::size_t>(i)];
            pub[32] = regs_.elr; pub[33] = regs_.spsr;
        }
        pids_.publish_thread_regs(task_.tid, pub, gen);
    }
    // ...and before running guest code: wait the stop out (every thread of a
    // stopped tracee is stopped).
    void park_for_trace_stop() {
        const std::int32_t holder = pids_.stop_tid(tgid_);
        if (!holder || holder == task_.tid || !traced()) return;
        publish_for_trace_stop(false);
        const std::uint32_t gen = pids_.resume_gen(tgid_);
        while (pids_.resume_gen(tgid_) == gen && pids_.stop_tid(tgid_) && traced() && !exited_)
            ::usleep(200);
    }
    // NT_FPREGSET's layout (user_fpsimd_state): v0..v31, then fpsr, fpcr.
    void publish_fp(const HvfCpu::CpuState& c) {
        std::uint64_t fp[66]{};
        for (int i = 0; i < 32; ++i) std::memcpy(&fp[2 * i], &c.q[i], 16);
        const std::uint32_t sr[2] = {static_cast<std::uint32_t>(c.fpsr), static_cast<std::uint32_t>(c.fpcr)};
        std::memcpy(&fp[64], sr, sizeof sr);
        pids_.publish_fpregs(tgid_, fp);
    }
    // Stop for the tracer with Linux wait status `wst` (0x7f | sig << 8),
    // publishing registers; returns once resumed. A signal the tracer passes
    // on is made pending; PTRACE_SYSCALL arms the next syscall boundary.
    void trace_point(std::int32_t wst) {
        auto c = cpu_.save();
        publish_fp(c);
        // a stop at a syscall boundary: the live registers are in regs_
        for (int i = 0; i < 9; ++i) c.x[i] = regs_.x[static_cast<std::size_t>(i)];
        std::uint64_t pub[34]{}, back[34]{};
        for (int i = 0; i < 31; ++i) pub[i] = c.x[i];
        pub[31] = c.sp_el0; pub[32] = regs_.elr; pub[33] = regs_.spsr;
        const auto r = group_trace_stop(wst, pub, back);
        if (r.regs_changed) {
            for (int i = 0; i < 9; ++i) regs_.x[static_cast<std::size_t>(i)] = back[i];
            for (int i = 0; i < 31; ++i) c.x[i] = back[i];
            c.sp_el0 = back[31]; c.pc = back[32];
            regs_.elr = back[32];
            cpu_.load(c);
        }
        syscall_stops_ = r.cmd == 24;           // PTRACE_SYSCALL
        if (r.sig > 0 && r.sig != 5) mark_self_pending(r.sig);
        if (r.cmd == 8) kill_with(9);           // PTRACE_KILL
    }
    [[nodiscard]] std::int64_t do_guest_ptrace() {
        constexpr std::int64_t kTraceme = 0, kPeektext = 1, kPeekdata = 2, kPeekuser = 3,
                               kPoketext = 4, kPokedata = 5, kCont = 7, kKill = 8, kSinglestep = 9,
                               kAttach = 16, kDetach = 17, kSyscall = 24, kSetoptions = 0x4200,
                               kGetregset = 0x4204, kSetregset = 0x4205, kSeize = 0x4206,
                               kInterrupt = 0x4207, kGetsiginfo = 0x4202;
        const auto req = static_cast<std::int64_t>(regs_.arg(0));
        // ptrace here works per PROCESS: one stop holds the whole process
        // (every thread lives in its one host process). A tid of another
        // thread names its process -- Breakpad attaches to every thread of
        // the crashed process in turn, then reads each one's registers.
        const auto raw_pid = static_cast<std::int32_t>(regs_.arg(1));
        const std::int32_t pid = raw_pid > 0 ? (pids_.group_of(raw_pid) ? pids_.group_of(raw_pid) : raw_pid) : raw_pid;
        const bool other_thread = pid != raw_pid;
        const std::uint64_t addr = regs_.arg(2), data = regs_.arg(3);
        const GuestRam ram = machine_.ram();
        if (req == kTraceme) {
            if (traced()) return -1;                                   // EPERM
            pids_.set_tracer(tgid_, parent_ > 0 ? parent_ : 1);
            // a parent already blocked in wait for us: re-check (trace_stop
            // kicks it the same way)
            if (const auto ph = pids_.host_of(parent_ > 0 ? parent_ : 1)) ::kill(*ph, SIGCHLD);
            return 0;
        }
        if (pid <= 0) return -3;
        if (req == kAttach || req == kSeize) {
            if (pid == tgid_) return -1;
            // another thread of a process we already trace: it is held by
            // that process's stop; its wait reports the same stop
            if (other_thread && pids_.tracer_of(pid) == tgid_) {
                attached_threads_.insert(raw_pid);
                return 0;
            }
            if (pids_.tracer_of(pid)) return -1;
            if (!pids_.host_of(pid)) return -3;
            pids_.set_tracer(pid, tgid_);
            tracees_.insert(pid);
            if (req == kAttach) (void)deliver_signal(pid, 19);         // SIGSTOP
            if (req == kSeize) pids_.set_trace_opts(pid, static_cast<std::int32_t>(data));
            return 0;
        }
        if (pids_.tracer_of(pid) != tgid_) return -3;                  // ESRCH: not ours
        tracees_.insert(pid);
        const bool stopped = pids_.stop_of(pid) != 0;
        switch (req) {
            case kSetoptions:
                pids_.set_trace_opts(pid, static_cast<std::int32_t>(data));
                return stopped ? 0 : -3;
            case kCont: case kSyscall: case kSinglestep: case kDetach: {
                if (!stopped) return -3;
                // detaching/resuming a non-leader thread: the process stays
                // stopped until its leader is let go
                if (other_thread) { if (req == kDetach) attached_threads_.erase(raw_pid); return 0; }
                if (req == kDetach) { pids_.set_tracer(pid, 0); tracees_.erase(pid); }
                pids_.trace_resume(pid, req == kSinglestep ? kCont : static_cast<std::int32_t>(req),
                                   static_cast<std::int32_t>(data));
                return 0;
            }
            case kKill:
                if (stopped) pids_.trace_resume(pid, kKill, 0);
                else (void)deliver_signal(pid, 9);
                return 0;
            case kInterrupt:
                (void)deliver_signal(pid, 19);
                return 0;
            case kPeekuser: {
                if (!stopped) return -3;
                const std::uint64_t* r = regs_of_thread(pid, raw_pid);
                const std::uint64_t i = addr / 8;
                if (!r || i >= 34 || addr % 8) return -5;                // EIO
                return ram.put(data, r[i]) ? 0 : -14;
            }
            case kGetregset: case kSetregset: {
                if (!stopped) return -3;
                GuestIovec iov{};
                if (!ram.get(data, iov)) return -14;
                if (addr == 2) {                                       // NT_FPREGSET
                    if (req == kSetregset) return -5;                  // read-only here
                    const std::uint64_t* f = pids_.fpregs(pid);
                    if (!f) return -3;
                    const std::size_t n = std::min<std::size_t>(iov.len, 66 * 8);
                    auto w = ram.at(iov.base, n);
                    if (w.size() != n) return -14;
                    std::memcpy(w.data(), f, n);
                    iov.len = n;
                    return ram.put(data, iov) ? 0 : -14;
                }
                if (addr != 1) return -22;                             // NT_PRSTATUS
                std::uint64_t* r = regs_of_thread(pid, raw_pid);
                if (!r) return -3;
                const std::size_t n = std::min<std::size_t>(iov.len, 34 * 8);
                auto w = ram.at(iov.base, n);
                if (w.size() != n) return -14;
                if (req == kGetregset) {
                    std::memcpy(w.data(), r, n);
                    iov.len = n;
                    return ram.put(data, iov) ? 0 : -14;
                }
                if (r != pids_.trace_regs(pid)) return -5;            // only the stopping thread's
                std::memcpy(r, w.data(), n);
                pids_.mark_regs_dirty(pid);
                return 0;
            }
            case kGetsiginfo: {
                if (!stopped) return -3;
                std::uint8_t si[128]{};
                const std::int32_t sig = (pids_.stop_of(pid) >> 8) & 0x7f;
                std::memcpy(si, &sig, 4);
                auto w = ram.at(data, sizeof si);
                if (w.size() != sizeof si) return -14;
                std::memcpy(w.data(), si, sizeof si);
                return 0;
            }
            case kPeektext: case kPeekdata: case kPoketext: case kPokedata: {
                if (!stopped) return -3;
                const bool poke = req == kPoketext || req == kPokedata;
                std::uint64_t word = poke ? data : 0;
                std::span<std::byte> b{reinterpret_cast<std::byte*>(&word), 8};
                const std::int64_t n = memsvc::transfer(memsvc_path(pid), poke, addr, b);
                if (n != 8) return -5;
                return poke ? 0 : (ram.put(data, word) ? 0 : -14);
            }
            default:
                return -5;                                             // EIO
        }
    }
    // Strict mode: from now on every syscall but read/write/exit/sigreturn
    // kills. The in-guest handler answers some calls (getpid, getuid, ...)
    // without trapping, so withdraw every answer: each call reaches next().
    void enter_seccomp_strict() {
        seccomp_mode_ = 1;
        machine_.clear_all_guest_answers();
    }
    // Open directory streams for getdents64, keyed by guest fd.
    struct Entry {
        std::uint64_t ino{};
        std::uint8_t type{};
        std::string name;
    };
    struct DirStream {
        DIR* dir{nullptr};
        std::optional<Entry> pending;   // read but not yet delivered
        std::uint64_t index{0};         // d_off: a monotonically rising cookie
        DirStream() = default;
        DirStream(const DirStream&) = delete;
        DirStream& operator=(const DirStream&) = delete;
        ~DirStream() { if (dir) ::closedir(dir); }
    };
    struct SignalFd { std::uint64_t mask; int write_end; };
    struct MemFd { std::int32_t pid; std::uint64_t off; };
    // Everything keyed by guest fd number, plus the timers timerfds arm:
    // the process's, not a thread's (ProcessState::fd_objects). A thread
    // used to start with empty maps, so an epoll fd made on one thread was
    // EINVAL on another -- Go's netpoller (snap, docker, gh, every Go
    // binary) died with "epollwait on fd N failed with 22".
    struct FdObjects {
        std::recursive_mutex mu;      // one fd-object syscall at a time per process
        TimerSet timers;
        std::map<int, std::shared_ptr<EpollSet>> epolls;
        std::map<int, int> timerfds;                 // guest fd -> TimerSet id
        std::map<int, SignalFd> signalfds;
        std::map<int, std::shared_ptr<InotifyFd>> inotifies;
        std::map<int, std::int32_t> pidfds;          // guest fd -> guest pid
        std::unordered_map<int, MemFd> mem_fds;      // /proc/<pid>/mem: guest fd -> (pid, offset)
        std::map<int, DirStream> dirs;
    };
    std::shared_ptr<FdObjects> fdo_{proc_.fd_objects<FdObjects>()};
    TimerSet& timers_{fdo_->timers};
    // epoll sets, timerfd/signalfd/inotify/pidfd state, keyed by guest fd.
    std::map<int, std::shared_ptr<EpollSet>>& epolls_{fdo_->epolls};
    std::map<int, int>& timerfds_{fdo_->timerfds};
    std::map<int, SignalFd>& signalfds_{fdo_->signalfds};
    std::map<int, std::shared_ptr<InotifyFd>>& inotifies_{fdo_->inotifies};
    std::map<int, std::int32_t>& pidfds_{fdo_->pidfds};
    std::unordered_map<int, MemFd>& mem_fds_{fdo_->mem_fds};
    std::map<int, DirStream>& dirs_{fdo_->dirs};
    // SysV shared-memory attachments: guest address -> segment. `span` is
    // the host-page-rounded size of a shared backing (0: the copy fallback);
    // `host` the Darwin attach held for nattch.
    struct ShmSeg { int id; std::uint64_t size; std::uint64_t span; void* host; };
    std::map<std::uint64_t, ShmSeg> shm_attached_;
    // The host shm object holding SysV segment `id`'s contents.
    [[nodiscard]] static std::string sysv_shm_name(int id) {
        return "/lxsv." + std::to_string(id);
    }
    [[nodiscard]] static int sysv_shm_object(int id, std::uint64_t span) {
        const int fd = ::shm_open(sysv_shm_name(id).c_str(), O_RDWR | O_CREAT, 0600);
        if (fd < 0) return -1;
        struct ::stat st{};
        // Darwin sizes a POSIX shm object once; the first attach does it.
        if (::fstat(fd, &st) != 0 ||
            (st.st_size == 0 && ::ftruncate(fd, static_cast<off_t>(span)) < 0) ||
            (st.st_size != 0 && static_cast<std::uint64_t>(st.st_size) < span)) {
            ::close(fd);
            return -1;
        }
        return fd;
    }
    GuestRegs regs_{};
    // repair_fault's loop guard: the last repaired fault and its repeats.
    std::uint64_t last_fault_va_{0}, last_fault_pc_{0};
    unsigned fault_repeats_{0};
    bool exited_{false};
    int code_{0};
};

// -- Guest memory accessor (abi::GuestMem) --------------------------------
// The payoff of hv_vm_map sharing pages: copy_in/copy_out are a bounds-checked
// memcpy against live guest RAM. The ptrace backend needs process_vm_readv
// into another process, with a PTRACE_PEEKDATA word-at-a-time fallback when a
// buffer straddles an unmapped page -- and a TOCTOU window besides.
class HvfMem {
public:
    explicit HvfMem(const HvfMachine& machine, const HvfTrap* trap = nullptr) noexcept
        : machine_{machine}, trap_{trap} {}

    // AF_UNIX bind/connect paths of any host length: HvfTrap reaches long
    // ones relative to their directory (net::unix_path_call).
    static constexpr bool unix_paths_any_length() noexcept { return true; }

    // The identity bridge abi::Syscalls probes for (`requires { mem_.current_ids(); }`),
    // so the portable core's getpid/getppid and /proc/self see this
    // process's GUEST pid. Without a trap attached, the core falls back to
    // init's identity, which is right for single-process tests.
    struct TaskIds { std::int32_t pid, tid, ppid; };
    // The portable dispatcher's ptrace runs its permission checks, then asks
    // the backend (abi::Syscalls::do_ptrace): guest ptrace between guest
    // processes, served by HvfTrap::do_guest_ptrace.
    [[nodiscard]] std::int64_t guest_ptrace(std::int64_t, std::int64_t, std::uint64_t, std::uint64_t) const {
        return trap_ ? const_cast<HvfTrap*>(trap_)->guest_ptrace_now() : -38;
    }
    // Landlock scope (abi/syscall.hpp ll_abstract_scope): the domain chain
    // of whoever bound abstract name `name` (no leading NUL), or nullopt
    // when nobody did. Read from the sidecar the binder wrote.
    [[nodiscard]] std::optional<std::vector<std::uint64_t>> abstract_binder_domain(const std::string& name) const {
        const std::string node = net::abstract_host_path(name);
        struct ::stat st{};
        if (::lstat(node.c_str(), &st) != 0) return std::nullopt;
        std::vector<std::uint64_t> chain;
        if (std::FILE* f = std::fopen((node + ".ll").c_str(), "re")) {
            unsigned long long v;
            while (std::fscanf(f, "%llu", &v) == 1) chain.push_back(v);
            std::fclose(f);
        }
        return chain;
    }
    [[nodiscard]] TaskIds current_ids() const noexcept {
        if (!trap_) return {1, 1, 0};
        auto t = trap_->current_ids();
        return {t.pid, t.tid, t.ppid};
    }
    [[nodiscard]] std::string exe_of_pid(std::int32_t pid) const {
        return trap_ ? trap_->exe_of_pid(pid) : std::string{};
    }
    // The HOST process behind guest pid `pid` (0 = the caller), or -1. Every
    // guest process is its own host process here, so per-process scheduler
    // state (nice, affinity) lives with it, and only it can answer.
    [[nodiscard]] int host_pid_of(std::int32_t pid) const {
        if (!trap_) return -1;
        if (pid == 0) return ::getpid();
        const auto h = trap_->host_pid_of(pid);
        return h ? static_cast<int>(*h) : -1;
    }
    // Per-process nice, in the tree-wide table (see PidSpace::set_nice).
    [[nodiscard]] int nice_of(std::int32_t pid) const {
        return trap_ ? trap_->pid_space().nice_of(pid ? pid : trap_->tgid()) : 0;
    }
    // Yama: has `target` named the caller its ptracer (PR_SET_PTRACER)?
    [[nodiscard]] std::int32_t group_of(std::int32_t tid) const {
        return trap_ ? trap_->pid_space().group_of(tid) : 0;
    }
    [[nodiscard]] bool ptracer_allows(std::int32_t target) const {
        if (!trap_) return false;
        const std::int32_t who = trap_->pid_space().ptracer_of(target);
        return who == -1 || (who != 0 && who == trap_->tgid());
    }
    void set_nice(std::int32_t pid, int n) const {
        if (trap_) trap_->pid_space().set_nice(pid ? pid : trap_->tgid(), n);
    }
    // A task's affinity mask (0 = every CPU), or nullopt if no such task.
    // pid 0 is the CALLING thread: each thread has its own mask.
    [[nodiscard]] std::optional<std::uint64_t> affinity_of(std::int32_t pid) const {
        if (!trap_) return std::nullopt;
        const std::int32_t t = pid ? pid : trap_->tid();
        if (pid && !trap_->pid_space().host_of(t)) return std::nullopt;
        return trap_->pid_space().affinity_of(t);
    }

    // Tells the portable core this backend keeps REAL process groups and
    // sessions (the shared pid table), so set/getpgid and friends are
    // forwarded here instead of answered with the core's flat model.
    static constexpr void models_process_groups() noexcept {}

    // The host fd behind guest fd `gfd`, or -1. Lets the portable core ask
    // the host about an fd it has no path for (an inherited terminal, a
    // TIOCGPTPEER slave) the way ptrace asks /proc/<tid>/fd.
    [[nodiscard]] int host_fd_of(int gfd) const {
        return trap_ ? trap_->host_fd_of(gfd) : -1;
    }

    [[nodiscard]] Status copy_in(UAddr src, std::span<std::byte> dst) const {
        auto win = machine_.ram().at(value(src), dst.size());
        if (win.empty() && !dst.empty()) return err(Errno::efault);
        std::memcpy(dst.data(), win.data(), dst.size());
        return ok();
    }

    [[nodiscard]] Status copy_out(UAddr dst, std::span<const std::byte> src) const {
        auto win = machine_.ram().at(value(dst), src.size());
        if (win.empty() && !src.empty()) return err(Errno::efault);
        std::memcpy(win.data(), src.data(), src.size());
        return ok();
    }

private:
    const HvfMachine& machine_;
    const HvfTrap* trap_;
};

// The macOS backend against the written contract (runtime/backend.hpp).
// Checked here, where the class is defined, so a renamed or mistyped
// primitive is a build error naming it -- not a silent fallback in the run
// loop that forwards an untranslated guest path to the host.
static_assert(SyscallTrap<HvfTrap>, "HvfTrap must model SyscallTrap");
static_assert(RedirectsTwoPaths<HvfTrap>,
              "HvfTrap must take the scrub observer and the second path");
static_assert(ForwardsSynchronously<HvfTrap>,
              "HvfTrap must forward synchronously so dup fd bindings mirror");
static_assert(WalksLongPaths<HvfTrap>,
              "HvfTrap performs path calls itself: the loop must not rebase onto a dirfd");
static_assert(TranslatesSockets<HvfTrap>,
              "HvfTrap must translate AF_UNIX paths, else guest sockets land "
              "on the host filesystem");
static_assert(ExecsThroughInterp<HvfTrap>,
              "HvfTrap must rewrite a dynamic execve through the interpreter");
static_assert(DeliversSignals<HvfTrap>,
              "HvfTrap models guest pids, so it must deliver signals");

} // namespace lx::runtime

#endif // __APPLE__ && __aarch64__
