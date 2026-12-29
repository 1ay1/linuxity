// linuxity/kernel/process_table.hpp
//
// The virtual process model — the source of truth /proc reflects.
//
// Real Linux exposes every task through /proc/<pid>/*. Those numbers come
// from the scheduler and the task_struct, not from the host. linuxity owns
// its own PID space (pid 1 = our init), so /proc must be generated from OUR
// process table, not the host's. This is that table: a map of virtual pid ->
// the facts /proc needs (name, state, parent, cmdline, rough memory).
//
// The runtime feeds it as it traces the guest tree (a task appears on
// fork/clone, updates its comm on exec, disappears on exit). Because /proc is
// synthesized from here, `ps`, `htop`, `top`, and anything that walks /proc
// sees linuxity's world: pid 1 is init, uids are root, and the process list
// is exactly the guests we run — never the host's processes.
#pragma once

#include "linuxity/abi/types.hpp"
#include "linuxity/kernel/fork_state.hpp"
#include "linuxity/kernel/keys.hpp"
#include "linuxity/kernel/landlock.hpp"
#include "linuxity/kernel/namespaces.hpp"
#include "linuxity/kernel/sysv_ipc.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>
#if !defined(_WIN32)
#include <unistd.h>
#endif

namespace lx::kernel {

// A scheduling policy the guest was given and the host wouldn't take from its
// user (abi/sched_handlers.inc). Policy -1: none, the host's stands.
struct Sched {
    std::int32_t policy{-1}, prio{0};
    bool reset_on_fork{false};
    std::int32_t owner{0};   // who set it: with reset_on_fork a child doesn't have it
    std::uint64_t dl_flags{0}, runtime{0}, deadline{0}, period{0};
};

// What a process INHERITS across fork and keeps across exec, transformed
// only by the kernel's rules (abi/creds.hpp): its credentials, capability
// sets, no_new_privs, Landlock domain and nice value. One value, so a fork
// copies it with one assignment instead of three hand-kept lists of a dozen
// fields (the dispatcher, the event loop and the supervisor each had one,
// and a field added to one would silently not be inherited by the others).
struct Creds {
    static constexpr std::uint64_t kAllCaps = (std::uint64_t{1} << 41) - 1;   // 0..40

    // setgroups(2) list; root's [0] until set
    std::vector<std::uint32_t> groups{};
    bool groups_set{false};
    // real, effective, saved, filesystem
    std::array<std::uint32_t, 4> uids{0, 0, 0, 0};
    std::array<std::uint32_t, 4> gids{0, 0, 0, 0};
    // capability sets (bit n = capability n). kAllCaps until something drops them.
    std::uint64_t cap_eff{kAllCaps}, cap_prm{kAllCaps}, cap_inh{0},
                  cap_bnd{kAllCaps}, cap_amb{0};
    bool keepcaps{false};
    bool no_new_privs{false};
    bool dumpable{true};        // as prctl told it: to the host it always is
    std::uint32_t securebits{0};   // PR_SET_SECUREBITS, keep-caps aside
    // Landlock layers linuxity enforces itself (hosts with no Landlock);
    // shared with a fork, replaced by a new restriction
    landlock::Domain landlock{};
    // The Landlock domains it is in that the host keeps, by our numbers, and
    // how many of the outermost ones a signal may not leave (its signals
    // are linuxity's to deliver, so the host never judges them).
    std::vector<std::uint32_t> host_domains{};
    std::uint32_t signal_scope{0};
    std::int32_t nice{0};
    Sched sched{};
    // A hard rlimit the guest raised past what the host lets linuxity hold
    // (root has CAP_SYS_RESOURCE, linuxity's host user doesn't). Indexed by
    // RLIMIT_*; 0 = none recorded, else value+1. The host still enforces its
    // own, lower limit; this is what the guest reads back. soft_over likewise.
    std::array<std::uint64_t, 16> hard_over{}, soft_over{};
    // What the host holds for this task, as we last set it (value+1), for
    // hosts where we can't read another task's limits (Android).
    std::array<std::uint64_t, 16> host_cur{}, host_max{};
    // RLIMIT_NPROC as the guest set it, + 1 (0 = never)
    std::uint64_t nproc_cur{0}, nproc_max{0};
    // Creds::session_keyring, reqkey_keyring: see kernel/keys.hpp
    std::int32_t session_keyring{0}, reqkey_keyring{0};
    // SECCOMP_MODE_STRICT. The host enforces it on calls that run natively;
    // linuxity must on the ones it answers itself. Kept across fork and exec.
    bool seccomp_strict{false};

    [[nodiscard]] Creds& creds() noexcept { return *this; }
    [[nodiscard]] const Creds& creds() const noexcept { return *this; }
};

// The per-process facts /proc needs. A deliberately small, total record —
// extends naturally as more /proc fields are synthesized.
struct ProcInfo : Creds {
    std::int32_t pid{1};
    std::int32_t ppid{0};
    std::int32_t oom_score_adj{0};   // /proc/<pid>/oom_score_adj, inherited
    bool oom_set{false};             // the guest wrote it (else it is the host's)
    bool locked_all{false};          // mlockall(MCL_CURRENT) the host has no room for
    // Process GROUP. 0 means "not set yet, so it is my own pid" -- resolved
    // through ProcessTable::pgid_of rather than stored eagerly, because a
    // fork-time snapshot does not always know the parent's group yet.
    //
    // This has to live WITH the process: a single scalar for "the caller's
    // group" cannot answer getpgid(other_pid), and answering `pid` for every
    // other pid made each task look like its own leader. A shell then saw
    // the two halves of a pipeline land in DIFFERENT groups, and fish's
    // tty_handoff assertion ("Job should not have fish's pgroup") fired
    // whenever the numbering happened to collide.
    std::int32_t pgid{0};
    // SESSION id, same shape: 0 = inherit from the parent, so a fork stays in
    // its parent's session until setsid. getsid(pid) used to answer pid for
    // every pid, i.e. every task its own session leader -- wrong the same way
    // pgid was, and a job-control shell checks both.
    std::int32_t sid{0};
    // The CONTROLLING TERMINAL, as the pty slave number the session leader
    // claimed with TIOCSCTTY (-1 = none). Sessions own a ctty, not processes,
    // so this is only ever read through ctty_of, which walks to the session.
    std::int32_t ctty{-1};
    std::string  comm{"linuxity"};   // short name (/proc/<pid>/comm, stat)
    std::string  cmdline{"linuxity"};// full argv, NUL-joined for /proc/.../cmdline
    char         state{'R'};         // R/S/D/Z/T (running by default)
    std::uint64_t rss_pages{256};    // resident pages (statm, stat)
    std::uint64_t vsize_bytes{16u << 20}; // virtual size
    std::uint32_t uid{0};
    std::uint32_t gid{0};
    std::string  exe{};              // guest path of the image (/proc/<pid>/exe)
    std::string  exe_next{};         // set by execve, becomes exe at the exec event
    std::vector<std::int32_t> threads{}; // guest tids besides the main thread
    // names of non-main threads that set one; comm is the main thread's
    std::vector<std::pair<std::int32_t, std::string>> thread_comms{};
    // set on a spawn record that carries the parent's credentials
    bool creds_given{false};
    // created by the task's own first syscall, before its spawn event
    bool live_seen{false};
    // its clone's CLONE_NEW* flags were applied to it (see apply_proc_events)
    bool clone_ns_applied{false};
    // it has called execve since its fork: its parent can't setpgid it now
    bool execed{false};
    // the pid namespace it has been made the reaper of, as its init (0 = none)
    std::uint64_t reaper_of{0};
    // owner ids of a set-user/group-ID file the pending execve runs
    std::uint32_t exec_setuid{0xffffffffu}, exec_setgid{0xffffffffu};
    // the namespaces it is in (copied at fork, changed by unshare/setns)
    NsSet ns{};

    using Creds::kAllCaps;
};

// The virtual process table. Ordered by pid so /proc enumerates numerically.
class ProcessTable {
public:
    ProcessTable() {
        // pid 1 is our init, always present. It is spawned by linuxity like
        // any child, so natively it inherits linuxity's group and session --
        // it is NOT a leader. Seeding it as its own leader made its first
        // setsid() EPERM, which any daemon or shell bootstrap trips on. The
        // inherited id sits far above any guest pid so it never collides.
        ProcInfo init;
        init.pgid = kInheritedPgid;
        init.sid  = kInheritedPgid;
        procs_.emplace(1, init);
    }
    // Stands in for the host group/session pid 1 was born into.
    static constexpr std::int32_t kInheritedPgid = 0x7fff0000;

    // The guest's init. 1 in linuxity's own pid space; with host pids it is
    // the root task's real pid, known only once the trap has started it.
    [[nodiscard]] std::int32_t init_pid() const { return init_pid_; }
    // Guest pids are host pids (docker's --pid=host): no translation, and
    // processes outside the guest are visible and signalable.
    [[nodiscard]] bool host_pids() const { return host_pids_; }
    void set_host_pids(bool on) { host_pids_ = on; }
    // Move init's record (seeded at 1 before the root existed) to its pid.
    // With host pids nothing needs hiding: init's parent is linuxity, and
    // the group and session it inherited are the real host ones.
    void rekey_init(std::int32_t pid) {
        if (pid <= 0 || pid == init_pid_) return;
        if (auto n = procs_.extract(init_pid_)) {
            n.key() = pid;
            n.mapped().pid = pid;
#if !defined(_WIN32)
            if (host_pids_) {
                n.mapped().ppid = static_cast<std::int32_t>(::getpid());
                if (n.mapped().pgid == kInheritedPgid) n.mapped().pgid = ::getpgrp();
                if (n.mapped().sid == kInheritedPgid) n.mapped().sid = ::getsid(0);
            }
#endif
            for (auto& [_, p] : procs_) if (p.ppid == init_pid_) p.ppid = pid;
            procs_.insert(std::move(n));
        }
        init_pid_ = pid;
        note_pid(pid);
    }

    // Replace a process's identity (comm, argv, exe, ...). Group and session
    // are KEPT unless the new record sets them: they are job-control state,
    // not identity, and main.cpp re-upserting pid 1 at exec time used to
    // wipe the seed above and make the first guest process its own leader.
    void upsert(const ProcInfo& p) {
        note_pid(p.pid);
        auto& cur = procs_[p.pid];
        const std::int32_t pg = p.pgid ? p.pgid : cur.pgid;
        const std::int32_t sd = p.sid ? p.sid : cur.sid;
        auto threads = std::move(cur.threads);   // reaped one by one, not by exec
        const Creds kept = cur.creds();           // exec keeps credentials
        const bool had_creds = cur.pid != 0;
        cur = p;
        cur.pgid = pg;
        cur.sid = sd;
        if (cur.threads.empty()) cur.threads = std::move(threads);
        if (!cur.groups_set) { cur.groups = kept.groups; cur.groups_set = kept.groups_set; }
        if (had_creds && !p.creds_given) {
            const auto groups = std::move(cur.groups);
            const bool groups_set = cur.groups_set;
            cur.creds() = kept;
            cur.groups = std::move(groups);
            cur.groups_set = groups_set;
        }
        cur.creds_given = false;
    }
    void add_thread(std::int32_t pid, std::int32_t tid) {
        note_pid(tid);
        auto it = procs_.find(pid);
        if (it == procs_.end() || tid == pid) return;
        // a thread shares its process's pid namespaces and takes a number there
        for (std::uint64_t ns = it->second.ns[NsKind::pid]; ns;) {
            auto& p = pidns_[ns];
            if (!p.local_of.count(tid)) {
                const auto n = p.next++;
                p.local_of[tid] = n;
                p.global_of[n] = tid;
            }
            ns = p.parent;
        }
        auto& t = it->second.threads;
        if (std::find(t.begin(), t.end(), tid) == t.end()) t.push_back(tid);
    }
    void drop_thread(std::int32_t tid) {
        if (procs_.count(tid)) return;   // a process, so nobody's thread
        // a non-main thread's number goes with it; a process keeps its own
        // until it's waited for (see retire_ns_pid)
        if (thread_group_of(tid)) drop_ns_pid(tid);
        for (auto& [_, p] : procs_) {
            std::erase(p.threads, tid);
            std::erase_if(p.thread_comms, [&](const auto& e) { return e.first == tid; });
        }
    }
    // A process exited. Its namespace numbers stay, so its parent can still
    // wait for it by them, as for a zombie. Guest pids are never reused
    // (next_gpid_ only grows), so the entry can't collide with a later one.
    void retire_ns_pid(std::int32_t) {}
    // the process a non-main thread belongs to, or 0
    [[nodiscard]] std::int32_t thread_group_of(std::int32_t tid) const {
        if (procs_.count(tid)) return 0;
        for (const auto& [pid, p] : procs_)
            if (std::find(p.threads.begin(), p.threads.end(), tid) != p.threads.end())
                return pid;
        // another backend process's thread (each guest process its own
        // linuxity): the shared pid table knows its group
        if (group_of_)
            if (const std::int32_t g = group_of_(tid); g > 0 && g != tid) return g;
        return 0;
    }
    using GroupOf = std::function<std::int32_t(std::int32_t)>;
    void set_group_resolver(GroupOf f) { group_of_ = std::move(f); }
    void set_comm(std::int32_t pid, std::string comm) {
        auto& p = procs_[pid]; p.pid = pid; p.comm = comm;
        if (p.cmdline.empty()) p.cmdline = std::move(comm);
        // find() refreshes identity from the live table when the exe there
        // differs from ours (an exec we didn't see). Pin the CURRENT exe, so
        // a rename sticks until the next exec instead of being overwritten
        // by the exe's basename on the very next read.
        if (live_ && live_->alive(pid)) {
            live_->set_comm(pid, p.comm);      // every process sees the rename
            const ProcInfo l = live_->info(pid);
            if (!l.exe.empty() && p.exe != l.exe) {
                p.exe = l.exe;
                if (p.cmdline == p.comm || p.cmdline.empty()) p.cmdline = l.cmdline;
            }
        }
    }
    // PR_SET_NAME / a comm write: names one thread, not the process
    void set_thread_comm(std::int32_t pid, std::int32_t tid, std::string comm) {
        if (tid == pid || tid <= 0) return set_comm(pid, std::move(comm));
        auto& tc = procs_[pid].thread_comms;
        for (auto& [t, c] : tc)
            if (t == tid) { c = std::move(comm); return; }
        tc.emplace_back(tid, std::move(comm));
    }
    // a thread's name: its own if it set one, else the process's
    [[nodiscard]] static const std::string& comm_of(const ProcInfo& p, std::int32_t tid) {
        for (const auto& [t, c] : p.thread_comms)
            if (t == tid) return c;
        return p.comm;
    }
    void add(std::int32_t pid, std::int32_t ppid) {
        ProcInfo p; p.pid = pid; p.ppid = ppid;
        // A child INHERITS its parent's process group -- it does not start a
        // group of its own. Getting this wrong is what made a fresh child
        // report getpgid(child) == child instead of the parent's group.
        p.pgid = pgid_of(ppid);
        procs_[pid] = p;
        note_pid(pid);
    }

    // Guest ids are handed out in order, so the highest one seen counts every
    // fork and thread since start: /proc/stat's processes, loadavg's last pid.
    void note_pid(std::int32_t id) { if (id > last_pid_) last_pid_ = id; }

    // -- Fork to a fresh process (see fork_state.hpp) -----------------------
    // A fork child on a backend that forks into a NEW linuxity process has
    // an empty table: without this, its first syscall creates a record with
    // the default (root) credentials, and `su nobody`'s child is root again.
    // So the forking process's Creds travel, and seed whoever the child is.
    // (The Landlock domain is not serialized: it holds shared rule sets the
    // fresh process would have to rebuild. A restricted macOS guest's fork
    // child starts unrestricted; Linux hosts enforce Landlock in the kernel.)
    void export_creds(std::int32_t pid, fork_state::Writer& w) const {
        const auto it = procs_.find(pid);
        const Creds c = it == procs_.end() ? Creds{} : it->second.creds();
        w.vec(c.groups);
        w.pod(c.groups_set);
        w.pod(c.uids); w.pod(c.gids);
        w.pod(c.cap_eff); w.pod(c.cap_prm); w.pod(c.cap_inh); w.pod(c.cap_bnd); w.pod(c.cap_amb);
        w.pod(c.keepcaps); w.pod(c.no_new_privs); w.pod(c.nice); w.pod(c.hard_over); w.pod(c.host_cur); w.pod(c.host_max); w.pod(c.seccomp_strict); w.pod(c.securebits);
        w.pod(c.nproc_cur); w.pod(c.nproc_max); w.pod(c.soft_over); w.pod(c.sched); w.pod(c.dumpable);
        // The namespaces (a fresh-process child must land in the same ones,
        // its pid-for-children made current) and the pid-namespace chain
        // above them with each one's numbering so far.
        const NsSet ns = it == procs_.end() ? NsSet{} : it->second.ns;
        w.pod(ns);
        std::vector<std::uint64_t> chain;
        for (std::uint64_t n = ns.pid_for_children ? ns.pid_for_children : ns[NsKind::pid]; n;) {
            chain.push_back(n);
            auto p = pidns_.find(n);
            n = p == pidns_.end() ? 0 : p->second.parent;
        }
        w.pod(static_cast<std::uint32_t>(chain.size()));
        for (const auto n : chain) {
            const auto p = pidns_.find(n);
            w.pod(n);
            w.pod(p == pidns_.end() ? std::uint64_t{0} : p->second.parent);
            w.pod(p == pidns_.end() ? std::int32_t{1} : p->second.next);
            std::vector<std::int32_t> pairs;
            if (p != pidns_.end())
                for (const auto& [g, l] : p->second.local_of) { pairs.push_back(g); pairs.push_back(l); }
            w.vec(pairs);
        }
    }
    void import_creds(fork_state::Reader& r) {
        Creds c;
        c.groups = r.vec<std::uint32_t>();
        c.groups_set = r.pod<bool>();
        c.uids = r.pod<decltype(c.uids)>(); c.gids = r.pod<decltype(c.gids)>();
        c.cap_eff = r.pod<std::uint64_t>(); c.cap_prm = r.pod<std::uint64_t>();
        c.cap_inh = r.pod<std::uint64_t>(); c.cap_bnd = r.pod<std::uint64_t>();
        c.cap_amb = r.pod<std::uint64_t>();
        c.keepcaps = r.pod<bool>(); c.no_new_privs = r.pod<bool>(); c.nice = r.pod<std::int32_t>();
        c.hard_over = r.pod<decltype(c.hard_over)>();
        c.host_cur = r.pod<decltype(c.host_cur)>();
        c.host_max = r.pod<decltype(c.host_max)>();
        c.seccomp_strict = r.pod<bool>();
        c.securebits = r.pod<std::uint32_t>();
        c.nproc_cur = r.pod<std::uint64_t>();
        c.nproc_max = r.pod<std::uint64_t>();
        c.soft_over = r.pod<decltype(c.soft_over)>();
        c.sched = r.pod<Sched>();
        c.dumpable = r.pod<bool>();
        inherited_creds_ = std::move(c);
        inherited_ns_ = r.pod<NsSet>();
        const auto n = r.pod<std::uint32_t>();
        for (std::uint32_t i = 0; i < n && i < 64; ++i) {
            const auto id = r.pod<std::uint64_t>();
            auto& p = pidns_[id];
            p.parent = r.pod<std::uint64_t>();
            p.next = r.pod<std::int32_t>();
            const auto pairs = r.vec<std::int32_t>();
            for (std::size_t k = 0; k + 1 < pairs.size(); k += 2) {
                p.local_of[pairs[k]] = pairs[k + 1];
                p.global_of[pairs[k + 1]] = pairs[k];
            }
        }
    }
    // The namespaces a fresh-process fork child starts in (import_creds).
    [[nodiscard]] const std::optional<NsSet>& inherited_ns() const noexcept { return inherited_ns_; }
    // The credentials a record created on first sight starts with: what
    // the fork handed over, or the defaults.
    [[nodiscard]] const std::optional<Creds>& inherited_creds() const noexcept { return inherited_creds_; }
    [[nodiscard]] std::int32_t last_pid() const { return last_pid_; }

    // The process group of `pid`, resolving the "0 means my own pid" default.
    // An unknown pid answers its own number, which is what a flat model would
    // have said and keeps callers from having to special-case it.
    [[nodiscard]] std::int32_t pgid_of(std::int32_t pid) const {
        if (pid <= 0) return pid;
        if (live_) if (const auto g = live_->pgid(pid)) return g;
        const ProcInfo* p = find(pid);
        if (p == nullptr) return pid;
        // Walk up until a pid with a recorded group. A link that's gone (an
        // ancestor already reaped) or unknown can't have been ours to make
        // a group from, so the chain ends at init's. Answering the missing
        // pid's own number made a dead parent's pid look like our group --
        // and our session, so setpgid said EPERM to a non-leader.
        for (int hops = 0; p != nullptr && hops < 4096; ++hops) {
            if (p->pgid) return p->pgid;
            if (p->ppid == 0 || p->ppid == p->pid) break;
            p = find(p->ppid);
        }
        const ProcInfo* in = find(init_pid_);
        return pid == init_pid_ ? pid : (in && in->pgid ? in->pgid : init_pid_);
    }
    [[nodiscard]] std::int32_t sid_of(std::int32_t pid) const {
        if (pid <= 0) return pid;
        if (live_) if (const auto s = live_->sid(pid)) return s;
        const ProcInfo* p = find(pid);
        if (p == nullptr) return pid;
        for (int hops = 0; p != nullptr && hops < 4096; ++hops) {
            if (p->sid) return p->sid;
            if (p->ppid == 0 || p->ppid == p->pid) break;
            p = find(p->ppid);
        }
        const ProcInfo* in = find(init_pid_);
        return pid == init_pid_ ? pid : (in && in->sid ? in->sid : init_pid_);
    }
    // setsid(): a new session AND a new group, both led by the caller.
    void set_sid(std::int32_t pid) {
        auto& p = procs_[pid];
        if (p.pid == 0) p.pid = pid;
        p.sid = pid;
        p.pgid = pid;
        // A new session starts with NO controlling terminal, even though the
        // caller had one a moment ago -- that is the whole point of setsid,
        // and it is why a daemon calls it.
        p.ctty = -1;
    }

    // The controlling terminal of `pid`'s SESSION, or -1 for none.
    //
    // Stored on the session leader, because that is who claims it, but every
    // member of the session shares it -- so resolve by walking to the leader
    // rather than reading the caller's own field.
    [[nodiscard]] std::int32_t ctty_of(std::int32_t pid) const {
        if (pid <= 0) return -1;
        // The session leader owns it, when there is a recorded session.
        const std::int32_t leader = sid_of(pid);
        if (const ProcInfo* l = find(leader); l != nullptr && l->ctty >= 0)
            return l->ctty;
        // Otherwise walk up the tree. A ctty is INHERITED across fork and
        // exec, exactly like pgid, and this is the common case rather than
        // the exception: linuxity seeds pid 1 from the terminal it was
        // launched on, and the shell the user actually typed at is pid 2.
        // Resolving only through sid_of missed that -- sid_of(2) is 2, which
        // has no ctty of its own, so bash saw ENOTTY on its own terminal and
        // printed "no job control in this shell".
        //
        // Only within the session, though. A setsid() child starts with no
        // ctty, and walking on into its parent found the parent's, so a
        // pty.fork() child's TIOCSCTTY was EPERM whenever its parent sat on
        // a terminal.
        const std::int32_t sess = leader;
        for (const ProcInfo* p = find(pid); p != nullptr; ) {
            if (sid_of(p->pid) != sess) break;
            if (p->ctty >= 0) return p->ctty;
            if (p->ppid == 0 || p->ppid == p->pid) break;
            p = find(p->ppid);
        }
        return -1;
    }

    // TIOCSCTTY: make pty slave `n` the ctty of `pid`'s session.
    void set_ctty(std::int32_t pid, std::int32_t n) {
        const std::int32_t leader = sid_of(pid);
        // the inherited session's leader is outside the guest; recording the
        // tty on it made a fake process at that pid show up in /proc
        if (leader != kInheritedPgid) {
            auto& l = procs_[leader];
            if (l.pid == 0) l.pid = leader;
            l.ctty = n;
        }
        // Record it on the caller too, so a caller that is not (yet) the
        // leader still sees its own claim.
        auto& p = procs_[pid];
        if (p.pid == 0) p.pid = pid;
        p.ctty = n;
    }

    // Who owns pty slave n: whoever opened ptmx for it, or the user a
    // session logged in on it. Every host pty is ours, so the guest's view
    // has to be kept here.
    void set_pty_owner(std::int32_t n, std::uint32_t uid) { if (n >= 0) pty_owner_[n] = uid; }
    [[nodiscard]] std::optional<std::uint32_t> pty_owner(std::int32_t n) const {
        auto it = pty_owner_.find(n);
        if (it == pty_owner_.end()) return std::nullopt;
        return it->second;
    }

    // TIOCNOTTY: drop the ctty for the whole session.
    void clear_ctty(std::int32_t pid) {
        const std::int32_t leader = sid_of(pid);
        for (auto& [who, p] : procs_)
            if (sid_of(who) == leader) p.ctty = -1;
    }

    // setpgid(pid, pgid). Records the group against the TARGET, which is the
    // whole point: a shell always sets its CHILD's group, never its own.
    void set_pgid(std::int32_t pid, std::int32_t pgid) {
        auto& p = procs_[pid];
        if (p.pid == 0) p.pid = pid;          // first mention of this pid
        p.pgid = pgid ? pgid : pid;
    }
    void remove(std::int32_t pid) {
        if (pid == init_pid_) return;
        // what it sent may be read after it is gone, and names it
        if (const auto it = procs_.find(pid); it != procs_.end()) {
            gone_ids_[pid] = {it->second.uids[1], it->second.gids[1]};
            if (gone_ids_.size() > 4096) gone_ids_.erase(gone_ids_.begin());
        }
        procs_.erase(pid);
    }
    // The {uid, gid} of a process, or that it had.
    [[nodiscard]] std::pair<std::uint32_t, std::uint32_t> ids_even_gone(std::int32_t pid) const {
        if (const ProcInfo* p = find(pid)) return {p->uids[1], p->gids[1]};
        const auto it = gone_ids_.find(pid);
        return it == gone_ids_.end() ? std::pair<std::uint32_t, std::uint32_t>{0, 0} : it->second;
    }

    [[nodiscard]] bool has(std::int32_t pid) const { return find(pid) != nullptr; }
    // The supplementary groups `pid` holds. fork copies the parent's (see
    // the spawn event), so an unset record means a root login's [0].
    [[nodiscard]] std::vector<std::uint32_t> groups_of(std::int32_t pid) const {
        const ProcInfo* p = find(pid);
        if (p != nullptr && p->groups_set) return p->groups;
        return {0};
    }
    void set_groups(std::int32_t pid, std::vector<std::uint32_t> g) {
        auto& p = procs_[pid];
        if (p.pid == 0) p.pid = pid;
        p.groups = std::move(g);
        p.groups_set = true;
    }
    [[nodiscard]] ProcInfo* find_mut(std::int32_t pid) {
        auto it = procs_.find(pid);
        return it == procs_.end() ? nullptr : &it->second;
    }
    [[nodiscard]] const ProcInfo* find(std::int32_t pid) const {
        auto it = procs_.find(pid);
        if (it != procs_.end()) {
            // Our own record may be a fork-time snapshot (pid 1 is seeded
            // as "linuxity" before the shell even execs). The live table
            // knows what each pid runs NOW; refresh the identity from it.
            if (live_ && live_->alive(pid)) {
                ProcInfo p = it->second;
                const ProcInfo l = live_->info(pid);
                if (!l.exe.empty() && l.exe != p.exe) {
                    p.comm = l.comm; p.cmdline = l.cmdline; p.exe = l.exe;
                } else if (!l.comm.empty()) {
                    p.comm = l.comm;         // same image, renamed (exec of a link, PR_SET_NAME)
                }
                if (l.ppid) p.ppid = l.ppid;
                overlay_live_creds(pid, p);
                return &(scratch_[pid] = std::move(p));
            }
            return &it->second;
        }
        // Not in OUR copy, but alive somewhere in the tree? On the HVF
        // backend every guest process is a separate host process with its
        // own copy of this table, frozen at fork: a child shell saw only
        // pid 1, so /proc/<its own pid> and /proc/<parent> were ENOENT
        // ("realpath: /proc/2/exe: No such file" from screenfetch under
        // fish). The backend's shared pid table is the authority on who is
        // alive; synthesize a record from it.
        if (live_ && live_->alive(pid)) {
            ProcInfo p = live_->info(pid);
            p.pid = pid;
            // A record synthesized from the live table has no group of its
            // own, and leaving it 0 means pgid_of falls back to the pid --
            // i.e. "every task leads its own group", which is the bug this
            // field exists to fix. A process INHERITS its parent's group, so
            // walk up to a pid we do know about. (The recursion terminates:
            // ppid is strictly closer to pid 1, whose record is always seeded.)
            if (p.pgid == 0 && p.ppid != 0 && p.ppid != pid)
                p.pgid = pgid_of(p.ppid);
            overlay_live_creds(pid, p);
            return &(scratch_[pid] = std::move(p));
        }
        return nullptr;
    }
    void overlay_live_creds(std::int32_t pid, ProcInfo& p) const {
        const auto c = live_->creds(pid);
        if (!c) return;
        // saved and fs ids follow the effective ones, as they do unless a
        // set-ID program juggles them; those it keeps to itself
        p.uids = {c->uid, c->euid, c->euid, c->euid};
        p.gids = {c->gid, c->egid, c->egid, c->egid};
        p.uid = c->uid; p.gid = c->gid;
    }

    [[nodiscard]] std::vector<std::int32_t> pids() const {
        std::vector<std::int32_t> out;
        out.reserve(procs_.size());
        for (const auto& [pid, _] : procs_) out.push_back(pid);
        if (live_) {
            for (std::int32_t p : live_->pids())
                if (!procs_.count(p)) out.push_back(p);
            std::sort(out.begin(), out.end());
        }
        return out;
    }
    [[nodiscard]] std::size_t count() const { return live_ ? pids().size() : procs_.size(); }

    // Every LIVE process in group `pgid`. kill(0)/kill(-pgid) and the
    // backends' group signalling used the process TREE as a stand-in for a
    // group, because groups were not tracked; now they are, so ask this.
    // Liveness comes from the live source when there is one -- the record
    // map keeps entries for processes that have exited.
    [[nodiscard]] std::vector<std::int32_t> members_of(std::int32_t pgid) const {
        std::vector<std::int32_t> out;
        for (std::int32_t p : pids()) {
            if (live_ && !live_->alive(p)) continue;
            if (pgid_of(p) == pgid) out.push_back(p);
        }
        return out;
    }

    // A cross-process view of the pid namespace, provided by the backend.
    struct LiveSource {
        virtual ~LiveSource() = default;
        [[nodiscard]] virtual bool alive(std::int32_t pid) const = 0;
        [[nodiscard]] virtual std::vector<std::int32_t> pids() const = 0;
        [[nodiscard]] virtual ProcInfo info(std::int32_t pid) const = 0;
        // A backend whose process tree spans HOST processes (macOS: one per
        // guest process) keeps groups and sessions in its shared table --
        // the only place every process sees. Then it is the authority, and
        // this table asks instead of keeping a copy that only the process
        // that made the change would see. 0 = "not mine to say".
        [[nodiscard]] virtual std::int32_t pgid(std::int32_t) const { return 0; }
        [[nodiscard]] virtual std::int32_t sid(std::int32_t) const { return 0; }
        // A rename (a /proc/<pid>/comm write) for the backend's shared copy
        // of the name, which info() then reports.
        virtual void set_comm(std::int32_t, const std::string&) const {}
        // Another HOST process's credentials as it published them (real,
        // effective). Our copy of its record is a fork-time snapshot: pid 1
        // read root forever after the shell dropped to a user. nullopt for
        // a process whose record is OURS to keep (this host process).
        struct LiveCreds { std::uint32_t uid, euid, gid, egid; };
        [[nodiscard]] virtual std::optional<LiveCreds> creds(std::int32_t) const { return std::nullopt; }
    };
    void set_live_source(const LiveSource* s) noexcept { live_ = s; }

    // Guest pid/tid -> host task, for the live facts only the host kernel
    // keeps (signal masks, cpu times, memory, environ). Set by the trap
    // backend; absent, procfs falls back to modeled values.
    using HostOf = std::function<int(std::int32_t)>;
    void set_host_resolver(HostOf f) { host_of_ = std::move(f); }
    [[nodiscard]] int host_of(std::int32_t gpid) const { return host_of_ ? host_of_(gpid) : -1; }
    // A backend with no host /proc to read (macOS) answers the per-task
    // files only the host kernel keeps itself, IN LINUX'S FORMAT: "stat",
    // "status", "io", "environ", "statm", "fd" (one number per line),
    // "fdinfo/N", "task" (one tid per line). nullopt = "ask the host's
    // /proc as before".
    using HostFacts = std::function<std::optional<std::string>(std::int32_t, std::string_view)>;
    void set_host_facts(HostFacts f) { host_facts_ = std::move(f); }
    [[nodiscard]] bool has_host_facts() const noexcept { return static_cast<bool>(host_facts_); }
    [[nodiscard]] std::optional<std::string> host_fact(std::int32_t gpid, std::string_view leaf) const {
        return host_facts_ ? host_facts_(gpid, leaf) : std::nullopt;
    }
    // and the reverse: the guest pid a host pid had, even after it exited
    // (0 if it was never one of ours)
    void set_guest_resolver(HostOf f) { guest_of_ = std::move(f); }
    [[nodiscard]] std::int32_t guest_of(int host) const { return guest_of_ && host > 0 ? guest_of_(host) : 0; }
    // who ptraces guest task `tid` (0 = nobody), and is it stopped for them
    using TracerOf = std::function<std::pair<std::int32_t, bool>(std::int32_t)>;
    void set_tracer_resolver(TracerOf f) { tracer_of_ = std::move(f); }
    [[nodiscard]] std::pair<std::int32_t, bool> tracer_of(std::int32_t tid) const {
        return tracer_of_ ? tracer_of_(tid) : std::pair<std::int32_t, bool>{0, false};
    }

    // -- pid namespaces ------------------------------------------------------
    // A process in a child pid namespace has a second, local number there
    // (1 for the first). Guest pids in the initial namespace stay the global
    // ones the rest of linuxity uses; these translate at the edges.
    struct PidNs { std::uint64_t parent{0}; std::int32_t next{1};
                   std::map<std::int32_t, std::int32_t> local_of, global_of; };
    [[nodiscard]] std::uint64_t pid_ns_parent(std::uint64_t id) const {
        const auto it = pidns_.find(id);
        return it == pidns_.end() ? 0 : it->second.parent;
    }
    // Give `pid` its numbers in its pid namespace and every one above it.
    void assign_ns_pid(std::int32_t pid) {
        const auto set = ns_of(pid);
        std::uint64_t ns = set[NsKind::pid];
        while (ns) {
            auto& p = pidns_[ns];
            if (!p.local_of.count(pid)) {
                const auto n = p.next++;
                p.local_of[pid] = n;
                p.global_of[n] = pid;
            }
            ns = p.parent;
        }
    }
    void new_pid_ns(std::uint64_t id, std::uint64_t parent) { pidns_[id].parent = parent; }
    // Number `pid`, a child of `parent` whose record hasn't arrived yet, in
    // the pid namespace it was born into (the parent's pid_for_children).
    void assign_ns_pid_from(std::int32_t pid, std::int32_t parent) {
        const auto ps = ns_of(parent);
        std::uint64_t ns = ps.pid_for_children ? ps.pid_for_children
                                               : ps[NsKind::pid];
        while (ns) {
            auto& p = pidns_[ns];
            if (!p.local_of.count(pid)) {
                const auto n = p.next++;
                p.local_of[pid] = n;
                p.global_of[n] = pid;
            }
            ns = p.parent;
        }
    }
    // The pid namespace a set's processes live in (0 = initial).
    [[nodiscard]] static std::uint64_t pid_ns(const NsSet& s) { return s[NsKind::pid]; }
    // `global` as seen from pid namespace `ns`; 0 when it isn't visible there.
    [[nodiscard]] std::int32_t pid_in(std::uint64_t ns, std::int32_t global) const {
        if (!ns || global <= 0) return global;
        auto it = pidns_.find(ns);
        if (it == pidns_.end()) return 0;
        auto l = it->second.local_of.find(global);
        return l == it->second.local_of.end() ? 0 : l->second;
    }
    // A pid named inside `ns`, back to the global one; -1 when unknown.
    [[nodiscard]] std::int32_t pid_from(std::uint64_t ns, std::int32_t local) const {
        if (!ns || local <= 0) return local;
        auto it = pidns_.find(ns);
        if (it == pidns_.end()) return -1;
        auto g = it->second.global_of.find(local);
        return g == it->second.global_of.end() ? -1 : g->second;
    }
    void drop_ns_pid(std::int32_t pid) {
        for (auto& [_, p] : pidns_)
            if (auto it = p.local_of.find(pid); it != p.local_of.end()) {
                p.global_of.erase(it->second);
                p.local_of.erase(it);
            }
    }
    // What a time namespace adds to the monotonic and boot clocks, seconds.
    void set_time_offsets(std::uint64_t ns, std::int64_t mono, std::int64_t boot) { time_off_[ns] = {mono, boot}; }
    [[nodiscard]] bool time_offsets_known(std::uint64_t ns) const { return time_off_.count(ns) != 0; }
    [[nodiscard]] std::int64_t boot_offset(std::uint64_t ns) const {
        const auto it = time_off_.find(ns);
        return it == time_off_.end() ? 0 : it->second.second;
    }
    // Limits root has set by their /proc/sys path (the ones linuxity keeps).
    void set_sysctl(std::string path, std::string value) { sysctls_[std::move(path)] = std::move(value); }
    // Those below /proc/sys/user are each user namespace's own: its root may
    // set them there, and they hold for it and what is made in it.
    [[nodiscard]] static std::string sysctl_in(std::string_view path, std::uint64_t user_ns) {
        return user_ns && path.starts_with("/proc/sys/user/") ? std::to_string(user_ns) + std::string{path} : std::string{path};
    }
    [[nodiscard]] const std::string* sysctl(std::string_view path) const {
        const auto it = sysctls_.find(path);
        return it == sysctls_.end() ? nullptr : &it->second;
    }
    // The processes that go when `pid` does: the rest of the pid namespace
    // it is the init of.
    [[nodiscard]] std::vector<std::int32_t> pid_ns_ended_by(std::int32_t pid) const {
        std::vector<std::int32_t> out;
        const auto ns = pid_ns(ns_of(pid));
        const auto it = ns ? pidns_.find(ns) : pidns_.end();
        if (it == pidns_.end()) return out;
        const auto l = it->second.local_of.find(pid);
        if (l == it->second.local_of.end() || l->second != 1) return out;
        for (const auto& [g, n] : it->second.local_of)
            if (g != pid && find(g)) out.push_back(g);
        return out;
    }

    // The guest process making the current call, so views that depend on
    // who looks (procfs under a pid namespace) can ask. 0 = nobody.
    void set_reader(std::int32_t pid) { reader_ = pid; }
    [[nodiscard]] std::int32_t reader() const { return reader_; }
    // The reader's pid namespace (0 = initial) and its view of a pid.
    [[nodiscard]] std::uint64_t reader_pid_ns() const { return pid_ns(ns_of(reader_)); }
    [[nodiscard]] std::int32_t view_pid(std::int32_t global) const {
        return pid_in(reader_pid_ns(), global);
    }

    [[nodiscard]] Namespaces& ns() { return ns_; }
    [[nodiscard]] const Namespaces& ns() const { return ns_; }
    // Is `pid` in a network namespace of its own (one the host made real)?
    [[nodiscard]] bool net_isolated(std::int32_t pid) const {
        auto it = procs_.find(pid);
        return it != procs_.end() && ns_.net_isolated(it->second.ns);
    }
    // Is `pid` in a user namespace the host made for it (with a network or
    // a time namespace)? From there it can't look into linuxity's own /proc.
    [[nodiscard]] bool host_isolated(std::int32_t pid) const {
        auto it = procs_.find(pid);
        return it != procs_.end() && (ns_.net_isolated(it->second.ns) || ns_.time_isolated(it->second.ns));
    }
    // System V IPC objects, one set per IPC namespace (kernel/sysv_ipc.hpp)
    [[nodiscard]] SysvIpc& ipc() { return ipc_; }
    [[nodiscard]] const SysvIpc& ipc() const { return ipc_; }

    // The guest's keyrings, and who asks one: process `p`, by its thread `tid`.
    [[nodiscard]] Keyrings& keys() const {
        keys_.set_roots(
            [this](std::int32_t pid, std::int32_t tid) {
                const ProcInfo* p = find(pid);
                return p && (pid == tid || std::ranges::count(p->threads, tid) != 0);
            },
            [this](const std::function<void(Keyrings::Serial)>& f) {
                for (const auto& [pid, p] : procs_) if (p.session_keyring) f(p.session_keyring);
            });
        return keys_;
    }
    [[nodiscard]] Keyrings::Caller key_caller(ProcInfo& p, std::int32_t tid) const {
        key_groups_ = groups_of(p.pid);
        return {p.pid, tid, p.uids[0], p.uids[3], p.gids[3], &key_groups_, (p.cap_eff >> 21 & 1) != 0,
                &p.session_keyring, &p.reqkey_keyring};
    }
    // A pid's namespaces (the initial ones for an unknown pid).
    [[nodiscard]] NsSet ns_of(std::int32_t pid) const {
        auto it = procs_.find(pid);
        return it == procs_.end() ? NsSet{} : it->second.ns;
    }
    [[nodiscard]] bool ns_in_use(NsKind kind, std::uint64_t id) const {
        return std::ranges::any_of(procs_, [&](const auto& p) { return p.second.ns[kind] == id; });
    }
    // CLONE_NEW* flags a pending clone asked for, keyed by the parent;
    // applied to the child when it appears.
    void set_clone_ns(std::int32_t parent, std::uint64_t flags) { clone_ns_[parent] = flags; }
    [[nodiscard]] std::uint64_t take_clone_ns(std::int32_t parent) {
        auto it = clone_ns_.find(parent);
        if (it == clone_ns_.end()) return 0;
        const auto f = it->second;
        clone_ns_.erase(it);
        return f;
    }
    // Give `p` a fresh namespace of each kind in `flags`, as unshare(2)
    // does (pid and time apply to its future children).
    void unshare_ns(ProcInfo& p, std::uint64_t flags) {
        const std::size_t user = ns_index(NsKind::user);
        // the user namespace first: it is the others' owner
        for (std::size_t i = 0; i < kNsKinds; ++i) {
            const std::size_t k = i == 0 ? user : i <= user ? i - 1 : i;
            if (!(flags & kNsFlag[k])) continue;
            const auto kind = static_cast<NsKind>(k);
            const std::uint64_t old = ns_.resolve(p.ns, kind);
            const std::uint64_t id = ns_.fresh();
            if (kind != NsKind::user) ns_.set_owner(id, p.ns[NsKind::user]);
            if (kind == NsKind::pid) {
                new_pid_ns(id, p.ns.id[k]);
                p.ns.pid_for_children = id;
                continue;
            }
            if (kind == NsKind::time) { p.ns.time_for_children = id; continue; }
            if (kind == NsKind::uts) ns_.copy_uts(old == ns_.initial(kind) ? 0 : old, id);
            if (kind == NsKind::user) {
                ns_.new_user_ns(id, old == ns_.initial(kind) ? 0 : old, p.uids[1]);
                // its first process holds every capability in it, whatever
                // it had dropped before (a clone's child as much as unshare's caller)
                p.cap_eff = p.cap_prm = p.cap_bnd = ProcInfo::kAllCaps;
            }
            if (kind == NsKind::mnt && on_new_mnt_ns_) on_new_mnt_ns_(p.ns.id[k], id);
            p.ns.id[k] = id;
        }
    }
    // A forked child's namespaces: the parent's, its pid/time-for-children
    // made current, plus whatever the clone asked for.
    void inherit_ns(ProcInfo& child, const ProcInfo& parent, std::uint64_t clone_flags) {
        child.ns = parent.ns;
        if (parent.ns.pid_for_children) child.ns[NsKind::pid] = parent.ns.pid_for_children;
        if (parent.ns.time_for_children) child.ns[NsKind::time] = parent.ns.time_for_children;
        child.ns.pid_for_children = child.ns.time_for_children = 0;
        if (clone_flags) {
            unshare_ns(child, clone_flags);
            if (child.ns.pid_for_children) {
                child.ns[NsKind::pid] = child.ns.pid_for_children;
                child.ns.pid_for_children = 0;
            }
            if (child.ns.time_for_children) {
                child.ns[NsKind::time] = child.ns.time_for_children;
                child.ns.time_for_children = 0;
            }
        }
    }

private:
    HostOf host_of_;
    HostOf guest_of_;
    TracerOf tracer_of_;
    std::map<std::int32_t, ProcInfo> procs_;
    std::map<std::int32_t, std::uint32_t> pty_owner_;
    std::int32_t init_pid_{1};
    bool host_pids_{false};
    std::int32_t last_pid_{1};
    std::optional<Creds> inherited_creds_;   // a fresh-process fork's (import_creds)
    std::optional<NsSet> inherited_ns_;      // ...and its namespaces
    Namespaces ns_;
    SysvIpc ipc_;
    mutable Keyrings keys_;         // reading /proc/keys drops the dead ones
    mutable std::vector<std::uint32_t> key_groups_;
    std::map<std::uint64_t, PidNs> pidns_;
    std::map<std::string, std::string, std::less<>> sysctls_;
    std::map<std::uint64_t, std::pair<std::int64_t, std::int64_t>> time_off_;
    std::int32_t reader_{0};
    std::map<std::int32_t, std::uint64_t> clone_ns_;
    std::function<void(std::uint64_t, std::uint64_t)> on_new_mnt_ns_;
public:
    // Called with (parent, child) when a mount namespace is made, so the
    // file namespace can copy its mounts.
    // One line of a process's mount table (/proc/<pid>/mountinfo).
    struct MountRow {
        std::uint64_t id{0}, parent{0};
        std::string at;           // as the reader names it
        std::string fs, source;   // empty = those of the host's fs behind `host`
        std::string host;         // the host directory; empty for a virtual tree
        std::string root{"/"};    // which part of the filesystem is mounted
        std::string dev;          // "major:minor" of `host`
        std::string opts;         // rw,nosuid,...
        std::string super;        // the filesystem's own options ("user_id=1000")
        std::string group;        // "shared:1 master:2 "
        bool ours{false};         // linuxity's own, not a guest's mount
    };
    // The table of process `pid`'s mount namespace.
    void set_mount_rows(std::function<std::vector<MountRow>(std::int32_t)> f) { mount_rows_ = std::move(f); }
    [[nodiscard]] std::vector<MountRow> mount_rows(std::int32_t pid) const {
        return mount_rows_ ? mount_rows_(pid) : std::vector<MountRow>{};
    }
    // The id of the mount fd `fd` of `pid` is on, 0 if it isn't a file we know.
    void set_fd_mounts(std::function<std::uint64_t(std::int32_t, int)> f) { fd_mounts_ = std::move(f); }
    [[nodiscard]] std::uint64_t fd_mount(std::int32_t pid, int fd) const { return fd_mounts_ ? fd_mounts_(pid, fd) : 0; }
private:
    std::function<std::vector<MountRow>(std::int32_t)> mount_rows_;
    std::function<std::uint64_t(std::int32_t, int)> fd_mounts_;
public:
    void set_on_new_mnt_ns(std::function<void(std::uint64_t, std::uint64_t)> f) {
        on_new_mnt_ns_ = std::move(f);
    }
private:
    const LiveSource* live_{nullptr};
    HostFacts host_facts_;
    GroupOf group_of_;
    mutable std::map<std::int32_t, ProcInfo> scratch_;
    std::map<std::int32_t, std::pair<std::uint32_t, std::uint32_t>> gone_ids_;
};

} // namespace lx::kernel
