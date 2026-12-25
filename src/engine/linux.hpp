// The engine as Linux hosts use it, compiled in src/engine/: syscalls.cpp has
// the dispatcher, cpu.cpp the loop and the trap. Run it through run_engine: a
// file that instantiates runtime::Cpu itself compiles all of it again, which
// takes minutes. (extern template alone doesn't stop that: the members are
// inline, so the compiler still optimises its own copy of each.)
#pragma once

#include "linuxity/host/posix_host.hpp"
#include "linuxity/kernel/kernel.hpp"
#include "linuxity/runtime/linux/ptrace_trap.hpp"

namespace lx {

using LinuxKernel = kernel::Kernel<host::PosixHost>;

// Run the trap's guest to completion; its exit code.
[[nodiscard]] Result<int> run_engine(runtime::PtraceTrap& trap, LinuxKernel& k, abi::Arch arch);

// Pid namespaces: how one guest process numbers another. The trap asks for
// what it puts into a guest's hands (fork's return, a signal's sender).
inline void wire_pid_view(runtime::PtraceTrap& trap, LinuxKernel& k) {
    trap.set_pid_view(
        [&k](std::int32_t viewer, std::int32_t pid) {
            auto& t = k.procs();
            const auto ns = kernel::ProcessTable::pid_ns(t.ns_of(viewer));
            if (!ns) return pid;
            if (const auto l = t.pid_in(ns, pid); l > 0) return l;
            // A process with a record is numbered here if its own pid
            // namespace is this one or one below it, and is outside (0)
            // otherwise. One without is a child forked a moment ago, before
            // its spawn event lands.
            if (const auto* p = t.find(pid)) {
                bool inside = false;
                for (auto n = kernel::ProcessTable::pid_ns(p->ns); n && !inside; n = t.pid_ns_parent(n)) inside = n == ns;
                if (!inside) return 0;
                t.assign_ns_pid(pid);
                return t.pid_in(ns, pid);
            }
            t.assign_ns_pid_from(pid, viewer);
            return t.pid_in(ns, pid);
        },
        [&k](std::int32_t viewer, std::int32_t pid) {
            const auto ns = kernel::ProcessTable::pid_ns(k.procs().ns_of(viewer));
            return k.procs().pid_from(ns, pid);
        });
    trap.set_ns_init([&k](std::int32_t g) {
        const auto ns = kernel::ProcessTable::pid_ns(k.procs().ns_of(g));
        return ns && k.procs().pid_in(ns, g) == 1;
    });
}

}  // namespace lx
