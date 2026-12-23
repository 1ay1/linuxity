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

}  // namespace lx
