#include "engine/linux.hpp"

#include "linuxity/runtime/trap.hpp"

// compiled in syscalls.cpp
extern template class lx::abi::Syscalls<lx::LinuxKernel, lx::runtime::PtraceTrap>;

lx::Result<int> lx::run_engine(runtime::PtraceTrap& trap, LinuxKernel& k, abi::Arch arch) {
    runtime::Cpu cpu{trap, k, trap, arch};
    return cpu.run(uaddr(0), uaddr(0));
}
