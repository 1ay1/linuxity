#include "engine/linux.hpp"

#include "linuxity/abi/syscall.hpp"

template class lx::abi::Syscalls<lx::LinuxKernel, lx::runtime::PtraceTrap>;
