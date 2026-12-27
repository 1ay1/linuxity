// linuxity/host/refused.hpp
//
// A host may forbid linuxity itself some syscalls. A container's filter
// answers EPERM or ENOSYS, which every caller already copes with; the one
// Android gives each app sends SIGSYS, whose default is death -- the
// supervisor asking for a dying task's robust futex list took the whole
// environment down. So take the signal and make the call say ENOSYS.
//
// Only for linuxity's own process: a handler doesn't survive exec, and what a
// guest is refused is the trap's to answer (ptrace_trap.hpp).
#pragma once

#if defined(__linux__)
#include <cerrno>
#include <csignal>
#include <ucontext.h>

namespace lx::host {

inline void on_refused_call(int, siginfo_t* si, void* ctx) {
    if (si->si_code != 1 /*SYS_SECCOMP*/) {   // somebody sent it: as it would have been
        ::signal(SIGSYS, SIG_DFL);
        ::raise(SIGSYS);
        return;
    }
    auto* uc = static_cast<ucontext_t*>(ctx);
#if defined(__aarch64__)
    uc->uc_mcontext.regs[0] = static_cast<unsigned long long>(-ENOSYS);
#elif defined(__x86_64__)
    uc->uc_mcontext.gregs[REG_RAX] = -ENOSYS;
#endif
}

inline void survive_refused_calls() {
    struct sigaction sa{};
    sa.sa_sigaction = on_refused_call;
    sa.sa_flags = SA_SIGINFO | SA_RESTART | SA_NODEFER;
    ::sigemptyset(&sa.sa_mask);
    (void)::sigaction(SIGSYS, &sa, nullptr);
}

}  // namespace lx::host
#endif
