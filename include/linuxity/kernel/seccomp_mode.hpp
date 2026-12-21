// linuxity/kernel/seccomp_mode.hpp
//
// A process's seccomp mode, and what seccomp(2) / prctl(PR_SET_SECCOMP) do
// to it, for the backends that answer seccomp themselves (HVF, WHP; the
// ptrace backend hands filters to the real kernel).
//
// THE CONTRACT (doc/ROADMAP.md: linuxity is not a sandbox): STRICT mode is
// enforced -- after it only read, write, exit and rt_sigreturn run, anything
// else is SIGKILL -- and a FILTER is accepted, validated and recorded, but
// not run. Refusing is worse than useless: pacman, systemd, OpenSSH and
// Chrome treat a seccomp failure as fatal, so it turns "no extra hardening"
// into "cannot run". pacman's download sandbox stopped `pacman -Syu` on
// Windows with "error restricting syscalls via seccomp: 22" for that reason.
//
// Written once because it was already written twice: the macOS backend had
// these rules inline in two places, and the Windows backend had none.
#pragma once

#include "linuxity/abi/result.hpp"
#include "linuxity/abi/sysno.hpp"

#include <cstdint>

namespace lx::kernel::seccomp {

enum class Mode : std::int64_t { disabled = 0, strict = 1, filter = 2 };   // PR_GET_SECCOMP's values

// seccomp(2)'s operations, prctl's options, and the filter flags Linux 6.x
// knows (TSYNC, LOG, SPEC_ALLOW, NEW_LISTENER, TSYNC_ESRCH, WAIT_KILLABLE_RECV).
inline constexpr std::uint64_t kOpSetModeStrict = 0, kOpSetModeFilter = 1, kOpGetActionAvail = 2;
inline constexpr std::uint64_t kPrGetSeccomp = 21, kPrSetSeccomp = 22;
inline constexpr std::uint64_t kFlagNewListener = 8, kAllFlags = 0x3f;

// The calls strict mode leaves a process (kernel/seccomp.c's mode1_syscalls).
[[nodiscard]] constexpr bool strict_allows(abi::Sysno s) noexcept {
    return s == abi::Sysno::read || s == abi::Sysno::write || s == abi::Sysno::exit ||
           s == abi::Sysno::rt_sigreturn;
}

// What a call did: its return value, and the mode afterwards.
struct Step {
    std::int64_t ret;
    Mode next;
};

// seccomp(op, flags, args). `args_null`: the third argument is NULL.
// `may_filter`: no_new_privs is set or the caller holds CAP_SYS_ADMIN --
// without either a filter is EACCES.
[[nodiscard]] constexpr Step on_seccomp(std::uint64_t op, std::uint64_t flags, bool args_null, Mode cur,
                                        bool may_filter = true) noexcept {
    auto no = [cur](Errno e) { return Step{-std::int64_t(e), cur}; };
    switch (op) {
        case kOpSetModeStrict:
            if (flags || !args_null) return no(Errno::einval);
            return {0, Mode::strict};
        case kOpSetModeFilter:
            if (flags & ~kAllFlags) return no(Errno::einval);
            // A listener is an fd the caller reads notifications from;
            // nothing here would ever write to it.
            if (flags & kFlagNewListener) return no(Errno::enotsup);
            if (args_null) return no(Errno::efault);
            if (cur == Mode::strict) return no(Errno::einval);
            if (!may_filter) return no(Errno::eacces);
            return {0, Mode::filter};
        case kOpGetActionAvail:
            return {0, cur};   // every action "available": none is ever taken
        default:
            return no(Errno::einval);
    }
}

// prctl(PR_SET_SECCOMP, mode, filter).
[[nodiscard]] constexpr Step on_prctl_set(std::uint64_t mode, bool filter_null, Mode cur,
                                          bool may_filter = true) noexcept {
    if (mode == std::uint64_t(Mode::strict)) return on_seccomp(kOpSetModeStrict, 0, true, cur, may_filter);
    if (mode == std::uint64_t(Mode::filter)) return on_seccomp(kOpSetModeFilter, 0, filter_null, cur, may_filter);
    return {-std::int64_t(Errno::einval), cur};
}

}  // namespace lx::kernel::seccomp
