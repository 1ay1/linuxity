// linuxity/abi/wire/signal.hpp
//
// The guest's signal numbers, as Linux defines them.
//
// WHY THIS FILE EXISTS. The dispatcher compared guest signal numbers against
// the HOST's <signal.h> macros:
//
//   Outcome::raise_at(0, SIGKILL)         seccomp strict-mode kill
//   signum == SIGCONT                     kill(2)'s same-session exemption
//
// Those are the host's numbers, and they are only Linux's by coincidence.
// Darwin's SIGCONT is 19 (Linux's is 18; 19 is Linux's SIGSTOP), so on a Mac
// the exemption fired for SIGSTOP and never for SIGCONT. The Win32 CRT has
// neither macro, which is how this surfaced: the Windows build stopped
// compiling. A guest number is guest ABI, and guest ABI is named here.
//
// One table serves every guest arch linuxity runs: x86-64 and aarch64 (the
// asm-generic numbering) agree on all of 1..31. Only alpha, mips, parisc and
// sparc renumber, and linuxity runs none of them.
#pragma once

#include <cstdint>

namespace lx::abi::wire {

inline constexpr std::int32_t kSigHup    = 1;
inline constexpr std::int32_t kSigInt    = 2;
inline constexpr std::int32_t kSigQuit   = 3;
inline constexpr std::int32_t kSigIll    = 4;
inline constexpr std::int32_t kSigTrap   = 5;
inline constexpr std::int32_t kSigAbrt   = 6;
inline constexpr std::int32_t kSigBus    = 7;
inline constexpr std::int32_t kSigFpe    = 8;
inline constexpr std::int32_t kSigKill   = 9;
inline constexpr std::int32_t kSigUsr1   = 10;
inline constexpr std::int32_t kSigSegv   = 11;
inline constexpr std::int32_t kSigUsr2   = 12;
inline constexpr std::int32_t kSigPipe   = 13;
inline constexpr std::int32_t kSigAlrm   = 14;
inline constexpr std::int32_t kSigTerm   = 15;
inline constexpr std::int32_t kSigStkflt = 16;
inline constexpr std::int32_t kSigChld   = 17;
inline constexpr std::int32_t kSigCont   = 18;
inline constexpr std::int32_t kSigStop   = 19;
inline constexpr std::int32_t kSigTstp   = 20;
inline constexpr std::int32_t kSigTtin   = 21;
inline constexpr std::int32_t kSigTtou   = 22;
inline constexpr std::int32_t kSigUrg    = 23;
inline constexpr std::int32_t kSigXcpu   = 24;
inline constexpr std::int32_t kSigXfsz   = 25;
inline constexpr std::int32_t kSigVtalrm = 26;
inline constexpr std::int32_t kSigProf   = 27;
inline constexpr std::int32_t kSigWinch  = 28;
inline constexpr std::int32_t kSigIo     = 29;
inline constexpr std::int32_t kSigPwr    = 30;
inline constexpr std::int32_t kSigSys    = 31;

// The neighbours that differ across HOSTS, pinned: these are the ones a host
// macro gets wrong (Darwin: SIGCONT 19, SIGSTOP 17, SIGCHLD 20).
static_assert(kSigCont == 18 && kSigStop == 19 && kSigChld == 17,
              "Linux numbering; a host's <signal.h> may disagree -- never use it for a guest signal");

} // namespace lx::abi::wire
