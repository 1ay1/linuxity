// linuxity/abi/wire/fcntl.hpp
//
// The guest's fcntl(2) and tty ioctl(2) REQUEST numbers, named once.
//
// WHY THIS FILE EXISTS. The same request numbers were spelled as local
// literals in three places, each with its own naming:
//
//   abi/syscall.hpp      constexpr kFDupFd = 0, kFDupFdCloexec = 1030;
//                        constexpr kTCGETS = 0x5401;
//   darwin/trap.hpp      kSetfl = 4, kDupfdCloexec = 1030
//   darwin/tty.hpp       L_TCGETS = 0x5401, L_TIOCGWINSZ = 0x5413 ...
//   windows/sys.hpp      case 0: ... case 4:  and  a[1] == 0x5401 /*TCGETS*/
//
// A request number is guest ABI -- the same on every host, fixed by the
// kernel -- so it belongs in abi/wire beside O_* and AT_*. The Windows copy is
// the reason this was worth doing: its fcntl switch was `case 0..4` with
// comments, and F_DUPFD_CLOEXEC (1030) fell into `default: return 0`, so a
// guest dup'ing with close-on-exec got fd 0 back -- its own stdin.
//
// The host's <fcntl.h> must NOT be used for these: on Darwin F_DUPFD_CLOEXEC
// is 67 and TIOCGWINSZ is 0x40087468. Only the guest numbers live here.
#pragma once

#include <cstdint>

namespace lx::abi::wire {

// -- fcntl(2) commands (asm-generic, identical on x86-64 and aarch64) --------
enum class Fcntl : std::uint64_t {
    dupfd         = 0,
    getfd         = 1,
    setfd         = 2,
    getfl         = 3,
    setfl         = 4,
    getlk         = 5,
    setlk         = 6,
    setlkw        = 7,
    ofd_getlk     = 36,
    ofd_setlk     = 37,
    ofd_setlkw    = 38,
    dupfd_cloexec = 1030,   // F_LINUX_SPECIFIC_BASE + 6
    setpipe_sz    = 1031,
    getpipe_sz    = 1032,
    add_seals     = 1033,
    get_seals     = 1034,
};

// -- tty / generic-file ioctl(2) requests (x86-64 and asm-generic agree) ----
enum class Ioctl : std::uint64_t {
    tcgets     = 0x5401,
    tcsets     = 0x5402,
    tcsetsw    = 0x5403,
    tcsetsf    = 0x5404,
    tiocgpgrp  = 0x540F,
    tiocspgrp  = 0x5410,
    tiocgwinsz = 0x5413,
    tiocswinsz = 0x5414,
    fionread   = 0x541B,
    fionbio    = 0x5421,
    fionclex   = 0x5450,
    fioclex    = 0x5451,
    tcsbrk     = 0x5409,
    tcxonc     = 0x540A,
    tcflsh     = 0x540B,
    tiocsctty  = 0x540E,
    tiocnotty  = 0x5422,
    tiocgsid   = 0x5429,
    // termios2: _IOR/_IOW('T', 0x2A..0x2D, struct termios2[44]).
    tcgets2    = 0x802c542a,
    tcsets2    = 0x402c542b,
    tcsetsw2   = 0x402c542c,
    tcsetsf2   = 0x402c542d,
};

[[nodiscard]] constexpr std::uint64_t bits(Fcntl c) noexcept { return static_cast<std::uint64_t>(c); }
[[nodiscard]] constexpr std::uint64_t bits(Ioctl c) noexcept { return static_cast<std::uint64_t>(c); }

// The values the kernel headers define; a typo here is a guest calling one
// request and being answered for another.
static_assert(bits(Fcntl::dupfd_cloexec) == 1030);
static_assert(bits(Fcntl::setfl) == 4);
static_assert(bits(Ioctl::tcgets) == 0x5401);
static_assert(bits(Ioctl::tiocgwinsz) == 0x5413);
static_assert(bits(Ioctl::fionread) == 0x541B);

} // namespace lx::abi::wire
