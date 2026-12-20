// linuxity/abi/wire/termios.hpp
//
// The kernel's `struct termios`, `struct termios2` and `struct winsize`, and
// the few termios bits a backend acts on -- guest ABI, declared once.
//
// The macOS backend declared these privately (runtime/darwin/tty.hpp) and the
// Windows backend needed the same bytes to give a console a line discipline,
// so the layout moved here: a second copy of a 36-byte struct is how one of
// them ends up with c_cc[20] (Darwin's count) and every VMIN read lands one
// byte off.
//
// This is the KERNEL layout, not glibc's: glibc's struct termios appends
// speed fields the kernel never sees, and TCGETS copies exactly 36 bytes.
#pragma once

#include <cstdint>

namespace lx::abi::wire {

struct Termios {
    std::uint32_t c_iflag, c_oflag, c_cflag, c_lflag;
    std::uint8_t c_line;
    std::uint8_t c_cc[19];
};
static_assert(sizeof(Termios) == 36);

// termios + c_ispeed/c_ospeed (Linux's BOTHER interface; glibc >= 2.42 uses
// TCGETS2/TCSETS2 with this).
struct Termios2 {
    Termios base;
    std::uint32_t c_ispeed, c_ospeed;
};
static_assert(sizeof(Termios2) == 44);

struct Winsize { std::uint16_t row, col, xpixel, ypixel; };
static_assert(sizeof(Winsize) == 8);

// The bits a terminal emulation acts on (octal, as <asm-generic/termbits.h>).
namespace tio {
inline constexpr std::uint32_t kIcrnl  = 0000400;   // c_iflag
inline constexpr std::uint32_t kIxon   = 0002000;
inline constexpr std::uint32_t kOpost  = 0000001;   // c_oflag
inline constexpr std::uint32_t kOnlcr  = 0000004;
inline constexpr std::uint32_t kCs8    = 0000060;   // c_cflag
inline constexpr std::uint32_t kCread  = 0000200;
inline constexpr std::uint32_t kB38400 = 0000017;
inline constexpr std::uint32_t kIsig   = 0000001;   // c_lflag
inline constexpr std::uint32_t kIcanon = 0000002;
inline constexpr std::uint32_t kEcho   = 0000010;
inline constexpr std::uint32_t kEchoe  = 0000020;
inline constexpr std::uint32_t kEchok  = 0000040;
inline constexpr std::uint32_t kIexten = 0100000;
inline constexpr std::uint32_t kEchoctl = 0001000;
inline constexpr std::uint32_t kEchoke = 0004000;
// c_cc indices.
inline constexpr int kVintr = 0, kVquit = 1, kVerase = 2, kVkill = 3, kVeof = 4,
                     kVtime = 5, kVmin = 6, kVstart = 8, kVstop = 9, kVsusp = 10,
                     kVwerase = 14;
}  // namespace tio

// What a freshly opened terminal reports: `stty sane`.
[[nodiscard]] constexpr Termios sane_termios() noexcept {
    Termios t{};
    t.c_iflag = tio::kIcrnl | tio::kIxon;
    t.c_oflag = tio::kOpost | tio::kOnlcr;
    t.c_cflag = tio::kCs8 | tio::kCread | tio::kB38400;
    t.c_lflag = tio::kIsig | tio::kIcanon | tio::kEcho | tio::kEchoe | tio::kEchok |
                tio::kIexten | tio::kEchoctl | tio::kEchoke;
    t.c_cc[tio::kVintr] = 003;  t.c_cc[tio::kVquit] = 034; t.c_cc[tio::kVerase] = 0177;
    t.c_cc[tio::kVkill] = 025;  t.c_cc[tio::kVeof] = 004;  t.c_cc[tio::kVmin] = 1;
    t.c_cc[tio::kVstart] = 021; t.c_cc[tio::kVstop] = 023; t.c_cc[tio::kVsusp] = 032;
    t.c_cc[tio::kVwerase] = 027;
    return t;
}

} // namespace lx::abi::wire
