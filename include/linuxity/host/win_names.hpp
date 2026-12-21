// linuxity/host/win_names.hpp
//
// Linux file names on an NTFS volume.
//
// WHY. A Linux name may hold any byte but '/' and NUL; NTFS refuses
// `" * : < > ? | \`, control characters, and a trailing '.' or ' '. pacman
// names every package with an epoch `name-1:2.3-4`, so `pacman -Syu` on
// Windows died renaming `nftables-1:1.1.7-3...part` into place ("Invalid
// argument"), and its local database said "version mismatch on package
// zlib" because the directory `zlib-1:1.3.1-2` had come back from readdir
// under another name.
//
// THE MAPPING is Cygwin's (and so MSYS2's): each such character c is stored
// as the private-use code point U+F000 + c. Not a linuxity invention -- the
// rootfs is extracted with MSYS2 tar, which already wrote its `:` names this
// way, so linuxity reading them back with the same rule makes the existing
// files and its own new ones agree. Pure string functions (UTF-8 in, UTF-8
// out), applied to ONE name component at a time: a host path's drive colon
// is never a guest name.
#pragma once

#include <cstdint>
#include <string>
#include <string_view>

namespace lx::host::winname {

// Does NTFS refuse `c` inside a name?
[[nodiscard]] constexpr bool reserved(unsigned char c) noexcept {
    return (c >= 0x01 && c <= 0x1f) || c == '"' || c == '*' || c == ':' || c == '<' || c == '>' ||
           c == '?' || c == '|' || c == '\\';
}

namespace detail {
inline void put_private(std::string& out, unsigned char c) {
    const std::uint32_t cp = 0xF000u + c;   // three UTF-8 bytes: EF 80..81 xx
    out += char(0xE0 | (cp >> 12));
    out += char(0x80 | ((cp >> 6) & 0x3F));
    out += char(0x80 | (cp & 0x3F));
}
}  // namespace detail

// A guest name component -> the name stored on NTFS.
[[nodiscard]] inline std::string to_host(std::string_view name) {
    std::string out;
    out.reserve(name.size());
    for (std::size_t i = 0; i < name.size(); ++i) {
        const auto c = static_cast<unsigned char>(name[i]);
        // A trailing '.' or ' ' is silently dropped by Win32: keep it.
        const bool trailing = i + 1 == name.size() && (c == '.' || c == ' ') && name != "." && name != "..";
        if (reserved(c) || trailing) detail::put_private(out, c);
        else out += char(c);
    }
    return out;
}

// A name read from NTFS -> the guest's name for it.
[[nodiscard]] inline std::string to_guest(std::string_view name) {
    std::string out;
    out.reserve(name.size());
    for (std::size_t i = 0; i < name.size(); ++i) {
        const auto b0 = static_cast<unsigned char>(name[i]);
        if (b0 == 0xEF && i + 2 < name.size()) {
            const auto b1 = static_cast<unsigned char>(name[i + 1]);
            const auto b2 = static_cast<unsigned char>(name[i + 2]);
            if ((b1 & 0xFE) == 0x80 && (b2 & 0xC0) == 0x80) {   // U+F000..U+F07F
                const auto c = static_cast<unsigned char>(((b1 & 0x01) << 6) | (b2 & 0x3F));
                if (reserved(c) || c == '.' || c == ' ') {
                    out += char(c);
                    i += 2;
                    continue;
                }
            }
        }
        out += char(b0);
    }
    return out;
}

// A guest path ('/'-separated, any shape) with each component mapped.
[[nodiscard]] inline std::string path_to_host(std::string_view guest) {
    std::string out;
    std::size_t i = 0;
    while (i <= guest.size()) {
        const std::size_t j = guest.find('/', i);
        const std::size_t end = j == std::string_view::npos ? guest.size() : j;
        out += to_host(guest.substr(i, end - i));
        if (j == std::string_view::npos) break;
        out += '/';
        i = j + 1;
    }
    return out;
}

}  // namespace lx::host::winname
