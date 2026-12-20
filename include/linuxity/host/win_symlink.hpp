// linuxity/host/win_symlink.hpp
//
// POSIX symbolic links on an NTFS volume that cannot hold real ones.
//
// WHY THIS EXISTS. Creating a Windows symlink needs SeCreateSymbolicLink
// (administrator) or Developer Mode. Without either -- the default -- the
// Windows tar that unpacks a distro image drops every symlink: the Arch
// bootstrap lost 8,318 of them, including /bin, /lib, /usr/bin/sh and every
// shared-library SONAME. A Linux system is not a Linux system without them.
//
// So the guest's symlinks are stored in the format Cygwin defined and MSYS2
// still writes (MSYS=winsymlinks:sys): a small regular file with the SYSTEM
// attribute whose content is
//
//     "!<symlink>" FF FE <target, UTF-16LE> 00 00
//
// (older Cygwin wrote the target as plain bytes after the magic; both are
// read). Choosing an EXISTING format rather than inventing one is the point:
// a rootfs unpacked by MSYS2's tar, linked by MSYS2's `ln -s`, or listed by
// MSYS2's `ls -l` agrees with linuxity about what is a link and where it
// points, byte for byte. The SYSTEM attribute is the cheap first filter --
// one attribute read decides "cannot be a link" for every other file without
// opening it.
//
// One seam, two users: the WHP syscall layer (runtime/windows/sys.hpp)
// resolves guest paths through it, and host/win_posix.hpp's lstat, readlink
// and symlink answer the portable core with it. One definition of "what is
// a symlink on this host". Declarations only (layout rule: no <windows.h> in
// a host header); the bodies are src/host/win_symlink.cpp.
#pragma once

#if defined(_WIN32)

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace lx::host::winlink {

// GetFileAttributesW's "no such file" value, spelled without <windows.h>.
inline constexpr std::uint32_t kNoAttrs = 0xFFFFFFFFu;

// UTF-8 (or `cp`, a Win32 code page id) <-> UTF-16.
[[nodiscard]] std::string utf8_of(std::wstring_view w);
[[nodiscard]] std::wstring wide_of(std::string_view s, unsigned cp = 65001 /*CP_UTF8*/);

// Could a file with these attributes be a link? (SYSTEM, not a directory.)
[[nodiscard]] bool may_be_link(std::uint32_t attrs) noexcept;

// A link file's bytes -> its target; nullopt if they are not a link.
[[nodiscard]] std::optional<std::string> decode(std::string_view bytes);
// The bytes a link to `target` is stored as.
[[nodiscard]] std::string encode(std::string_view target);

// The target of the link at `path`, or nullopt if it is not one (missing, a
// directory, a regular file). `attrs` may be passed when already known.
[[nodiscard]] std::optional<std::string> read(const std::wstring& path, std::uint32_t attrs = kNoAttrs);

// Create a link at `path` pointing at `target`. Fails (GetLastError:
// ERROR_FILE_EXISTS) if anything is there, as symlink(2) does.
[[nodiscard]] bool create(std::string_view target, const std::wstring& path);

}  // namespace lx::host::winlink

#endif  // _WIN32
