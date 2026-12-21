// linuxity/abi/wire/statfs.hpp
//
// struct statfs, and the f_type each mount reports, declared once.
//
// f_type is what programs branch on to decide what a path IS: systemd's
// tools refuse to run unless statfs("/proc") says PROC_SUPER_MAGIC ("/proc/
// is not mounted" -- pacman's tmpfiles hook on Windows, whose statfs ignored
// the path and called everything ext4), util-linux and container runtimes
// check it before trusting /proc. The ptrace backend had its own Statfs and
// magic table inline; the WHP backend had a third layout. One here.
#pragma once

#include <cstdint>
#include <string_view>

namespace lx::abi::wire {

// struct statfs on LP64 (x86-64 and aarch64 alike): 120 bytes.
struct Statfs {
    std::int64_t  type{};
    std::int64_t  bsize{};
    std::uint64_t blocks{}, bfree{}, bavail{};
    std::uint64_t files{}, ffree{};
    std::int32_t  fsid[2]{};
    std::int64_t  namelen{};
    std::int64_t  frsize{};
    std::int64_t  flags{};
    std::int64_t  spare[4]{};
};
static_assert(sizeof(Statfs) == 120, "struct statfs is 120 bytes on LP64");

// The magic each filesystem really reports (include/uapi/linux/magic.h).
enum class FsMagic : std::int64_t {
    ext4   = 0xEF53,
    proc   = 0x9fa0,
    sysfs  = 0x62656572,
    tmpfs  = 0x01021994,   // devtmpfs IS tmpfs, and reports the same
    devpts = 0x1cd1,
};

// Is `path` (absolute, normalized) at or below `mount`?
[[nodiscard]] constexpr bool under_mount(std::string_view path, std::string_view mount) noexcept {
    return path.starts_with(mount) && (path.size() == mount.size() || path[mount.size()] == '/');
}

// The f_type of the synthesized mounts every backend provides, or
// `otherwise` for a path on the guest's root filesystem.
[[nodiscard]] constexpr FsMagic synthetic_fs_type(std::string_view path, FsMagic otherwise) noexcept {
    if (under_mount(path, "/proc")) return FsMagic::proc;
    if (under_mount(path, "/sys")) return FsMagic::sysfs;
    if (under_mount(path, "/dev/pts")) return FsMagic::devpts;
    if (under_mount(path, "/dev")) return FsMagic::tmpfs;
    return otherwise;
}

}  // namespace lx::abi::wire
