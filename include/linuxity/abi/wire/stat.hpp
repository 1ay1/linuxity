// linuxity/abi/wire/stat.hpp
//
// Where the fields of `struct stat` and `struct statx` live, per ABI.
//
// WHY THIS FILE EXISTS. The same ABI knowledge was spelled three ways:
//
//   abi/syscall.hpp    offsets computed inline in scrub_ids():
//                        mode_off = is_statx ? 28 : (generic ? 16 : 24)
//   darwin/darwin.hpp  struct LinuxStat, asm-generic layout, st_mode @16
//   windows/win32.hpp  struct LinuxStat, x86-64 layout,      st_mode @24
//
// All three are CORRECT -- x86-64 and asm-generic/aarch64 genuinely disagree
// about `struct stat` (on aarch64 st_nlink is u32 and comes AFTER st_mode) --
// which is exactly why this is dangerous rather than merely untidy. Three
// independent copies of a layout that legitimately varies by ABI is how one
// copy drifts and starts reporting a plausible wrong mode: a guest sees
// 0644 where the file is 0755, or reads st_uid out of the padding.
//
// The two backend structs stay: a backend filling a stat buffer field-by-field
// from its host's own stat is clearer than poking offsets, and the compiler
// checks its layout. What moves HERE is the single authority they are both
// checked against, plus the offsets the portable dispatcher needs when it
// patches a buffer the HOST kernel filled (where there is no struct to use).
//
// So the rule is: these constants are the definition, and every struct that
// claims to be a guest `struct stat` static_asserts against them.
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include "linuxity/abi/sysno.hpp"   // Arch

namespace lx::abi::wire {

// Signed nanoseconds since 1970 -> {seconds, 0..999999999 ns}, the way a
// struct timespec holds a time before 1970: -0.5s is {-1, 500000000}.
struct SecNsec { std::int64_t sec; std::int64_t nsec; };
[[nodiscard]] constexpr SecNsec split_ns(std::int64_t ns) noexcept {
    std::int64_t s = ns / 1'000'000'000, r = ns % 1'000'000'000;
    if (r < 0) { r += 1'000'000'000; --s; }
    return {s, r};
}
static_assert(split_ns(-500'000'000).sec == -1 && split_ns(-500'000'000).nsec == 500'000'000);
static_assert(split_ns(-86'400'000'000'000).sec == -86400 && split_ns(-86'400'000'000'000).nsec == 0);

// What a stat YIELDS, host-neutral.
//
// Lives HERE, in abi/, because the portable dispatcher encodes it and abi/ is
// deliberately independent of host/ (the only host header syscall.hpp includes
// is a Windows compat shim). Putting it in host::HStat -- which already
// describes a host file for vfs/hostfs.hpp -- looked like the DRY choice and
// was a layering error: it made the portable dispatcher depend on the host
// interface for one optimisation.
//
// A backend fills this from whatever its OS offers (statx on Linux, stat64 on
// Darwin, GetFileInformationByHandleEx on Win32); the dispatcher encodes it
// with the layouts below. So a backend never sees a guest offset and cannot
// get one wrong, and there is still ONE encoder per ABI shared by real and
// synthesized stats.
//
// Timestamps keep nanosecond resolution because that is what statx reports;
// truncating to seconds makes `make` see a just-written file as unchanged.
struct StatFields {
    std::uint32_t mode{0};       // full st_mode, S_IFMT included
    std::uint64_t dev{0};
    std::uint64_t ino{0};
    std::uint64_t nlink{1};
    std::uint64_t rdev{0};
    std::uint64_t size{0};
    std::int64_t  blksize{4096};
    std::int64_t  blocks{0};
    // Signed nanoseconds since 1970: a file from before then is negative
    // (tar, git and backups keep such times). int64 covers 1678-2262.
    std::int64_t  atime_ns{0};
    std::int64_t  mtime_ns{0};
    std::int64_t  ctime_ns{0};
    // the owner as the GUEST sees it (already mapped into the reader's user
    // namespace). 0 for a host file, whose owner the scrub overlays.
    std::uint32_t uid{0};
    std::uint32_t gid{0};
};

// -- struct stat -----------------------------------------------------------
//
// x86-64:
//   u64 st_dev; u64 st_ino; u64 st_nlink; u32 st_mode; u32 st_uid;
//   u32 st_gid; u32 pad; u64 st_rdev; i64 st_size; i64 st_blksize;
//   i64 st_blocks; timespec a/m/c; i64 unused[3];                  == 144
//
// asm-generic (aarch64): nlink is u32 and follows mode, so everything after
// st_ino shifts:
//   u64 st_dev; u64 st_ino; u32 st_mode; u32 st_nlink; u32 st_uid;
//   u32 st_gid; u64 st_rdev; u64 pad; i64 st_size; i32 st_blksize;
//   i32 pad; i64 st_blocks; timespec a/m/c; u32 unused[2];         == 128
struct StatLayout {
    std::size_t size;
    std::size_t mode;
    std::size_t uid;
    std::size_t gid;
    // Width of the st_mode field in bytes. x86-64 and asm-generic both use
    // u32 here; statx uses u16. The scrub has to know, because reading 4
    // bytes where the ABI has 2 picks up the next field.
    std::size_t mode_width;
    // st_nlink, which the two ABIs disagree about in BOTH position and
    // width: u64 before st_mode on x86-64, u32 after it on asm-generic (see
    // the layouts above). Only read when a hardlink was emulated, but then
    // writing the wrong 4 or 8 bytes would corrupt st_mode or st_uid.
    std::size_t nlink;
    std::size_t nlink_width;
};

inline constexpr StatLayout kStatX86_64{
    .size = 144, .mode = 24, .uid = 28, .gid = 32, .mode_width = 4,
    .nlink = 16, .nlink_width = 8,
};
inline constexpr StatLayout kStatGeneric{   // aarch64 / asm-generic
    .size = 128, .mode = 16, .uid = 24, .gid = 28, .mode_width = 4,
    .nlink = 20, .nlink_width = 4,
};

// -- struct statx ----------------------------------------------------------
// Identical on both ABIs -- it was designed as a fixed, versioned layout:
//   u32 stx_mask; u32 stx_blksize; u64 stx_attributes; u32 stx_nlink;
//   u32 stx_uid; u32 stx_gid; u16 stx_mode; u16 pad; u64 stx_ino; ...
inline constexpr StatLayout kStatx{
    .size = 256, .mode = 28, .uid = 20, .gid = 24, .mode_width = 2,
    // statx is arch-independent, so one offset serves both ABIs. Verified
    // against the host headers: stx_nlink is u32 at 16.
    .nlink = 16, .nlink_width = 4,
};

// The layout for a guest `struct stat` on this ABI.
[[nodiscard]] constexpr const StatLayout& stat_layout(Arch a) noexcept {
    return a == Arch::aarch64 ? kStatGeneric : kStatX86_64;
}

// Pin the relationships a reader would otherwise have to trust the comments
// for. These are the invariants that make the two layouts distinguishable,
// so if someone "fixes" one constant the build says so.
static_assert(kStatX86_64.mode == 24 && kStatX86_64.uid == 28 &&
              kStatX86_64.gid == 32);
static_assert(kStatGeneric.mode == 16 && kStatGeneric.uid == 24 &&
              kStatGeneric.gid == 28);
static_assert(kStatx.mode == 28 && kStatx.uid == 20 && kStatx.gid == 24);
// uid/gid are adjacent u32s in every one of the three layouts.
static_assert(kStatX86_64.gid - kStatX86_64.uid == 4);
static_assert(kStatGeneric.gid - kStatGeneric.uid == 4);
static_assert(kStatx.gid - kStatx.uid == 4);
// statx's mode really is narrower; this is the trap the dispatcher's scrub
// has to respect.
static_assert(kStatx.mode_width == 2 && kStatX86_64.mode_width == 4);
// The two stat layouts must NOT agree, or one of them is wrong: that they
// differ is the whole reason this file exists.
static_assert(kStatX86_64.mode != kStatGeneric.mode);
static_assert(kStatX86_64.size != kStatGeneric.size);

// -- S_IF*: the file-type bits of st_mode -----------------------------------
//
// These were spelled three times: inline in write_statx, inline again in
// write_statbuf, and as bare octal literals inside dtype_from_mode. They are
// ABI (the guest's libc runs S_ISDIR on these bits), and they are OCTAL --
// writing 0040000 as 40000 decimal is a silent, plausible wrong answer, which
// is exactly why they should be typed once.
enum class FileType : std::uint32_t {
    fifo    = 0010000,
    chr     = 0020000,
    dir     = 0040000,
    blk     = 0060000,
    regular = 0100000,
    symlink = 0120000,
    sock    = 0140000,
};

inline constexpr std::uint32_t kFileTypeMask = 0170000;   // S_IFMT

[[nodiscard]] constexpr std::uint32_t bits(FileType t) noexcept {
    return static_cast<std::uint32_t>(t);
}

[[nodiscard]] constexpr bool is_type(std::uint32_t mode, FileType t) noexcept {
    return (mode & kFileTypeMask) == bits(t);
}

// Every type must fit inside the mask, and the mask must not overlap the
// permission bits (0777) or a chmod would change a file's type.
static_assert((bits(FileType::dir) & kFileTypeMask) == bits(FileType::dir));
static_assert((bits(FileType::regular) & kFileTypeMask) == bits(FileType::regular));
static_assert((bits(FileType::symlink) & kFileTypeMask) == bits(FileType::symlink));
static_assert((kFileTypeMask & 0777u) == 0,
              "the type mask must not overlap the permission bits");
// The three types linuxity synthesizes are distinct under the mask.
static_assert(bits(FileType::dir) != bits(FileType::regular));
static_assert(bits(FileType::regular) != bits(FileType::symlink));
static_assert(is_type(bits(FileType::dir) | 0755u, FileType::dir));
static_assert(!is_type(bits(FileType::regular) | 0755u, FileType::dir));

// The permission and set-id bits of st_mode -- everything OUTSIDE the type
// mask. Spelled `07777` at four sites (two in syscall.hpp's chmod paths, two
// in meta_store); it is the complement of kFileTypeMask and the two must stay
// disjoint, or a chmod would change a file's type.
//
// Note it is 07777, not 0777: the top digit carries setuid (04000), setgid
// (02000) and sticky (01000). Masking with 0777 silently strips setuid from
// every file the shadow store remembers, which is how `su` and `sudo` lose
// their privilege bits across a run.
inline constexpr std::uint32_t kPermMask = 07777;

static_assert(kPermMask == 0xfff);
static_assert((kPermMask & kFileTypeMask) == 0,
              "the permission and type masks must be disjoint");
// Together they cover exactly the low 16 bits of st_mode, with no gap: a bit
// that is in neither mask would be silently dropped by every chmod path.
static_assert((kPermMask | kFileTypeMask) == 0177777u);
// The set-id bits live in kPermMask, not outside it.
static_assert((kPermMask & 04000) == 04000, "setuid is inside the perm mask");
static_assert((kPermMask & 02000) == 02000, "setgid is inside the perm mask");
static_assert((kPermMask & 01000) == 01000, "sticky is inside the perm mask");
static_assert(kPermMask != 0777,
              "0777 would strip setuid/setgid/sticky -- use 07777");

// -- the encoders -----------------------------------------------------------
//
// StatFields -> the bytes a guest's `struct stat` / `struct statx` hold.
//
// These lived as members of abi::Syscalls (write_statbuf / write_statx), so
// the ONE backend that fills a stat buffer itself -- Windows, which has no
// host kernel to do it -- carried a THIRD layout (win32::LinuxStat) and its
// own statx-less answer. Free functions here mean the dispatcher and every
// kernel-less backend encode through the same bytes; a backend supplies
// values and never writes an offset.

// The kernel's new_decode_dev() split, the inverse of makedev(): major in
// bits 8-19 and 32-43, minor in bits 0-7 and 20-31. statx carries device
// numbers split, and leaving them unwritten reported EVERY device as 0:0 --
// which broke ttyname(): glibc compares the st_rdev of the /dev/pts/N it
// found against fd 0's, and 0:0 never matched the real 136:N.
[[nodiscard]] constexpr std::uint32_t dev_major(std::uint64_t d) noexcept {
    return static_cast<std::uint32_t>(((d >> 8) & 0xfffu) | ((d >> 32) & 0xfffff000u));
}
[[nodiscard]] constexpr std::uint32_t dev_minor(std::uint64_t d) noexcept {
    return static_cast<std::uint32_t>((d & 0xffu) | ((d >> 12) & 0xffffff00u));
}
static_assert(dev_major((136u << 8) | 3u) == 136 && dev_minor((136u << 8) | 3u) == 3);

// `struct stat` in arch `a`'s layout (144 bytes on x86-64, 128 on aarch64).
[[nodiscard]] inline std::vector<std::byte> encode_stat(Arch a, const StatFields& h) {
    const auto m = split_ns(h.mtime_ns), at = split_ns(h.atime_ns), c = split_ns(h.ctime_ns);
    auto bytes = [](const auto& st) {
        std::vector<std::byte> out(sizeof st);
        std::memcpy(out.data(), &st, sizeof st);
        return out;
    };
    if (a == Arch::aarch64) {
        struct StatGeneric {
            std::uint64_t st_dev, st_ino;
            std::uint32_t st_mode, st_nlink, st_uid, st_gid;
            std::uint64_t st_rdev, pad1_;
            std::int64_t st_size;
            std::int32_t st_blksize, pad2_;
            std::int64_t st_blocks;
            std::int64_t atime, atime_ns, mtime, mtime_ns, ctime, ctime_ns;
            std::uint32_t unused_[2];
        } st{};
        static_assert(sizeof(StatGeneric) == kStatGeneric.size);
        static_assert(offsetof(StatGeneric, st_mode) == kStatGeneric.mode);
        static_assert(offsetof(StatGeneric, st_uid) == kStatGeneric.uid);
        st.st_dev = h.dev; st.st_ino = h.ino;
        st.st_nlink = static_cast<std::uint32_t>(h.nlink);
        st.st_mode = h.mode; st.st_rdev = h.rdev;
        st.st_uid = h.uid; st.st_gid = h.gid;
        st.st_size = static_cast<std::int64_t>(h.size);
        st.st_blksize = static_cast<std::int32_t>(h.blksize);
        st.st_blocks = h.blocks;
        st.mtime = m.sec;  st.mtime_ns = m.nsec;
        st.atime = at.sec; st.atime_ns = at.nsec;
        st.ctime = c.sec;  st.ctime_ns = c.nsec;
        return bytes(st);
    }
    struct Stat64 {
        std::uint64_t st_dev, st_ino, st_nlink;
        std::uint32_t st_mode, st_uid, st_gid, pad0_;
        std::uint64_t st_rdev;
        std::int64_t st_size, st_blksize, st_blocks;
        std::int64_t atime, atime_ns, mtime, mtime_ns, ctime, ctime_ns;
        std::int64_t reserved_[3];
    } st{};
    static_assert(sizeof(Stat64) == kStatX86_64.size);
    static_assert(offsetof(Stat64, st_mode) == kStatX86_64.mode);
    static_assert(offsetof(Stat64, st_uid) == kStatX86_64.uid);
    st.st_dev = h.dev; st.st_ino = h.ino; st.st_nlink = h.nlink;
    st.st_mode = h.mode; st.st_uid = h.uid; st.st_gid = h.gid;
    st.st_rdev = h.rdev;
    st.st_size = static_cast<std::int64_t>(h.size);
    st.st_blksize = h.blksize;
    st.st_blocks = h.blocks;
    st.mtime = m.sec;  st.mtime_ns = m.nsec;
    st.atime = at.sec; st.atime_ns = at.nsec;
    st.ctime = c.sec;  st.ctime_ns = c.nsec;
    return bytes(st);
}

// What statx reports about the MOUNT, which only the namespace knows. A
// kernel-less backend's own statx leaves it unknown; the dispatcher fills it.
struct StatxMount {
    bool known{false};
    std::uint64_t id{0};
    bool root{false};
    bool unique{false};   // the id is the 64-bit one, STATX_MNT_ID_UNIQUE
    std::uint32_t flags{0};   // immutable 0x10, append-only 0x20 (chattr's bits)
};

// `struct statx` (arch-independent, 256 bytes).
[[nodiscard]] inline std::vector<std::byte> encode_statx(const StatFields& h,
                                                        const StatxMount& mnt = {}) {
    struct Statx {
        std::uint32_t stx_mask, stx_blksize;
        std::uint64_t stx_attributes;
        std::uint32_t stx_nlink, stx_uid, stx_gid;
        std::uint16_t stx_mode; std::uint16_t spare0_[1];
        std::uint64_t stx_ino, stx_size, stx_blocks, stx_attributes_mask;
        struct Ts { std::int64_t tv_sec; std::uint32_t tv_nsec; std::int32_t pad_; }
            stx_atime, stx_btime, stx_ctime, stx_mtime;
        std::uint32_t stx_rdev_major, stx_rdev_minor, stx_dev_major, stx_dev_minor;
        std::uint64_t stx_mnt_id, spare2_;
        std::uint64_t spare3_[12];
    } sx{};
    static_assert(sizeof(Statx) == kStatx.size);
    static_assert(offsetof(Statx, stx_mode) == kStatx.mode);
    static_assert(offsetof(Statx, stx_uid) == kStatx.uid);
    constexpr std::uint32_t kBasicStats = 0x7ff;   // STATX_BASIC_STATS
    sx.stx_mask    = kBasicStats;
    sx.stx_blksize = static_cast<std::uint32_t>(h.blksize);
    sx.stx_nlink   = static_cast<std::uint32_t>(h.nlink);
    // uid/gid: a host file's stay 0 here and the dispatcher's scrub overlays
    // them; a virtual node's come from its producer.
    sx.stx_uid     = h.uid;
    sx.stx_gid     = h.gid;
    sx.stx_mode    = static_cast<std::uint16_t>(h.mode);
    sx.stx_ino     = h.ino;
    sx.stx_size    = h.size;
    sx.stx_blocks  = static_cast<std::uint64_t>(h.blocks);
    auto ts = [](std::int64_t ns) {
        const auto t = split_ns(ns);
        return Statx::Ts{t.sec, static_cast<std::uint32_t>(t.nsec), 0};
    };
    sx.stx_mtime = ts(h.mtime_ns);
    sx.stx_atime = ts(h.atime_ns);
    sx.stx_ctime = ts(h.ctime_ns);
    sx.stx_btime = sx.stx_ctime;
    sx.stx_rdev_major = dev_major(h.rdev);
    sx.stx_rdev_minor = dev_minor(h.rdev);
    sx.stx_dev_major  = dev_major(h.dev);
    sx.stx_dev_minor  = dev_minor(h.dev);
    // Mount id and mount-root. systemd's path walk (libudev, so lsusb)
    // demands STATX_MNT_ID back and gave up at "/" when the mask lacked it.
    if (mnt.known) {
        constexpr std::uint32_t kMntId = 0x1000, kMntIdUnique = 0x4000;
        constexpr std::uint64_t kMountRoot = 0x2000;
        sx.stx_mask |= mnt.unique ? kMntIdUnique : kMntId;
        sx.stx_mnt_id = mnt.id;
        sx.stx_attributes_mask |= kMountRoot | 0x30;
        sx.stx_attributes |= mnt.flags;
        if (mnt.root) sx.stx_attributes |= kMountRoot;
    }
    std::vector<std::byte> out(sizeof sx);
    std::memcpy(out.data(), &sx, sizeof sx);
    return out;
}

} // namespace lx::abi::wire
