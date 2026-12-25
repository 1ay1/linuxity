// linuxity/runtime/linux/dso_patch.hpp
//
// Rewriting a library ahead of time, so that its syscalls reach the in-guest
// handler from the first one a process makes.
//
// WHY. The handler (inguest.hpp) is reached through a syscall site the
// supervisor patches once the site has trapped a few times, in a process
// that has made a few dozen calls. A process that lives for a millisecond
// never gets there: `sh -c true` made fifteen trapped calls, start to end,
// and exec throws the patches away with the old image. Most of what a short
// process calls is the dynamic loader and libc, and those are the same two
// files every time. So they are rewritten once, on disk:
//
//   * every `mov $nr,%eax; syscall` (and the other shapes inguest.hpp moves)
//     has its mov replaced by a jump to a stub;
//   * the stubs sit in a segment appended to the file, with the start-up
//     code that maps the handler's region (src/inguest/entry_x86_64.S,
//     lx_ig_boot) the first time one of them runs;
//   * the region is always at LX_IG_FIXED_BASE, so the loader's copy and
//     libc's find the same one.
//
// The copy lives in a cache directory keyed by the original's identity, and
// goes in wherever the original would be MAPPED: as the interpreter of an
// exec, and for a file the loader opens. Nothing that reads the file sees it.
// The pages are the page cache's own, shared by every process: no process
// pays for a patch.
//
// WHAT IS A SITE. Found by its bytes, not by disassembly, so only shapes
// that can't be the tail of some other instruction are taken:
//   b8 imm32            mov $nr,%eax with nr a plausible syscall number
//   4c 89 5c 24 08      mov %r11,8(%rsp)
//   4c 8b 4c 24 08      mov 8(%rsp),%r9
//   48 8b 44 24 d8      mov d8(%rsp),%rax
//   bf|be|ba imm32      mov $imm,%edi|%esi|%edx with imm a signed byte's worth
// each directly before 0f 05. A b8 (or bf, be, ba) can also be the last
// displacement byte of `movl $imm32,d8(%reg)` and its kin, or follow a REX or
// operand prefix (41 ba is mov to r10d): those are left alone. A larger
// immediate to edi/esi/edx can be `mov d32(%reg),%edi` and is left alone too.
// What is left alone traps as before; inguest.hpp may still patch it at run
// time, when the trap shows what the instruction really was.
#pragma once

#if defined(__linux__) && defined(__x86_64__)

#include "linuxity/runtime/linux/inguest_abi.h"

#include <dirent.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace lx::runtime::dso {

// A rewritten copy on disk. An empty path: the original has no site.
struct Copy {
    std::string path;
    std::uint64_t dev{0}, ino{0};
};
// The file a copy was made from, as it was then.
struct Origin {
    std::string path;
    std::uint64_t dev{0}, ino{0}, size{0};
};

inline constexpr std::size_t kStubLen = 104;
// Which calls rewrite() finds and what it makes of them: raise it when
// either changes, so copies made before are not used.
inline constexpr std::uint64_t kRewriter = 1;
// A stub changes no flag before the syscall it may fall back to (the kernel
// keeps them across a syscall, so the stub does too): it branches on rcx,
// which a syscall clobbers anyway.

// The length of a register clear (`xor %edi,%edi`) that ends at `sys`, else 0.
// Compilers put one between the call's number and the syscall.
[[nodiscard]] inline std::size_t clear_before(const unsigned char* sys) {
    const unsigned char m = sys[-1];
    if (sys[-2] != 0x31 || m < 0xc0 || ((m >> 3) & 7) != (m & 7)) return 0;
    return sys[-3] == 0x45 ? 3 : 2;   // %r8d and up
}

// `b`: the five bytes before a `syscall` (or before `gap` bytes that clear a
// register, and then it), with at least three more before them readable.
// `nr`: the call's number where the site says it, else ~0.
[[nodiscard]] inline bool static_site(const unsigned char* b, std::uint32_t& nr, std::size_t gap = 0) {
    nr = ~0u;
    if (b[5 + gap] != 0x0f || b[6 + gap] != 0x05) return false;
    if (gap && b[0] != 0xb8) return false;
    const unsigned char p1 = b[-1], p2 = b[-2], p3 = b[-3];
    // a prefix before it makes it another instruction (41 ba: mov to r10d)
    static constexpr unsigned char kPrefixes[] = {0x66, 0x67, 0xf0, 0xf2, 0xf3, 0x2e, 0x36, 0x3e, 0x26, 0x64, 0x65};
    for (const unsigned char x : kPrefixes)
        if (p1 == x) return false;
    static constexpr unsigned char kR11[] = {0x4c, 0x89, 0x5c, 0x24, 0x08};
    static constexpr unsigned char kR9[] = {0x4c, 0x8b, 0x4c, 0x24, 0x08};
    if (std::memcmp(b, kR11, 5) == 0 || std::memcmp(b, kR9, 5) == 0) return true;
    if (b[0] == 0x48 && b[1] == 0x8b && b[2] == 0x44 && b[3] == 0x24) return b[4] < 0x80;
    std::uint32_t imm;
    std::memcpy(&imm, b + 1, 4);
    if (b[0] == 0xb8) {
        if (imm >= 0x400) return false;
        nr = imm;
    } else if (b[0] == 0xbf || b[0] == 0xbe || b[0] == 0xba) {
        const auto s = static_cast<std::int32_t>(imm);
        if (s < -128 || s > 127) return false;
    } else {
        return false;
    }
    if (p1 >= 0x40 && p1 <= 0x4f) return false;                       // REX
    // The byte may be the end of the instruction before, and the four after
    // it that instruction's immediate:  movl $imm32,d8(%reg)  and its kin.
    const auto imm_op = [](unsigned char o) { return o == 0xc7 || o == 0x81 || o == 0x69 || o == 0xf7; };
    if (imm_op(p2) && (p1 & 0xc0) == 0x40 && (p1 & 7) != 4) return false;   // op modrm d8 imm32
    if (imm_op(p3) && (p2 & 0xc7) == 0x44) return false;                    // op modrm sib d8 imm32
    // Or its ModRM or SIB byte, and the four after it a displacement:
    //   8b b8 d32      mov d32(%rax),%edi
    //   8b 84 b8 d32   mov d32(%rax,%rdi,4),%eax
    // An assembler writes a displacement that fits a byte as one, so this
    // reading needs the value to be 128 or more.
    if (b[0] == 0xb8 && imm >= 0x80) {
        static constexpr unsigned char kModrmOps[] = {
            0x01, 0x03, 0x09, 0x0b, 0x11, 0x13, 0x19, 0x1b, 0x21, 0x23, 0x29, 0x2b, 0x31, 0x33, 0x39, 0x3b,
            0x63, 0x85, 0x87, 0x89, 0x8b, 0x8d, 0xf7, 0xd1, 0xd3, 0xff};
        for (const unsigned char x : kModrmOps)
            if (p1 == x) return false;
        if (p2 >= 0x40 && p2 <= 0x4f && (p1 == 0x84 || p1 == 0x86 || p1 == 0x88 || p1 == 0x8a)) return false;
        if (p2 == 0x0f) return false;                                  // a two-byte opcode
        if (p3 == 0x0f && (p2 == 0x38 || p2 == 0x3a)) return false;    // a three-byte one
        if ((p1 & 0xc7) == 0x84) return false;                         // ModRM with a SIB and d32
    }
    return true;
}

namespace detail {
struct Ehdr {
    unsigned char ident[16];
    std::uint16_t type, machine;
    std::uint32_t version;
    std::uint64_t entry, phoff, shoff;
    std::uint32_t flags;
    std::uint16_t ehsize, phentsize, phnum, shentsize, shnum, shstrndx;
};
struct Phdr {
    std::uint32_t type, flags;
    std::uint64_t offset, vaddr, paddr, filesz, memsz, align;
};
static_assert(sizeof(Ehdr) == 64 && sizeof(Phdr) == 56);
inline constexpr std::uint32_t kLoad = 1, kPhdr = 6;
inline std::uint64_t up(std::uint64_t v, std::uint64_t a) { return (v + a - 1) & ~(a - 1); }
inline void put32(std::vector<unsigned char>& s, std::size_t at, std::int64_t v) {
    const auto x = static_cast<std::uint32_t>(static_cast<std::int32_t>(v));
    std::memcpy(s.data() + at, &x, 4);
}
inline bool fits32(std::int64_t v) { return v > -0x7ff00000LL && v < 0x7ff00000LL; }
}  // namespace detail

// What rewrite() made: `image` is the original with its sites patched (and
// its header pointing at the new program headers), `tail` goes at file
// offset `tail_off`.
struct Rewritten {
    std::vector<unsigned char> tail;
    std::uint64_t tail_off{0};
    std::size_t sites{0};
};

// Rewrite the ELF in `image` in place. `boot` is the start-up code, `loader`
// says the file is a dynamic loader (its opens are of things it maps), and
// `wants` which calls are worth a stub (a site that names another is left).
// False: not a file to rewrite, `image` untouched. True with sites == 0:
// nothing in it to rewrite, `image` untouched.
[[nodiscard]] inline bool rewrite(std::vector<unsigned char>& image, std::span<const unsigned char> boot,
                                  bool loader, bool (*wants)(std::uint32_t), Rewritten& out) {
    using namespace detail;
    if (image.size() < sizeof(Ehdr) || boot.empty()) return false;
    Ehdr eh;
    std::memcpy(&eh, image.data(), sizeof eh);
    if (std::memcmp(eh.ident, "\177ELF", 4) != 0 || eh.ident[4] != 2 || eh.ident[5] != 1) return false;
    if (eh.machine != 62 || (eh.type != 2 && eh.type != 3)) return false;   // x86-64, EXEC or DYN
    if (eh.phentsize != sizeof(Phdr) || eh.phnum == 0 || eh.phnum > 64) return false;
    if (eh.phoff > image.size() || eh.phoff + std::uint64_t{eh.phnum} * sizeof(Phdr) > image.size()) return false;
    std::vector<Phdr> ph(eh.phnum);
    std::memcpy(ph.data(), image.data() + eh.phoff, ph.size() * sizeof(Phdr));

    const Phdr* first = nullptr;
    std::uint64_t mem_end = 0;
    for (const Phdr& p : ph) {
        if (p.type != kLoad) continue;
        if (p.offset > image.size() || p.filesz > image.size() - p.offset || p.memsz < p.filesz) return false;
        if (!first) first = &p;
        if (p.vaddr + p.memsz > mem_end) mem_end = p.vaddr + p.memsz;
    }
    // the header must be mapped where the file says: base + e_phoff is how
    // a loader finds its own program headers
    if (!first || first->offset != 0) return false;
    const std::uint64_t delta = first->vaddr;

    // the sites, as (file offset, address), and the bytes between the moved
    // instruction and its syscall
    struct Site { std::uint64_t off, addr; std::size_t gap; };
    std::vector<Site> sites;
    for (const Phdr& p : ph) {
        if (p.type != kLoad || !(p.flags & 1)) continue;
        const unsigned char* d = image.data();
        std::uint64_t at = p.offset + 11, end = p.offset + p.filesz, last = 0;
        while (at + 2 <= end) {
            const void* hit = std::memchr(d + at, 0x0f, end - at - 1);
            if (!hit) break;
            const std::uint64_t j = static_cast<std::uint64_t>(static_cast<const unsigned char*>(hit) - d);
            at = j + 1;
            if (d[j + 1] != 0x05) continue;
            std::uint32_t nr = 0;
            std::size_t gap = 0;
            if (j - 5 < last) continue;
            if (!static_site(d + j - 5, nr)) {
                gap = clear_before(d + j);
                if (!gap || j - 5 - gap < last || !static_site(d + j - 5 - gap, nr, gap)) continue;
            }
            if (nr != ~0u && wants && !wants(nr)) continue;
            sites.push_back({j - 5 - gap, p.vaddr + (j - 5 - gap - p.offset), gap});
            last = j + 2;
        }
    }
    out.sites = sites.size();
    if (sites.empty()) return true;

    // the new segments: [program headers][start-up code][stubs], then one
    // writable page (the state word)
    const std::uint64_t v = up(std::max(mem_end, image.size() + delta), 0x1000);
    const std::uint64_t f = v - delta;
    const std::size_t phsz = (ph.size() + 2) * sizeof(Phdr);
    const std::size_t boot_at = up(phsz, 16);
    const std::size_t stubs_at = up(boot_at + boot.size(), 16);
    const std::size_t code_len = up(stubs_at + sites.size() * kStubLen, 0x1000);
    const std::uint64_t state = v + code_len;
    std::vector<unsigned char>& t = out.tail;
    t.assign(code_len + 0x1000, 0xcc);
    std::memset(t.data() + code_len, 0, 0x1000);
    std::memcpy(t.data() + boot_at, boot.data(), boot.size());
    const std::uint64_t entry = LX_IG_FIXED_BASE + LX_IG_ENTRY_OFF;
    for (std::size_t i = 0; i < sites.size(); ++i) {
        const std::size_t o = stubs_at + i * kStubLen;
        std::uint64_t s = v + o;                       // the stub's address
        const std::uint64_t site = sites[i].addr;
        const std::uint64_t sys = site + 5 + sites[i].gap;
        unsigned char* c = t.data() + o;
        std::memcpy(c, image.data() + sites[i].off, 5 + sites[i].gap);  // the moved instructions
        // (offsets as with no gap: `c` and `s` move past it below)
        static constexpr unsigned char kBody[] = {
            0x8b, 0x0d, 0, 0, 0, 0,                                     //  5: mov state(%rip),%ecx
            0x8d, 0x49, 0xff,                                           // 11: lea -1(%rcx),%ecx
            0xe3, 57 - 16,                                              // 14: jrcxz fast (state 1)
            0x48, 0x8d, 0x64, 0x24, 0x80,                               // 16: lea -128(%rsp),%rsp
            0x4c, 0x8d, 0x1d, 0, 0, 0, 0,                               // 21: lea state(%rip),%r11
            0xe8, 0, 0, 0, 0,                                           // 28: call boot
            0x48, 0x8d, 0xa4, 0x24, 0x80, 0x00, 0x00, 0x00,             // 33: lea 128(%rsp),%rsp
            0x8b, 0x0d, 0, 0, 0, 0,                                     // 41: mov state(%rip),%ecx
            0x8d, 0x49, 0xff,                                           // 47: lea -1(%rcx),%ecx
            0xe3, 57 - 52,                                              // 50: jrcxz fast
            0xe9, 0, 0, 0, 0,                                           // 52: jmp to the syscall
            0x48, 0x8d, 0x64, 0x24, 0x80,                               // 57: fast: lea -128(%rsp),%rsp
            0xb9, 0, 0, 0, 0,                                           // 62: mov $flags,%ecx
            0x49, 0xbb, 0, 0, 0, 0, 0, 0, 0, 0,                         // 67: movabs $entry,%r11
            0x41, 0xff, 0xd3,                                           // 77: call *%r11
            0x48, 0x8d, 0xa4, 0x24, 0x80, 0x00, 0x00, 0x00,             // 80: lea 128(%rsp),%rsp
            0xe3, 95 - 90,                                              // 88: jrcxz 95 (not answered)
            0xe9, 0, 0, 0, 0,                                           // 90: jmp after the syscall
            0xe9, 0, 0, 0, 0,                                           // 95: jmp to the syscall
        };
        static_assert(5 + sizeof kBody == 100 && kStubLen >= 100 + 3 /*the longest gap*/);
        c += sites[i].gap;
        s += sites[i].gap;
        std::memcpy(c + 5, kBody, sizeof kBody);
        const auto rel = [&](std::size_t field, std::size_t next, std::uint64_t target) {
            const std::int64_t d = static_cast<std::int64_t>(target) - static_cast<std::int64_t>(s + next);
            const auto x = static_cast<std::uint32_t>(static_cast<std::int32_t>(d));
            std::memcpy(c + field, &x, 4);
            return fits32(d);
        };
        const std::uint32_t flags = loader ? LX_IG_SITE_LOADER : 0u;
        std::memcpy(c + 63, &flags, 4);
        std::memcpy(c + 69, &entry, 8);
        const bool ok = rel(7, 11, state) && rel(24, 28, state) && rel(29, 33, v + boot_at) &&
                        rel(43, 47, state) && rel(53, 57, sys) && rel(91, 95, sys + 2) &&
                        rel(96, 100, sys);
        if (!ok || !fits32(static_cast<std::int64_t>(v + o) - static_cast<std::int64_t>(site + 5))) return false;
    }
    // patch the sites
    for (std::size_t i = 0; i < sites.size(); ++i) {
        const std::uint64_t s = v + stubs_at + i * kStubLen;
        image[sites[i].off] = 0xe9;
        put32(image, sites[i].off + 1, static_cast<std::int64_t>(s) - static_cast<std::int64_t>(sites[i].addr + 5));
    }
    // the program headers, in the new segment
    for (Phdr& p : ph)
        if (p.type == kPhdr) { p.offset = f; p.vaddr = p.paddr = v; p.filesz = p.memsz = phsz; }
    ph.push_back({kLoad, 5 /*R+X*/, f, v, v, code_len, code_len, 0x1000});
    ph.push_back({kLoad, 6 /*R+W*/, f + code_len, state, state, 0x1000, 0x1000, 0x1000});
    std::memcpy(t.data(), ph.data(), ph.size() * sizeof(Phdr));
    eh.phoff = f;
    eh.phnum = static_cast<std::uint16_t>(ph.size());
    std::memcpy(image.data(), &eh, sizeof eh);
    out.tail_off = f;
    return true;
}

// The copies, made on demand and kept in a directory of the user's cache.
class Cache {
public:
    // Which calls get a stub. Part of every copy's identity.
    void set_wants(bool (*wants)(std::uint32_t)) {
        wants_ = wants;
        wants_digest_ = 1469598103934665603ULL;
        for (std::uint32_t nr = 0; nr < 0x400; ++nr) {
            wants_digest_ ^= wants && wants(nr) ? nr + 1 : 0;
            wants_digest_ *= 1099511628211ULL;
        }
    }

    // The rewritten copy of host file `path` (`st` is its stat): null when
    // there is none to be had, a Copy with an empty path when the file has
    // nothing to rewrite.
    [[nodiscard]] const Copy* get(const std::string& path, const struct ::stat& st,
                                  std::span<const unsigned char> boot) {
        if (!usable() || !S_ISREG(st.st_mode) || st.st_size < 64 || st.st_size > (512ll << 20)) return nullptr;
        const std::string_view name = base_of(path);
        // Libraries and loaders: what every process maps. A program's own
        // few sites are left to be patched as they trap (and a build tree's
        // programs would fill the cache with files run once).
        if (name.find(".so") == std::string_view::npos && !name.starts_with("ld-")) return &none_;
        // musl's loader is its libc: every open the program makes comes from
        // it, so its opens can't be taken for a loader's.
        const bool loader = name.starts_with("ld-linux") || name.starts_with("ld64.so") ||
                            name.starts_with("ld-2.");
        if (boot.data() != boot_seen_) {
            boot_seen_ = boot.data();
            boot_digest_ = 1469598103934665603ULL;
            for (const unsigned char c : boot) { boot_digest_ ^= c; boot_digest_ *= 1099511628211ULL; }
        }
        const std::uint64_t key = key_of(st, loader) ^ wants_digest_ ^ (boot_digest_ << 1) ^ (kRewriter << 56);
        if (auto it = known_.find(key); it != known_.end()) return it->second.failed ? nullptr : &it->second.copy;
        Entry& e = known_[key];
        char hex[24];
        std::snprintf(hex, sizeof hex, "%016llx", static_cast<unsigned long long>(key));
        const std::string dir = dir_ + "/" + hex;
        const std::string file = dir + "/" + std::string{name};
        struct ::stat cs{};
        if (::stat(file.c_str(), &cs) == 0 && S_ISREG(cs.st_mode)) {
            e.copy = {file, cs.st_dev, cs.st_ino};
            used(file, cs);
        } else if (::stat((dir + ".none").c_str(), &cs) == 0) {
            used(dir + ".none", cs);
            return &e.copy;
        } else if (!build(path, st, boot, loader, dir, file, e)) {
            e.failed = true;
            return nullptr;
        }
        if (!e.copy.path.empty()) {
            origin_[file] = {path, static_cast<std::uint64_t>(st.st_dev), static_cast<std::uint64_t>(st.st_ino),
                             static_cast<std::uint64_t>(st.st_size)};
            by_id_[e.copy.ino] = {e.copy.dev, path};
        }
        return &e.copy;
    }
    // The file a copy was made from, for whoever shows the guest its maps.
    [[nodiscard]] const Origin* original(const std::string& copy) const {
        const auto it = origin_.find(copy);
        return it == origin_.end() ? nullptr : &it->second;
    }
    [[nodiscard]] const std::string& dir() const noexcept { return dir_; }
    [[nodiscard]] bool any() const noexcept { return !origin_.empty(); }
    // The file whose rewritten copy is file (dev, ino), or null.
    [[nodiscard]] const std::string* original_of(std::uint64_t dev, std::uint64_t ino) const {
        const auto it = by_id_.find(ino);
        return it != by_id_.end() && it->second.first == dev ? &it->second.second : nullptr;
    }
    // A copy went missing (someone cleared the cache): make them again.
    void forget_all() { known_.clear(); }

    // Is there a directory to keep copies in, whose files may be mapped
    // executable? Asked once.
    [[nodiscard]] bool usable() {
        if (checked_) return ok_;
        checked_ = true;
        if (const char* off = std::getenv("LINUXITY_NO_DSO_PATCH"); off && *off) return false;
        if (const char* d = std::getenv("LINUXITY_DSO_CACHE"); d && *d) dir_ = d;
        else if (const char* x = std::getenv("XDG_CACHE_HOME"); x && *x == '/') dir_ = std::string{x} + "/linuxity/dso";
        else if (const char* h = std::getenv("HOME"); h && *h == '/') dir_ = std::string{h} + "/.cache/linuxity/dso";
        else return false;
        mkdirs(dir_);
        // a noexec mount would fail every mapping of a copy
        const std::string probe = dir_ + "/.probe-" + std::to_string(::getpid());
        const int fd = ::open(probe.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0700);
        if (fd < 0) return false;
        bool good = ::ftruncate(fd, 4096) == 0;
        if (good) {
            void* m = ::mmap(nullptr, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
            good = m != MAP_FAILED;
            if (good) ::munmap(m, 4096);
        }
        ::close(fd);
        ::unlink(probe.c_str());
        if (good) sweep();
        return ok_ = good;
    }

private:
    // A copy's own mtime says when it was last of use (to the day): a
    // library that was upgraded, or a linuxity that was, leaves copies
    // nobody will ask for again, and sweep() drops them after a month.
    static constexpr ::time_t kDay = 86400, kKeep = 30 * kDay;
    static void used(const std::string& path, const struct ::stat& st) {
        if (::time(nullptr) - st.st_mtime > kDay) (void)::utimensat(AT_FDCWD, path.c_str(), nullptr, 0);
    }
    void sweep() const {
        const std::string stamp = dir_ + "/.swept";
        const ::time_t now = ::time(nullptr);
        struct ::stat ss{};
        if (::stat(stamp.c_str(), &ss) == 0 && now - ss.st_mtime < kDay) return;
        if (const int fd = ::open(stamp.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0600); fd >= 0) {
            (void)::futimens(fd, nullptr);
            ::close(fd);
        }
        ::DIR* d = ::opendir(dir_.c_str());
        if (!d) return;
        while (const ::dirent* de = ::readdir(d)) {
            if (de->d_name[0] == '.') continue;
            const std::string path = dir_ + "/" + de->d_name;
            struct ::stat st{};
            if (::lstat(path.c_str(), &st) != 0) continue;
            if (!S_ISDIR(st.st_mode)) {
                if (now - st.st_mtime > kKeep) (void)::unlink(path.c_str());
                continue;
            }
            // one copy to a directory
            std::vector<std::string> inside;
            ::time_t newest = 0;
            if (::DIR* sub = ::opendir(path.c_str())) {
                while (const ::dirent* se = ::readdir(sub)) {
                    if (!std::strcmp(se->d_name, ".") || !std::strcmp(se->d_name, "..")) continue;
                    inside.push_back(path + "/" + se->d_name);
                    struct ::stat fs{};
                    if (::lstat(inside.back().c_str(), &fs) == 0 && fs.st_mtime > newest) newest = fs.st_mtime;
                }
                ::closedir(sub);
            }
            if (inside.empty()) newest = st.st_mtime;
            if (now - newest <= kKeep) continue;
            for (const auto& f : inside) (void)::unlink(f.c_str());
            (void)::rmdir(path.c_str());
        }
        ::closedir(d);
    }

    struct Entry { Copy copy; bool failed{false}; };
    std::unordered_map<std::uint64_t, Entry> known_;
    std::unordered_map<std::string, Origin> origin_;
    std::unordered_map<std::uint64_t, std::pair<std::uint64_t, std::string>> by_id_;   // copy ino -> (dev, original)
    std::string dir_;
    Copy none_;
    bool (*wants_)(std::uint32_t){nullptr};
    std::uint64_t wants_digest_{0};
    const unsigned char* boot_seen_{nullptr};
    std::uint64_t boot_digest_{0};
    bool checked_{false}, ok_{false};

    static std::string_view base_of(const std::string& p) {
        const std::size_t cut = p.rfind('/');
        return cut == std::string::npos ? std::string_view{p} : std::string_view{p}.substr(cut + 1);
    }
    static void mkdirs(const std::string& d) {
        for (std::size_t i = 1; i <= d.size(); ++i)
            if (i == d.size() || d[i] == '/') (void)::mkdir(d.substr(0, i).c_str(), 0700);
    }
    static std::uint64_t key_of(const struct ::stat& st, bool loader) {
        std::uint64_t h = 1469598103934665603ULL;
        const auto mix = [&](std::uint64_t v) {
            for (int i = 0; i < 8; ++i) { h ^= (v >> (8 * i)) & 0xff; h *= 1099511628211ULL; }
        };
        mix(st.st_dev); mix(st.st_ino); mix(static_cast<std::uint64_t>(st.st_size));
        mix(static_cast<std::uint64_t>(st.st_mtim.tv_sec)); mix(static_cast<std::uint64_t>(st.st_mtim.tv_nsec));
        mix(static_cast<std::uint64_t>(st.st_ctim.tv_sec)); mix(static_cast<std::uint64_t>(st.st_ctim.tv_nsec));
        mix(LX_IG_STUB_ABI); mix(LX_IG_FIXED_BASE); mix(loader ? 1 : 0); mix(kStubLen);
        return h;
    }
    static bool write_all(int fd, const unsigned char* p, std::size_t n, off_t at) {
        while (n) {
            const ssize_t w = ::pwrite(fd, p, n, at);
            if (w <= 0) return false;
            p += w; n -= static_cast<std::size_t>(w); at += w;
        }
        return true;
    }
    bool build(const std::string& path, const struct ::stat& st, std::span<const unsigned char> boot, bool loader,
               const std::string& dir, const std::string& file, Entry& e) {
        const int in = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
        if (in < 0) return false;
        unsigned char head[64];
        if (::pread(in, head, sizeof head, 0) != static_cast<ssize_t>(sizeof head) ||
            std::memcmp(head, "\177ELF", 4) != 0) {
            ::close(in);
            return true;   // not a program: nothing to rewrite (and not worth a file to say so)
        }
        std::vector<unsigned char> image(static_cast<std::size_t>(st.st_size));
        std::size_t got = 0;
        while (got < image.size()) {
            const ssize_t r = ::pread(in, image.data() + got, image.size() - got, static_cast<off_t>(got));
            if (r <= 0) break;
            got += static_cast<std::size_t>(r);
        }
        ::close(in);
        if (got != image.size()) return false;
        Rewritten rw;
        if (!rewrite(image, boot, loader, wants_, rw)) return true;   // not ours to rewrite: use it as it is
        if (rw.sites == 0) {
            const int fd = ::open((dir + ".none").c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
            if (fd >= 0) ::close(fd);
            return true;
        }
        (void)::mkdir(dir.c_str(), 0700);
        const std::string tmp = file + ".tmp" + std::to_string(::getpid());
        const int fd = ::open(tmp.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0755);
        if (fd < 0) return false;
        const bool good = write_all(fd, image.data(), image.size(), 0) &&
                          write_all(fd, rw.tail.data(), rw.tail.size(), static_cast<off_t>(rw.tail_off)) &&
                          ::fchmod(fd, 0755) == 0;
        ::close(fd);
        struct ::stat cs{};
        if (!good || ::rename(tmp.c_str(), file.c_str()) != 0 || ::stat(file.c_str(), &cs) != 0) {
            ::unlink(tmp.c_str());
            return false;
        }
        e.copy = {file, cs.st_dev, cs.st_ino};
        return true;
    }
};

}  // namespace lx::runtime::dso

#endif
