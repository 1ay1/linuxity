// linuxity/runtime/windows/load.hpp
//
// Load a Linux x86-64 ELF into a guest address space and build its stack.
//
// The portable loader (loader/loader.hpp) writes through mm::AddressSpace<H>,
// which allocates host memory per region. This backend owns the guest's
// address space through WhpMm, so a segment is mapped the way the guest's own
// mmap would map it -- frames from the allocator, PTEs with the ELF's
// permissions -- and filled through the same faulting view the syscall layer
// copies through. One path for "put bytes in guest memory", not two.
//
// WHAT DIFFERS FROM THE ARM64 (HVF) LOADER, and why each matters:
//
//   PAGE TABLES. x86-64 long mode REQUIRES paging, so every segment is
//   ENTERED into the page tables with its real permissions.
//
//   W^X. Segments are mapped writable only while being filled, then dropped
//   to the ELF's own protection with the guest's mprotect path, so a PT_LOAD
//   without PF_W is read-only and one without PF_X is NX.
//
//   NO I-CACHE FLUSH. x86-64's instruction cache is coherent with stores.
//
//   AT_PLATFORM / AT_HWCAP. "x86_64", and HWCAP 0: glibc's ifunc resolvers
//   read CPUID on x86-64, not AT_HWCAP.
#pragma once

#if defined(_WIN32) && (defined(_M_X64) || defined(__x86_64__))

#include "linuxity/abi/result.hpp"
#include "linuxity/abi/wire/mmap.hpp"
#include "linuxity/loader/elf.hpp"
#include "linuxity/runtime/windows/mm.hpp"
#include "linuxity/runtime/windows/vm.hpp"
#include "linuxity/runtime/windows/win32.hpp"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace lx::runtime {

// Where things live in the guest's VIRTUAL address space -- Linux's own
// x86-64 layout with randomization off, so a guest sees the addresses it
// would see under `setarch -R`: the PIE at ELF_ET_DYN_BASE, the stack just
// under the top of the lower half, the mmap arena growing down from beneath
// the stack gap, ld.so placed by that arena like any other mapping.
//
// Guest RAM is only the physical POOL these are backed from. The layout used
// to be carved out of RAM itself (the loader identity-mapped), which made
// every address depend on the RAM size and ld.so's placement eat the pool.
struct WhpLayout {
    static constexpr std::uint64_t pie_base   = 0x5555'5555'4000ull;
    static constexpr std::uint64_t stack_top  = 0x7fff'ffff'f000ull;
    static constexpr std::uint64_t stack_size = 8ull << 20;          // RLIMIT_STACK
    // The gap Linux leaves between the stack and mmap_base (128 MiB minimum).
    static constexpr std::uint64_t stack_gap  = 128ull << 20;
    static constexpr std::uint64_t mmap_top   = stack_top - stack_gap;
    // The smallest physical pool a dynamically linked program starts in.
    static constexpr std::uint64_t min_ram    = 64ull << 20;
};
static_assert(WhpLayout::pie_base % kPageSize == 0 && WhpLayout::mmap_top % kPageSize == 0);
static_assert(WhpLayout::pie_base < WhpLayout::mmap_top &&
              WhpLayout::mmap_top + WhpLayout::stack_size < WhpLayout::stack_top);

struct WhpImage {
    std::uint64_t entry{};       // e_entry (+ load_bias for a PIE)
    std::uint64_t phdr_addr{};   // guest address of the program headers
    std::uint64_t phnum{}, phent{};
    std::uint64_t image_end{};   // highest mapped vaddr, where brk starts
    std::uint64_t load_bias{};
    struct Segment {
        std::uint64_t begin{}, end{};
        std::uint64_t flags{};   // PF_R/W/X as the ELF declared them
    };
    std::vector<Segment> segments;
};

namespace detail {
[[nodiscard]] inline std::uint64_t linux_prot(std::uint64_t pf) noexcept {
    std::uint64_t p = 0;
    if (pf & loader::kPfR) p |= abi::wire::bits(abi::wire::Prot::read);
    if (pf & loader::kPfW) p |= abi::wire::bits(abi::wire::Prot::write);
    if (pf & loader::kPfX) p |= abi::wire::bits(abi::wire::Prot::exec);
    return p;
}
}  // namespace detail

// Map every PT_LOAD of `host_path` into the address space `mm` manages.
//
// `bias` places an ET_DYN: a nonzero bias is used as given (the program at
// WhpLayout::pie_base); bias 0 asks the mmap arena for a range the size of
// the whole image, the way the kernel places ld.so. An ET_EXEC loads at its
// own p_vaddr.
[[nodiscard]] inline Result<WhpImage> whp_load_elf(WhpMm& mm, const std::string& host_path,
                                                   std::uint64_t bias) {
    std::FILE* f = ::_wfopen(win32::to_win_path(host_path).c_str(), L"rb");
    if (!f) return err<WhpImage>(Errno::enoent);
    struct Closer { std::FILE* f; ~Closer() { std::fclose(f); } } c{f};

    loader::Ehdr eh{};
    if (std::fread(&eh, 1, sizeof eh, f) != sizeof eh)
        return err<WhpImage>(Errno::enoexec);
    if (eh.e_ident[0] != loader::kMag0 || eh.e_ident[1] != loader::kMag1 ||
        eh.e_ident[2] != loader::kMag2 || eh.e_ident[3] != loader::kMag3)
        return err<WhpImage>(Errno::enoexec);
    if (eh.e_ident[4] != loader::kClass64)
        return err<WhpImage>(Errno::enoexec);
    // A foreign-arch ELF cannot run natively -- there is no emulator here, so
    // ENOEXEC is the honest answer rather than a crash at the entry point.
    if (static_cast<loader::EMachine>(eh.e_machine) != loader::EMachine::x86_64)
        return err<WhpImage>(Errno::enoexec);
    if (eh.e_phentsize != sizeof(loader::Phdr) || eh.e_phnum == 0 || eh.e_phnum > 256)
        return err<WhpImage>(Errno::enoexec);

    std::vector<loader::Phdr> phs(eh.e_phnum);
    if (std::fseek(f, static_cast<long>(eh.e_phoff), SEEK_SET) != 0 ||
        std::fread(phs.data(), sizeof(loader::Phdr), phs.size(), f) != phs.size())
        return err<WhpImage>(Errno::enoexec);

    // The image's extent, for placing an ET_DYN as one unit.
    std::uint64_t lo = ~0ull, hi = 0;
    for (const auto& ph : phs) {
        if (static_cast<loader::PType>(ph.p_type) != loader::PType::load) continue;
        lo = std::min(lo, ph.p_vaddr & ~kPageMask);
        hi = std::max(hi, (ph.p_vaddr + ph.p_memsz + kPageMask) & ~kPageMask);
    }
    if (hi <= lo) return err<WhpImage>(Errno::enoexec);

    const bool pie = static_cast<loader::EType>(eh.e_type) == loader::EType::dyn;
    WhpImage img{};
    if (pie) {
        if (bias == 0) {
            // Reserve the whole span from the arena (PROT_NONE, as the kernel
            // does), so the gaps between segments stay unmapped holes that
            // nothing else lands in.
            const std::int64_t at = mm.do_mmap(0, hi - lo, 0,
                                               kMapPrivate | kMapAnonymous, nullptr, 0);
            if (at < 0) return err<WhpImage>(Errno::enomem);
            bias = std::uint64_t(at) - lo;
        }
        img.load_bias = bias;
    }
    img.phnum = eh.e_phnum;
    img.phent = eh.e_phentsize;
    // AT_PHDR must point at the program headers IN GUEST MEMORY. A PT_PHDR
    // names them explicitly; ld.so itself has none, so fall back to locating
    // e_phoff inside the PT_LOAD that covers it.
    img.phdr_addr = img.load_bias + eh.e_phoff;
    bool have_pt_phdr = false;

    auto mem = mm.mem();
    std::vector<std::byte> buf;
    for (const auto& ph : phs) {
        if (static_cast<loader::PType>(ph.p_type) == loader::PType::phdr) {
            img.phdr_addr = img.load_bias + ph.p_vaddr;
            have_pt_phdr = true;
        }
        if (static_cast<loader::PType>(ph.p_type) != loader::PType::load) continue;
        if (!have_pt_phdr && eh.e_phoff >= ph.p_offset &&
            eh.e_phoff < ph.p_offset + ph.p_filesz)
            img.phdr_addr = img.load_bias + ph.p_vaddr + (eh.e_phoff - ph.p_offset);

        const std::uint64_t va  = img.load_bias + ph.p_vaddr;
        const std::uint64_t beg = va & ~kPageMask;
        const std::uint64_t end = (va + ph.p_memsz + kPageMask) & ~kPageMask;

        // Writable while we fill it; the ELF's protection is applied below.
        // Pages come in zeroed as they are touched, so .bss needs no memset.
        mm.adopt(beg, end, GuestProt(unsigned(GuestProt::read) | unsigned(GuestProt::write)),
                 /*anonymous=*/false);
        if (ph.p_filesz) {
            buf.resize(static_cast<std::size_t>(ph.p_filesz));
            if (std::fseek(f, static_cast<long>(ph.p_offset), SEEK_SET) != 0 ||
                std::fread(buf.data(), 1, buf.size(), f) != buf.size())
                return err<WhpImage>(Errno::enoexec);
            if (mem.copy_out(va, buf) != buf.size()) return err<WhpImage>(Errno::enomem);
        }
        if (end > img.image_end) img.image_end = end;
        img.segments.push_back({beg, end, ph.p_flags});
    }

    // Now that the bytes are in place, give each segment its own protection
    // through the guest's mprotect -- the same call ld.so makes on libraries.
    for (const auto& sg : img.segments)
        if (mm.do_mprotect(sg.begin, sg.end - sg.begin, detail::linux_prot(sg.flags)) != 0)
            return err<WhpImage>(Errno::enomem);

    img.entry = img.load_bias + eh.e_entry;
    return ok(img);
}

// Build the System V / Linux x86-64 process startup stack:
//
//    [ argc ][ argv... NULL ][ envp... NULL ][ auxv... AT_NULL ][ strings ]
//
// The ABI requires rsp to be 16-byte aligned AT THE ENTRY POINT, with argc
// at [rsp]. Getting that wrong misaligns every SSE spill in libc's startup
// and crashes in movaps -- which looks like a libc bug, not a loader bug.
//
// The stack is an ordinary anonymous VMA: only the pages the strings and
// vectors land on are backed now; the rest fault in as the guest grows into
// them.
[[nodiscard]] inline Result<std::uint64_t> whp_build_stack(
        WhpMm& mm,
        const WhpImage& img,
        const std::vector<std::string>& argv,
        const std::vector<std::string>& envp,
        std::uint64_t at_base = 0,
        const std::string& execfn = {}) {
    const std::uint64_t top = WhpLayout::stack_top;
    mm.adopt(top - WhpLayout::stack_size, top,
             GuestProt(unsigned(GuestProt::read) | unsigned(GuestProt::write)),
             /*anonymous=*/true);
    auto mem = mm.mem();

    std::uint64_t sp = top;
    bool ok_all = true;
    auto push_bytes = [&](const void* data, std::size_t n) -> std::uint64_t {
        sp -= n;
        sp &= ~std::uint64_t{0xf};
        ok_all = ok_all && mem.copy_out(sp, std::span<const std::byte>{
                               static_cast<const std::byte*>(data), n}) == n;
        return sp;
    };
    auto push_str = [&](const std::string& s) {
        return push_bytes(s.c_str(), s.size() + 1);
    };

    std::vector<std::uint64_t> argp, envp_addr;
    for (const auto& s : envp) envp_addr.push_back(push_str(s));
    for (const auto& s : argv) argp.push_back(push_str(s));
    const std::uint64_t execfn_addr =
        push_str(execfn.empty() ? (argv.empty() ? std::string{} : argv[0]) : execfn);
    const std::uint64_t platform_addr = push_str("x86_64");

    // AT_RANDOM: 16 bytes seeding the stack protector and pointer guard.
    // Real entropy -- a fixed value would make every guest's canary equal.
    unsigned char rnd[16];
    if (!whp_random_bytes(rnd, sizeof rnd))
        return err<std::uint64_t>(Errno::eio);
    const std::uint64_t rnd_addr = push_bytes(rnd, sizeof rnd);

    std::vector<std::uint64_t> v;
    v.push_back(argv.size());
    for (auto a : argp) v.push_back(a);
    v.push_back(0);
    for (auto e : envp_addr) v.push_back(e);
    v.push_back(0);
    auto aux = [&](std::uint64_t t, std::uint64_t val) {
        v.push_back(t); v.push_back(val);
    };
    aux(3,  img.phdr_addr);                    // AT_PHDR
    aux(4,  img.phent);                        // AT_PHENT
    aux(5,  img.phnum);                        // AT_PHNUM
    aux(6,  kPageSize);                        // AT_PAGESZ
    aux(7,  at_base);                          // AT_BASE: the interpreter
    aux(8,  0);                                // AT_FLAGS
    aux(9,  img.entry);                        // AT_ENTRY
    aux(11, 0); aux(12, 0); aux(13, 0); aux(14, 0);  // AT_UID/EUID/GID/EGID
    aux(15, platform_addr);                    // AT_PLATFORM
    aux(16, 0);                                // AT_HWCAP: CPUID on x86-64
    aux(17, 100);                              // AT_CLKTCK
    aux(23, 0);                                // AT_SECURE
    aux(25, rnd_addr);                         // AT_RANDOM
    aux(31, execfn_addr);                      // AT_EXECFN
    aux(0,  0);                                // AT_NULL

    // Align so that AFTER pushing the vector, rsp is 16-byte aligned with
    // argc at [rsp] -- the ABI's entry condition.
    if (v.size() % 2) v.push_back(0);
    sp -= v.size() * 8;
    sp &= ~std::uint64_t{0xf};
    const std::span<const std::byte> words{reinterpret_cast<const std::byte*>(v.data()),
                                           v.size() * 8};
    if (!ok_all || mem.copy_out(sp, words) != words.size())
        return err<std::uint64_t>(Errno::e2big);
    return ok(sp);
}

} // namespace lx::runtime

#endif // _WIN32 && x86-64
