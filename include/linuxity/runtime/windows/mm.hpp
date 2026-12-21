// linuxity/runtime/windows/mm.hpp
//
// The guest's memory syscalls: mmap, munmap, mprotect, brk, mremap.
//
// On the ptrace backend these forward to the host kernel, which owns the
// guest's address space. Here there IS no host kernel for the guest: we own
// its address space, so we must implement them.
//
// Three pieces, and the split matters:
//
//   frame pool      guest-PHYSICAL page allocation, the machine's (vm.hpp),
//                   shared by every process -- the "physical memory" a real
//                   kernel's buddy allocator hands out.
//   AddressSpace    guest-VIRTUAL bookkeeping (runtime/shared/address_space.hpp,
//                   shared with the macOS backend because the semantics are
//                   identical -- that header is deliberately host-agnostic).
//   WhpMm           ONE process's address space: its page-table root, its
//                   VMAs, and the glue -- pick a VA, take frames, install PTEs.
//
// LAZY BY DEFAULT. A guest asking for 1 GiB of anonymous memory on a 256 MiB
// guest must get it ONLY if it actually touches less than that, and Linux's
// overcommit means `malloc(1GB)` succeeding is normal. So mmap allocates
// frames LAZILY -- the VMA is recorded and PTEs are installed on demand when
// the guest faults. That is what makes a real glibc work: it maps large
// arenas and touches a fraction.
//
// THE FAULT PATH IS THEREFORE LOAD-BEARING. A WHvRunVpExitReasonMemoryAccess
// exit inside a known VMA is a soft fault to be filled, not a SIGSEGV. Only
// an access with no VMA behind it is a real fault. Conflating the two gives
// you either a guest that segfaults on its own heap, or one where a genuine
// null dereference silently allocates a page.
#pragma once

#if defined(_WIN32) && (defined(_M_X64) || defined(__x86_64__))

#include "linuxity/abi/wire/mmap.hpp"
#include "linuxity/abi/result.hpp"
#include "linuxity/runtime/shared/address_space.hpp"
#include "linuxity/runtime/windows/mem.hpp"
#include "linuxity/runtime/windows/vm.hpp"
#include "linuxity/runtime/windows/win32.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <atomic>
#include <mutex>
#include <utility>
#include <vector>

namespace lx::runtime {

// Linux mmap flags. Defined ONCE in abi/wire/mmap.hpp -- these were spread
// over this file, win32.hpp and an inline redeclaration in darwin/trap.hpp.
// The names stay so call sites read unchanged.
inline constexpr std::uint64_t kMapShared    = abi::wire::bits(abi::wire::MapFlag::shared);
inline constexpr std::uint64_t kMapPrivate   = abi::wire::bits(abi::wire::MapFlag::priv);
inline constexpr std::uint64_t kMapFixed     = abi::wire::bits(abi::wire::MapFlag::fixed);
inline constexpr std::uint64_t kMapAnonymous = abi::wire::bits(abi::wire::MapFlag::anonymous);
inline constexpr std::uint64_t kMapNoReserve = abi::wire::bits(abi::wire::MapFlag::noreserve);
inline constexpr std::uint64_t kMapStack     = abi::wire::bits(abi::wire::MapFlag::stack);

// -- The memory manager ---------------------------------------------------
class WhpMm {
public:
    explicit WhpMm(WhpMachine& vm) noexcept : vm_{vm} {}
    WhpMm(const WhpMm&) = delete;
    WhpMm& operator=(const WhpMm&) = delete;
    // Exit and execve: every frame and table page goes back to the pool.
    ~WhpMm() {
        if (root_ != 0) vm_.free_space(root_);
    }

    // `brk_base` is where the heap starts (just past the program image; the
    // loader may move it with set_brk_base once the image is in), and
    // `mmap_top` is the ceiling the mmap arena grows down from.
    //
    // EVERY guest page -- the loaded image and the stack included -- comes
    // from the frame pool and is entered at its own virtual address. The
    // loader used to identity-map (GVA == GPA), which pinned the address
    // space to the size of guest RAM, and reserved [0, image_end) of frames
    // for it: with ld.so placed near the top of RAM that reserved nearly ALL
    // of it, leaving the guest ~16 MiB of real memory, and the stack's frames
    // were never reserved at all, so a big enough mmap was handed the
    // stack's own pages.
    [[nodiscard]] bool init(std::uint64_t brk_base, std::uint64_t mmap_top) {
        std::lock_guard l{mu_};
        if (root_ == 0 && (root_ = vm_.alloc_frame()) == 0) return false;
        // AddressSpace owns ALL the virtual bookkeeping: brk growth (with
        // the ceiling_above subtlety that keeps malloc from falling back to
        // mmap for everything), top-down gap placement, and the VMA
        // splitting that munmap of a range's middle requires. We deliberately
        // do not reimplement any of it -- this class only adds the physical
        // half (frames + PTEs) that the macOS backend gets from hv_vm_map.
        space_.reset(page_up(brk_base), page_down(mmap_top));
        brk_floor_ = page_up(brk_base);
        return true;
    }

    // Move the heap's start once the program image is known (the loader maps
    // the image first, because only then does it know where the image ends).
    void set_brk_base(std::uint64_t base) {
        std::lock_guard l{mu_};
        base = page_up(base);
        auto a = space_.arena();
        a.low = a.brk_base = base;
        space_.restore(space_.vmas(), base, a);
        brk_floor_ = base;
    }

    // fork(): become a copy of `parent`'s address space. Same VMAs, same
    // break, and every page the parent has backed copied into a fresh frame
    // of the pool, mapped at the same virtual address with the same
    // protection. A shell's footprint (a few MiB) copies in about a
    // millisecond; pages the parent never touched stay lazy in both.
    [[nodiscard]] bool fork_from(const WhpMm& parent) {
        std::scoped_lock l{mu_, parent.mu_};
        if (root_ == 0 && (root_ = vm_.alloc_frame()) == 0) return false;
        space_ = parent.space_;
        brk_floor_ = parent.brk_floor_;
        bool ok = true;
        const GuestRam& ram = vm_.ram();
        vm_.for_each_leaf(parent.root_, [&](std::uint64_t gva, std::uint64_t pte) {
            if (!ok) return;
            const std::uint64_t frame = vm_.alloc_frame();
            auto dst = ram.at_table(frame, kPageSize);
            auto src = ram.at_table(pte & kPteAddrMask, kPageSize);
            if (frame == 0 || dst.empty() || src.empty()) { ok = false; return; }
            std::memcpy(dst.data(), src.data(), kPageSize);
            ok = vm_.map_page_at(root_, gva, frame, (pte & kPteWrite) != 0, (pte & kPteNx) == 0);
            if (!ok) vm_.free_frame(frame);
        });
        return ok;
    }

    // Guest memory as a KERNEL sees it: a promised-but-untouched page is
    // faulted in by a copy, as copy_to_user does (see GuestMemView::
    // with_fill). The syscall layer and the loader both go through this, so
    // neither can reach memory the guest could not have reached itself.
    [[nodiscard]] GuestMemView mem() noexcept {
        return vm_.mem(root_).with_fill(
            [](void* mm, std::uint64_t gva) {
                return static_cast<WhpMm*>(mm)->handle_fault(gva);
            },
            this);
    }
    [[nodiscard]] WhpMachine& machine() noexcept { return vm_; }
    // This address space's PML4: what a vCPU running it has in CR3.
    [[nodiscard]] std::uint64_t root() const noexcept { return root_; }
    // Bumped whenever a translation a vCPU may have cached goes away (a page
    // unmapped or moved, write or exec dropped). Each vCPU running this space
    // compares it with the value it last flushed at (WhpCpu::flush_tlb), so
    // two CLONE_VM processes each catch the other's changes.
    [[nodiscard]] std::uint64_t tlb_generation() const noexcept { return tlb_gen_.load(); }

    // Record a region the LOADER mapped, not us (ELF segments, the startup
    // stack). It must appear in the VMA map even though it sits below the
    // mmap arena, because the guest will call mprotect and munmap on it.
    //
    // This is not bookkeeping for its own sake. ld.so maps each shared
    // object writable, applies relocations, then mprotects .text and .rodata
    // read-only -- and AddressSpace::protect refuses a range that is not
    // fully covered by VMAs. Without adoption that mprotect fails with
    // ENOMEM and glibc aborts with "cannot apply additional memory
    // protection after relocation", which is a confusing way to be told the
    // VMA map has a hole in it.
    void adopt(std::uint64_t begin, std::uint64_t end, GuestProt prot,
               bool anonymous) {
        std::lock_guard l{mu_};
        if (end <= begin) return;
        space_.adopt(Vma{begin & ~kPageMask, (end + kPageMask) & ~kPageMask,
                         prot, anonymous});
    }

    [[nodiscard]] std::uint64_t brk_current() const noexcept {
        std::lock_guard l{mu_};
        return space_.brk();
    }
    [[nodiscard]] const AddressSpace& space() const noexcept { return space_; }

    // -- brk(2) ------------------------------------------------------------
    // brk(0) reports the break; brk(addr) moves it. glibc's malloc uses brk
    // for small allocations, so this is on the path of every program.
    //
    // Growth is LAZY: AddressSpace records the new break and the pages are
    // backed on first touch. Eagerly allocating here would make a program
    // that grows its heap by 64 MiB and uses 8 KiB fail on a small guest.
    [[nodiscard]] std::uint64_t do_brk(std::uint64_t addr) {
        std::lock_guard l{mu_};
        const std::uint64_t before = space_.brk();
        const std::uint64_t now = space_.set_brk(addr);
        if (now < before) {
            // Shrinking: hand the frames back.
            unmap_range(page_up(now), page_up(before) - page_up(now));
        }
        return now;
    }

    // -- mmap(2) -----------------------------------------------------------
    // Anonymous and file-backed private mappings. Returns a guest address or
    // a negative errno.
    //
    // File-backed mappings are populated EAGERLY by reading the file, because
    // we have no page cache to fault against -- ld.so mmaps each shared
    // object's segments, so this is the path that makes dynamic linking work.
    // Anonymous mappings stay lazy (overcommit), which is what lets a real
    // glibc map large arenas on a small guest.
    [[nodiscard]] std::int64_t do_mmap(std::uint64_t addr, std::uint64_t len,
                                       std::uint64_t prot, std::uint64_t flags,
                                       HANDLE file, std::uint64_t offset) {
        std::lock_guard l{mu_};
        if (len == 0) return -win32::LINVAL;
        const GuestProt gp = prot_from_linux(prot);
        const bool fixed = (flags & kMapFixed) != 0;
        const bool anon = (flags & kMapAnonymous) != 0 || file == nullptr;

        if (fixed) unmap_range(page_down(addr), page_up(len));

        const std::uint64_t at = space_.map(addr, len, gp, fixed, anon);
        if (at == AddressSpace::kFail) return -win32::LNOMEM;
        len = page_up(len);

        if (!anon) {
            // Back it now and fill from the file. Mapped writable first
            // because we are about to write it, then dropped to the
            // requested protection -- the same two-phase trick the ELF
            // loader uses, and for the same reason.
            if (!back_range(at, len, /*writable=*/true, has(gp, GuestProt::exec))) {
                space_.unmap(at, len);
                return -win32::LNOMEM;
            }
            if (!fill_from_file(at, len, file, offset)) {
                unmap_range(at, len);
                space_.unmap(at, len);
                return -win32::LIO;
            }
            if (!has(gp, GuestProt::write))
                (void)reprotect(at, len, false, has(gp, GuestProt::exec));
        }
        return std::int64_t(at);
    }

    // -- munmap(2) ---------------------------------------------------------
    [[nodiscard]] std::int64_t do_munmap(std::uint64_t addr, std::uint64_t len) {
        std::lock_guard l{mu_};
        if (len == 0 || (addr & kPageMask)) return -win32::LINVAL;
        len = page_up(len);
        unmap_range(addr, len);
        space_.unmap(addr, len);
        return 0;
    }

    // -- mprotect(2) -------------------------------------------------------
    // ld.so calls this on every shared object: it maps the image writable,
    // applies relocations, then drops write on .text and .rodata. A no-op
    // mprotect would leave every library page writable -- the W^X hole again,
    // this time in the dynamic path.
    [[nodiscard]] std::int64_t do_mprotect(std::uint64_t addr, std::uint64_t len,
                                           std::uint64_t prot) {
        std::lock_guard l{mu_};
        if (addr & kPageMask) return -win32::LINVAL;
        len = page_up(len);
        const GuestProt gp = prot_from_linux(prot);
        if (!space_.protect(addr, len, gp)) return -win32::LNOMEM;
        if (!reprotect(addr, len, has(gp, GuestProt::write),
                       has(gp, GuestProt::exec)))
            return -win32::LNOMEM;
        return 0;
    }

    // mremap(2), the moving and growing cases glibc's realloc of a large
    // block relies on: a new range, the pages copied, the old one gone. A
    // shrink unmaps the tail in place.
    [[nodiscard]] std::int64_t do_mremap(std::uint64_t old, std::uint64_t old_len,
                                         std::uint64_t new_len, std::uint64_t flags) {
        std::lock_guard l{mu_};
        constexpr std::uint64_t kMayMove = 1;
        if ((old & kPageMask) || new_len == 0) return -win32::LINVAL;
        old_len = page_up(old_len);
        new_len = page_up(new_len);
        const Vma* v = space_.find(old);
        if (!v || v->end < old + old_len) return -win32::LFAULT;
        if (new_len <= old_len) {
            if (new_len < old_len) (void)do_munmap(old + new_len, old_len - new_len);
            return std::int64_t(old);
        }
        if (!(flags & kMayMove)) return -win32::LNOMEM;
        const GuestProt gp = v->prot;
        const std::uint64_t at = space_.map(0, new_len, gp, false, true);
        if (at == AddressSpace::kFail) return -win32::LNOMEM;
        // Move the frames rather than copy the bytes: re-point each PTE.
        for (std::uint64_t off = 0; off < old_len; off += kPageSize) {
            const auto w = vm_.mmu(root_).translate(old + off);
            if (!w.present) continue;
            if (!vm_.map_page_at(root_, at + off, w.gpa, has(gp, GuestProt::write),
                                 has(gp, GuestProt::exec)))
                return -win32::LNOMEM;
            vm_.unmap_page(root_, old + off);
            ++tlb_gen_;
        }
        space_.unmap(old, old_len);
        return std::int64_t(at);
    }

    // -- The soft-fault path ----------------------------------------------
    // A memory-access exit inside a known VMA is a page we promised but have
    // not backed yet (lazy anonymous memory, or a lazily grown brk). Fill it
    // and resume. Returns false if there is no VMA behind it -- a genuine
    // SIGSEGV.
    //
    // Conflating these two is the bug that gives you either a guest that
    // segfaults on its own heap, or one where a null dereference silently
    // allocates a page. So the VMA lookup is the sole arbiter.
    [[nodiscard]] bool handle_fault(std::uint64_t gva) {
        std::lock_guard l{mu_};
        const std::uint64_t page = page_down(gva);
        GuestProt gp;
        if (const Vma* v = space_.find(page)) {
            gp = v->prot;
        } else if (is_in_brk(page)) {
            // Inside the lazily grown heap, which AddressSpace tracks as a
            // break VALUE rather than a VMA -- so it needs its own arm here.
            gp = GuestProt(unsigned(GuestProt::read) | unsigned(GuestProt::write));
        } else {
            return false;   // no mapping behind it: a genuine SIGSEGV
        }
        return back_range(page, kPageSize, has(gp, GuestProt::write),
                          has(gp, GuestProt::exec));
    }

    // Report free guest memory (the whole machine's), for /proc/meminfo and
    // sysinfo(2).
    [[nodiscard]] std::uint64_t free_bytes() const { return vm_.free_bytes(); }

    // mincore(2): one byte per page, 1 if backed. ENOMEM if any page in the
    // range is not MAPPED -- and that error is the contract, not a detail:
    // gnulib finds the stack's extent by walking mincore downward until it
    // fails, so answering 0 for everything sent grep into a walk across the
    // whole 128 TiB address space at 100% CPU.
    [[nodiscard]] std::int64_t do_mincore(std::uint64_t addr, std::uint64_t len, std::vector<std::byte>& out) {
        std::lock_guard l{mu_};
        if (addr & kPageMask) return -win32::LINVAL;
        const std::uint64_t n = page_up(len) >> kPageShift;
        if (n > (1u << 20)) return -win32::LNOMEM;
        out.assign(std::size_t(n), std::byte{0});
        const Mmu mmu = vm_.mmu(root_);
        for (std::uint64_t i = 0; i < n; ++i) {
            const std::uint64_t p = addr + (i << kPageShift);
            if (!space_.find(p) && !is_in_brk(p)) return -win32::LNOMEM;
            if (mmu.translate(p).present) out[std::size_t(i)] = std::byte{1};
        }
        return 0;
    }

private:
    [[nodiscard]] static std::uint64_t page_up(std::uint64_t a) noexcept {
        return (a + kPageMask) & ~kPageMask;
    }
    [[nodiscard]] static std::uint64_t page_down(std::uint64_t a) noexcept {
        return a & ~kPageMask;
    }

    // Is `page` inside the heap -- i.e. at or above the heap floor and below
    // the current break? Both bounds matter: without the lower one, every
    // unmapped address below the heap would look like a heap page and a null
    // dereference would silently allocate instead of faulting.
    [[nodiscard]] bool is_in_brk(std::uint64_t page) const noexcept {
        return page >= brk_floor_ && page < page_up(space_.brk());
    }

    // Back [base, base+len) with fresh frames and install PTEs. The pool
    // hands frames out zeroed (WhpMachine::alloc_frame).
    [[nodiscard]] bool back_range(std::uint64_t base, std::uint64_t len,
                                  bool writable, bool executable) {
        const Mmu mmu = vm_.mmu(root_);
        for (std::uint64_t off = 0; off < len; off += kPageSize) {
            const std::uint64_t gva = base + off;
            if (mmu.translate(gva).present) continue;   // already backed
            const std::uint64_t frame = vm_.alloc_frame();
            if (frame == 0) return false;
            if (!vm_.map_page_at(root_, gva, frame, writable, executable)) {
                vm_.free_frame(frame);
                return false;
            }
        }
        return true;
    }

    void unmap_range(std::uint64_t base, std::uint64_t len) {
        const Mmu mmu = vm_.mmu(root_);
        for (std::uint64_t off = 0; off < len; off += kPageSize) {
            const std::uint64_t gva = base + off;
            const auto w = mmu.translate(gva);
            if (!w.present) continue;
            vm_.unmap_page(root_, gva);
            vm_.free_frame(w.gpa);
            ++tlb_gen_;
        }
    }

    [[nodiscard]] bool reprotect(std::uint64_t base, std::uint64_t len,
                                 bool writable, bool executable) {
        const Mmu mmu = vm_.mmu(root_);
        for (std::uint64_t off = 0; off < len; off += kPageSize) {
            const std::uint64_t gva = base + off;
            const auto w = mmu.translate(gva);
            if (!w.present) continue;   // unbacked; prot lives in the VMA
            if (!vm_.map_page_at(root_, gva, w.gpa, writable, executable)) return false;
            ++tlb_gen_;
        }
        return true;
    }

    [[nodiscard]] bool fill_from_file(std::uint64_t base, std::uint64_t len,
                                      HANDLE file, std::uint64_t offset) {
        // A mapping must not move the descriptor's offset (mmap(2) leaves it
        // alone), so read positionally and put the pointer back.
        LARGE_INTEGER here{};
        if (!::SetFilePointerEx(file, LARGE_INTEGER{}, &here, FILE_CURRENT)) return false;
        struct Restore {
            HANDLE f; LARGE_INTEGER at;
            ~Restore() { ::SetFilePointerEx(f, at, nullptr, FILE_BEGIN); }
        } restore{file, here};
        for (std::uint64_t off = 0; off < len; off += kPageSize) {
            auto win = vm_.mem(root_).at(base + off, kPageSize);
            if (win.empty()) continue;
            OVERLAPPED ov{};
            ov.Offset = DWORD((offset + off) & 0xffffffffu);
            ov.OffsetHigh = DWORD((offset + off) >> 32);
            DWORD got = 0;
            if (!::ReadFile(file, win.data(), DWORD(win.size()), &got, &ov)) {
                if (::GetLastError() == ERROR_HANDLE_EOF) break;
                return false;
            }
            if (got == 0) break;        // EOF: the rest stays zero
        }
        return true;
    }

    WhpMachine& vm_;
    std::uint64_t root_{0};
    AddressSpace space_;
    std::uint64_t brk_floor_{0};
    std::atomic<std::uint64_t> tlb_gen_{0};
    // Threads of one process fault, map and unmap in this space at once.
    // Recursive: a syscall's copy into guest memory faults pages in from
    // inside mmap's own file fill.
    mutable std::recursive_mutex mu_;
};

} // namespace lx::runtime

#endif // _WIN32 && x86-64
