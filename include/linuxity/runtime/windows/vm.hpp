// linuxity/runtime/windows/vm.hpp
//
// The kernel-less virtual machine: a WHP partition, guest RAM, 4-level page
// tables, and vCPUs entered directly in 64-bit long mode at CPL 3.
//
// THE CENTRAL TRICK OF THIS BACKEND
// ---------------------------------
// On Linux we catch guest syscalls with seccomp (SIGSYS) or ptrace. On
// Darwin/arm64 the guest's `svc #0` traps to EL2 and Hypervisor.framework
// hands it to us. Windows has neither: there is no ptrace that can catch a
// Linux `syscall`, and WHP has no "syscall exit" reason.
//
// But x86-64 gives us something better. The `syscall` instruction is only
// legal when IA32_EFER.SCE (bit 0, "System Call Enable") is set; with SCE
// CLEAR, `syscall` raises #UD -- invalid opcode. And WHP can be told to
// deliver a chosen exception vector to the host as a VM exit, via the
// partition's ExceptionExitBitmap. So:
//
//     EFER.SCE = 0  +  ExceptionExitBitmap |= 1 << 6 (#UD)
//        => every guest `syscall` becomes a WHvRunVpExitReasonException exit,
//           delivered straight to us, with the guest stopped on the
//           instruction.
//
// That is the exact x86 analogue of HVF's svc-to-EL2, and it is strictly
// better than the alternative (point LSTAR at a guest-resident stub and have
// the stub hypercall out): there is NO guest kernel, NO LSTAR trampoline, NO
// ring-0 code in the guest address space at all. The guest runs entirely at
// CPL 3 and the only thing that leaves the CPU is a syscall. Every arithmetic,
// branch and memory instruction executes bare, at native speed.
//
// Consequences we must honor, and do:
//   * #UD is a FAULT, not a trap: RIP points AT the 2-byte `syscall`, so
//     resuming requires advancing RIP by 2 (see whp_regs.hpp advance()).
//   * A GENUINE invalid opcode (the guest executing garbage) arrives through
//     the same exit. We disambiguate by reading the instruction bytes: 0F 05
//     is a syscall, anything else is a real #UD and becomes SIGILL.
//
// THE SPLIT, which mirrors hvf_vm.hpp because SMP forces it:
//   WhpMachine -- the partition, guest-PHYSICAL RAM and its frame pool. ONE
//                 per guest machine, shared by every guest process -- exactly
//                 a computer's RAM under a kernel. Each guest process is an
//                 ADDRESS SPACE in it: its own page-table root (CR3), built
//                 from frames of the shared pool.
//   WhpCpu     -- one vCPU: its index and run loop. WHP ties a vCPU to no
//                 particular thread, but we keep the "one guest thread = one
//                 host thread = one vCPU" model so the OS schedules guest
//                 threads across real cores.
//
// WHY ONE PARTITION, NOT ONE PER PROCESS. Measured on Windows 11: a host
// process can map guest RAM into ONE partition; WHvMapGpaRange into a second
// fails with 0xC0370008 whatever the size or vCPU count. A partition per
// guest process therefore cannot work, and it would be the wrong model
// anyway -- it gives every process a private copy of "physical" memory and
// makes fork a copy of the whole machine. One RAM, many page-table roots is
// what a kernel does, and fork is then "new root, copy the frames".
//
// No syscall knowledge lives here. This is the "CPU + RAM" layer that the
// trap backend (whp_trap.hpp) and the loader build on.
#pragma once

#if defined(_WIN32) && (defined(_M_X64) || defined(__x86_64__))

#include "linuxity/abi/result.hpp"
#include "linuxity/runtime/windows/api.hpp"
#include "linuxity/runtime/windows/mem.hpp"
#include "linuxity/runtime/windows/regs.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

namespace lx::runtime {

// -- The guest-physical layout ---------------------------------------------
// Everything the guest can touch lives at or above kGuestFloor; the page
// tables and the GDT live below it, where a guest pointer cannot reach them
// (GuestRam::permits enforces the floor, and the tables' own PTEs never map
// that region, so the guest cannot even address it virtually).
//
//   0x0000_0000  PML4        (4KiB)
//   0x0000_1000  PDPT        (4KiB)
//   0x0000_2000  PD  #0      (4KiB)  -- 2MiB leaves covering the low 1GiB
//   0x0000_3000  GDT         (4KiB)
//   0x0020_0000  kGuestFloor -- guest-accessible RAM starts here
inline constexpr std::uint64_t kPml4Gpa     = 0x0000;
inline constexpr std::uint64_t kPdptGpa     = 0x1000;
inline constexpr std::uint64_t kPdGpa       = 0x2000;
inline constexpr std::uint64_t kGdtGpa      = 0x3000;
inline constexpr std::uint64_t kGuestFloor  = 0x20'0000;   // 2MiB

// Segment selectors in our GDT. Long mode barely uses segmentation, but CS
// must still carry the L (64-bit) bit and the right DPL, and SS must be a
// writable data segment at the same privilege level.
inline constexpr std::uint16_t kSelUserCode = 0x23;  // index 4, RPL 3
inline constexpr std::uint16_t kSelUserData = 0x1b;  // index 3, RPL 3

// -- Guest physical frame allocator ---------------------------------------
// A bitmap over the pages of guest RAM. Simple and deliberately so: the
// interesting correctness lives in the VMA map above it, and a bitmap makes
// "is this frame free" answerable without walking anything. Every frame --
// a page of guest memory or a page of some process's page tables -- comes
// from here, so a frame can never be both.
class FrameAllocator {
public:
    void init(std::uint64_t ram_bytes, std::uint64_t reserved_below,
              std::uint64_t reserved_above) {
        pages_ = ram_bytes >> kPageShift;
        bits_.assign((pages_ + 63) / 64, 0);
        // Everything below the guest floor (the boot tables, the GDT) is
        // permanently taken, as is anything above `reserved_above`.
        reserve_range(0, reserved_below);
        if (reserved_above < ram_bytes)
            reserve_range(reserved_above, ram_bytes);
        low_hint_ = reserved_below >> kPageShift;
    }

    void reserve_range(std::uint64_t beg, std::uint64_t end) {
        for (std::uint64_t p = beg >> kPageShift;
             p < ((end + kPageMask) >> kPageShift) && p < pages_; ++p)
            set(p);
    }

    // One free frame, or 0 (never a valid frame: gpa 0 is the boot root).
    [[nodiscard]] std::uint64_t alloc() {
        for (std::uint64_t p = low_hint_; p < pages_; ++p)
            if (!test(p)) { set(p); low_hint_ = p + 1; return p << kPageShift; }
        // Wrap: a long-running guest frees and reallocates, so starting over
        // from the floor is required, not optional.
        for (std::uint64_t p = 0; p < low_hint_ && p < pages_; ++p)
            if (!test(p)) { set(p); return p << kPageShift; }
        return 0;
    }

    void free(std::uint64_t gpa) {
        const std::uint64_t p = gpa >> kPageShift;
        if (p < pages_) {
            clear(p);
            if (p < low_hint_) low_hint_ = p;
        }
    }

    [[nodiscard]] std::uint64_t free_pages() const noexcept {
        std::uint64_t n = 0;
        for (std::uint64_t p = 0; p < pages_; ++p) if (!test(p)) ++n;
        return n;
    }
    [[nodiscard]] std::uint64_t total_pages() const noexcept { return pages_; }

private:
    void set(std::uint64_t p)   { bits_[p >> 6] |=  (1ull << (p & 63)); }
    void clear(std::uint64_t p) { bits_[p >> 6] &= ~(1ull << (p & 63)); }
    [[nodiscard]] bool test(std::uint64_t p) const {
        return (bits_[p >> 6] >> (p & 63)) & 1;
    }

    std::uint64_t pages_{0};
    std::uint64_t low_hint_{0};
    std::vector<std::uint64_t> bits_;
};

// -- The machine -----------------------------------------------------------
class WhpMachine {
public:
    // The vCPUs one machine can run at once -- the most guest processes
    // alive together. Slots are recycled as processes exit.
    static constexpr std::uint32_t kMaxVcpus = 64;
    static constexpr std::uint32_t kNoVcpu = ~0u;

    WhpMachine() = default;
    WhpMachine(const WhpMachine&) = delete;
    WhpMachine& operator=(const WhpMachine&) = delete;

    ~WhpMachine() { destroy(); }

    // Create the partition and `bytes` of guest RAM, then build the page
    // tables that make it a flat 64-bit user address space.
    [[nodiscard]] Status create(std::uint64_t bytes, std::uint32_t vcpus = 1) {
        if (!whp().ok() || !hypervisor_present()) return err(Errno::enosys);
        if (bytes <= kGuestFloor) return err(Errno::einval);
        bytes = (bytes + kPageMask) & ~kPageMask;

        if (FAILED(whp().CreatePartition(&part_))) return err(Errno::eperm);

        // Processor count must be set BEFORE WHvSetupPartition.
        WHV_PARTITION_PROPERTY prop{};
        prop.ProcessorCount = vcpus;
        if (FAILED(whp().SetPartitionProperty(
                part_, WHvPartitionPropertyCodeProcessorCount,
                &prop, sizeof(prop)))) {
            destroy();
            return err(Errno::einval);
        }

        // Ask for exception VM exits -- the feature the whole backend rests
        // on. Must also precede SetupPartition.
        WHV_PARTITION_PROPERTY ext{};
        ext.ExtendedVmExits.ExceptionExit = 1;
        if (FAILED(whp().SetPartitionProperty(
                part_, WHvPartitionPropertyCodeExtendedVmExits,
                &ext, sizeof(ext)))) {
            destroy();
            return err(Errno::enosys);
        }

        // ...and specifically the two vectors this backend lives on:
        //
        //   #UD (6)  our syscall trap (EFER.SCE=0 makes `syscall` raise it).
        //   #PF (14) the guest's own page faults.
        //
        // #PF needs explaining. WHvRunVpExitReasonMemoryAccess reports only
        // NESTED paging failures -- an access whose guest-PHYSICAL page is
        // not mapped into the partition. A fault in the GUEST'S OWN page
        // tables (our tables) is an architectural #PF that the guest is
        // expected to handle; since this guest has no kernel, no IDT and no
        // handler, it would escalate #PF -> #DF -> triple fault and come back
        // as WHvRunVpExitReasonUnrecoverableException with no fault address.
        //
        // Routing vector 14 to the host instead makes US the page-fault
        // handler, which is exactly what a kernel-less design needs: it is
        // what turns "lazy mmap" and "growing heap" into something
        // implementable, and it gives a real SIGSEGV a precise address
        // instead of an unrecoverable exception.
        WHV_PARTITION_PROPERTY bitmap{};
        bitmap.ExceptionExitBitmap =
            (1ull << unsigned(WHvX64ExceptionTypeInvalidOpcodeFault)) |
            (1ull << unsigned(WHvX64ExceptionTypePageFault));
        if (FAILED(whp().SetPartitionProperty(
                part_, WHvPartitionPropertyCodeExceptionExitBitmap,
                &bitmap, sizeof(bitmap)))) {
            destroy();
            return err(Errno::enosys);
        }

        if (FAILED(whp().SetupPartition(part_))) {
            destroy();
            return err(Errno::eperm);
        }

        // Back guest RAM with host pages: RESERVED for the whole size, and
        // COMMITTED only where something lives (the private tables now, each
        // frame as the memory manager hands it out). Committing everything
        // up front charged every guest process its full RAM size against the
        // host's commit limit -- 2 GiB for a `ls` -- so a pipeline of a few
        // processes exhausted a 32 GiB machine. A hypervisor that refuses to
        // map reserved-only memory gets the old eager commit instead.
        host_ram_ = static_cast<std::byte*>(::VirtualAlloc(
            nullptr, bytes, MEM_RESERVE, PAGE_READWRITE));
        if (!host_ram_) { destroy(); return err(Errno::enomem); }
        ram_bytes_ = bytes;
        committed_.assign(std::size_t((bytes + kCommitChunk - 1) / kCommitChunk), false);
        if (!commit(0, kGuestFloor)) {
            destroy();
            return err(Errno::enomem);
        }

        const auto flags = WHV_MAP_GPA_RANGE_FLAGS(WHvMapGpaRangeFlagRead |
                                                   WHvMapGpaRangeFlagWrite |
                                                   WHvMapGpaRangeFlagExecute);
        if (FAILED(whp().MapGpaRange(part_, host_ram_, 0, bytes, flags))) {
            if (!commit(0, bytes) ||
                FAILED(whp().MapGpaRange(part_, host_ram_, 0, bytes, flags))) {
                destroy();
                return err(Errno::enomem);
            }
        }

        ram_ = GuestRam{host_ram_, ram_bytes_, kGuestFloor};
        if (auto st = build_tables(); !st) { destroy(); return st; }
        mmu_ = Mmu{ram_, kPml4Gpa};
        frames_.init(ram_bytes_, kGuestFloor, ram_bytes_);
        return ok();
    }

    void destroy() noexcept {
        if (host_ram_) {
            if (part_) (void)whp().UnmapGpaRange(part_, 0, ram_bytes_);
            ::VirtualFree(host_ram_, 0, MEM_RELEASE);
            host_ram_ = nullptr;
            ram_bytes_ = 0;
        }
        committed_.clear();
        frames_ = FrameAllocator{};
        vcpus_used_ = 0;
        if (part_) {
            (void)whp().DeletePartition(part_);
            part_ = nullptr;
        }
        ram_ = GuestRam{};
        mmu_ = Mmu{};
    }

    [[nodiscard]] WHV_PARTITION_HANDLE partition() const noexcept { return part_; }
    [[nodiscard]] const GuestRam& ram() const noexcept { return ram_; }
    // The view through one address space's page tables (kPml4Gpa: the boot
    // root, which `check` and the low-level tests use).
    [[nodiscard]] Mmu mmu(std::uint64_t root = kPml4Gpa) const noexcept { return Mmu{ram_, root}; }
    [[nodiscard]] GuestMemView mem(std::uint64_t root = kPml4Gpa) const noexcept {
        return GuestMemView{ram_, mmu(root)};
    }
    [[nodiscard]] bool live() const noexcept { return part_ != nullptr; }

    // Map [gva, gva+len) as 4KiB user pages onto the identical gpa in the
    // BOOT address space -- for `check` and the low-level tests, which run
    // raw code with no memory manager. Guest processes never use this: their
    // pages come from the frame pool (WhpMm).
    [[nodiscard]] Status map_pages(std::uint64_t gva, std::uint64_t len,
                                   bool writable, bool executable) {
        if (!ram_.valid()) return err(Errno::efault);
        const std::uint64_t beg = gva & ~kPageMask;
        const std::uint64_t end = (gva + len + kPageMask) & ~kPageMask;
        {
            std::lock_guard l{mu_};
            frames_.reserve_range(beg, end);
        }
        if (!commit(beg, end - beg)) return err(Errno::enomem);
        for (std::uint64_t a = beg; a < end; a += kPageSize) {
            if (auto st = map_one(kPml4Gpa, a, a, writable, executable); !st) return st;
        }
        return ok();
    }

    // Map ONE page of address space `root` at an arbitrary guest-physical
    // frame. This is what the memory manager needs: mmap hands out a VA from
    // the arena and backs it with whatever frame the allocator produced.
    [[nodiscard]] bool map_page_at(std::uint64_t root, std::uint64_t gva, std::uint64_t gpa,
                                   bool writable, bool executable) {
        return map_one(root, gva & ~kPageMask, gpa & ~kPageMask, writable,
                       executable).has_value();
    }

    // Drop a page's PTE. The frame itself is the caller's to recycle -- this
    // only removes the guest's access to it.
    void unmap_page(std::uint64_t root, std::uint64_t gva) {
        std::uint64_t table = root;
        for (int level = 4; level >= 2; --level) {
            const unsigned shift = unsigned(12 + 9 * (level - 1));
            const std::uint64_t idx = (gva >> shift) & 0x1ff;
            std::uint64_t e = 0;
            if (!read_entry(table, idx, e)) return;
            if (!(e & kPtePresent)) return;
            if (e & kPtePageSize) {
                // A large leaf covers it; split so we can clear just this
                // 4KiB page rather than unmapping 2MiB of unrelated memory.
                if (!split_large_leaf(table, idx, e, shift)) return;
                if (!read_entry(table, idx, e)) return;
            }
            table = e & kPteAddrMask;
        }
        (void)write_entry(table, (gva >> 12) & 0x1ff, 0);
    }

    // -- the frame pool -----------------------------------------------------
    // One zeroed, committed frame, or 0 when guest RAM is exhausted. Guest
    // processes run on their own host threads, so the pool is locked.
    [[nodiscard]] std::uint64_t alloc_frame() {
        std::uint64_t f = 0;
        {
            std::lock_guard l{mu_};
            f = frames_.alloc();
        }
        if (f == 0) return 0;
        if (!commit(f, kPageSize)) {
            free_frame(f);
            return 0;
        }
        // A frame must never carry another process's bytes: that is both an
        // information leak and a source of nondeterminism.
        if (auto z = ram_.at_table(f, kPageSize); !z.empty()) std::memset(z.data(), 0, kPageSize);
        return f;
    }
    void free_frame(std::uint64_t gpa) {
        std::lock_guard l{mu_};
        frames_.free(gpa);
    }
    [[nodiscard]] std::uint64_t free_bytes() {
        std::lock_guard l{mu_};
        return frames_.free_pages() << kPageShift;
    }
    [[nodiscard]] std::uint64_t total_frames() const noexcept { return frames_.total_pages(); }

    // Every present 4KiB leaf of address space `root`: f(gva, pte).
    template <class F>
    void for_each_leaf(std::uint64_t root, F&& f) const {
        walk_leaves(root, 4, 0, f);
    }

    // Tear down address space `root`: every frame its leaves name, every
    // table page, and the root itself go back to the pool.
    void free_space(std::uint64_t root) {
        free_tree(root, 4);
        if (root != kPml4Gpa) free_frame(root);
    }

    // -- vCPU slots -----------------------------------------------------------
    // A vCPU index names a processor of THIS partition, so the indices are
    // the machine's to hand out. A shell that spawns a thousand commands runs
    // a thousand short-lived vCPUs, a few at a time.
    [[nodiscard]] std::uint32_t acquire_vcpu() {
        std::lock_guard l{mu_};
        for (std::uint32_t i = 0; i < kMaxVcpus; ++i)
            if (!((vcpus_used_ >> i) & 1)) { vcpus_used_ |= 1ull << i; return i; }
        return kNoVcpu;
    }
    void release_vcpu(std::uint32_t i) {
        std::lock_guard l{mu_};
        if (i < kMaxVcpus) vcpus_used_ &= ~(1ull << i);
    }

    // Make [gpa, gpa+len) usable host memory. Called for every frame before
    // it is handed to the guest; idempotent, and cheap once a chunk is in.
    static constexpr std::uint64_t kCommitChunk = 64ull << 10;
    [[nodiscard]] bool commit(std::uint64_t gpa, std::uint64_t len) {
        std::lock_guard l{commit_mu_};
        if (!host_ram_ || len == 0 || gpa >= ram_bytes_) return false;
        const std::uint64_t end = std::min(gpa + len, ram_bytes_);
        for (std::uint64_t c = gpa / kCommitChunk; c * kCommitChunk < end; ++c) {
            if (committed_[std::size_t(c)]) continue;
            const std::uint64_t at = c * kCommitChunk;
            const std::uint64_t n = std::min(kCommitChunk, ram_bytes_ - at);
            if (!::VirtualAlloc(host_ram_ + at, n, MEM_COMMIT, PAGE_READWRITE))
                return false;
            committed_[std::size_t(c)] = true;
        }
        return true;
    }

private:
    // Build the minimal page-table root plus a GDT.
    // Build the root page table and a GDT. Deliberately EMPTY of leaf
    // mappings: nothing is mapped until the loader or the memory manager asks
    // for it, page by page, with the permissions the ELF or mmap specified.
    //
    // An earlier version pre-mapped the low 1GiB as 2MiB RWX leaves "so the
    // loader can write the image". That was wrong twice over:
    //   * Every guest page in that window was writable AND executable, so
    //     W^X was unenforceable below 1GiB -- including the stack, which a
    //     blanket window made executable.
    //   * For RAM <= 1GiB everything was already present, so map_one had
    //     nothing to do and NO page ever faulted -- which silently disabled
    //     the lazy-allocation path that mmap overcommit depends on.
    // Starting empty means a mapping exists if and only if someone asked for
    // it, which is also what makes a missing mapping a real SIGSEGV.
    [[nodiscard]] Status build_tables() {
        auto zero = [&](std::uint64_t gpa) {
            auto p = ram_.at_table(gpa, kPageSize);
            if (!p.empty()) std::memset(p.data(), 0, kPageSize);
            return !p.empty();
        };
        if (!zero(kPml4Gpa) || !zero(kGdtGpa)) return err(Errno::enomem);
        build_gdt();
        return ok();
    }

    bool write_entry(std::uint64_t table_gpa, std::uint64_t idx, std::uint64_t e) const {
        auto cell = ram_.at_table(table_gpa + idx * 8, 8);
        if (cell.empty()) return false;
        std::memcpy(cell.data(), &e, 8);
        return true;
    }

    bool read_entry(std::uint64_t table_gpa, std::uint64_t idx, std::uint64_t& e) const {
        auto cell = ram_.at_table(table_gpa + idx * 8, 8);
        if (cell.empty()) return false;
        std::memcpy(&e, cell.data(), 8);
        return true;
    }

    template <class F>
    void walk_leaves(std::uint64_t table, int level, std::uint64_t base, F& f) const {
        const unsigned shift = unsigned(12 + 9 * (level - 1));
        for (std::uint64_t i = 0; i < 512; ++i) {
            std::uint64_t e = 0;
            if (!read_entry(table, i, e) || !(e & kPtePresent)) continue;
            std::uint64_t va = base | (i << shift);
            if (level == 4 && (va & (1ull << 47))) va |= 0xffff'0000'0000'0000ull;   // canonical
            if (level == 1) f(va, e);
            else if (!(e & kPtePageSize)) walk_leaves(e & kPteAddrMask, level - 1, va, f);
        }
    }

    void free_tree(std::uint64_t table, int level) {
        for (std::uint64_t i = 0; i < 512; ++i) {
            std::uint64_t e = 0;
            if (!read_entry(table, i, e) || !(e & kPtePresent)) continue;
            const std::uint64_t next = e & kPteAddrMask;
            if (level == 1) {
                free_frame(next);
            } else if (!(e & kPtePageSize)) {
                free_tree(next, level - 1);
                free_frame(next);
            }
            (void)write_entry(table, i, 0);
        }
    }

    // A flat GDT: null, then a 64-bit user code and user data descriptor.
    void build_gdt() {
        auto gdt = ram_.at_table(kGdtGpa, kPageSize);
        if (gdt.empty()) return;
        std::uint64_t* e = reinterpret_cast<std::uint64_t*>(gdt.data());
        e[0] = 0;
        e[1] = 0;
        e[2] = 0;
        // index 3 = user data: present, DPL 3, type=data RW, G, D/B.
        e[3] = 0x00cff2000000ffffull;
        // index 4 = user code: present, DPL 3, type=code RX, L (64-bit), G.
        e[4] = 0x00affa000000ffffull;
    }

    // Map one 4KiB page, growing the table tree as needed.
    [[nodiscard]] Status map_one(std::uint64_t root, std::uint64_t gva, std::uint64_t gpa,
                                 bool writable, bool executable) {
        std::uint64_t table = root;
        for (int level = 4; level >= 2; --level) {
            const unsigned shift = unsigned(12 + 9 * (level - 1));
            const std::uint64_t idx = (gva >> shift) & 0x1ff;
            std::uint64_t e = 0;
            if (!read_entry(table, idx, e)) return err(Errno::efault);

            if ((e & kPtePresent) && (e & kPtePageSize)) {
                // A LARGE LEAF already covers this VA -- the bootstrap 2MiB
                // identity window, which is RWX so the loader can write the
                // image it is about to map.
                //
                // It must be SPLIT, not accepted. Accepting it silently
                // leaves the page RWX, so a read-only PT_LOAD mapped below
                // 1GiB (which is where a conventional ET_EXEC at 0x400000
                // lands) would stay writable and executable, and the W^X the
                // ELF asked for would be a no-op. That is a protection that
                // LOOKS present in the page tables and is not -- exactly the
                // kind of silent hole this backend must not ship.
                if (auto st = split_large_leaf(table, idx, e, shift); !st)
                    return st;
                if (!read_entry(table, idx, e)) return err(Errno::efault);
            }

            if (!(e & kPtePresent)) {
                const std::uint64_t fresh = alloc_table();
                if (!fresh) return err(Errno::enomem);
                e = fresh | kPtePresent | kPteWrite | kPteUser;
                if (!write_entry(table, idx, e)) return err(Errno::efault);
            }
            table = e & kPteAddrMask;
        }
        const std::uint64_t idx = (gva >> 12) & 0x1ff;
        std::uint64_t leaf = (gpa & kPteAddrMask) | kPtePresent | kPteUser;
        if (writable) leaf |= kPteWrite;
        if (!executable) leaf |= kPteNx;
        return write_entry(table, idx, leaf) ? ok() : err(Errno::efault);
    }

    // Replace a large leaf (2MiB at level 2, 1GiB at level 3) with a full
    // next-level table that maps the SAME memory with the SAME permissions,
    // so the split is semantically invisible to the guest -- only the
    // granularity changes, letting individual 4KiB pages be re-protected
    // afterwards.
    [[nodiscard]] Status split_large_leaf(std::uint64_t parent_table,
                                          std::uint64_t parent_idx,
                                          std::uint64_t leaf,
                                          unsigned leaf_shift) {
        const std::uint64_t fresh = alloc_table();
        if (!fresh) return err(Errno::enomem);

        const std::uint64_t leaf_size = 1ull << leaf_shift;
        const std::uint64_t base = leaf & kPteAddrMask & ~(leaf_size - 1);
        // Inherit every permission/attribute bit except PS, which is what
        // made it a leaf in the first place.
        const std::uint64_t attrs = leaf & (kPtePresent | kPteWrite | kPteUser |
                                            kPteNx);
        const unsigned child_shift = leaf_shift - 9;
        const std::uint64_t child_size = 1ull << child_shift;
        const bool child_is_leaf = child_shift == kPageShift;

        for (std::uint64_t i = 0; i < 512; ++i) {
            std::uint64_t e = (base + i * child_size) | attrs;
            // A 1GiB leaf splits into 2MiB leaves, which still need PS; a
            // 2MiB leaf splits into 4KiB PTEs, which must not have it.
            if (!child_is_leaf) e |= kPtePageSize;
            if (!write_entry(fresh, i, e)) return err(Errno::efault);
        }

        const std::uint64_t link = fresh | kPtePresent | kPteWrite | kPteUser;
        return write_entry(parent_table, parent_idx, link) ? ok()
                                                           : err(Errno::efault);
    }

    // Page-table pages are frames from the shared pool. They are never
    // mapped into any guest's virtual space, so no guest has an address for
    // them, and the pool hands each out once.
    [[nodiscard]] std::uint64_t alloc_table() {
        return alloc_frame();
    }

    WHV_PARTITION_HANDLE part_{nullptr};
    std::byte* host_ram_{nullptr};
    std::uint64_t ram_bytes_{0};
    std::vector<bool> committed_;   // per kCommitChunk of host_ram_
    GuestRam ram_{};
    Mmu mmu_{};
    std::mutex mu_;                 // frames_, vcpus_used_
    std::mutex commit_mu_;          // committed_
    FrameAllocator frames_;
    std::uint64_t vcpus_used_{0};
};

// -- One vCPU --------------------------------------------------------------
class WhpCpu {
public:
    WhpCpu() = default;
    WhpCpu(const WhpCpu&) = delete;
    WhpCpu& operator=(const WhpCpu&) = delete;
    ~WhpCpu() { destroy(); }

    [[nodiscard]] Status create(WhpMachine& m, std::uint32_t index = 0) {
        if (!m.live()) return err(Errno::enosys);
        part_ = m.partition();
        index_ = index;
        if (FAILED(whp().CreateVirtualProcessor(part_, index_, 0)))
            return err(Errno::eperm);
        live_ = true;
        return ok();
    }

    void destroy() noexcept {
        if (live_) {
            (void)whp().DeleteVirtualProcessor(part_, index_);
            live_ = false;
        }
    }

    // Which address space this vCPU runs in: the PML4 enter_user loads into
    // CR3. The boot root unless a process says otherwise.
    void set_root(std::uint64_t root) noexcept { root_ = root; }
    [[nodiscard]] std::uint64_t root() const noexcept { return root_; }

    // The host changed this address space's page tables under a stopped
    // vCPU -- a page unmapped, write permission dropped, a frame moved. The
    // vCPU's TLB may still hold the old translation, and nothing in the guest
    // will execute INVLPG for us, so reload CR3: architecturally that drops
    // every non-global translation, which is all this guest has.
    [[nodiscard]] bool flush_tlb() const noexcept {
        const WHV_REGISTER_NAME n[1]{WHvX64RegisterCr3};
        WHV_REGISTER_VALUE v[1]{};
        v[0].Reg64 = root_;
        return live_ && SUCCEEDED(whp().SetVirtualProcessorRegisters(part_, index_, n, 1, v));
    }

    // Put the vCPU straight into 64-bit long mode at CPL 3, with SCE clear.
    //
    // There is no real-mode bootstrap and no ring-0 code: we simply SET the
    // architectural state that a CPU would have reached after a boot sequence,
    // because a hypervisor lets us write CR0/CR4/EFER/CR3 and the segment
    // registers directly. This is why the backend needs no guest kernel.
    [[nodiscard]] Status enter_user(std::uint64_t rip, std::uint64_t rsp) {
        if (!live_) return err(Errno::enosys);

        const WHV_REGISTER_NAME names[]{
            WHvX64RegisterCr0, WHvX64RegisterCr3, WHvX64RegisterCr4,
            WHvX64RegisterEfer, WHvX64RegisterCs, WHvX64RegisterSs,
            WHvX64RegisterDs, WHvX64RegisterEs, WHvX64RegisterFs,
            WHvX64RegisterGs, WHvX64RegisterRip, WHvX64RegisterRsp,
            WHvX64RegisterRflags, WHvX64RegisterGdtr,
        };
        WHV_REGISTER_VALUE v[sizeof(names) / sizeof(names[0])]{};

        // CR0: PE (protected) | PG (paging) | NE | MP. Paging is mandatory in
        // long mode, which is why the tables above exist.
        v[0].Reg64 = 0x8000'0033ull;
        v[1].Reg64 = root_;                    // CR3 -> this address space's PML4
        // CR4: PAE (required for 4-level paging) | OSFXSR | OSXMMEXCPT, so SSE
        // works -- every modern libc's memcpy uses it, and without OSFXSR the
        // first SSE instruction would #UD and look like a syscall.
        v[2].Reg64 = 0x0000'0620ull;
        // EFER: LME | LMA (long mode) | NXE (so the NX bit in our PTEs is
        // honored) -- and SCE deliberately CLEAR. That single zero bit is the
        // syscall trap.
        v[3].Reg64 = (1ull << 8) | (1ull << 10) | (1ull << 11);

        // CS: 64-bit user code. Long=1 is what actually selects 64-bit mode.
        v[4].Segment.Base = 0;
        v[4].Segment.Limit = 0xfffff;
        v[4].Segment.Selector = kSelUserCode;
        v[4].Segment.SegmentType = 0xb;        // code, execute/read, accessed
        v[4].Segment.NonSystemSegment = 1;
        v[4].Segment.DescriptorPrivilegeLevel = 3;
        v[4].Segment.Present = 1;
        v[4].Segment.Long = 1;
        v[4].Segment.Granularity = 1;

        // SS/DS/ES/FS/GS: user data at DPL 3.
        for (int i = 5; i <= 9; ++i) {
            v[i].Segment.Base = 0;
            v[i].Segment.Limit = 0xfffff;
            v[i].Segment.Selector = kSelUserData;
            v[i].Segment.SegmentType = 0x3;    // data, read/write, accessed
            v[i].Segment.NonSystemSegment = 1;
            v[i].Segment.DescriptorPrivilegeLevel = 3;
            v[i].Segment.Present = 1;
            v[i].Segment.Default = 1;
            v[i].Segment.Granularity = 1;
        }

        v[10].Reg64 = rip;
        v[11].Reg64 = rsp;
        // RFLAGS: bit 1 is reserved-one; IF set. No TF, no IOPL.
        v[12].Reg64 = 0x202;
        v[13].Table.Base = kGdtGpa;
        v[13].Table.Limit = 0xfff;

        if (FAILED(whp().SetVirtualProcessorRegisters(
                part_, index_, names,
                UINT32(sizeof(names) / sizeof(names[0])), v)))
            return err(Errno::einval);
        // Every other GPR is ZERO at entry, as Linux's ELF_PLAT_INIT leaves
        // it. Not hygiene: the x86-64 entry contract makes %rdx a function
        // for __libc_start_main to register with atexit (ld.so puts _dl_fini
        // there; the kernel puts 0). A fresh vCPU holds its reset state,
        // where EDX is the CPU signature (0x90675 on this box), so every
        // STATIC program -- ldconfig, the one pacman runs after each
        // upgrade -- registered that number and jumped to it at exit.
        const WHV_REGISTER_NAME gprs[]{
            WHvX64RegisterRax, WHvX64RegisterRcx, WHvX64RegisterRdx, WHvX64RegisterRbx,
            WHvX64RegisterRbp, WHvX64RegisterRsi, WHvX64RegisterRdi, WHvX64RegisterR8,
            WHvX64RegisterR9,  WHvX64RegisterR10, WHvX64RegisterR11, WHvX64RegisterR12,
            WHvX64RegisterR13, WHvX64RegisterR14, WHvX64RegisterR15,
        };
        const WHV_REGISTER_VALUE zero[sizeof(gprs) / sizeof(gprs[0])]{};
        if (FAILED(whp().SetVirtualProcessorRegisters(part_, index_, gprs,
                                                      UINT32(sizeof(gprs) / sizeof(gprs[0])), zero)))
            return err(Errno::einval);
        return ok();
    }

    // Run until the next exit. The exit context is retained so the trap
    // backend can inspect it (exception vector, instruction bytes, GPA).
    [[nodiscard]] Status run() {
        if (!live_) return err(Errno::enosys);
        std::memset(&exit_, 0, sizeof(exit_));
        if (FAILED(whp().RunVirtualProcessor(part_, index_, &exit_,
                                             sizeof(exit_))))
            return err(Errno::eio);
        return ok();
    }

    [[nodiscard]] const WHV_RUN_VP_EXIT_CONTEXT& last_exit() const noexcept {
        return exit_;
    }

    // Was the last exit our syscall trap -- a #UD whose faulting bytes are
    // actually `syscall` (0F 05)? Anything else that raises #UD is a REAL
    // invalid opcode and must become SIGILL, not a mystery syscall.
    [[nodiscard]] bool exit_is_syscall() const noexcept {
        if (exit_.ExitReason != WHvRunVpExitReasonException) return false;
        const auto& e = exit_.VpException;
        if (e.ExceptionType != unsigned(WHvX64ExceptionTypeInvalidOpcodeFault))
            return false;
        return e.InstructionByteCount >= 2 &&
               e.InstructionBytes[0] == 0x0f && e.InstructionBytes[1] == 0x05;
    }

    [[nodiscard]] bool read(GuestRegs& r) const noexcept {
        return read_regs(part_, index_, r);
    }
    [[nodiscard]] bool write_ret(const GuestRegs& r) const noexcept {
        return write_return(part_, index_, r);
    }
    [[nodiscard]] bool write_all(const GuestRegs& r) const noexcept {
        return write_regs(part_, index_, r);
    }

    // The guest's WHOLE user-visible register state: what fork() copies into
    // the child and what a CLONE_VM child starts from. The 16 GPRs, RIP and
    // RFLAGS, FS/GS (glibc's thread pointer is FS.base), and the SSE/x87
    // state -- a compiler may keep a value in an XMM register across the
    // `syscall`, which preserves everything but rcx/r11, so a child that woke
    // with zeroed XMMs would compute with garbage on its first instructions.
    static constexpr WHV_REGISTER_NAME kUserRegs[] = {
        WHvX64RegisterRax, WHvX64RegisterRcx, WHvX64RegisterRdx, WHvX64RegisterRbx,
        WHvX64RegisterRsp, WHvX64RegisterRbp, WHvX64RegisterRsi, WHvX64RegisterRdi,
        WHvX64RegisterR8,  WHvX64RegisterR9,  WHvX64RegisterR10, WHvX64RegisterR11,
        WHvX64RegisterR12, WHvX64RegisterR13, WHvX64RegisterR14, WHvX64RegisterR15,
        WHvX64RegisterRip, WHvX64RegisterRflags, WHvX64RegisterFs, WHvX64RegisterGs,
        WHvX64RegisterXmm0,  WHvX64RegisterXmm1,  WHvX64RegisterXmm2,  WHvX64RegisterXmm3,
        WHvX64RegisterXmm4,  WHvX64RegisterXmm5,  WHvX64RegisterXmm6,  WHvX64RegisterXmm7,
        WHvX64RegisterXmm8,  WHvX64RegisterXmm9,  WHvX64RegisterXmm10, WHvX64RegisterXmm11,
        WHvX64RegisterXmm12, WHvX64RegisterXmm13, WHvX64RegisterXmm14, WHvX64RegisterXmm15,
        WHvX64RegisterFpMmx0, WHvX64RegisterFpMmx1, WHvX64RegisterFpMmx2, WHvX64RegisterFpMmx3,
        WHvX64RegisterFpMmx4, WHvX64RegisterFpMmx5, WHvX64RegisterFpMmx6, WHvX64RegisterFpMmx7,
        WHvX64RegisterFpControlStatus, WHvX64RegisterXmmControlStatus,
    };
    static constexpr std::size_t kUserRegCount = sizeof kUserRegs / sizeof kUserRegs[0];
    // Positions in kUserRegs a caller edits (the WHV order of the GPRs).
    enum UserReg : std::size_t { kURax = 0, kURsp = 4, kURip = 16, kUFs = 18 };
    struct UserState { std::array<WHV_REGISTER_VALUE, kUserRegCount> v{}; };

    [[nodiscard]] bool save_user(UserState& s) const noexcept {
        return live_ && SUCCEEDED(whp().GetVirtualProcessorRegisters(
                            part_, index_, kUserRegs, UINT32(kUserRegCount), s.v.data()));
    }
    [[nodiscard]] bool load_user(const UserState& s) const noexcept {
        return live_ && SUCCEEDED(whp().SetVirtualProcessorRegisters(
                            part_, index_, kUserRegs, UINT32(kUserRegCount), s.v.data()));
    }

    // Force the vCPU out of WHvRunVirtualProcessor from another thread. The
    // run loop sees WHvRunVpExitReasonCanceled. This is how a signal, or a
    // sibling thread's exit_group, interrupts a blocked guest -- the analogue
    // of hv_vcpus_exit on Darwin.
    void kick() const noexcept {
        if (live_) (void)whp().CancelRunVirtualProcessor(part_, index_, 0);
    }

    // CR2 holds the linear address of the last page fault, written by the
    // CPU when #PF is raised. Needed because the guest has no handler to read
    // it -- we are the handler.
    [[nodiscard]] bool read_cr2(std::uint64_t& out) const noexcept {
        if (!live_) return false;
        const WHV_REGISTER_NAME n[1]{WHvX64RegisterCr2};
        WHV_REGISTER_VALUE v[1]{};
        if (FAILED(whp().GetVirtualProcessorRegisters(part_, index_, n, 1, v)))
            return false;
        out = v[0].Reg64;
        return true;
    }

    [[nodiscard]] std::uint32_t index() const noexcept { return index_; }

private:
    WHV_PARTITION_HANDLE part_{nullptr};
    std::uint32_t index_{0};
    std::uint64_t root_{kPml4Gpa};
    bool live_{false};
    WHV_RUN_VP_EXIT_CONTEXT exit_{};
};

} // namespace lx::runtime

#endif // _WIN32 && x86-64
