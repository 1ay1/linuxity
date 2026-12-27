// Rewriting a library ahead of time (runtime/linux/dso_patch.hpp), with no
// guest: which byte patterns count as a syscall site, and what a rewritten
// file looks like to a loader.
#include <cstdio>

#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))

#include "linuxity/runtime/linux/dso_patch.hpp"

#include <cstring>
#include <vector>

using namespace lx::runtime;

static int fails = 0;
#define CHECK(cond) do { if (!(cond)) { \
    std::printf("dso_patch: FAIL line %d: %s\n", __LINE__, #cond); ++fails; } } while (0)

namespace {
template <class T>
void put(std::vector<unsigned char>& v, std::size_t at, const T& x) { std::memcpy(v.data() + at, &x, sizeof x); }
template <class T>
T get(const std::vector<unsigned char>& v, std::size_t at) { T x; std::memcpy(&x, v.data() + at, sizeof x); return x; }

// One executable segment (the whole file, from offset 0) holding `code` at
// 0x200, as a shared object.
std::vector<unsigned char> elf_with(const std::vector<unsigned char>& code) {
    std::vector<unsigned char> f(0x1000, 0x90);
    dso::detail::Ehdr eh{};
    std::memcpy(eh.ident, "\177ELF\2\1\1", 7);
    eh.type = 3;
    eh.machine = dso::kMachine;
    eh.version = 1;
    eh.phoff = 64;
    eh.ehsize = 64;
    eh.phentsize = 56;
    eh.phnum = 2;
    put(f, 0, eh);
    put(f, 64, dso::detail::Phdr{6 /*PHDR*/, 4, 64, 64, 64, 112, 112, 8});
    put(f, 64 + 56, dso::detail::Phdr{1 /*LOAD*/, 5, 0, 0, 0, 0x1000, 0x1000, 0x1000});
    std::memcpy(f.data() + 0x200, code.data(), code.size());
    return f;
}

// A segment's zeros become bytes of the file, up to the end of its page.
void check_bss() {
    std::vector<unsigned char> img(0x1800, 0xee);
    std::vector<dso::detail::Phdr> ph = {{1, 5, 0, 0, 0, 0x1000, 0x1000, 0x1000},
                                         {1, 6, 0x1000, 0x1000, 0x1000, 0x500, 0x900, 0x1000}};
    CHECK(dso::detail::bss_to_file(img, ph));
    CHECK(ph[0].filesz == 0x1000 && ph[1].filesz == 0x900 && ph[1].memsz == 0x900);
    CHECK(img.size() == dso::detail::up(0x1900, dso::kAlign));
    CHECK(img[0x14ff] == 0xee);
    for (std::size_t i = 0x1500; i < img.size(); ++i)
        if (img[i] != 0) { CHECK(!"zero to the end of the page"); break; }
    // no room: another segment's bytes stand right after
    ph = {{1, 6, 0, 0, 0, 0x500, 0x900, 0x1000}, {1, 5, 0x600, 0x10600, 0x10600, 0x100, 0x100, 0x1000}};
    CHECK(!dso::detail::bss_to_file(img, ph));
}

#if defined(__x86_64__)
// `pre` (three bytes or more) then the five bytes and a syscall
bool site(std::vector<unsigned char> pre, std::vector<unsigned char> five, std::uint32_t* nr = nullptr) {
    std::vector<unsigned char> b = std::move(pre);
    const std::size_t at = b.size();
    b.insert(b.end(), five.begin(), five.end());
    b.push_back(0x0f);
    b.push_back(0x05);
    std::uint32_t n = 0;
    const bool ok = dso::static_site(b.data() + at, n);
    if (nr) *nr = n;
    return ok;
}
bool wants(std::uint32_t nr) { return nr == 257 || nr == 39 || nr == 3; }
#else
bool wants(std::uint32_t nr) { return nr == 56 || nr == 172 || nr == 57; }

std::vector<unsigned char> words(std::initializer_list<std::uint32_t> w) {
    std::vector<unsigned char> b(w.size() * 4);
    std::memcpy(b.data(), w.begin(), b.size());
    return b;
}
// where a branch (b, bl) at `at` goes
std::uint64_t goes(std::uint64_t at, std::uint32_t w) {
    return at + static_cast<std::uint64_t>(static_cast<std::int64_t>(static_cast<std::int32_t>(w << 6) >> 6) * 4);
}
// what a load from near the pc (ldr, adr of an aligned address) at `at` names
std::uint64_t names(std::uint64_t at, std::uint32_t w) {
    return at + static_cast<std::uint64_t>(static_cast<std::int64_t>(static_cast<std::int32_t>(w << 8) >> 13) * 4);
}
#endif
}  // namespace

#if defined(__aarch64__)
int main() {
    // -- what can move ------------------------------------------------------
    CHECK(dso::movable(0xd2800708u));    // mov x8, #56
    CHECK(dso::movable(0xaa0103e8u));    // mov x8, x1
    CHECK(dso::movable(0x93407c00u));    // sxtw x0, w0
    CHECK(dso::movable(0xf94007e8u));    // ldr x8, [sp, #8]
    CHECK(dso::movable(0xa94117e4u));    // ldp x4, x5, [sp, #16]
    CHECK(dso::movable(0x910043e1u));    // add x1, sp, #16
    CHECK(!dso::movable(0x10000001u));   // adr x1, .
    CHECK(!dso::movable(0x90000001u));   // adrp x1, .
    CHECK(!dso::movable(0x58000041u));   // ldr x1, .+8
    CHECK(!dso::movable(0x14000002u));   // b
    CHECK(!dso::movable(0x54000040u));   // b.eq
    CHECK(!dso::movable(0xb4000040u));   // cbz x0
    CHECK(!dso::movable(0xd65f03c0u));   // ret
    CHECK(!dso::movable(0x885ffc20u));   // ldaxr
    CHECK(!dso::movable(dso::kSvc));
    check_bss();

    // -- a rewritten file -----------------------------------------------------
    const std::vector<unsigned char> boot(64, 0);
    const auto code = words({
        0xd2800708u, 0xd4000001u, 0xd65f03c0u,                // 0x200: openat
        0xd2800808u, 0xd4000001u, 0xd65f03c0u,                // 0x20c: write, not wanted
        0xd2800728u, 0xaa0103e0u, 0xd4000001u, 0xd65f03c0u,   // 0x218: close; the mov before the svc is of an argument
        0xaa0103e8u, 0xaa0203e0u, 0xd4000001u, 0xd65f03c0u,   // 0x228: whichever call x1 names
        0xd2800708u, 0x10000001u, 0xd4000001u});              // 0x238: adr can't move
    for (const bool loader : {false, true}) {
        std::vector<unsigned char> img = elf_with(code);
        const std::vector<unsigned char> before = img;
        dso::Rewritten rw;
        CHECK(dso::rewrite(img, boot, loader, wants, rw));
        CHECK(rw.sites == 3 && rw.tail_off == dso::kAlign);
        const std::uint64_t v = rw.tail_off;
        const auto eh = get<dso::detail::Ehdr>(img, 0);
        CHECK(eh.phoff == v && eh.phnum == 4);
        const auto text = get<dso::detail::Phdr>(rw.tail, 2 * 56);
        const auto data = get<dso::detail::Phdr>(rw.tail, 3 * 56);
        CHECK(text.flags == 5 && text.vaddr == v && text.offset == v && data.flags == 6 && data.vaddr == v + text.memsz);
        CHECK(text.align == dso::kAlign && data.vaddr % dso::kAlign == 0);
        CHECK(get<std::uint32_t>(rw.tail, data.offset - v) == 0);
        std::vector<unsigned char> undone = img;
        for (const std::size_t at : {0x200u, 0x21cu, 0x22cu}) {
            const std::uint64_t stub = goes(at, get<std::uint32_t>(img, at));
            CHECK(stub > v && stub + dso::kStubLen <= v + text.memsz);
            const auto w = [&](std::size_t i) { return get<std::uint32_t>(rw.tail, stub - v + i * 4); };
            CHECK(w(0) == get<std::uint32_t>(before, at));               // the instruction it replaced
            CHECK(names(stub + 8, w(2)) == data.vaddr && names(stub + 56, w(14)) == data.vaddr);
            CHECK(names(stub + 48, w(12)) == data.vaddr);
            CHECK(goes(stub + 36, w(9)) == at + 8);                      // answered: past the call
            CHECK(goes(stub + 44, w(11)) == at + 4);                     // not: the call itself
            const std::uint64_t entry = names(stub + 20, w(5));
            CHECK(get<std::uint64_t>(rw.tail, entry - v) ==
                  dso::fixed_base() + (loader ? LX_IG_ENTRY_LOADER_OFF : LX_IG_ENTRY_OFF));
            const std::uint64_t start = goes(stub + 52, w(13));
            CHECK(get<std::uint64_t>(rw.tail, start - v + 8) == dso::fixed_base());
            std::memcpy(undone.data() + at, before.data() + at, 4);
        }
        // nothing else in the code moved
        CHECK(std::memcmp(undone.data() + 0x200, before.data() + 0x200, 0xe00) == 0);
    }
    {
        std::vector<unsigned char> img = elf_with(words({0xd2800808u, 0xd4000001u}));
        const std::vector<unsigned char> before = img;
        dso::Rewritten rw;
        CHECK(dso::rewrite(img, boot, false, wants, rw) && rw.sites == 0 && img == before);
        img[18] = 62;   // x86-64
        CHECK(!dso::rewrite(img, boot, false, wants, rw));
    }
    if (fails == 0) std::printf("dso_patch: ok\n");
    return fails ? 1 : 0;
}
#else
int main() {
    check_bss();
    // -- what is a site -----------------------------------------------------
    std::uint32_t nr = 0;
    CHECK(site({0x49, 0x89, 0xca}, {0xb8, 0x01, 0x01, 0x00, 0x00}, &nr) && nr == 257);   // mov %rcx,%r10; mov $257,%eax
    CHECK(site({0x90, 0x90, 0x90}, {0xb8, 0x27, 0x00, 0x00, 0x00}, &nr) && nr == 39);
    CHECK(site({0x90, 0x90, 0x90}, {0x4c, 0x89, 0x5c, 0x24, 0x08}, &nr) && nr == ~0u);   // glibc's cancellable call
    CHECK(site({0x90, 0x90, 0x90}, {0xbf, 0x02, 0x00, 0x00, 0x00}, &nr) && nr == ~0u);   // mov $2,%edi
    CHECK(!site({0x90, 0x90, 0x90}, {0xb8, 0x00, 0x10, 0x00, 0x00}));     // no such call number
    CHECK(!site({0x90, 0x90, 0x90}, {0xbf, 0x00, 0x01, 0x00, 0x00}));     // may be a displacement: mov 0x100(%rdi),%edi
    // the opcode byte belongs to the instruction before
    CHECK(!site({0x90, 0x90, 0x41}, {0xb8, 0x01, 0x01, 0x00, 0x00}));     // mov $257,%r8d
    CHECK(!site({0x90, 0x90, 0x41}, {0xba, 0x08, 0x00, 0x00, 0x00}));     // mov $8,%r10d
    CHECK(!site({0x90, 0x90, 0x66}, {0xb8, 0x01, 0x01, 0x00, 0x00}));
    CHECK(!site({0x90, 0xc7, 0x45}, {0xb8, 0x01, 0x01, 0x00, 0x00}));     // movl $257,-0x48(%rbp)
    CHECK(!site({0xc7, 0x44, 0x24}, {0xb8, 0x01, 0x01, 0x00, 0x00}));     // movl $257,-0x48(%rsp)
    CHECK(!site({0x90, 0x90, 0x8b}, {0xb8, 0x01, 0x01, 0x00, 0x00}));     // mov 0x101(%rax),%edi
    CHECK(!site({0x90, 0x48, 0x8b}, {0xb8, 0x4c, 0x01, 0x00, 0x00}));     // mov 0x14c(%rax),%rdi
    CHECK(!site({0x90, 0x8b, 0x84}, {0xb8, 0x01, 0x01, 0x00, 0x00}));     // mov 0x101(%rax,%rdi,4),%eax
    CHECK(!site({0x90, 0x0f, 0xb6}, {0xb8, 0x01, 0x01, 0x00, 0x00}));     // movzbl 0x101(%rax),%edi
    // ...but a displacement that fits a byte is written as one, so a small
    // number after the same bytes is a mov of its own
    CHECK(site({0x90, 0x90, 0x8b}, {0xb8, 0x03, 0x00, 0x00, 0x00}, &nr) && nr == 3);
    CHECK(!site({0x90, 0x90, 0x64}, {0x48, 0x8b, 0x44, 0x24, 0x08}));     // %fs: before it

    // -- a rewritten file -----------------------------------------------------
    const std::vector<unsigned char> boot(64, 0xc3);
    {
        // openat (wanted), write (not), and a mov to %r10d that is no site
        const std::vector<unsigned char> code = {
            0x49, 0x89, 0xca, 0xb8, 0x01, 0x01, 0x00, 0x00, 0x0f, 0x05, 0xc3,        // 0x200: site at 0x203
            0x90, 0x90, 0x90, 0xb8, 0x01, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xc3,        // 0x20b: write
            0x90, 0x90, 0x41, 0xba, 0x08, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xc3};       // 0x216
        std::vector<unsigned char> img = elf_with(code);
        const std::vector<unsigned char> before = img;
        dso::Rewritten rw;
        CHECK(dso::rewrite(img, boot, true, wants, rw));
        CHECK(rw.sites == 1);
        CHECK(rw.tail_off == 0x1000 && rw.tail.size() % 0x1000 == 0 && rw.tail.size() >= 0x2000);
        // the site is a jump into the new segment, to a stub that starts with
        // the instruction it replaced and comes back to the syscall
        CHECK(img[0x203] == 0xe9);
        const auto rel = get<std::int32_t>(img, 0x204);
        const std::uint64_t stub = 0x208 + static_cast<std::uint64_t>(static_cast<std::int64_t>(rel));
        CHECK(stub >= 0x1000 && stub + dso::kStubLen <= 0x1000 + rw.tail.size() - 0x1000);
        const unsigned char* s = rw.tail.data() + (stub - 0x1000);
        CHECK(std::memcmp(s, before.data() + 0x203, 5) == 0);
        CHECK(get<std::uint32_t>(rw.tail, stub - 0x1000 + 63) == LX_IG_SITE_LOADER);
        CHECK(get<std::uint64_t>(rw.tail, stub - 0x1000 + 69) == LX_IG_FIXED_BASE + LX_IG_ENTRY_OFF);
        // its last jump lands on the syscall it left
        const auto back = get<std::int32_t>(rw.tail, stub - 0x1000 + 96);
        CHECK(stub + 100 + static_cast<std::uint64_t>(static_cast<std::int64_t>(back)) == 0x208);
        // nothing else in the code moved
        img[0x203] = before[0x203];
        std::memcpy(img.data() + 0x204, before.data() + 0x204, 4);
        CHECK(std::memcmp(img.data() + 0x200, before.data() + 0x200, 0xe00) == 0);
        // the program headers moved into the new segment, which maps them,
        // with a code and a data segment after the ones it had
        const auto eh = get<dso::detail::Ehdr>(img, 0);
        CHECK(eh.phoff == 0x1000 && eh.phnum == 4);
        const auto p0 = get<dso::detail::Phdr>(rw.tail, 0);
        const auto p2 = get<dso::detail::Phdr>(rw.tail, 2 * 56);
        const auto p3 = get<dso::detail::Phdr>(rw.tail, 3 * 56);
        CHECK(p0.type == 6 && p0.vaddr == 0x1000 && p0.offset == 0x1000);
        CHECK(p2.type == 1 && p2.flags == 5 && p2.vaddr == 0x1000 && p2.offset == 0x1000);
        CHECK(p3.type == 1 && p3.flags == 6 && p3.vaddr == p2.vaddr + p2.memsz && p3.memsz == 0x1000);
        // the state word starts at 0 ("not started")
        CHECK(get<std::uint32_t>(rw.tail, p3.offset - 0x1000) == 0);
    }
    {
        // the number, a register cleared, the call: both move to the stub
        const std::vector<unsigned char> code = {
            0x90, 0x90, 0x90, 0xb8, 0x01, 0x01, 0x00, 0x00, 0x31, 0xff, 0x0f, 0x05, 0xc3,          // 0x200: xor %edi,%edi
            0x90, 0x90, 0x90, 0xb8, 0x03, 0x00, 0x00, 0x00, 0x45, 0x31, 0xd2, 0x0f, 0x05, 0xc3,    // 0x20d: xor %r10d,%r10d
            0x90, 0x90, 0x90, 0xb8, 0x03, 0x00, 0x00, 0x00, 0x31, 0xf7, 0x0f, 0x05, 0xc3};         // xor %esi,%edi clears nothing
        std::vector<unsigned char> img = elf_with(code);
        const std::vector<unsigned char> before = img;
        dso::Rewritten rw;
        CHECK(dso::rewrite(img, boot, false, wants, rw) && rw.sites == 2);
        const struct { std::size_t site, gap; } at[] = {{0x203, 2}, {0x210, 3}};
        for (const auto& a : at) {
            CHECK(img[a.site] == 0xe9);
            const auto far = [](std::uint64_t from, std::int32_t rel) { return from + static_cast<std::uint64_t>(static_cast<std::int64_t>(rel)); };
            const std::uint64_t stub = far(a.site + 5, get<std::int32_t>(img, a.site + 1));
            const std::size_t o = stub - 0x1000, g = a.gap;
            CHECK(std::memcmp(rw.tail.data() + o, before.data() + a.site, 5 + g) == 0);
            CHECK(get<std::uint64_t>(rw.tail, o + g + 69) == LX_IG_FIXED_BASE + LX_IG_ENTRY_OFF);
            CHECK(far(stub + g + 95, get<std::int32_t>(rw.tail, o + g + 91)) == a.site + 5 + g + 2);   // answered: past the call
            CHECK(far(stub + g + 100, get<std::int32_t>(rw.tail, o + g + 96)) == a.site + 5 + g);      // not: the call itself
            CHECK(std::memcmp(img.data() + a.site + 5, before.data() + a.site + 5, g + 2) == 0);
        }
    }
    {
        // nothing to rewrite: the file is left as it is
        std::vector<unsigned char> img = elf_with({0x90, 0x90, 0x90, 0xb8, 0x01, 0x00, 0x00, 0x00, 0x0f, 0x05});
        const std::vector<unsigned char> before = img;
        dso::Rewritten rw;
        CHECK(dso::rewrite(img, boot, false, wants, rw) && rw.sites == 0 && img == before);
    }
    {
        // not a program of this machine: refused, untouched
        std::vector<unsigned char> img = elf_with({0x90});
        img[18] = 183;   // aarch64
        const std::vector<unsigned char> before = img;
        dso::Rewritten rw;
        CHECK(!dso::rewrite(img, boot, false, wants, rw) && img == before);
        std::vector<unsigned char> text = {'#', '!', '/', 'b', 'i', 'n', '/', 's', 'h', '\n'};
        CHECK(!dso::rewrite(text, boot, false, wants, rw));
    }
    if (fails == 0) std::printf("dso_patch: ok\n");
    return fails ? 1 : 0;
}
#endif

#else
int main() {
    std::printf("dso_patch: ok (libraries are rewritten on Linux only)\n");
    return 0;
}
#endif
