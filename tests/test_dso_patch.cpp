// Rewriting a library ahead of time (runtime/linux/dso_patch.hpp), with no
// guest: which byte patterns count as a syscall site, and what a rewritten
// file looks like to a loader.
#include <cstdio>

#if defined(__linux__) && defined(__x86_64__)

#include "linuxity/runtime/linux/dso_patch.hpp"

#include <cstring>
#include <vector>

using namespace lx::runtime;

static int fails = 0;
#define CHECK(cond) do { if (!(cond)) { \
    std::printf("dso_patch: FAIL line %d: %s\n", __LINE__, #cond); ++fails; } } while (0)

namespace {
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
    eh.machine = 62;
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
}  // namespace

int main() {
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

#else
int main() {
    std::printf("dso_patch: ok (libraries are rewritten on x86-64 Linux only)\n");
    return 0;
}
#endif
