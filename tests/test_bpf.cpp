// eBPF as linuxity runs it (kernel/bpf.hpp) with no guest: what the maps
// answer, what the verifier lets by, and what a program does to a packet.
#include "linuxity/kernel/bpf.hpp"

#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

namespace bpf = lx::kernel::bpf;
using bpf::Insn;

static int fails = 0;
#define CHECK(cond) do { if (!(cond)) { \
    std::printf("bpf: FAIL line %d: %s\n", __LINE__, #cond); ++fails; } } while (0)

namespace {
// The kernel's instruction macros, by the same names less their prefix.
constexpr std::uint8_t kDw = 0x18, kW = 0x00, kB = 0x10;
constexpr Insn ins(std::uint8_t code, unsigned dst, unsigned src, int off, std::int32_t imm) {
    return {code, static_cast<std::uint8_t>(dst | src << 4), static_cast<std::int16_t>(off), imm};
}
constexpr Insn mov64(unsigned d, unsigned s) { return ins(0xbf, d, s, 0, 0); }
constexpr Insn mov64i(unsigned d, std::int32_t v) { return ins(0xb7, d, 0, 0, v); }
constexpr Insn mov32i(unsigned d, std::int32_t v) { return ins(0xb4, d, 0, 0, v); }
constexpr Insn alu64i(std::uint8_t o, unsigned d, std::int32_t v) { return ins(0x07 | o, d, 0, 0, v); }
constexpr Insn alu32i(std::uint8_t o, unsigned d, std::int32_t v) { return ins(0x04 | o, d, 0, 0, v); }
constexpr Insn alu64(std::uint8_t o, unsigned d, unsigned s) { return ins(0x0f | o, d, s, 0, 0); }
constexpr Insn st(std::uint8_t size, unsigned d, int off, std::int32_t v) { return ins(0x62 | size, d, 0, off, v); }
constexpr Insn stx(std::uint8_t size, unsigned d, unsigned s, int off) { return ins(0x63 | size, d, s, off, 0); }
constexpr Insn ldx(std::uint8_t size, unsigned d, unsigned s, int off) { return ins(0x61 | size, d, s, off, 0); }
constexpr Insn jmpi(std::uint8_t o, unsigned d, std::int32_t v, int off) { return ins(0x05 | o, d, 0, off, v); }
constexpr Insn call(std::int32_t fn) { return ins(0x85, 0, 0, 0, fn); }
constexpr Insn leave() { return ins(0x95, 0, 0, 0, 0); }
constexpr Insn ld_abs(std::uint8_t size, std::int32_t at) { return ins(0x20 | size, 0, 0, 0, at); }
void map_fd(std::vector<Insn>& p, unsigned d, int fd) {
    p.push_back(ins(0x18, d, 1, 0, fd));
    p.push_back({});
}
void imm64(std::vector<Insn>& p, unsigned d, std::uint64_t v) {
    p.push_back(ins(0x18, d, 0, 0, static_cast<std::int32_t>(v)));
    p.push_back(ins(0, 0, 0, 0, static_cast<std::int32_t>(v >> 32)));
}
// r0 = &map[fd][key], through a key at fp-4; the null check is the caller's
void lookup(std::vector<Insn>& p, int fd, std::int32_t key) {
    map_fd(p, 1, fd);
    p.push_back(mov64(2, 10));
    p.push_back(alu64i(bpf::op::kAdd, 2, -4));
    p.push_back(st(kW, 2, 0, key));
    p.push_back(call(bpf::helper::kMapLookup));
}

struct World {
    std::vector<std::shared_ptr<bpf::Map>> maps;
    int make(std::uint32_t type, std::uint32_t key, std::uint32_t value, std::uint32_t max) {
        maps.push_back(std::make_shared<bpf::Map>(type, key, value, max, 0));
        return static_cast<int>(maps.size()) + 2;   // fds from 3
    }
    bpf::Loaded load(const std::vector<Insn>& p) {
        return bpf::load(p, [this](int fd) -> std::shared_ptr<bpf::Map> {
            return fd >= 3 && static_cast<std::size_t>(fd - 3) < maps.size() ? maps[static_cast<std::size_t>(fd - 3)] : nullptr;
        });
    }
    std::uint64_t at(int fd, std::uint32_t key) {
        std::uint64_t v = 0;
        bpf::Map& m = *maps[static_cast<std::size_t>(fd - 3)];
        const auto slot = m.find(reinterpret_cast<const std::byte*>(&key));
        if (slot >= 0) std::memcpy(&v, m.value(static_cast<std::size_t>(slot)), 8);
        return v;
    }
};
std::uint32_t run_on(bpf::Program& p, const char* text) {
    bpf::Clock clock;
    return bpf::run(p, std::as_bytes(std::span{text, std::strlen(text)}), clock);
}
const std::byte* raw(const void* p) { return static_cast<const std::byte*>(p); }
std::byte* raw(void* p) { return static_cast<std::byte*>(p); }

void maps() {
    using M = bpf::Map;
    CHECK(M::check(bpf::kMapArray, 8, 8, 1, 0) == -bpf::kEinval);   // an array's key is an index
    CHECK(M::check(bpf::kMapHash, 8, 0, 1, 0) == -bpf::kEinval);
    CHECK(M::check(bpf::kMapHash, 8, 8, 0, 0) == -bpf::kEinval);
    CHECK(M::check(99, 4, 8, 1, 0) == -bpf::kEinval);
    CHECK(M::check(bpf::kMapHash, 8, 8, 1, 0) == 0);

    M arr{bpf::kMapArray, 4, 8, 2, 0};
    std::uint32_t k = 1, out = 9;
    std::uint64_t v = 7;
    CHECK(arr.find(raw(&k)) == 1);                                   // there from the start, and zero
    CHECK(arr.update(raw(&k), raw(&v), bpf::kNoExist) == -bpf::kEexist);
    CHECK(arr.update(raw(&k), raw(&v), bpf::kAny) == 0);
    CHECK(arr.erase(raw(&k)) == -bpf::kEinval);
    CHECK(arr.next_key(nullptr, raw(&out)) == 0 && out == 0);
    CHECK(arr.next_key(raw(&k), raw(&out)) == -bpf::kEnoent);
    k = 2;
    CHECK(arr.find(raw(&k)) == -1);
    CHECK(arr.update(raw(&k), raw(&v), bpf::kAny) == -bpf::kE2big);

    M hash{bpf::kMapHash, 8, 8, 2, 0};
    const char a[] = "aaaaaaaa", b[] = "bbbbbbbb", c[] = "cccccccc";
    char got[8];
    CHECK(hash.find(raw(a)) == -1);
    CHECK(hash.update(raw(a), raw(&v), bpf::kExist) == -bpf::kEnoent);
    CHECK(hash.update(raw(a), raw(&v), bpf::kNoExist) == 0);
    CHECK(hash.update(raw(a), raw(&v), bpf::kNoExist) == -bpf::kEexist);
    CHECK(hash.update(raw(b), raw(&v), bpf::kAny) == 0);
    CHECK(hash.update(raw(c), raw(&v), bpf::kAny) == -bpf::kE2big);   // full
    CHECK(hash.update(raw(a), raw(&v), 3) == -bpf::kEinval);
    CHECK(hash.next_key(nullptr, raw(got)) == 0 && !std::memcmp(got, a, 8));
    CHECK(hash.next_key(raw(a), raw(got)) == 0 && !std::memcmp(got, b, 8));
    CHECK(hash.next_key(raw(b), raw(got)) == -bpf::kEnoent);
    CHECK(hash.erase(raw(a)) == 0 && hash.erase(raw(a)) == -bpf::kEnoent);
    CHECK(hash.update(raw(c), raw(&v), bpf::kAny) == 0 && hash.find(raw(c)) >= 0);   // into the freed place
}

void programs() {
    World w;
    const int one = w.make(bpf::kMapArray, 4, 8, 1), two = w.make(bpf::kMapArray, 4, 8, 2);

    {   // map[0] = 1, on every packet; the packet is dropped (r0 = 0)
        std::vector<Insn> p;
        lookup(p, one, 0);
        p.insert(p.end(), {jmpi(bpf::op::kJeq, 0, 0, 2), mov64(1, 0), st(kDw, 1, 0, 1), mov64i(0, 0), leave()});
        auto l = w.load(p);
        CHECK(l.prog && !l.err && !l.log.empty());
        if (l.prog) CHECK(run_on(*l.prog, "Ahoj!") == 0 && w.at(one, 0) == 1);
    }
    {   // sums that need all 64 bits, kept in two places of one map
        constexpr std::uint64_t kBig = 1ull << 60;
        std::vector<Insn> p{mov64i(6, 1)};
        lookup(p, two, 0);
        p.insert(p.end(), {jmpi(bpf::op::kJeq, 0, 0, 17), mov64(3, 0)});
        imm64(p, 4, kBig);
        p.insert(p.end(), {alu64(bpf::op::kAdd, 4, 6), stx(kDw, 3, 4, 0)});
        lookup(p, two, 1);
        p.insert(p.end(), {jmpi(bpf::op::kJeq, 0, 0, 5), mov64(3, 0)});
        imm64(p, 4, kBig);
        p.insert(p.end(), {alu64(bpf::op::kSub, 4, 6), stx(kDw, 3, 4, 0), mov64i(0, 0), leave()});
        auto l = w.load(p);
        CHECK(l.prog && !l.err);
        if (l.prog) CHECK(run_on(*l.prog, "x") == 0 && w.at(two, 0) == kBig + 1 && w.at(two, 1) == kBig - 1);
    }
    {   // a number the verifier must know all 64 bits of: 0xffffffff + 1 >> 26
        //  is 64, and 64 bytes before a map value is not the program's
        std::vector<Insn> p;
        lookup(p, one, 0);
        p.insert(p.end(), {jmpi(bpf::op::kJne, 0, 0, 2), mov64i(0, 0), leave(),
                           mov32i(1, -1), alu64i(bpf::op::kAdd, 1, 1), alu64i(bpf::op::kRsh, 1, 26), stx(kDw, 0, 1, 0),
                           mov64(2, 0), alu64(bpf::op::kSub, 2, 1), mov64i(3, 0x1234), stx(kDw, 2, 3, 0), mov32i(0, 0), leave()});
        auto l = w.load(p);
        CHECK(!l.prog && l.err == -bpf::kEacces && l.log.find("invalid access to map value") != std::string::npos);
    }
    {   // 2 << 31 >> 31 in 32 bits is 0, less 2 is 0xfffffffe: no offset for a pointer
        std::vector<Insn> p{mov64i(8, 2), alu64i(bpf::op::kLsh, 8, 31), alu32i(bpf::op::kRsh, 8, 31), alu32i(bpf::op::kSub, 8, 2)};
        lookup(p, one, 0);
        p.insert(p.end(), {jmpi(bpf::op::kJne, 0, 0, 1), leave(), alu64(bpf::op::kAdd, 0, 8), stx(kDw, 0, 8, 0), mov64i(0, 0), leave()});
        auto l = w.load(p);
        CHECK(!l.prog && l.err == -bpf::kEinval && !l.log.empty());
    }
    {   // an index the program has bounded reaches the value; one it hasn't doesn't
        const int wide = w.make(bpf::kMapArray, 4, 64, 1);
        const auto indexed = [&](bool bounded) {
            std::vector<Insn> p{mov64(6, 1)};
            lookup(p, wide, 0);
            p.insert(p.end(), {jmpi(bpf::op::kJne, 0, 0, 2), mov64i(0, 0), leave(), ldx(kW, 7, 6, 0)});   // r7 = skb->len
            if (bounded) p.insert(p.end(), {jmpi(bpf::op::kJlt, 7, 64, 2), mov64i(0, 0), leave()});
            p.insert(p.end(), {alu64(bpf::op::kAdd, 0, 7), st(kB, 0, 0, 0x55), mov64i(0, -1), leave()});
            return p;
        };
        auto ok = w.load(indexed(true)), bad = w.load(indexed(false));
        CHECK(ok.prog && !ok.err);
        CHECK(!bad.prog && bad.err == -bpf::kEacces);
        if (ok.prog) {
            CHECK(run_on(*ok.prog, "abcde") == 0xffffffffu);
            bpf::Map& m = *w.maps[static_cast<std::size_t>(wide - 3)];
            CHECK(static_cast<int>(m.value(0)[5]) == 0x55 && static_cast<int>(m.value(0)[4]) == 0);
        }
    }
    {   // the packet itself: keep it if it begins with "Ah", through ld_abs
        const std::vector<Insn> p{mov64(6, 1), ld_abs(0x08, 0), jmpi(bpf::op::kJeq, 0, 0x4168, 2), mov64i(0, 0), leave(), mov64i(0, -1), leave()};
        auto l = w.load(p);
        CHECK(l.prog && !l.err);
        if (l.prog) CHECK(run_on(*l.prog, "Ahoj!") == 0xffffffffu && run_on(*l.prog, "Nope") == 0 && run_on(*l.prog, "A") == 0);
    }
}

void refusals() {
    World w;
    const int one = w.make(bpf::kMapArray, 4, 8, 1);
    const auto err = [&](const std::vector<Insn>& p) { return w.load(p).err; };
    CHECK(err({mov64i(0, 0)}) == -bpf::kEinval);                                         // runs off the end
    CHECK(err({leave()}) == -bpf::kEacces);                                              // r0 never set
    CHECK(err({mov64(0, 2), leave()}) == -bpf::kEacces);                                 // r2 never set
    CHECK(err({mov64i(0, 0), jmpi(bpf::op::kJeq, 0, 0, 5), leave()}) == -bpf::kEinval);  // a jump to nowhere
    CHECK(err({mov64i(0, 0), leave(), mov64i(0, 1), leave()}) == -bpf::kEinval);         // out of reach
    CHECK(err({mov64i(10, 0), mov64i(0, 0), leave()}) == -bpf::kEacces);                 // the frame pointer
    CHECK(err({ldx(kDw, 0, 10, -8), leave()}) == -bpf::kEacces);                         // stack never written
    CHECK(err({st(kDw, 10, 0, 0), mov64i(0, 0), leave()}) == -bpf::kEacces);             // above the stack
    CHECK(err({st(kDw, 10, -520, 0), mov64i(0, 0), leave()}) == -bpf::kEacces);          // below it
    CHECK(err({mov64i(0, 0), call(9999), leave()}) == -bpf::kEinval);                    // no such helper
    CHECK(err({mov64i(1, 5), ldx(kW, 0, 1, 0), leave()}) == -bpf::kEacces);              // a number is no pointer
    CHECK(err({ldx(kW, 0, 1, 76), leave()}) == -bpf::kEacces);                           // skb->data
    CHECK(err({st(kW, 1, 0, 0), mov64i(0, 0), leave()}) == -bpf::kEacces);               // skb->len is not ours to set
    CHECK(err({st(kW, 1, 48, 7), ldx(kW, 0, 1, 48), leave()}) == 0);                     // skb->cb is
    CHECK(err({alu64i(bpf::op::kDiv, 1, 0), mov64i(0, 0), leave()}) == -bpf::kEinval);
    CHECK(err({mov64i(0, 0), alu64i(bpf::op::kLsh, 0, 64), leave()}) == -bpf::kEinval);
    CHECK(err({ins(0xff, 0, 0, 0, 0), leave()}) == -bpf::kEinval);
    CHECK(err({mov64i(0, 0), jmpi(bpf::op::kJa, 0, 0, -2)}) == -bpf::kE2big);            // round and round
    {
        std::vector<Insn> p;   // a map value used before it is known not to be null
        lookup(p, one, 0);
        p.insert(p.end(), {st(kDw, 0, 0, 1), mov64i(0, 0), leave()});
        CHECK(err(p) == -bpf::kEacces);
        std::vector<Insn> q;
        map_fd(q, 1, 77);
        q.insert(q.end(), {mov64i(0, 0), leave()});
        CHECK(err(q) == -bpf::kEbadf);
    }
    {   // a pointer kept on the stack is still one when it comes back
        std::vector<Insn> p;
        lookup(p, one, 0);
        p.insert(p.end(), {jmpi(bpf::op::kJne, 0, 0, 2), mov64i(0, 0), leave(), stx(kDw, 10, 0, -16), ldx(kDw, 3, 10, -16),
                           st(kDw, 3, 0, 9), mov64i(0, 0), leave()});
        auto l = w.load(p);
        CHECK(l.prog && !l.err);
        if (l.prog) CHECK(run_on(*l.prog, "x") == 0 && w.at(one, 0) == 9);
    }
}
}  // namespace

int main() {
    maps();
    programs();
    refusals();
    if (fails) return 1;
    std::puts("bpf: ok");
    return 0;
}
