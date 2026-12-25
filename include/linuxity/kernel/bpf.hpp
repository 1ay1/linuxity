// eBPF, as far as linuxity runs it itself: maps, a verifier and an
// interpreter for socket filters.
//
// The host keeps bpf(2) for its own root, so a guest's root would have none.
// What a socket filter needs is small enough to give it here: hash and array
// maps, the instruction set, and the helpers such a program may call.
//
// The verifier follows every path of a program, as the kernel's does, with a
// plainer idea of what a register holds: a number within a range, or a
// pointer to the stack, the packet's context or a map value, at an offset.
// It refuses what it can't show to be in bounds, which is more than the
// kernel refuses. The interpreter doesn't rely on it: every pointer is an
// address in a space of its own (see Space), and every access is looked up
// and checked again, so a program can touch nothing but its stack, its
// context and its maps whatever the verifier let by.
#pragma once

#include <algorithm>
#include <array>
#include <bit>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace lx::kernel::bpf {

// errno values, as the calls return them (negated)
inline constexpr std::int64_t kEperm = 1, kEnoent = 2, kE2big = 7, kEbadf = 9, kEnomem = 12, kEacces = 13,
                              kEexist = 17, kEinval = 22, kEnospc = 28;

struct Insn {
    std::uint8_t code{0}, regs{0};
    std::int16_t off{0};
    std::int32_t imm{0};
    [[nodiscard]] constexpr unsigned dst() const noexcept { return regs & 0xfu; }
    [[nodiscard]] constexpr unsigned src() const noexcept { return regs >> 4; }
};
static_assert(sizeof(Insn) == 8);

inline constexpr std::uint32_t kMapHash = 1, kMapArray = 2, kProgSocketFilter = 1;
inline constexpr std::uint64_t kAny = 0, kNoExist = 1, kExist = 2;
inline constexpr std::size_t kStackSize = 512, kMostInsns = 1'000'000, kMostBranches = 8192, kMostMapBytes = 64u << 20;

// -- maps ------------------------------------------------------------------------------

class Map {
public:
    std::uint32_t type, key_size, value_size, max_entries, flags;

    // 0, or why such a map can't be made.
    [[nodiscard]] static std::int64_t check(std::uint32_t type, std::uint32_t key, std::uint32_t value, std::uint32_t max,
                                            std::uint32_t flags) noexcept {
        constexpr std::uint32_t kNoPrealloc = 1;
        if (type != kMapHash && type != kMapArray) return -kEinval;
        if (!value || !max || !key) return -kEinval;
        if (type == kMapArray && (key != 4 || flags)) return -kEinval;
        if (type == kMapHash && (flags & ~kNoPrealloc)) return -kEinval;
        if (key > kStackSize || value > kMostMapBytes) return -kE2big;
        if (type == kMapArray && (std::uint64_t{max} * ((value + 7u) & ~7u)) > kMostMapBytes) return -kEnomem;
        return 0;
    }
    Map(std::uint32_t t, std::uint32_t k, std::uint32_t v, std::uint32_t max, std::uint32_t f)
        : type{t}, key_size{k}, value_size{v}, max_entries{max}, flags{f} {
        if (type == kMapArray) values_.resize(std::size_t{max} * stride());
    }

    // A value sits in a slot, `stride` bytes after the one before.
    [[nodiscard]] std::size_t stride() const noexcept { return (std::size_t{value_size} + 7) & ~std::size_t{7}; }
    [[nodiscard]] std::size_t slots() const noexcept { return values_.size() / stride(); }
    [[nodiscard]] std::byte* value(std::size_t slot) noexcept { return values_.data() + slot * stride(); }

    // The slot of `key` (key_size bytes), or -1.
    [[nodiscard]] std::int64_t find(const std::byte* key) const {
        if (type == kMapArray) {
            std::uint32_t i = 0;
            std::memcpy(&i, key, 4);
            return i < max_entries ? std::int64_t{i} : -1;
        }
        const auto it = index_.find(name(key));
        return it == index_.end() ? -1 : std::int64_t{it->second};
    }
    [[nodiscard]] std::int64_t update(const std::byte* key, const std::byte* val, std::uint64_t how) {
        if (how > kExist) return -kEinval;
        std::int64_t slot = find(key);
        if (type == kMapArray) {
            if (slot < 0) return -kE2big;
            if (how == kNoExist) return -kEexist;
        } else if (slot >= 0) {
            if (how == kNoExist) return -kEexist;
        } else {
            if (how == kExist) return -kEnoent;
            if (index_.size() >= max_entries) return -kE2big;
            if (!free_.empty()) {
                slot = free_.back();
                free_.pop_back();
            } else {
                if (values_.size() + stride() > kMostMapBytes) return -kEnomem;
                slot = static_cast<std::int64_t>(slots());
                values_.resize(values_.size() + stride());
                keys_.emplace_back();
            }
            keys_[static_cast<std::size_t>(slot)] = name(key);
            index_.emplace(name(key), static_cast<std::uint32_t>(slot));
        }
        std::memcpy(value(static_cast<std::size_t>(slot)), val, value_size);
        return 0;
    }
    [[nodiscard]] std::int64_t erase(const std::byte* key) {
        if (type == kMapArray) return -kEinval;
        const auto it = index_.find(name(key));
        if (it == index_.end()) return -kEnoent;
        std::memset(value(it->second), 0, stride());
        keys_[it->second].clear();
        free_.push_back(it->second);
        index_.erase(it);
        return 0;
    }
    // The key after `key` into `out`; the first one for no key, or one that
    // isn't there.
    [[nodiscard]] std::int64_t next_key(const std::byte* key, std::byte* out) const {
        if (type == kMapArray) {
            std::uint32_t i = 0;
            if (key) std::memcpy(&i, key, 4);
            const std::uint32_t next = !key || i >= max_entries ? 0 : i + 1;
            if (next >= max_entries) return -kEnoent;
            std::memcpy(out, &next, 4);
            return 0;
        }
        const std::int64_t at = key ? find(key) : -1;
        for (auto i = static_cast<std::size_t>(at + 1); i < keys_.size(); ++i)
            if (!keys_[i].empty()) {
                std::memcpy(out, keys_[i].data(), key_size);
                return 0;
            }
        return -kEnoent;
    }

private:
    [[nodiscard]] std::string name(const std::byte* key) const { return {reinterpret_cast<const char*>(key), key_size}; }
    std::vector<std::byte> values_;
    std::unordered_map<std::string, std::uint32_t> index_;   // hash: key -> slot
    std::vector<std::string> keys_;                          // hash: slot -> key, empty if free
    std::vector<std::uint32_t> free_;
};

struct Program {
    std::vector<Insn> insns;   // a map's ld_imm64 names it by its place in `maps`
    std::vector<std::shared_ptr<Map>> maps;
};

// -- the instruction set -----------------------------------------------------------------

namespace op {
inline constexpr std::uint8_t kLd = 0, kLdx = 1, kSt = 2, kStx = 3, kAlu = 4, kJmp = 5, kJmp32 = 6, kAlu64 = 7;
inline constexpr std::uint8_t kAdd = 0x00, kSub = 0x10, kMul = 0x20, kDiv = 0x30, kOr = 0x40, kAnd = 0x50, kLsh = 0x60,
                              kRsh = 0x70, kNeg = 0x80, kMod = 0x90, kXor = 0xa0, kMov = 0xb0, kArsh = 0xc0, kEnd = 0xd0;
inline constexpr std::uint8_t kJa = 0x00, kJeq = 0x10, kJgt = 0x20, kJge = 0x30, kJset = 0x40, kJne = 0x50, kJsgt = 0x60,
                              kJsge = 0x70, kCall = 0x80, kExit = 0x90, kJlt = 0xa0, kJle = 0xb0, kJslt = 0xc0, kJsle = 0xd0;
inline constexpr std::uint8_t kImm = 0x00, kAbs = 0x20, kInd = 0x40, kMem = 0x60, kAtomic = 0xc0;
inline constexpr std::uint8_t kX = 0x08;
}  // namespace op

[[nodiscard]] constexpr unsigned size_of(std::uint8_t code) noexcept {
    switch (code & 0x18) {
        case 0x00: return 4;
        case 0x08: return 2;
        case 0x10: return 1;
        default: return 8;
    }
}

// What an arithmetic instruction computes. Division by zero gives 0 and a
// remainder by zero leaves the number as it was, as the kernel has it.
[[nodiscard]] constexpr std::uint64_t compute(std::uint8_t o, bool wide, std::uint64_t a, std::uint64_t b) noexcept {
    const unsigned bits = wide ? 64 : 32;
    if (!wide) {
        a = static_cast<std::uint32_t>(a);
        b = static_cast<std::uint32_t>(b);
    }
    const auto by = static_cast<unsigned>(b & (bits - 1));
    std::uint64_t v = 0;
    switch (o) {
        case op::kAdd: v = a + b; break;
        case op::kSub: v = a - b; break;
        case op::kMul: v = a * b; break;
        case op::kDiv: v = b ? a / b : 0; break;
        case op::kMod: v = b ? a % b : a; break;
        case op::kOr: v = a | b; break;
        case op::kAnd: v = a & b; break;
        case op::kXor: v = a ^ b; break;
        case op::kLsh: v = a << by; break;
        case op::kRsh: v = a >> by; break;
        case op::kArsh:
            v = wide ? static_cast<std::uint64_t>(static_cast<std::int64_t>(a) >> by)
                     : static_cast<std::uint64_t>(static_cast<std::uint32_t>(static_cast<std::int32_t>(a) >> by));
            break;
        case op::kNeg: v = 0 - a; break;
        case op::kMov: v = b; break;
        default: break;
    }
    return wide ? v : static_cast<std::uint32_t>(v);
}
[[nodiscard]] constexpr std::uint64_t swap_bytes(std::uint64_t v, std::int32_t bits, bool swap) noexcept {
    const unsigned bytes = bits == 16 ? 2 : bits == 32 ? 4 : 8;
    if (bytes < 8) v &= (1ull << (bytes * 8)) - 1;
    if (!swap) return v;
    std::uint64_t out = 0;
    for (unsigned i = 0; i < bytes; ++i) out = out << 8 | (v >> (i * 8) & 0xff);
    return out;
}
[[nodiscard]] constexpr bool holds(std::uint8_t o, bool wide, std::uint64_t a, std::uint64_t b) noexcept {
    if (!wide) {
        a = static_cast<std::uint32_t>(a);
        b = static_cast<std::uint32_t>(b);
    }
    const auto sa = wide ? static_cast<std::int64_t>(a) : std::int64_t{static_cast<std::int32_t>(a)};
    const auto sb = wide ? static_cast<std::int64_t>(b) : std::int64_t{static_cast<std::int32_t>(b)};
    switch (o) {
        case op::kJeq: return a == b;
        case op::kJne: return a != b;
        case op::kJgt: return a > b;
        case op::kJge: return a >= b;
        case op::kJlt: return a < b;
        case op::kJle: return a <= b;
        case op::kJset: return (a & b) != 0;
        case op::kJsgt: return sa > sb;
        case op::kJsge: return sa >= sb;
        case op::kJslt: return sa < sb;
        case op::kJsle: return sa <= sb;
        default: return false;
    }
}
[[nodiscard]] constexpr bool is_compare(std::uint8_t o) noexcept {
    return o != op::kJa && o != op::kCall && o != op::kExit && o <= op::kJsle && o != 0xe0 && o != 0xf0;
}

// The helpers a socket filter may call.
namespace helper {
inline constexpr std::int32_t kMapLookup = 1, kMapUpdate = 2, kMapDelete = 3, kKtimeNs = 5, kRandom = 7, kCpu = 8,
                              kSkbLoadBytes = 26;
}

// The packet's context, a struct __sk_buff: what of it a socket filter may
// read, and the scratch words it may write.
inline constexpr int kCtxSize = 192, kCtxReadable = 72, kCtxCb = 48, kCtxCbEnd = 68;

// -- the verifier ------------------------------------------------------------------------

struct Verdict {
    std::int64_t err{0};   // 0, or a negated errno
    std::string log;
};

class Verifier {
public:
    Verifier(std::span<const Insn> code, std::span<const std::shared_ptr<Map>> maps) : code_{code}, maps_{maps} {}

    [[nodiscard]] Verdict run() {
        if (code_.empty() || code_.size() > kMostInsns) return {-kE2big, {}};
        if (!shape()) return done();
        State first;
        first.r[1] = {.t = T::ctx};
        first.r[10] = {.t = T::stack};
        work_.push_back({0, first});
        while (!work_.empty() && !err_) {
            auto [pc, st] = std::move(work_.back());
            work_.pop_back();
            while (!err_ && step(pc, st)) {}
        }
        return done();
    }

private:
    enum class T : std::uint8_t { none, scalar, ctx, stack, map, value_or_null, value };
    // A scalar is within [lo, hi]. A pointer is `off` past where it points,
    // and a map value's also some variable part within [lo, hi].
    struct Reg {
        T t{T::none};
        std::uint16_t map{0};
        std::uint32_t id{0};
        std::int64_t off{0};
        std::uint64_t lo{0}, hi{0};
        [[nodiscard]] bool known() const noexcept { return t == T::scalar && lo == hi; }
    };
    struct Slot {
        Reg spill;              // what a whole-slot store put there, if `whole`
        std::uint8_t set{0};    // bytes written, a bit each
        bool whole{false};
    };
    struct State {
        std::array<Reg, 11> r;
        std::array<Slot, kStackSize / 8> stack;
    };
    struct Todo { std::size_t pc; State st; };

    std::span<const Insn> code_;
    std::span<const std::shared_ptr<Map>> maps_;
    std::vector<Todo> work_;
    std::int64_t err_{0};
    std::string log_;
    std::size_t done_{0};
    std::uint32_t next_id_{1};

    [[nodiscard]] static constexpr Reg number(std::uint64_t lo, std::uint64_t hi) noexcept { return {.t = T::scalar, .lo = lo, .hi = hi}; }
    [[nodiscard]] static constexpr Reg number(std::uint64_t v) noexcept { return number(v, v); }
    [[nodiscard]] static constexpr Reg any(unsigned bytes = 8) noexcept {
        return number(0, bytes >= 8 ? ~0ull : (1ull << (bytes * 8)) - 1);
    }
    [[nodiscard]] static const char* name(T t) noexcept {
        switch (t) {
            case T::none: return "?";
            case T::scalar: return "scalar";
            case T::ctx: return "ctx";
            case T::stack: return "fp";
            case T::map: return "map_ptr";
            case T::value_or_null: return "map_value_or_null";
            default: return "map_value";
        }
    }

#if defined(__GNUC__)
    __attribute__((format(printf, 3, 4)))
#endif
    bool fail(std::int64_t e, const char* fmt, ...) {
        char line[200];
        std::va_list ap;
        va_start(ap, fmt);
        std::vsnprintf(line, sizeof line, fmt, ap);
        va_end(ap);
        log_ += line;
        log_ += '\n';
        err_ = -e;
        return false;
    }
    [[nodiscard]] Verdict done() {
        char line[120];
        std::snprintf(line, sizeof line, "processed %zu insns (limit %zu) max_states_per_insn 0 total_states 0 peak_states 0 mark_read 0\n",
                      done_, kMostInsns);
        return {err_, log_ + line};
    }

    // Before any path is walked: every jump lands on an instruction, nothing
    // runs off the end, and nothing is out of reach.
    [[nodiscard]] bool shape() {
        const std::size_t n = code_.size();
        std::vector<std::uint8_t> second(n, 0), seen(n, 0);
        for (std::size_t i = 0; i < n; ++i)
            if (code_[i].code == (op::kLd | op::kImm | 0x18)) {
                if (i + 1 >= n || code_[i + 1].code || code_[i + 1].regs || code_[i + 1].off)
                    return fail(kEinval, "invalid bpf_ld_imm64 insn");
                second[++i] = 1;
            }
        std::vector<std::size_t> todo{0};
        const auto go = [&](std::size_t from, std::int64_t to) {
            if (to < 0 || static_cast<std::size_t>(to) >= n) return fail(kEinval, "jump out of range from insn %zu to %lld", from, static_cast<long long>(to));
            if (second[static_cast<std::size_t>(to)]) return fail(kEinval, "jump into the middle of ldimm64 insn %zu", from);
            if (!std::exchange(seen[static_cast<std::size_t>(to)], 1)) todo.push_back(static_cast<std::size_t>(to));
            return true;
        };
        seen[0] = 1;
        while (!todo.empty()) {
            const std::size_t i = todo.back();
            todo.pop_back();
            const Insn& in = code_[i];
            const std::uint8_t cls = in.code & 7, o = in.code & 0xf0;
            const auto next = static_cast<std::int64_t>(i) + (in.code == (op::kLd | op::kImm | 0x18) ? 2 : 1);
            if (cls == op::kJmp && o == op::kExit) continue;
            if (cls == op::kJmp && o == op::kJa) {
                if (!go(i, next + in.off)) return false;
                continue;
            }
            if ((cls == op::kJmp || cls == op::kJmp32) && is_compare(o) && !go(i, next + in.off)) return false;
            if (!go(i, next)) return false;
        }
        for (std::size_t i = 0; i < n; ++i)
            if (!seen[i] && !second[i]) return fail(kEinval, "unreachable insn %zu", i);
        return true;
    }

    [[nodiscard]] bool readable(const State& st, unsigned r) {
        if (r > 10) return fail(kEinval, "R%u is invalid", r);
        if (st.r[r].t == T::none) return fail(kEacces, "R%u !read_ok", r);
        return true;
    }
    [[nodiscard]] bool writable(unsigned r) {
        if (r > 10) return fail(kEinval, "R%u is invalid", r);
        if (r == 10) return fail(kEacces, "frame pointer is read only");
        return true;
    }

    // Numbers within ranges, through an operation.
    [[nodiscard]] static Reg arith(std::uint8_t o, bool wide, Reg a, Reg b) noexcept {
        const std::uint64_t most = wide ? ~0ull : 0xffffffffull;
        if (a.known() && b.known()) return number(compute(o, wide, a.lo, b.lo));
        if (a.hi > most) a = number(0, most);
        if (b.hi > most) b = number(0, most);
        const auto within = [&](std::uint64_t lo, std::uint64_t hi) { return hi > most || lo > hi ? number(0, most) : number(lo, hi); };
        switch (o) {
            case op::kAdd: return a.hi + b.hi < a.hi ? number(0, most) : within(a.lo + b.lo, a.hi + b.hi);
            case op::kSub: return a.lo >= b.hi ? within(a.lo - b.hi, a.hi - b.lo) : number(0, most);
            case op::kMul: return b.hi && a.hi > ~0ull / b.hi ? number(0, most) : within(a.lo * b.lo, a.hi * b.hi);
            case op::kAnd: return number(0, std::min(a.hi, b.hi));
            case op::kOr: case op::kXor: {
                const std::uint64_t top = std::max(a.hi, b.hi);
                return number(0, top >> 63 ? ~0ull & most : std::min(most, std::bit_ceil(top + 1) - 1));
            }
            case op::kLsh: return b.known() && b.lo < 64 && a.hi <= (~0ull >> b.lo) ? within(a.lo << b.lo, a.hi << b.lo) : number(0, most);
            case op::kRsh: return b.known() && b.lo < (wide ? 64u : 32u) ? number(a.lo >> b.lo, a.hi >> b.lo) : number(0, a.hi);
            case op::kDiv: return b.known() && b.lo ? number(a.lo / b.lo, a.hi / b.lo) : number(0, a.hi);
            case op::kMod: return b.known() && b.lo ? number(0, std::min(a.hi, b.lo - 1)) : number(0, a.hi);
            case op::kMov: return b;
            default: return number(0, most);
        }
    }

    // A pointer and a number, added or subtracted.
    [[nodiscard]] bool move_pointer(std::uint8_t o, Reg& dst, const Reg& ptr, const Reg& n, unsigned r) {
        constexpr std::uint64_t kFar = 1u << 29;
        if (ptr.t == T::value_or_null)
            return fail(kEacces, "R%u pointer arithmetic on map_value_or_null prohibited, null-check it first", r);
        if (ptr.t == T::map) return fail(kEacces, "R%u pointer arithmetic on map_ptr prohibited", r);
        Reg out = ptr;
        if (n.known()) {
            const auto by = static_cast<std::int64_t>(n.lo);
            if (by >= static_cast<std::int64_t>(kFar) || by <= -static_cast<std::int64_t>(kFar))
                return fail(kEinval, "math between %s pointer and %lld is not allowed", name(ptr.t), static_cast<long long>(by));
            out.off += o == op::kAdd ? by : -by;
            if (out.off >= static_cast<std::int64_t>(kFar) || out.off <= -static_cast<std::int64_t>(kFar))
                return fail(kEinval, "%s pointer offset %lld is not allowed", name(ptr.t), static_cast<long long>(out.off));
        } else {
            // What can't be an offset at all is EINVAL; what could be one but
            // would reach outside the value is the access check's EACCES.
            const auto least = static_cast<std::int64_t>(n.lo);
            if (least >= 0 && static_cast<std::int64_t>(n.hi) < 0)
                return fail(kEinval, "math between %s pointer and register with unbounded min value is not allowed", name(ptr.t));
            if (least >= static_cast<std::int64_t>(kFar) || least <= -static_cast<std::int64_t>(kFar))
                return fail(kEinval, "value %lld makes %s pointer be out of bounds", static_cast<long long>(least), name(ptr.t));
            if (o != op::kAdd || ptr.t != T::value || n.hi >= kFar || out.hi + n.hi >= kFar)
                return fail(kEacces, "R%u unbounded memory access, make sure to bounds check any such access", r);
            out.lo += n.lo;
            out.hi += n.hi;
        }
        dst = out;
        return true;
    }

    [[nodiscard]] bool alu(const Insn& in, State& st) {
        const bool wide = (in.code & 7) == op::kAlu64, reg = in.code & op::kX;
        const std::uint8_t o = in.code & 0xf0;
        const unsigned d = in.dst(), s = in.src();
        if (o > op::kEnd) return fail(kEinval, "invalid BPF_ALU opcode %x", o);
        if (!writable(d)) return false;
        if (o == op::kEnd) {
            if (s || in.off || (in.imm != 16 && in.imm != 32 && in.imm != 64)) return fail(kEinval, "BPF_END uses reserved fields");
            if (!readable(st, d)) return false;
            if (st.r[d].t != T::scalar) return fail(kEacces, "R%u pointer arithmetic prohibited", d);
            st.r[d] = st.r[d].known() ? number(swap_bytes(st.r[d].lo, in.imm, wide || reg)) : any(static_cast<unsigned>(in.imm) / 8);
            return true;
        }
        if (in.off || (!reg && s) || (o == op::kNeg && (reg || in.imm))) return fail(kEinval, "BPF_ALU uses reserved fields");
        if (reg && !readable(st, s)) return false;
        const Reg b = reg ? st.r[s] : number(wide ? static_cast<std::uint64_t>(std::int64_t{in.imm}) : static_cast<std::uint32_t>(in.imm));
        if (o == op::kMov) {
            if (wide) st.r[d] = b;
            else if (b.known()) st.r[d] = number(static_cast<std::uint32_t>(b.lo));
            else st.r[d] = b.t == T::scalar && b.hi <= 0xffffffffull ? b : any(4);   // half a pointer is a number
            return true;
        }
        if (!readable(st, d)) return false;
        const Reg a = st.r[d];
        if ((o == op::kDiv || o == op::kMod) && !reg && !in.imm) return fail(kEinval, "div by zero");
        if ((o == op::kLsh || o == op::kRsh || o == op::kArsh) && !reg && (in.imm < 0 || in.imm >= (wide ? 64 : 32)))
            return fail(kEinval, "invalid shift %d", in.imm);
        if (a.t == T::scalar && b.t == T::scalar) {
            st.r[d] = arith(o, wide, a, b);
            return true;
        }
        if (!wide) return fail(kEacces, "R%u 32-bit pointer arithmetic prohibited", d);
        if (o == op::kSub && a.t != T::scalar && b.t != T::scalar) {
            st.r[d] = any();
            return true;
        }
        if (o == op::kAdd || (o == op::kSub && b.t == T::scalar))
            return a.t == T::scalar ? move_pointer(o, st.r[d], b, a, d) : move_pointer(o, st.r[d], a, b, d);
        return fail(kEacces, "R%u pointer arithmetic with this operator prohibited", d);
    }

    // `size` bytes at `off` past what `p` points to: may they be read, or
    // written? A read tells what comes of it in `got`; a write of a whole
    // stack slot keeps `put` there.
    [[nodiscard]] bool access(State& st, unsigned r, std::int64_t off, unsigned size, bool write, const Reg* put, Reg* got) {
        const Reg p = st.r[r];
        if (got) *got = any(size);
        switch (p.t) {
            case T::stack: {
                const std::int64_t at = p.off + off;
                if (at < -static_cast<std::int64_t>(kStackSize) || at + size > 0)
                    return fail(kEacces, "invalid stack off=%lld size=%u", static_cast<long long>(at), size);
                const auto from = static_cast<std::size_t>(at + static_cast<std::int64_t>(kStackSize));
                Slot& first = st.stack[from / 8];
                const bool whole = size == 8 && from % 8 == 0;
                if (write) {
                    if (put && put->t != T::scalar && !whole) return fail(kEacces, "invalid size of register spill");
                    for (std::size_t i = from; i < from + size; ++i) {
                        st.stack[i / 8].set |= static_cast<std::uint8_t>(1u << (i % 8));
                        st.stack[i / 8].whole = false;
                    }
                    if (whole && put) {
                        first.spill = *put;
                        first.whole = true;
                    }
                    return true;
                }
                for (std::size_t i = from; i < from + size; ++i)
                    if (!(st.stack[i / 8].set >> (i % 8) & 1))
                        return fail(kEacces, "invalid read from stack off %lld+%zu size %u", static_cast<long long>(at), i - from, size);
                if (whole && first.whole && got) *got = first.spill;
                return true;
            }
            case T::value: {
                const Map& m = *maps_[p.map];
                const std::int64_t at = p.off + off;
                if (at < 0 || static_cast<std::uint64_t>(at) + p.hi + size > m.value_size)
                    return fail(kEacces, "invalid access to map value, value_size=%u off=%lld size=%u", m.value_size, static_cast<long long>(at), size);
                return true;
            }
            case T::ctx: {
                if (p.off) return fail(kEacces, "dereference of modified ctx ptr R%u off=%lld disallowed", r, static_cast<long long>(p.off));
                const bool in_word = size <= 4 && off >= 0 && off / 4 == (off + size - 1) / 4;
                const bool ok = in_word && (write ? off >= kCtxCb && off < kCtxCbEnd : off < kCtxReadable);
                if (!ok) return fail(kEacces, "invalid bpf_context access off=%lld size=%u", static_cast<long long>(off), size);
                return true;
            }
            default: return fail(kEacces, "R%u invalid mem access '%s'", r, name(p.t));
        }
    }
    // A helper's buffer of `len` bytes, read or filled.
    [[nodiscard]] bool buffer(State& st, unsigned r, std::uint32_t len, bool fill) {
        if (st.r[r].t != T::stack && st.r[r].t != T::value)
            return fail(kEacces, "R%u type=%s expected=fp, map_value", r, name(st.r[r].t));
        for (std::uint32_t i = 0; i < len; ++i)
            if (!access(st, r, i, 1, fill, nullptr, nullptr)) return false;
        return true;
    }

    [[nodiscard]] bool call(const Insn& in, State& st) {
        if (in.off || in.dst()) return fail(kEinval, "BPF_CALL uses reserved fields");
        if (in.src()) return fail(kEinval, "function calls to other bpf functions are not supported here");
        const auto want = [&](unsigned r, T t) {
            if (!readable(st, r)) return false;
            return st.r[r].t == t || fail(kEacces, "R%u type=%s expected=%s", r, name(st.r[r].t), name(t));
        };
        Reg ret = any();
        switch (in.imm) {
            case helper::kMapLookup: case helper::kMapUpdate: case helper::kMapDelete: {
                if (!want(1, T::map) || !readable(st, 2)) return false;
                const std::uint16_t mi = st.r[1].map;
                const Map& m = *maps_[mi];
                if (!buffer(st, 2, m.key_size, false)) return false;
                if (in.imm == helper::kMapUpdate && (!readable(st, 3) || !buffer(st, 3, m.value_size, false) || !want(4, T::scalar)))
                    return false;
                if (in.imm == helper::kMapLookup) ret = {.t = T::value_or_null, .map = mi, .id = next_id_++};
                break;
            }
            case helper::kKtimeNs: case helper::kRandom: case helper::kCpu: break;
            case helper::kSkbLoadBytes:
                if (!want(1, T::ctx) || !want(2, T::scalar) || !readable(st, 3) || !want(4, T::scalar)) return false;
                if (!st.r[4].known() || !st.r[4].lo || st.r[4].lo > kStackSize)
                    return fail(kEacces, "R4 min value is outside of the allowed memory range");
                if (!buffer(st, 3, static_cast<std::uint32_t>(st.r[4].lo), true)) return false;
                break;
            default: return fail(kEinval, "invalid func unknown#%d", in.imm);
        }
        for (unsigned r = 1; r <= 5; ++r) st.r[r] = {};
        st.r[0] = ret;
        return true;
    }

    // A map value that may be null turned out to be one or the other.
    static void settle(State& st, std::uint32_t id, bool null) {
        const auto fix = [&](Reg& r) {
            if (r.t != T::value_or_null || r.id != id) return;
            r = null ? number(0) : Reg{.t = T::value, .map = r.map};
        };
        for (Reg& r : st.r) fix(r);
        for (Slot& s : st.stack) if (s.whole) fix(s.spill);
    }
    // Narrow `a` by "a `o` c" being true. False if it can't be.
    [[nodiscard]] static bool narrow(Reg& a, std::uint8_t o, std::uint64_t c) noexcept {
        switch (o) {
            case op::kJeq: if (c < a.lo || c > a.hi) return false; a.lo = a.hi = c; break;
            case op::kJne: if (a.lo == a.hi && a.lo == c) return false; break;
            case op::kJgt: if (c == ~0ull) return false; a.lo = std::max(a.lo, c + 1); break;
            case op::kJge: a.lo = std::max(a.lo, c); break;
            case op::kJlt: if (!c) return false; a.hi = std::min(a.hi, c - 1); break;
            case op::kJle: a.hi = std::min(a.hi, c); break;
            default: break;
        }
        return a.lo <= a.hi;
    }
    [[nodiscard]] static constexpr std::uint8_t opposite(std::uint8_t o) noexcept {
        switch (o) {
            case op::kJeq: return op::kJne;
            case op::kJne: return op::kJeq;
            case op::kJgt: return op::kJle;
            case op::kJge: return op::kJlt;
            case op::kJlt: return op::kJge;
            case op::kJle: return op::kJgt;
            default: return 0xff;
        }
    }

    // One instruction. False: this path is over (or the program refused).
    [[nodiscard]] bool step(std::size_t& pc, State& st) {
        if (++done_ > kMostInsns) return fail(kE2big, "BPF program is too large. Processed %zu insn", done_);
        const Insn& in = code_[pc];
        const std::uint8_t cls = in.code & 7, o = in.code & 0xf0, mode = in.code & 0xe0;
        const unsigned d = in.dst(), s = in.src(), size = size_of(in.code);
        switch (cls) {
            case op::kAlu: case op::kAlu64:
                if (!alu(in, st)) return false;
                break;
            case op::kLd:
                if (in.code == (op::kLd | op::kImm | 0x18)) {
                    if (!writable(d) || in.off) return in.off ? fail(kEinval, "invalid bpf_ld_imm64 insn") : false;
                    const std::uint64_t whole = static_cast<std::uint32_t>(in.imm) | std::uint64_t{static_cast<std::uint32_t>(code_[pc + 1].imm)} << 32;
                    if (s == 0) st.r[d] = number(whole);
                    else if ((s == 1 || s == 2) && static_cast<std::uint32_t>(in.imm) < maps_.size()) {
                        const auto mi = static_cast<std::uint16_t>(in.imm);
                        if (s == 1) st.r[d] = {.t = T::map, .map = mi};
                        else if (maps_[mi]->type != kMapArray || static_cast<std::uint32_t>(code_[pc + 1].imm) >= maps_[mi]->value_size)
                            return fail(kEinval, "invalid access to map value pointer, value_size=%u off=%u", maps_[mi]->value_size,
                                        static_cast<std::uint32_t>(code_[pc + 1].imm));
                        else st.r[d] = {.t = T::value, .map = mi, .off = code_[pc + 1].imm};
                    } else {
                        return fail(kEinval, "unrecognized bpf_ld_imm64 insn");
                    }
                    pc += 2;
                    return true;
                }
                if ((mode != op::kAbs && mode != op::kInd) || size == 8) return fail(kEinval, "invalid BPF_LD mode");
                if (d || in.off || (mode == op::kAbs && s)) return fail(kEinval, "BPF_LD_[ABS|IND] uses reserved fields");
                if (st.r[6].t != T::ctx) return fail(kEinval, "at the time of BPF_LD_ABS|IND R6 != pointer to skb");
                if (mode == op::kInd && !readable(st, s)) return false;
                for (unsigned r = 1; r <= 5; ++r) st.r[r] = {};
                st.r[0] = any(size);
                break;
            case op::kLdx: {
                if (mode != op::kMem || in.imm) return fail(kEinval, "BPF_LDX uses reserved fields");
                if (!readable(st, s) || !writable(d)) return false;
                Reg got;
                if (!access(st, s, in.off, size, false, nullptr, &got)) return false;
                st.r[d] = got;
                break;
            }
            case op::kSt: case op::kStx: {
                const bool atomic = cls == op::kStx && mode == op::kAtomic;
                if (mode != op::kMem && !atomic) return fail(kEinval, "BPF_ST%s uses reserved fields", cls == op::kStx ? "X" : "");
                if (atomic && (in.imm != op::kAdd || size < 4)) return fail(kEinval, "BPF_ATOMIC uses invalid atomic opcode %02x", in.imm);
                if ((cls == op::kSt && s) || (cls == op::kStx && !atomic && in.imm)) return fail(kEinval, "BPF_ST uses reserved fields");
                if (!readable(st, d) || (cls == op::kStx && !readable(st, s))) return false;
                const Reg put = cls == op::kStx ? st.r[s] : number(static_cast<std::uint64_t>(std::int64_t{in.imm}));
                if (atomic && put.t != T::scalar) return fail(kEacces, "R%u leaks addr into mem", s);
                if (atomic && !access(st, d, in.off, size, false, nullptr, nullptr)) return false;
                if (st.r[d].t == T::ctx && put.t != T::scalar) return fail(kEacces, "R%u leaks addr into ctx", s);
                const Reg kept = atomic ? any(size) : put;
                if (!access(st, d, in.off, size, true, &kept, nullptr)) return false;
                break;
            }
            case op::kJmp: case op::kJmp32: {
                const bool wide = cls == op::kJmp, reg = in.code & op::kX;
                if (wide && o == op::kExit) {
                    if (in.regs || in.off || in.imm || reg) return fail(kEinval, "BPF_EXIT uses reserved fields");
                    (void)readable(st, 0);
                    return false;
                }
                if (wide && o == op::kCall) {
                    if (reg) return fail(kEinval, "BPF_CALL uses reserved fields");
                    if (!call(in, st)) return false;
                    break;
                }
                if (wide && o == op::kJa) {
                    if (in.regs || in.imm || reg) return fail(kEinval, "BPF_JA uses reserved fields");
                    pc = static_cast<std::size_t>(static_cast<std::int64_t>(pc) + 1 + in.off);
                    return true;
                }
                if (!is_compare(o)) return fail(kEinval, "invalid BPF_JMP opcode %x", o);
                if ((reg && in.imm) || (!reg && s)) return fail(kEinval, "BPF_JMP uses reserved fields");
                if (!readable(st, d) || (reg && !readable(st, s))) return false;
                const Reg a = st.r[d], b = reg ? st.r[s] : number(wide ? static_cast<std::uint64_t>(std::int64_t{in.imm}) : static_cast<std::uint32_t>(in.imm));
                const auto target = static_cast<std::size_t>(static_cast<std::int64_t>(pc) + 1 + in.off);
                State taken = st;
                bool go = true, stay = true;
                if (a.t == T::value_or_null && wide && b.known() && !b.lo && (o == op::kJeq || o == op::kJne)) {
                    settle(taken, a.id, o == op::kJeq);
                    settle(st, a.id, o != op::kJeq);
                } else if (a.t == T::value_or_null || b.t == T::value_or_null) {
                    return fail(kEacces, "R%u pointer comparison prohibited", d);
                } else if (a.known() && b.known()) {
                    go = holds(o, wide, a.lo, b.lo);
                    stay = !go;
                } else if (a.t == T::scalar && b.known() && (wide || a.hi <= 0xffffffffull)) {
                    // a signed test of numbers that are both positive is an unsigned one
                    std::uint8_t as = o;
                    if (a.hi <= static_cast<std::uint64_t>(INT64_MAX) && b.lo <= static_cast<std::uint64_t>(INT64_MAX))
                        as = o == op::kJsgt ? op::kJgt : o == op::kJsge ? op::kJge : o == op::kJslt ? op::kJlt : o == op::kJsle ? op::kJle : o;
                    go = narrow(taken.r[d], as, b.lo);
                    stay = opposite(as) == 0xff || narrow(st.r[d], opposite(as), b.lo);
                }
                if (go && stay) {
                    if (work_.size() >= kMostBranches) return fail(kE2big, "BPF program is too complex");
                    work_.push_back({target, std::move(taken)});
                } else if (go) {
                    st = std::move(taken);
                    pc = target;
                    return true;
                }
                break;
            }
            default: return fail(kEinval, "unknown opcode %02x", in.code);
        }
        ++pc;
        return true;
    }
};

// -- the interpreter ---------------------------------------------------------------------

// Where a program's pointers point: an address is a region (its top byte)
// and an offset within it, and nothing else is memory.
namespace space {
inline constexpr std::uint64_t kStack = 0xb1ull << 56, kCtx = 0xb2ull << 56, kValue = 0xb3ull << 56, kMap = 0xb4ull << 56;
inline constexpr unsigned kMapShift = 40;
[[nodiscard]] constexpr std::uint64_t value_at(std::size_t map, std::uint64_t byte) noexcept {
    return kValue | std::uint64_t{map} << kMapShift | byte;
}
}  // namespace space

struct Clock {
    std::function<std::uint64_t()> now_ns{};
    std::uint64_t seed{0x9e3779b97f4a7c15ull};
};

// Run `p` on a packet; what it returns is how many bytes of it to keep. A
// program that reaches outside what it has, or runs on without end, keeps
// nothing.
[[nodiscard]] inline std::uint32_t run(Program& p, std::span<const std::byte> packet, Clock& clock) {
    std::array<std::byte, kStackSize> stack{};
    std::array<std::byte, kCtxSize> ctx{};
    const auto len = static_cast<std::uint32_t>(packet.size());
    std::memcpy(ctx.data(), &len, 4);
    std::array<std::uint64_t, 11> r{};
    r[1] = space::kCtx;
    r[10] = space::kStack + kStackSize;

    const auto at = [&](std::uint64_t addr, std::size_t n) -> std::byte* {
        const std::uint64_t region = addr & (0xffull << 56), body = addr & ((1ull << 56) - 1);
        if (region == space::kStack) return body <= kStackSize && n <= kStackSize - body ? stack.data() + body : nullptr;
        if (region == space::kCtx) return body <= ctx.size() && n <= ctx.size() - body ? ctx.data() + body : nullptr;
        if (region != space::kValue) return nullptr;
        const std::uint64_t mi = body >> space::kMapShift, byte = body & ((1ull << space::kMapShift) - 1);
        if (mi >= p.maps.size()) return nullptr;
        Map& m = *p.maps[mi];
        const std::uint64_t slot = byte / m.stride(), in = byte % m.stride();
        if (slot >= m.slots() || in > m.value_size || n > m.value_size - in) return nullptr;
        return m.value(slot) + in;
    };
    const auto map_of = [&](std::uint64_t v) -> Map* {
        const std::uint64_t mi = v & ((1ull << 56) - 1);
        return (v & (0xffull << 56)) == space::kMap && mi < p.maps.size() ? p.maps[mi].get() : nullptr;
    };

    const std::size_t n = p.insns.size();
    for (std::size_t pc = 0, spent = 0; pc < n; ++pc) {
        if (++spent > 4 * kMostInsns) return 0;
        const Insn& in = p.insns[pc];
        const std::uint8_t cls = in.code & 7, o = in.code & 0xf0, mode = in.code & 0xe0;
        const unsigned d = in.dst(), s = in.src(), size = size_of(in.code);
        if (d > 10 || s > 10) return 0;
        switch (cls) {
            case op::kAlu: case op::kAlu64: {
                const bool wide = cls == op::kAlu64;
                if (o == op::kEnd) { r[d] = swap_bytes(r[d], in.imm, wide || (in.code & op::kX)); break; }
                const std::uint64_t b = in.code & op::kX ? r[s] : static_cast<std::uint64_t>(std::int64_t{in.imm});
                r[d] = compute(o, wide, r[d], b);
                break;
            }
            case op::kLd: {
                if (in.code == (op::kLd | op::kImm | 0x18)) {
                    if (pc + 1 >= n) return 0;
                    const std::uint64_t whole = static_cast<std::uint32_t>(in.imm) | std::uint64_t{static_cast<std::uint32_t>(p.insns[pc + 1].imm)} << 32;
                    r[d] = s == 0 ? whole : s == 1 ? space::kMap | static_cast<std::uint32_t>(in.imm)
                                                   : space::value_at(static_cast<std::uint32_t>(in.imm), static_cast<std::uint32_t>(p.insns[pc + 1].imm));
                    ++pc;
                    break;
                }
                // a load from the packet, big end first; past its end the program is over
                const std::uint64_t off = (mode == op::kInd ? r[s] : 0) + static_cast<std::uint64_t>(std::int64_t{in.imm});
                if (off > packet.size() || size > packet.size() - off) return 0;
                std::uint64_t v = 0;
                for (unsigned i = 0; i < size; ++i) v = v << 8 | static_cast<std::uint8_t>(packet[off + i]);
                r[0] = v;
                break;
            }
            case op::kLdx: {
                const std::byte* m = at(r[s] + static_cast<std::uint64_t>(std::int64_t{in.off}), size);
                if (!m) return 0;
                std::uint64_t v = 0;
                std::memcpy(&v, m, size);
                r[d] = v;
                break;
            }
            case op::kSt: case op::kStx: {
                std::byte* m = at(r[d] + static_cast<std::uint64_t>(std::int64_t{in.off}), size);
                if (!m) return 0;
                std::uint64_t v = cls == op::kStx ? r[s] : static_cast<std::uint64_t>(std::int64_t{in.imm});
                if (mode == op::kAtomic) {
                    std::uint64_t old = 0;
                    std::memcpy(&old, m, size);
                    v += old;
                }
                std::memcpy(m, &v, size);
                break;
            }
            case op::kJmp: case op::kJmp32: {
                const bool wide = cls == op::kJmp;
                if (wide && o == op::kExit) return static_cast<std::uint32_t>(r[0]);
                if (wide && o == op::kJa) { pc = static_cast<std::size_t>(static_cast<std::int64_t>(pc) + in.off); break; }
                if (wide && o == op::kCall) {
                    std::uint64_t ret = 0;
                    switch (in.imm) {
                        case helper::kMapLookup: case helper::kMapUpdate: case helper::kMapDelete: {
                            Map* m = map_of(r[1]);
                            const std::byte* key = m ? at(r[2], m->key_size) : nullptr;
                            if (!key) return 0;
                            if (in.imm == helper::kMapLookup) {
                                const std::int64_t slot = m->find(key);
                                const auto mi = static_cast<std::size_t>(r[1] & 0xffffffffu);
                                ret = slot < 0 ? 0 : space::value_at(mi, static_cast<std::uint64_t>(slot) * m->stride());
                            } else if (in.imm == helper::kMapUpdate) {
                                const std::byte* val = at(r[3], m->value_size);
                                if (!val) return 0;
                                // the map may move what `val` is in: copy first
                                const std::vector<std::byte> v(val, val + m->value_size), k(key, key + m->key_size);
                                ret = static_cast<std::uint64_t>(m->update(k.data(), v.data(), r[4]));
                            } else {
                                const std::vector<std::byte> k(key, key + m->key_size);
                                ret = static_cast<std::uint64_t>(m->erase(k.data()));
                            }
                            break;
                        }
                        case helper::kKtimeNs: ret = clock.now_ns ? clock.now_ns() : 0; break;
                        case helper::kRandom:
                            clock.seed ^= clock.seed << 13;
                            clock.seed ^= clock.seed >> 7;
                            clock.seed ^= clock.seed << 17;
                            ret = static_cast<std::uint32_t>(clock.seed);
                            break;
                        case helper::kCpu: ret = 0; break;
                        case helper::kSkbLoadBytes: {
                            std::byte* to = r[4] <= kStackSize ? at(r[3], r[4]) : nullptr;
                            if (!to) return 0;
                            if (r[2] > packet.size() || r[4] > packet.size() - r[2]) {
                                std::memset(to, 0, r[4]);
                                ret = static_cast<std::uint64_t>(-14);   // EFAULT
                            } else {
                                std::memcpy(to, packet.data() + r[2], r[4]);
                            }
                            break;
                        }
                        default: return 0;
                    }
                    r[0] = ret;
                    break;
                }
                const std::uint64_t b = in.code & op::kX ? r[s] : static_cast<std::uint64_t>(std::int64_t{in.imm});
                if (holds(o, wide, r[d], b)) pc = static_cast<std::size_t>(static_cast<std::int64_t>(pc) + in.off);
                break;
            }
            default: return 0;
        }
    }
    return 0;
}

// -- loading -----------------------------------------------------------------------------

struct Loaded {
    std::shared_ptr<Program> prog;   // null: refused
    std::int64_t err{0};
    std::string log;
};

// Verify `code` and make a program of it. `map_of` gives the map a guest fd
// names, or null.
[[nodiscard]] inline Loaded load(std::span<const Insn> code, const std::function<std::shared_ptr<Map>(int)>& map_of) {
    if (code.empty() || code.size() > kMostInsns) return {nullptr, -kE2big, {}};
    auto prog = std::make_shared<Program>();
    prog->insns.assign(code.begin(), code.end());
    for (std::size_t i = 0; i < prog->insns.size(); ++i) {
        Insn& in = prog->insns[i];
        if (in.code != (op::kLd | op::kImm | 0x18)) continue;
        if (in.src() == 1 || in.src() == 2) {
            auto m = map_of(in.imm);
            if (!m) {
                char line[80];
                std::snprintf(line, sizeof line, "fd %d is not pointing to valid bpf_map\n", in.imm);
                return {nullptr, -kEbadf, line};
            }
            auto it = std::ranges::find(prog->maps, m);
            if (it == prog->maps.end()) it = prog->maps.insert(prog->maps.end(), std::move(m));
            in.imm = static_cast<std::int32_t>(it - prog->maps.begin());
        }
        ++i;
    }
    Verdict v = Verifier{prog->insns, prog->maps}.run();
    if (v.err) return {nullptr, v.err, std::move(v.log)};
    return {std::move(prog), 0, std::move(v.log)};
}

}  // namespace lx::kernel::bpf
