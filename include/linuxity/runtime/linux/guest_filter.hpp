// linuxity/runtime/linux/guest_filter.hpp
//
// The seccomp filters a guest has installed, and what they say of a call.
//
// The host's kernel runs them; we need to know the answer too. A filter that
// answers TRAP sends SIGSYS, for the program's own handler to do the call in
// some other way (a browser's sandbox asks its broker to open files so) --
// and so does the filter Android gives every app, whose refusals are ours to
// answer. The signals look alike. Only the filters tell them apart.
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <vector>

#include <linux/filter.h>
#include <linux/seccomp.h>

namespace lx::runtime {

struct GuestFilter {
    std::vector<sock_filter> code;
    std::shared_ptr<const GuestFilter> before;      // those installed earlier: all of them are asked
};
using GuestFilters = std::shared_ptr<const GuestFilter>;

// Classic BPF, as far as seccomp allows it. A program the kernel took is well
// formed; what isn't here can't be in one.
[[nodiscard]] inline std::uint32_t run_filter(const std::vector<sock_filter>& code, const seccomp_data& d) {
    std::uint32_t a = 0, x = 0, mem[BPF_MEMWORDS]{};
    for (std::size_t pc = 0; pc < code.size(); ++pc) {
        const sock_filter& i = code[pc];
        const std::uint32_t k = i.k, v = BPF_SRC(i.code) == BPF_X ? x : k;
        switch (BPF_CLASS(i.code)) {
            case BPF_LD:
                if (BPF_MODE(i.code) == BPF_ABS) {
                    if (k > sizeof d - 4) return SECCOMP_RET_KILL_PROCESS;
                    std::memcpy(&a, reinterpret_cast<const char*>(&d) + k, 4);
                } else {
                    a = BPF_MODE(i.code) == BPF_IMM ? k : BPF_MODE(i.code) == BPF_LEN ? sizeof d : mem[k % BPF_MEMWORDS];
                }
                break;
            case BPF_LDX:
                x = BPF_MODE(i.code) == BPF_IMM ? k : BPF_MODE(i.code) == BPF_LEN ? sizeof d : mem[k % BPF_MEMWORDS];
                break;
            case BPF_ST: mem[k % BPF_MEMWORDS] = a; break;
            case BPF_STX: mem[k % BPF_MEMWORDS] = x; break;
            case BPF_ALU:
                switch (BPF_OP(i.code)) {
                    case BPF_ADD: a += v; break;
                    case BPF_SUB: a -= v; break;
                    case BPF_MUL: a *= v; break;
                    case BPF_DIV: if (!v) return SECCOMP_RET_KILL_THREAD; a /= v; break;
                    case BPF_AND: a &= v; break;
                    case BPF_OR: a |= v; break;
                    case BPF_XOR: a ^= v; break;
                    case BPF_LSH: a = v < 32 ? a << v : 0; break;
                    case BPF_RSH: a = v < 32 ? a >> v : 0; break;
                    case BPF_NEG: a = 0u - a; break;
                    default: break;
                }
                break;
            case BPF_JMP: {
                if (BPF_OP(i.code) == BPF_JA) { pc += k; break; }
                const bool yes = BPF_OP(i.code) == BPF_JEQ ? a == v : BPF_OP(i.code) == BPF_JGT ? a > v
                               : BPF_OP(i.code) == BPF_JGE ? a >= v : (a & v) != 0;
                pc += yes ? i.jt : i.jf;
                break;
            }
            case BPF_RET: return BPF_RVAL(i.code) == BPF_A ? a : k;
            default:
                if (BPF_MISCOP(i.code) == BPF_TAX) x = a;
                else a = x;
                break;
        }
    }
    return SECCOMP_RET_KILL_THREAD;
}

// The strictest of what they all say; the newest first where two are equal.
[[nodiscard]] inline std::uint32_t ask_filters(const GuestFilters& all, const seccomp_data& d) {
    std::uint32_t says = SECCOMP_RET_ALLOW;
    for (const GuestFilter* f = all.get(); f; f = f->before.get()) {
        const std::uint32_t r = run_filter(f->code, d);
        // (as signed numbers they are in order, KILL_PROCESS the least)
        if (static_cast<std::int32_t>(r & SECCOMP_RET_ACTION_FULL) < static_cast<std::int32_t>(says & SECCOMP_RET_ACTION_FULL)) says = r;
    }
    return says;
}

}  // namespace lx::runtime
