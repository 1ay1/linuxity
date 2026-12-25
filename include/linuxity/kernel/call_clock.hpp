// linuxity/kernel/call_clock.hpp
//
// One tick per trapped call. Some answers can only change between calls as
// far as the guest can tell (did another linuxity append to the journal? is
// this program file still the one we read?), yet serving one call asks for
// them several times over, a host stat each. Such an answer is kept with the
// tick it was taken at and holds until the next.
//
// A backend that never ticks reads 0, which means "ask every time".
#pragma once

#include <atomic>
#include <cstdint>

namespace lx::kernel {

class CallClock {
public:
    static void tick() noexcept { t_.fetch_add(1, std::memory_order_relaxed); }
    [[nodiscard]] static std::uint64_t now() noexcept { return t_.load(std::memory_order_relaxed); }
    // Is an answer taken at tick `at` still this call's?
    [[nodiscard]] static bool current(std::uint64_t at) noexcept { return at != 0 && at == now(); }

private:
    static inline std::atomic<std::uint64_t> t_{0};
};

}  // namespace lx::kernel
