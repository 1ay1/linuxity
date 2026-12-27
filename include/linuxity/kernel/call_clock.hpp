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
#include <array>
#include <string>
#include <sys/stat.h>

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

// A stat of a file that holds for the rest of the call, for a call that says
// so (keep_for_this_call): an exec asked three times for its program's and
// twice for its loader's, and changes neither on the way. Everyone else, and
// every call on a backend that doesn't tick, gets a stat each time.
class StatOnce {
public:
    static void keep_for_this_call() noexcept {
        State& s = state();
        s.tick = CallClock::now();
        for (Slot& e : s.slots) e.path.clear();
    }
    [[nodiscard]] static int stat(const std::string& path, struct ::stat& st) {
        State& s = state();
        if (!CallClock::current(s.tick)) return ::stat(path.c_str(), &st);
        for (const Slot& e : s.slots)
            if (e.path == path) { st = e.st; return 0; }
        const int rc = ::stat(path.c_str(), &st);
        if (rc == 0) {
            Slot& e = s.slots[s.next++ % s.slots.size()];
            e.path = path;
            e.st = st;
        }
        return rc;
    }

private:
    struct Slot { std::string path; struct ::stat st{}; };
    struct State { std::uint64_t tick{0}; std::size_t next{0}; std::array<Slot, 4> slots; };
    [[nodiscard]] static State& state() { static thread_local State s; return s; }
};

}  // namespace lx::kernel
