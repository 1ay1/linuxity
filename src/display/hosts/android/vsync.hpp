// src/display/hosts/android/vsync.hpp -- the screen's own clock.
//
// AChoreographer calls back on a thread with a looper; ours is a poll loop, so
// it gets a thread of its own that does nothing but wait.
#pragma once

#include <chrono>
#include <functional>
#include <memory>

namespace lx::display {

class Vsync {
public:
    virtual ~Vsync() = default;
    virtual void ask() = 0;        // to be called back once, at the next refresh
};

// `at_refresh` is called on that thread.
[[nodiscard]] std::unique_ptr<Vsync> make_vsync(std::function<void()> at_refresh);

// The calling thread's work is on a deadline: Android (13 on) is told how long
// it took each time, and gives it the core and the clock it needs. Left to
// itself it runs a thread that sleeps most of every frame on a slow core at a
// low clock, where copying a window's pixels takes four times as long.
class Deadline {
public:
    virtual ~Deadline() = default;
    virtual void took(std::chrono::nanoseconds work) = 0;
};
[[nodiscard]] std::unique_ptr<Deadline> make_deadline(std::chrono::nanoseconds target);     // null: no such thing here

}  // namespace lx::display
