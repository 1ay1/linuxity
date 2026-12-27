// src/display/core/gestures.hpp -- fingers as a mouse.
//
// Many Linux apps only know a pointer. This turns touch into one, in either
// of two ways the user picks between:
//
//   direct     the finger points. Tap: click. Drag: scroll. Hold: right
//              click, or, dragged on from there, a drag with the button held.
//   trackpad   the screen is a laptop's trackpad, with a cursor to move:
//              precise, and the finger isn't in the way. Tap: click. Tap and
//              drag, or hold and drag: a drag.
//
// In both, two fingers scroll, pinch to zoom, and tap for a right click;
// three tap for a middle click. Coordinates are density-independent (dp).
#pragma once

#include "host.hpp"
#include "loop.hpp"

#include <cstdint>
#include <functional>
#include <memory>
#include <vector>

namespace lx::display {

enum class TouchMode : std::uint8_t { direct, trackpad };

class GestureSink {
public:
    virtual ~GestureSink() = default;
    virtual void gesture_motion(double x, double y, std::uint32_t t) = 0;
    virtual void gesture_button(PointerButton b, bool pressed, std::uint32_t t) = 0;
    // content follows the finger by (dx, dy); `stop`: it was lifted
    virtual void gesture_scroll(double dx, double dy, bool stop, std::uint32_t t) = 0;
    // zoom about (x, y), which itself moved by (dx, dy)
    virtual void gesture_zoom(double factor, double x, double y, double dx, double dy) = 0;
    virtual void gesture_held() = 0;                // a long press took: vibrate
};

class Gestures {
public:
    Gestures(EventLoop& loop, GestureSink& sink) : loop_(&loop), sink_(&sink) {}

    void set_mode(TouchMode m) { mode_ = m; }
    [[nodiscard]] TouchMode mode() const noexcept { return mode_; }
    void set_bounds(double w, double h);            // the trackpad cursor stays inside
    [[nodiscard]] double x() const noexcept { return cx_; }
    [[nodiscard]] double y() const noexcept { return cy_; }

    void down(std::int32_t id, double x, double y, std::uint32_t t);
    void move(std::int32_t id, double x, double y, std::uint32_t t);
    void up(std::int32_t id, std::uint32_t t);
    void cancel(std::uint32_t t);
    [[nodiscard]] bool active() const noexcept { return !fingers_.empty(); }

private:
    enum class State : std::uint8_t {
        idle,
        pressed,       // one finger, not moved yet
        held,          // ... for long enough to mean something (direct)
        point,         // trackpad: the cursor moves
        scroll,        // direct: one finger scrolls
        drag,          // the left button is down
        several,       // two or more, not moved yet
        pan, pinch,    // two fingers
        over,          // done; waiting for the last finger to lift
    };
    struct Finger { std::int32_t id; double x, y, x0, y0; };
    struct Middle { double x, y, spread; };

    [[nodiscard]] Finger* finger(std::int32_t id);
    [[nodiscard]] Middle middle() const;
    void click(PointerButton b, std::uint32_t t);
    void place(double x, double y, std::uint32_t t);    // the cursor, inside the bounds
    void start_drag(std::uint32_t t);
    void end(std::uint32_t t);                          // whatever is under way
    void held(std::uint32_t t);

    EventLoop* loop_;
    GestureSink* sink_;
    TouchMode mode_{TouchMode::direct};
    State state_{State::idle};
    std::vector<Finger> fingers_;
    std::size_t most_{0};                               // fingers down at once in this gesture
    std::uint32_t t0_{0}, last_tap_{0}, last_move_{0};
    bool tapped_{false};                                // last_tap_ is a tap's
    bool again_{false};                                 // this press came right after one
    double cx_{0}, cy_{0}, w_{0}, h_{0};
    Middle mid_{};
    std::unique_ptr<EventLoop::Source> timer_;
};

// A right click for an app that takes touch. Most that do (all of GTK 3's:
// file managers, editors, GIMP) have nothing for a long press, so with a
// finger there was no way to their context menus. Some have (GTK 4, Firefox),
// and that is theirs: the touch goes to the app as ever, and only when one
// finger was held still, and the app opened nothing over it, is lifting it a
// right click. Held and then moved it stays the app's own, a drag.
class Hold {
public:
    explicit Hold(EventLoop& loop) : loop_(&loop) {}
    // The first finger; `opened`: how many windows the app has opened so far.
    // `held` is called when lifting it now would be a right click.
    void down(double x, double y, std::uint64_t opened, std::function<void()> held);
    void move(double x, double y);
    void off() { timer_.reset(); state_ = State::none; }     // another finger, a cancel
    // It lifts: is that a right click?
    [[nodiscard]] bool up(std::uint64_t opened);
    [[nodiscard]] double x() const noexcept { return x_; }
    [[nodiscard]] double y() const noexcept { return y_; }

private:
    enum class State : std::uint8_t { none, down, held };
    EventLoop* loop_;
    State state_{State::none};
    double x_{0}, y_{0};
    std::uint64_t opened_{0};
    std::unique_ptr<EventLoop::Source> timer_;
};

}  // namespace lx::display
