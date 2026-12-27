// src/display/core/gestures.cpp -- see gestures.hpp.
#include "gestures.hpp"

#include <algorithm>
#include <cmath>
#include <utility>

namespace lx::display {

namespace {
constexpr double kLandSlop = 14;               // dp it may roll while it lands
constexpr std::uint32_t kLandMs = 100;
constexpr double kPointSlop = 2;               // dp before the trackpad's cursor goes along
constexpr double kPinch = 20;                  // dp of spread that make two fingers a pinch
constexpr std::uint32_t kTapMs = 250;          // the longest tap of several fingers, or of one that pointed
constexpr std::uint32_t kTogetherMs = 90;      // fingers further apart than this are two taps, not one of two
constexpr double kFreeAxis = 36;               // dp off the way it goes before a scroll goes both ways
constexpr std::chrono::milliseconds kHold{500};
constexpr std::chrono::milliseconds kHoldApp{600};
// A program that looks at the button once a frame has to find it down.
constexpr std::chrono::milliseconds kClick{20};

constexpr std::chrono::milliseconds kCoastStep{8};
constexpr double kCoastMs = 325;               // in which it loses all but 1/e of its speed
constexpr double kCoastMin = 0.15, kCoastMax = 8, kCoastEnd = 0.02;   // dp a millisecond
constexpr double kCatch = 0.6;                 // faster than this, a tap only stops it
constexpr std::uint32_t kSampleMs = 100, kRestMs = 40;
}  // namespace

void Gestures::set_bounds(double w, double h) {
    if (w_ <= 0) { cx_ = w / 2; cy_ = h / 2; }
    w_ = w;
    h_ = h;
    cx_ = std::clamp(cx_, 0.0, std::max(0.0, w_ - 1));
    cy_ = std::clamp(cy_, 0.0, std::max(0.0, h_ - 1));
}

Gestures::Finger* Gestures::finger(std::int32_t id) {
    const auto it = std::ranges::find(fingers_, id, &Finger::id);
    return it == fingers_.end() ? nullptr : &*it;
}

Gestures::Middle Gestures::middle() const {
    if (fingers_.size() < 2) return mid_;
    const Finger &a = fingers_[0], &b = fingers_[1];
    return {(a.x + b.x) / 2, (a.y + b.y) / 2, std::hypot(a.x - b.x, a.y - b.y)};
}

void Gestures::place(double x, double y, std::uint32_t t) {
    cx_ = std::clamp(x, 0.0, std::max(0.0, w_ - 1));
    cy_ = std::clamp(y, 0.0, std::max(0.0, h_ - 1));
    sink_->gesture_motion(cx_, cy_, t);
}

// -- clicks ---------------------------------------------------------------------

void Gestures::settle(std::uint32_t t) {
    release_.reset();
    if (!std::exchange(clicking_, false)) return;
    sink_->gesture_button(click_, false, static_cast<std::int32_t>(t - click_t_) > 0 ? t : click_t_ + 1);
}

void Gestures::click(PointerButton b, std::uint32_t t) {
    settle(t);
    sink_->gesture_button(b, true, t);
    clicking_ = true;
    click_ = b;
    click_t_ = t;
    release_ = loop_->every(kClick, [this] {
        const auto once = std::move(release_);      // (this call's own: it goes when we return)
        settle(click_t_ + static_cast<std::uint32_t>(kClick.count()));
    });
}

void Gestures::tap(std::uint32_t t) {
    click(PointerButton::left, t);
    tapped_ = true;
    last_tap_ = t;
    tap_x_ = cx_;
    tap_y_ = cy_;
}

void Gestures::start_drag(std::uint32_t t) {
    timer_.reset();
    settle(t);
    sink_->gesture_button(PointerButton::left, true, t);
    state_ = State::drag;
}

void Gestures::end(std::uint32_t t) {
    timer_.reset();
    if (state_ == State::drag) sink_->gesture_button(PointerButton::left, false, t);
    if (state_ == State::scroll || state_ == State::pan) sink_->gesture_scroll(0, 0, true, t);
}

void Gestures::held(std::uint32_t t) {
    timer_.reset();
    if (state_ != State::pressed) return;
    sink_->gesture_held();
    // tapped, and down again to stay: the button is held where it is
    if (mode_ == TouchMode::trackpad && again_) start_drag(t);
    else state_ = State::held;
}

// -- scrolling ------------------------------------------------------------------------

void Gestures::scroll(double dx, double dy, std::uint32_t t) {
    // mostly one way is meant one way, till it plainly is not
    if (along_) {
        off_axis_ += along_ == 1 ? dy : dx;
        if (std::abs(off_axis_) > kFreeAxis) along_ = 0;
        else (along_ == 1 ? dy : dx) = 0;
    }
    samples_[n_samples_++ % samples_.size()] = {dx, dy, t};
    if (dx != 0 || dy != 0) sink_->gesture_scroll(dx, dy, false, t);
}

void Gestures::let_go(std::uint32_t t) {
    double dx = 0, dy = 0;
    std::uint32_t first = t, last = 0;
    const std::size_t n = std::min(n_samples_, samples_.size());
    for (std::size_t k = 0; k < n; ++k) {
        const Sample& s = samples_[(n_samples_ - 1 - k) % samples_.size()];
        if (k == 0) last = s.t;
        if (t - s.t > kSampleMs) break;
        first = s.t;
        // (the oldest one's way was made before it)
        if (k + 1 < n && t - samples_[(n_samples_ - 2 - k) % samples_.size()].t <= kSampleMs) { dx += s.dx; dy += s.dy; }
    }
    const double span = last - first;
    if (n >= 3 && t - last <= kRestMs && span >= 8) {
        vx_ = std::clamp(dx / span, -kCoastMax, kCoastMax);
        vy_ = std::clamp(dy / span, -kCoastMax, kCoastMax);
        if (std::hypot(vx_, vy_) >= kCoastMin) {
            coast_t_ = t;
            coast_at_ = std::chrono::steady_clock::now();
            coasting_ = loop_->every(kCoastStep, [this] { coast(); });
            return;
        }
    }
    sink_->gesture_scroll(0, 0, true, t);
}

void Gestures::coast() {
    const auto now = std::chrono::steady_clock::now();
    const double dt = std::min(50.0, std::chrono::duration<double, std::milli>(now - coast_at_).count());
    coast_at_ = now;
    coast_t_ += static_cast<std::uint32_t>(std::lround(dt));
    const double keep = std::exp(-dt / kCoastMs), way = kCoastMs * (1 - keep);
    const double dx = vx_ * way, dy = vy_ * way;
    vx_ *= keep;
    vy_ *= keep;
    if (std::hypot(vx_, vy_) < kCoastEnd) {
        const auto once = std::move(coasting_);     // (this call's own)
        sink_->gesture_scroll(0, 0, true, coast_t_);
        return;
    }
    sink_->gesture_scroll(dx, dy, false, coast_t_);
}

void Gestures::stop_coasting(std::uint32_t t) {
    if (!coasting_) return;
    coasting_.reset();
    sink_->gesture_scroll(0, 0, true, t);
}

// -- fingers ----------------------------------------------------------------------------

void Gestures::press(Finger& f) {
    most_ = 1;
    t0_ = last_move_ = f.t0;
    fresh_ = true;
    wander_ = 0;
    again_ = tapped_ && f.t0 - last_tap_ < kDoubleMs;
    tapped_ = false;
    state_ = State::pressed;
    if (mode_ == TouchMode::direct) {
        // the second of two lands beside the first: to the app it is a double
        // click only where that was
        if (again_ && std::hypot(f.x - tap_x_, f.y - tap_y_) < kDoubleSlop) place(tap_x_, tap_y_, f.t0);
        else { again_ = false; place(f.x, f.y, f.t0); }
    }
    cx0_ = cx_;
    cy0_ = cy_;
    timer_ = loop_->every(kHold, [this, t = f.t0] { held(t + static_cast<std::uint32_t>(kHold.count())); });
}

void Gestures::down(std::int32_t id, double x, double y, std::uint32_t t) {
    settle(t);
    // (one we never heard lift)
    std::erase_if(fingers_, [id](const Finger& f) { return f.id == id; });
    if (fingers_.empty()) {
        caught_ = coasting_ && std::hypot(vx_, vy_) > kCatch;
        stop_coasting(t);
        fingers_.push_back({id, x, y, x, y, t});
        press(fingers_.back());
        return;
    }
    fingers_.push_back({id, x, y, x, y, t});
    most_ = std::max(most_, fingers_.size());
    if (state_ == State::pan || state_ == State::pinch) return;
    if (state_ == State::over && fingers_.size() != 2) return;
    // (a finger added to one that was up to something is no tap of two)
    fresh_ = fresh_ && (state_ == State::pressed || state_ == State::several);
    end(t);
    state_ = State::several;
    n_samples_ = 0;
    along_ = 0;
    mid_ = mid0_ = middle();
}

void Gestures::move(std::int32_t id, double x, double y, std::uint32_t t) {
    Finger* f = finger(id);
    if (!f) return;
    const double dx = x - f->x, dy = y - f->y;
    f->x = x;
    f->y = y;
    const double way_off = std::hypot(x - f->x0, y - f->y0);
    if (fingers_.size() == 1) wander_ = std::max(wander_, way_off);
    switch (state_) {
        case State::pressed: {
            const double slop = mode_ == TouchMode::direct ? (t - t0_ < kLandMs ? kLandSlop : kTouchSlop)
                                : again_                   ? kTouchSlop
                                                           : kPointSlop;
            if (way_off <= slop) return;
            timer_.reset();
            if (mode_ == TouchMode::direct) {
                // what it took to be sure is not scrolled: that would be a jump
                state_ = State::scroll;
                n_samples_ = 0;
                off_axis_ = 0;
                const double ax = std::abs(x - f->x0), ay = std::abs(y - f->y0);
                along_ = ax > 2 * ay ? 1 : ay > 2 * ax ? 2 : 0;
                scroll(0, 0, t);
            } else if (again_) {
                start_drag(t);
                place(cx_ + x - f->x0, cy_ + y - f->y0, t);
            } else {
                state_ = State::point;
            }
            break;
        }
        case State::held:
            if (way_off <= kTouchSlop) return;
            if (mode_ == TouchMode::trackpad) { state_ = State::point; break; }
            start_drag(t);
            place(x, y, t);
            break;
        case State::scroll: scroll(dx, dy, t); break;
        case State::drag:
            if (mode_ == TouchMode::direct) { place(x, y, t); break; }
            [[fallthrough]];
        case State::point: {
            // slow is precise, fast crosses the screen
            const double speed = std::hypot(dx, dy) / std::max(1u, t - last_move_);
            const double gain = 1.0 + std::min(2.4, speed * 1.6);
            place(cx_ + dx * gain, cy_ + dy * gain, t);
            break;
        }
        case State::several:
        case State::pan:
        case State::pinch: {
            if (fingers_.size() < 2) return;
            const Middle m = middle();
            const double spread = std::abs(m.spread - mid0_.spread), way = std::hypot(m.x - mid0_.x, m.y - mid0_.y);
            if (state_ == State::several) {
                if (spread > kPinch && spread > way) state_ = State::pinch;
                else if (way > kTouchSlop) state_ = State::pan;
                else return;
                fresh_ = false;
                mid_ = m;
                break;
            }
            // (a slow pinch starts out looking like a scroll)
            if (state_ == State::pan && spread > 2 * kPinch && spread > 1.5 * way) {
                sink_->gesture_scroll(0, 0, true, t);
                state_ = State::pinch;
            }
            if (state_ == State::pan) scroll(m.x - mid_.x, m.y - mid_.y, t);
            else if (mid_.spread > 1) {
                const bool pad = mode_ == TouchMode::trackpad;      // about what is pointed at
                sink_->gesture_zoom(m.spread / mid_.spread, pad ? cx_ : m.x, pad ? cy_ : m.y, m.x - mid_.x, m.y - mid_.y);
            }
            mid_ = m;
            break;
        }
        default: break;
    }
    last_move_ = t;
}

void Gestures::up(std::int32_t id, std::uint32_t t) {
    const Finger* const at = finger(id);
    if (!at) return;
    const Finger was = *at;
    const bool first = at == fingers_.data();
    std::erase_if(fingers_, [id](const Finger& f) { return f.id == id; });
    const bool quick = t - t0_ < kTapMs;
    switch (state_) {
        case State::pressed:
            timer_.reset();
            if (!caught_) tap(t);
            break;
        case State::point:
            // it slid a little as it tapped: that was a click, where the cursor was
            if (quick && fresh_ && wander_ < kTouchSlop && !caught_) { place(cx0_, cy0_, t); tap(t); }
            break;
        case State::held:
            // (a tap whose end was late to reach us, on a phone that was busy, is a tap)
            if (t - t0_ < static_cast<std::uint32_t>(kHold.count())) tap(t);
            else click(PointerButton::right, t);
            break;
        case State::several:
            // two taps, the second down before the first was up
            if (fresh_ && first && most_ == 2 && fingers_.size() == 1 && mode_ == TouchMode::direct &&
                fingers_[0].t0 - was.t0 > kTogetherMs) {
                if (!caught_) tap(t);
                caught_ = false;
                settle(t);
                press(fingers_[0]);
                return;
            }
            if (!fingers_.empty()) return;      // decided when the last one lifts
            if (fresh_ && quick) click(most_ == 2 ? PointerButton::right : PointerButton::middle, t);
            break;
        case State::scroll:
        case State::pan: let_go(t); break;
        default: end(t); break;
    }
    state_ = fingers_.empty() ? State::idle : State::over;
}

void Gestures::cancel(std::uint32_t t) {
    end(t);
    settle(t);
    stop_coasting(t);
    fingers_.clear();
    tapped_ = false;
    state_ = State::idle;
}

void Hold::down(double x, double y, std::uint32_t t, std::uint64_t opened, std::function<void()> held) {
    t_ = t;
    x_ = x;
    y_ = y;
    opened_ = opened;
    state_ = State::down;
    // (after the app's own long press, which toolkits have at half a second)
    timer_ = loop_->every(kHoldApp, [this, held = std::move(held)] {
        const auto once = std::move(timer_);     // (this call's own: it goes when we return)
        if (state_ != State::down) return;
        state_ = State::held;
        if (held) held();
    });
}

void Hold::move(double x, double y) {
    if (state_ != State::none && std::hypot(x - x_, y - y_) > kTouchSlop) off();
}

bool Hold::up(std::uint32_t t, std::uint64_t opened) {
    // (by the clock of the events: a phone that was busy may tell us of a tap late)
    const bool click = state_ == State::held && opened == opened_ && t - t_ >= static_cast<std::uint32_t>(kHoldApp.count());
    off();
    return click;
}

}  // namespace lx::display
