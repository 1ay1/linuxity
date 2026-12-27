// src/display/core/gestures.cpp -- see gestures.hpp.
#include "gestures.hpp"

#include <algorithm>
#include <cmath>

namespace lx::display {

namespace {
constexpr double kSlop = 8;                    // dp a finger may wander and still be a tap
constexpr double kPinch = 20;                  // dp of spread that make two fingers a pinch
constexpr std::uint32_t kTapMs = 250;          // the longest tap, and gap between two
constexpr std::chrono::milliseconds kHold{420};
constexpr std::chrono::milliseconds kHoldApp{600};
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

void Gestures::click(PointerButton b, std::uint32_t t) {
    sink_->gesture_button(b, true, t);
    sink_->gesture_button(b, false, t);
}

void Gestures::start_drag(std::uint32_t t) {
    timer_.reset();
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
    if (mode_ == TouchMode::trackpad) start_drag(t);
    else state_ = State::held;
}

void Gestures::down(std::int32_t id, double x, double y, std::uint32_t t) {
    if (finger(id)) return;
    fingers_.push_back({id, x, y, x, y});
    most_ = std::max(most_, fingers_.size());
    if (fingers_.size() == 1) {
        most_ = 1;
        t0_ = last_move_ = t;
        again_ = tapped_ && t - last_tap_ < kTapMs;
        tapped_ = false;
        state_ = State::pressed;
        if (mode_ == TouchMode::direct) place(x, y, t);
        timer_ = loop_->every(kHold, [this, t] { held(t + static_cast<std::uint32_t>(kHold.count())); });
        return;
    }
    if (state_ == State::over || state_ == State::pan || state_ == State::pinch) return;
    end(t);
    state_ = State::several;
    mid_ = middle();
}

void Gestures::move(std::int32_t id, double x, double y, std::uint32_t t) {
    Finger* f = finger(id);
    if (!f) return;
    const double dx = x - f->x, dy = y - f->y;
    f->x = x;
    f->y = y;
    const bool moved = std::hypot(x - f->x0, y - f->y0) > kSlop;
    switch (state_) {
        case State::pressed:
            if (!moved) return;
            timer_.reset();
            if (mode_ == TouchMode::direct) {
                state_ = State::scroll;
                sink_->gesture_scroll(x - f->x0, y - f->y0, false, t);
            } else if (again_) {
                start_drag(t);
                place(cx_ + x - f->x0, cy_ + y - f->y0, t);
            } else {
                state_ = State::point;
            }
            break;
        case State::held:
            if (!moved) return;
            start_drag(t);
            place(x, y, t);
            break;
        case State::scroll: sink_->gesture_scroll(dx, dy, false, t); break;
        case State::drag:
            if (mode_ == TouchMode::direct) { place(x, y, t); break; }
            [[fallthrough]];
        case State::point: {
            // slow is precise, fast crosses the screen
            const double speed = std::hypot(dx, dy) / std::max(1u, t - last_move_);
            const double gain = 1.1 + std::min(2.4, speed * 1.6);
            place(cx_ + dx * gain, cy_ + dy * gain, t);
            break;
        }
        case State::several:
        case State::pan:
        case State::pinch: {
            if (fingers_.size() < 2) return;
            const Middle m = middle();
            if (state_ == State::several) {
                if (std::abs(m.spread - mid_.spread) > kPinch) state_ = State::pinch;
                else if (std::hypot(m.x - mid_.x, m.y - mid_.y) > kSlop) state_ = State::pan;
                else return;
            }
            if (state_ == State::pan) sink_->gesture_scroll(m.x - mid_.x, m.y - mid_.y, false, t);
            else if (mid_.spread > 1) sink_->gesture_zoom(m.spread / mid_.spread, m.x, m.y, m.x - mid_.x, m.y - mid_.y);
            mid_ = m;
            break;
        }
        default: break;
    }
    last_move_ = t;
}

void Gestures::up(std::int32_t id, std::uint32_t t) {
    if (!finger(id)) return;
    std::erase_if(fingers_, [id](const Finger& f) { return f.id == id; });
    const bool quick = t - t0_ < kTapMs;
    switch (state_) {
        case State::pressed:
            timer_.reset();
            click(PointerButton::left, t);
            tapped_ = true;
            last_tap_ = t;
            break;
        case State::held: click(PointerButton::right, t); break;
        case State::several:
            if (!fingers_.empty()) return;      // decided when the last one lifts
            if (quick) click(most_ == 2 ? PointerButton::right : PointerButton::middle, t);
            break;
        default: end(t); break;
    }
    state_ = fingers_.empty() ? State::idle : State::over;
}

void Gestures::cancel(std::uint32_t t) {
    end(t);
    fingers_.clear();
    state_ = State::idle;
}

void Hold::down(double x, double y, std::uint64_t opened, std::function<void()> held) {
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
    if (state_ != State::none && std::hypot(x - x_, y - y_) > kSlop) off();
}

bool Hold::up(std::uint64_t opened) {
    const bool click = state_ == State::held && opened == opened_;
    off();
    return click;
}

}  // namespace lx::display
