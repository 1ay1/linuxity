// src/display/core/seat.cpp -- wl_seat: pointer, keyboard and touch.
//
// The keymap is sent as XKB include statements (RMLVO), not a compiled
// map: every client compiles it against its own /usr/share/X11/xkb, so the
// core needs no libxkbcommon and the guest's xkb data decides the details.
// The modifier masks below are the standard real-modifier bits every such
// keymap gets (Shift Lock Control Mod1..Mod5).
#include "compositor.hpp"
#include "fd_io.hpp"
#include "us_keys.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cctype>
#include <cstdlib>
#include <cstring>

#include <fcntl.h>
#include <unistd.h>

namespace lx::display {

using namespace proto;

namespace {

constexpr std::uint32_t kShift = 1u << 0, kLock = 1u << 1, kControl = 1u << 2, kMod1 = 1u << 3,
                        kMod2 = 1u << 4, kMod4 = 1u << 6;

constexpr std::uint32_t KEY_LEFTCTRL = 29, KEY_RIGHTCTRL = 97, KEY_LEFTMETA = 125, KEY_RIGHTMETA = 126;

}  // namespace

// -- objects ------------------------------------------------------------------

class Pointer final : public Object<WlPointer> {
public:
    Pointer(Client& c, std::uint32_t v, ObjectId id, Seat& s) : Object(c, v, id), seat_(&s) {}
protected:
    void request(std::uint16_t op, wire::Args& a) override {
        if (op != WlPointer::Req::set_cursor) return;
        auto surf = a.obj(1) ? client().get<Surface>(a.obj(1)) : nullptr;
        seat_->set_cursor(*this, a.u(0), surf, {a.i(2), a.i(3)});
    }
private:
    Seat* seat_;
};

class Keyboard final : public Object<WlKeyboard> {
public:
    using Object::Object;
protected:
    void request(std::uint16_t, wire::Args&) override {}
};

class Touch final : public Object<WlTouch> {
public:
    using Object::Object;
protected:
    void request(std::uint16_t, wire::Args&) override {}
};

class SeatObj final : public Object<WlSeat> {
public:
    SeatObj(Client& c, std::uint32_t v, ObjectId id, Seat& s) : Object(c, v, id), seat_(&s) {}
protected:
    void request(std::uint16_t op, wire::Args& a) override {
        switch (op) {
            case WlSeat::Req::get_pointer:
                if (auto p = client().create<Pointer>(a.new_id(0), version(), *seat_)) seat_->add_pointer(p);
                break;
            case WlSeat::Req::get_keyboard:
                if (auto k = client().create<Keyboard>(a.new_id(0), version())) seat_->add_keyboard(k);
                break;
            case WlSeat::Req::get_touch:
                if (auto t = client().create<Touch>(a.new_id(0), version())) seat_->add_touch(t);
                break;
            default: break;
        }
    }
private:
    Seat* seat_;
};

// A surface acting as the pointer's image.
class CursorRole final : public SurfaceRole {
public:
    CursorRole(Seat& s, std::weak_ptr<Surface> surf) : seat_(&s), surf_(std::move(surf)) {}
    void role_commit() override {
        if (auto s = surf_.lock()) seat_->cursor_committed(*s);
    }
private:
    Seat* seat_;
    std::weak_ptr<Surface> surf_;
};

void bind_seat_globals(Compositor& comp);
void bind_seat_globals(Compositor& comp) {
    comp.server().add_global<WlSeat>(8, [&comp](Client& c, std::uint32_t v, ObjectId id) { comp.seat().bind(c, v, id); });
}

// -- Seat ----------------------------------------------------------------------

Seat::Seat(Compositor& c) : comp_(&c) {}
Seat::~Seat() = default;

void Seat::bind(Client& c, std::uint32_t version, ObjectId id) {
    auto s = c.create<SeatObj>(id, version, *this);
    if (!s) return;
    s->send(WlSeat::Ev::capabilities, WlSeat::Capability::pointer | WlSeat::Capability::keyboard |
                                          (comp_->host().has_touch() ? +WlSeat::Capability::touch : 0u));
    s->send(WlSeat::Ev::name, "seat0");
}

template <class F>
void Seat::each_pointer(Client& c, F&& f) {
    std::erase_if(pointers_, [](const auto& w) { auto p = w.lock(); return !p || !p->alive(); });
    for (auto& w : pointers_)
        if (auto p = w.lock(); p && &p->client() == &c) f(*p);
}

template <class F>
void Seat::each_keyboard(Client& c, F&& f) {
    std::erase_if(keyboards_, [](const auto& w) { auto k = w.lock(); return !k || !k->alive(); });
    for (auto& w : keyboards_)
        if (auto k = w.lock(); k && &k->client() == &c) f(*k);
}

template <class F>
void Seat::each_touch(Client& c, F&& f) {
    std::erase_if(touches_, [](const auto& w) { auto t = w.lock(); return !t || !t->alive(); });
    for (auto& w : touches_)
        if (auto t = w.lock(); t && &t->client() == &c) f(*t);
}

void Seat::add_touch(const std::shared_ptr<Touch>& t) { touches_.push_back(t); }

void Seat::add_pointer(const std::shared_ptr<Pointer>& p) {
    pointers_.push_back(p);
    // already over one of its surfaces: it needs an enter of its own
    if (auto s = ptr_focus_.lock(); s && &s->client() == &p->client()) {
        enter_serial_ = comp_->server().next_serial();
        enters_.push_back(enter_serial_);
        p->send(WlPointer::Ev::enter, enter_serial_, wire::Object{s->id()}, wire::Fixed::from(ptr_x_), wire::Fixed::from(ptr_y_));
        p->send(WlPointer::Ev::frame);
    }
}

wire::Fd Seat::keymap_fd(std::size_t& size) {
    if (keymap_text_.empty()) {
        kbinfo_ = comp_->host().keyboard();
        std::string sym = "pc+" + kbinfo_.layout;
        if (!kbinfo_.variant.empty()) sym += "(" + kbinfo_.variant + ")";
        sym += "+inet(evdev)";
        // the characters the layout has no key for (see type()), on F13 to F24
        std::string spare;
        for (std::size_t k = 0; k < spare_.size(); ++k) {
            char line[64];
            std::snprintf(line, sizeof line, " key <FK%zu> { [ U%04X ] };", 13 + k, static_cast<unsigned>(spare_[k]));
            spare += line;
        }
        keymap_text_ =
            "xkb_keymap {\n"
            "  xkb_keycodes { include \"evdev+aliases(qwerty)\" };\n"
            "  xkb_types    { include \"complete\" };\n"
            "  xkb_compat   { include \"complete\" };\n"
            "  xkb_symbols  { include \"" + sym + "\"" + spare + " };\n"
            "  xkb_geometry { include \"pc(pc105)\" };\n"
            "};\n";
    }
    size = keymap_text_.size() + 1;
    const char* dir = std::getenv("TMPDIR");
    std::string tmpl = std::string{dir && *dir ? dir : "/tmp"} + "/linuxity-keymap-XXXXXX";
    wire::Fd fd{::mkstemp(tmpl.data())};
    if (!fd) return fd;
    ::unlink(tmpl.c_str());
    if (::write(fd.get(), keymap_text_.c_str(), size) != static_cast<ssize_t>(size)) return wire::Fd{};
    return fd;
}

void Seat::add_keyboard(const std::shared_ptr<Keyboard>& k) {
    keyboards_.push_back(k);
    std::size_t size = 0;
    if (auto fd = keymap_fd(size))
        k->send(WlKeyboard::Ev::keymap, WlKeyboard::KeymapFormat::xkb_v1, wire::FdArg{fd.get()}, static_cast<std::uint32_t>(size));
    k->send(WlKeyboard::Ev::repeat_info, kbinfo_.repeat_rate, kbinfo_.repeat_delay_ms);
    if (auto s = kb_focus_.lock(); s && &s->client() == &k->client()) {
        k->send(WlKeyboard::Ev::enter, comp_->server().next_serial(), wire::Object{s->id()},
                wire::Array{std::as_bytes(std::span{keys_down_})});
        send_modifiers(&k->client());
    }
}

void Seat::keyboard_changed() {
    keymap_text_.clear();
    send_keymap();
}

void Seat::send_keymap() {
    std::erase_if(keyboards_, [](const auto& w) { auto k = w.lock(); return !k || !k->alive(); });
    for (auto& w : keyboards_) {
        auto k = w.lock();
        std::size_t size = 0;
        if (auto fd = keymap_fd(size))
            k->send(WlKeyboard::Ev::keymap, WlKeyboard::KeymapFormat::xkb_v1, wire::FdArg{fd.get()}, static_cast<std::uint32_t>(size));
        k->send(WlKeyboard::Ev::repeat_info, kbinfo_.repeat_rate, kbinfo_.repeat_delay_ms);
    }
}

// -- pointer ---------------------------------------------------------------------

void Seat::pointer_frame(Client& c) {
    each_pointer(c, [](Pointer& p) { p.send(WlPointer::Ev::frame); });
}

void Seat::send_pointer_enter(Surface& s, double lx, double ly) {
    ptr_focus_ = s.self();
    enter_serial_ = comp_->server().next_serial();
    enters_ = {enter_serial_};
    each_pointer(s.client(), [&](Pointer& p) {
        p.send(WlPointer::Ev::enter, enter_serial_, wire::Object{s.id()}, wire::Fixed::from(lx), wire::Fixed::from(ly));
    });
}

void Seat::send_pointer_leave() {
    auto s = ptr_focus_.lock();
    ptr_focus_.reset();
    if (!s || !s->alive()) return;
    const std::uint32_t serial = comp_->server().next_serial();
    each_pointer(s->client(), [&](Pointer& p) { p.send(WlPointer::Ev::leave, serial, wire::Object{s->id()}); });
    pointer_frame(s->client());
    if (on_pointer_focus) on_pointer_focus();
}

void Seat::pointer_motion(AppWindow& win, double vx, double vy, std::uint32_t t) {
    if (dragging()) return drag_motion(win, vx, vy, t);
    auto focus = ptr_focus_.lock();
    double lx = 0, ly = 0;
    const bool here = focus && ptr_window_.lock().get() == &win;
    const bool held = here && hold_ && hold_->on.lock() == focus;
    ptr_vx_ = vx;
    ptr_vy_ = vy;
    if ((buttons_down_ && here) || held) {
        // implicit grab: the pressed surface keeps the pointer (as does one it is held on)
        const auto o = win.origin_of(focus.get());
        if (!o) return;
        lx = vx - o->x;
        ly = vy - o->y;
        if (held && !hold_->locked) {
            lx = std::clamp(lx, 0.0, std::max(0.0, focus->size().w - 1.0));
            ly = std::clamp(ly, 0.0, std::max(0.0, focus->size().h - 1.0));
            if (const auto& r = hold_->region; r && !r->contains(lx, ly)) {      // along its edge, if that is one
                if (r->contains(lx, ptr_y_)) ly = ptr_y_;
                else if (r->contains(ptr_x_, ly)) lx = ptr_x_;
                else return;
            }
            if (lx == ptr_x_ && ly == ptr_y_) return;
        }
    } else {
        ptr_window_ = win.window_self();
        Surface* hit = win.pick(vx, vy, lx, ly);
        if (hit != focus.get()) {
            if (focus) send_pointer_leave();
            if (!hit) { comp_->host().reset_cursor(); return; }
            win.pointer_comes();
            send_pointer_enter(*hit, lx, ly);
            ptr_x_ = lx;
            ptr_y_ = ly;
            pointer_frame(hit->client());
            if (on_pointer_focus) on_pointer_focus();
            return;
        }
        if (!hit || (lx == ptr_x_ && ly == ptr_y_)) return;   // (hosts look again before a click)
    }
    const double dx = lx - ptr_x_, dy = ly - ptr_y_;
    ptr_x_ = lx;
    ptr_y_ = ly;
    auto s = ptr_focus_.lock();
    if (on_relative_motion) on_relative_motion(s->client(), dx, dy, t);
    if (held && hold_->locked) return pointer_frame(s->client());
    each_pointer(s->client(), [&](Pointer& p) {
        p.send(WlPointer::Ev::motion, t, wire::Fixed::from(lx), wire::Fixed::from(ly));
    });
    pointer_frame(s->client());
}

void Seat::pointer_taken(AppWindow& win) {
    if (ptr_window_.lock().get() != &win) return;
    buttons_down_ = 0;
    if (!dragging()) send_pointer_leave();
}

void Seat::pointer_moved_by(double dx, double dy, std::uint32_t t) {
    auto s = ptr_focus_.lock();
    if (!s || !s->alive() || dragging()) return;
    if (on_relative_motion) on_relative_motion(s->client(), dx, dy, t);
    pointer_frame(s->client());
}

void Seat::hold_pointer(std::optional<Hold> h) {
    hold_ = std::move(h);
    auto w = ptr_window_.lock();
    if (!w || !w->window()) return;
    auto s = hold_ ? hold_->on.lock() : nullptr;
    const auto o = s ? w->origin_of(s.get()) : std::nullopt;
    using P = HostWindow::PointerHold;
    if (o) w->window()->hold_pointer(hold_->locked ? P::still : P::inside, Rect{o->x, o->y, s->size().w, s->size().h});
    else w->window()->hold_pointer(P::none, {});
}

void Seat::pointer_leave(AppWindow& win) {
    if (buttons_down_) return;
    if (ptr_window_.lock().get() != &win) return;
    send_pointer_leave();
    ptr_window_.reset();
}

void Seat::pointer_button(AppWindow& win, PointerButton b, bool pressed, std::uint32_t t) {
    const bool outside = pressed && !popups_.empty() && !in_popup_chain(&win);
    if (pressed) ++buttons_down_;
    else if (buttons_down_) --buttons_down_;
    if (dragging()) {
        if (!buttons_down_) end_drag(true, t);
        return;
    }
    auto s = ptr_focus_.lock();
    if (!s || !s->alive()) {
        if (outside) dismiss_popups();
        return;
    }
    const std::uint32_t serial = comp_->server().next_serial();
    if (pressed) press_serial_ = serial;
    each_pointer(s->client(), [&](Pointer& p) {
        p.send(WlPointer::Ev::button, serial, t, static_cast<std::uint32_t>(b),
               pressed ? WlPointer::ButtonState::pressed : WlPointer::ButtonState::released);
    });
    pointer_frame(s->client());
    // A click beside its menus is told the app, all of it, and then they go
    // (those that were there: it may have opened another). In another app's
    // window they go at once.
    if (outside) {
        auto top = popups_.back().lock();
        if (Surface* const m = top ? top->surface() : nullptr; m && &m->client() == &s->client()) leaving_ = popups_;
        else dismiss_popups();
    } else if (!buttons_down_ && !leaving_.empty()) {
        const auto gone = std::exchange(leaving_, {});
        for (auto it = gone.rbegin(); it != gone.rend(); ++it)
            if (auto p = it->lock(); p && p->popup() && in_popup_chain(p.get())) p->popup()->dismiss();
    }
}

void Seat::pointer_scroll(AppWindow&, const ScrollEvent& e, std::uint32_t t) {
    auto s = ptr_focus_.lock();
    if (!s || !s->alive()) return;
    each_pointer(s->client(), [&](Pointer& p) {
        const auto src = e.source == AxisSource::wheel ? WlPointer::AxisSource::wheel
                         : e.source == AxisSource::finger ? WlPointer::AxisSource::finger
                                                          : WlPointer::AxisSource::continuous;
        p.send(WlPointer::Ev::axis_source, src);
        auto axis = [&](WlPointer::Axis ax, double v, std::int32_t steps) {
            if (v == 0 && steps == 0) return;
            if (e.source == AxisSource::wheel && steps) {
                if (p.version() >= 8) p.send(WlPointer::Ev::axis_value120, ax, steps);
                else p.send(WlPointer::Ev::axis_discrete, ax, steps / 120 ? steps / 120 : (steps > 0 ? 1 : -1));
            }
            p.send(WlPointer::Ev::axis, t, ax, wire::Fixed::from(v));
        };
        axis(WlPointer::Axis::vertical_scroll, e.dy, e.steps_y);
        axis(WlPointer::Axis::horizontal_scroll, e.dx, e.steps_x);
        if (e.stop) {
            p.send(WlPointer::Ev::axis_stop, t, WlPointer::Axis::vertical_scroll);
            p.send(WlPointer::Ev::axis_stop, t, WlPointer::Axis::horizontal_scroll);
        }
        p.send(WlPointer::Ev::frame);
    });
}

// -- touch --------------------------------------------------------------------------

bool Seat::takes_touch(Client& c) {
    bool any = false;
    each_touch(c, [&](Touch&) { any = true; });
    return any;
}

void Seat::touch_down(AppWindow& win, std::int32_t id, double vx, double vy, std::uint32_t t) {
    if (!popups_.empty() && !in_popup_chain(&win)) dismiss_popups();
    double lx = 0, ly = 0;
    Surface* hit = win.pick(vx, vy, lx, ly);
    if (!hit) return;
    win.pointer_comes();
    std::erase_if(fingers_, [id](const Finger& f) { return f.id == id; });
    const std::uint32_t serial = comp_->server().next_serial();
    fingers_.push_back({id, hit->self(), win.window_self(), serial, vx, vy});
    press_serial_ = serial;
    each_touch(hit->client(), [&](Touch& c) {
        c.send(WlTouch::Ev::down, serial, t, wire::Object{hit->id()}, id, wire::Fixed::from(lx), wire::Fixed::from(ly));
    });
    touched_.push_back(&hit->client());
}

void Seat::touch_motion(std::int32_t id, double vx, double vy, std::uint32_t t) {
    if (dragging(id)) return drag_finger(vx, vy, t);
    const auto f = std::ranges::find(fingers_, id, &Finger::id);
    if (f == fingers_.end()) return;
    f->x = vx;
    f->y = vy;
    auto s = f->on.lock();
    auto w = f->win.lock();
    if (!s || !s->alive() || !w || !w->window_alive()) return;
    const auto o = w->origin_of(s.get());
    if (!o) return;
    each_touch(s->client(), [&](Touch& c) {
        c.send(WlTouch::Ev::motion, t, id, wire::Fixed::from(vx - o->x), wire::Fixed::from(vy - o->y));
    });
    touched_.push_back(&s->client());
}

void Seat::touch_up(std::int32_t id, std::uint32_t t) {
    if (dragging(id)) return end_drag(true, t);
    const auto f = std::ranges::find(fingers_, id, &Finger::id);
    if (f == fingers_.end()) return;
    auto s = f->on.lock();
    fingers_.erase(f);
    if (!s || !s->alive()) return;
    const std::uint32_t serial = comp_->server().next_serial();
    each_touch(s->client(), [&](Touch& c) { c.send(WlTouch::Ev::up, serial, t, id); });
    touched_.push_back(&s->client());
}

// (called in the same turn of the loop as what it ends, so the clients in
// touched_ are still there)
void Seat::touch_frame() {
    auto to = std::exchange(touched_, {});
    std::ranges::sort(to);
    to.erase(std::unique(to.begin(), to.end()), to.end());
    for (Client* c : to) each_touch(*c, [](Touch& t) { t.send(WlTouch::Ev::frame); });
}

void Seat::touch_cancel() {
    if (drag_ && !dragging()) cancel_drag();
    std::vector<Client*> to;
    for (const Finger& f : std::exchange(fingers_, {}))
        if (auto s = f.on.lock(); s && s->alive()) to.push_back(&s->client());
    touched_.clear();
    std::ranges::sort(to);
    to.erase(std::unique(to.begin(), to.end()), to.end());
    for (Client* c : to) each_touch(*c, [](Touch& t) { t.send(WlTouch::Ev::cancel); });
}

// -- cursor -------------------------------------------------------------------------

// Whose cursor it is: the client's under the pointer, or, in a drag, the one's
// that began it.
bool Seat::has_pointer(const Client& c) const {
    if (dragging()) return is_drag_source(c);
    auto focus = ptr_focus_.lock();
    return focus && &focus->client() == &c;
}

// It says which coming of the pointer it means (or which click or key since,
// as some do); of one that is over it means nothing.
bool Seat::may_set_cursor(std::uint32_t serial) const {
    return serial == press_serial_ || serial == key_serial_ || std::ranges::contains(enters_, serial);
}

void Seat::set_cursor(Pointer& from, std::uint32_t serial, std::shared_ptr<Surface> s, Point hotspot) {
    if (!has_pointer(from.client()) || !may_set_cursor(serial)) return;
    if (!s) {
        cursor_surface_.reset();
        comp_->host().set_cursor({});
        return;
    }
    if (s->role_name() != "wl_pointer.cursor") {
        auto role = std::make_unique<CursorRole>(*this, s);
        if (!s->set_role("wl_pointer.cursor", role.get(), from, static_cast<std::uint32_t>(WlPointer::Error::role)))
            return;
        cursor_roles_.emplace_back(s->uid(), std::move(role));
    }
    cursor_surface_ = s;
    cursor_hotspot_ = hotspot;
    (void)s->take_delta();
    if (s->pixels()) comp_->host().set_cursor({s->pixels(), s->scale(), hotspot});
}

void Seat::cursor_committed(Surface& s) {
    if (cursor_surface_.lock().get() != &s) return;
    cursor_hotspot_ = cursor_hotspot_ - s.take_delta();
    comp_->host().set_cursor({s.pixels(), s.scale(), cursor_hotspot_});
}

void Seat::set_cursor_shape(Client& from, CursorShape shape) {
    if (!has_pointer(from)) return;
    cursor_surface_.reset();
    comp_->host().set_cursor_shape(shape);
}

// -- keyboard ----------------------------------------------------------------------

void Seat::send_modifiers(Client* only) {
    auto s = kb_focus_.lock();
    if (!s) return;
    Client& c = only ? *only : s->client();
    Modifiers m = mods_;
    if (comp_->options().command_is_control) { m.control = m.control || m.super; m.super = false; }
    if (term_shift_) m.shift = true;
    const std::uint32_t depressed = (m.shift ? kShift : 0) | (m.control ? kControl : 0) |
                                    (m.alt ? kMod1 : 0) | (m.super ? kMod4 : 0);
    const std::uint32_t locked = (m.caps_lock ? kLock : 0) | (m.num_lock ? kMod2 : 0);
    const std::uint32_t serial = comp_->server().next_serial();
    each_keyboard(c, [&](Keyboard& k) { k.send(WlKeyboard::Ev::modifiers, serial, depressed, 0u, locked, 0u); });
}

void Seat::keyboard_enter(Surface* s) {
    auto old = kb_focus_.lock();
    if (old.get() == s) return;
    if (old && old->alive()) {
        const std::uint32_t serial = comp_->server().next_serial();
        each_keyboard(old->client(), [&](Keyboard& k) { k.send(WlKeyboard::Ev::leave, serial, wire::Object{old->id()}); });
    }
    Surface* before = old && old->alive() ? old.get() : nullptr;
    if (!s) {
        kb_focus_.reset();
        for (auto& f : focus_listeners_) f(before, nullptr);
        return;
    }
    kb_focus_ = s->self();
    const std::uint32_t serial = comp_->server().next_serial();
    each_keyboard(s->client(), [&](Keyboard& k) {
        k.send(WlKeyboard::Ev::enter, serial, wire::Object{s->id()}, wire::Array{std::as_bytes(std::span{keys_down_})});
    });
    send_modifiers();
    if (!old || &old->client() != &s->client()) {
        host_clipboard_check();
        offer_selection(s->client());
    }
    for (auto& f : focus_listeners_) f(before, s);
}

bool Seat::under_popups(const AppWindow* w) const {
    for (const auto& p : popups_)
        for (auto q = p.lock(); q; ) {
            if (q.get() == w) return true;
            Popup* const at = q->popup();
            q = at && at->parent() ? at->parent()->window_self() : nullptr;
        }
    return false;
}

void Seat::focus_window(AppWindow* win) {
    // (another window has the keyboard: a menu that is open is not for it)
    if (win && !popups_.empty() && !under_popups(win)) dismiss_popups();
    if (win) focused_window_ = win->window_self();
    else focused_window_.reset();
    refocus();
}

void Seat::refocus() {
    std::erase_if(popups_, [](const auto& w) { auto p = w.lock(); return !p || !p->mapped(); });
    Surface* target = nullptr;
    if (!popups_.empty()) target = popups_.back().lock()->surface();
    else if (auto w = focused_window_.lock(); w && w->window_alive()) target = w->surface();
    keyboard_enter(target);
}

namespace {
// Terminals use Ctrl-C/V/T/N for the program inside; their own copy,
// paste, new tab and new window are Ctrl+Shift+those. So with Command as
// Control, Cmd-C in a terminal must mean Ctrl+Shift+C -- copy, as on a Mac
// -- not an interrupt.
[[nodiscard]] bool is_terminal(std::string_view app_id) {
    std::string id{app_id};
    for (auto& c : id) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    for (const char* t : {"foot", "terminal", "kitty", "alacritty", "konsole", "xterm", "wezterm", "ghostty",
                          "tilix", "terminator", "urxvt", "termite", "rio", "contour", "blackbox", "ptyxis"})
        if (id.find(t) != std::string::npos) return true;
    return false;
}
constexpr std::uint32_t KEY_T = 20, KEY_C = 46, KEY_V = 47, KEY_N = 49;
}  // namespace

void Seat::key(std::uint32_t code, bool pressed, std::uint32_t t) {
    const bool command = comp_->options().command_is_control && mods_.super;
    if (comp_->options().command_is_control) {
        if (code == KEY_LEFTMETA) code = KEY_LEFTCTRL;
        else if (code == KEY_RIGHTMETA) code = KEY_RIGHTCTRL;
    }
    if (constexpr std::uint32_t KEY_ESC = 1; pressed && code == KEY_ESC && drag_) return cancel_drag();
    if (pressed) {
        if (std::find(keys_down_.begin(), keys_down_.end(), code) != keys_down_.end()) return;   // host auto-repeat
        keys_down_.push_back(code);
    } else {
        // a release the client never saw pressed (an input method took
        // the press) is not news to it
        if (std::find(keys_down_.begin(), keys_down_.end(), code) == keys_down_.end()) return;
        std::erase(keys_down_, code);
    }
    auto s = kb_focus_.lock();
    if (!s || !s->alive()) return;
    const bool term_key = (code == KEY_C || code == KEY_V || code == KEY_T || code == KEY_N);
    if (pressed && command && term_key) {
        auto w = focused_window_.lock();
        if (w && is_terminal(w->app_name())) {
            term_shift_ = code;
            send_modifiers();
        }
    }
    const std::uint32_t serial = comp_->server().next_serial();
    if (pressed) key_serial_ = serial;
    each_keyboard(s->client(), [&](Keyboard& k) {
        k.send(WlKeyboard::Ev::key, serial, t, code, pressed ? WlKeyboard::KeyState::pressed : WlKeyboard::KeyState::released);
    });
    if (!pressed && term_shift_ == code) {
        term_shift_ = 0;
        send_modifiers();
    }
}

void Seat::modifiers(Modifiers m) {
    if (m == mods_) return;
    mods_ = m;
    send_modifiers();
    drag_modifiers();
}

namespace {
// UTF-8 to code points; what isn't UTF-8 is skipped
[[nodiscard]] std::vector<char32_t> code_points(std::string_view s) {
    std::vector<char32_t> out;
    for (std::size_t k = 0; k < s.size();) {
        const auto b = static_cast<unsigned char>(s[k]);
        const std::size_t n = b < 0x80 ? 1 : (b >> 5) == 6 ? 2 : (b >> 4) == 14 ? 3 : (b >> 3) == 30 ? 4 : 0;
        if (!n || k + n > s.size()) { ++k; continue; }
        char32_t c = n == 1 ? b : b & (0x7fu >> n);
        for (std::size_t j = 1; j < n; ++j) c = (c << 6) | (static_cast<unsigned char>(s[k + j]) & 0x3fu);
        out.push_back(c);
        k += n;
    }
    return out;
}
constexpr std::uint32_t KEY_F13 = 183;
constexpr std::size_t kSpareKeys = 12;   // F13 to F24, which no phone or laptop has
}  // namespace

void Seat::type(std::string_view utf8) {
    const Modifiers held = mods_;
    for (const char32_t c : code_points(utf8)) {
        const std::uint32_t t = comp_->server().now_ms();
        std::uint32_t code = 0;
        Modifiers want{.caps_lock = false, .num_lock = held.num_lock};
        if (const auto k = us_key(c)) {
            code = k->code;
            want.shift = k->shift;
        } else {
            auto at = std::ranges::find(spare_, c);
            if (at == spare_.end()) {
                if (spare_.size() < kSpareKeys) {
                    spare_.push_back(c);
                    at = std::prev(spare_.end());
                } else {
                    at = spare_.begin() + static_cast<std::ptrdiff_t>(next_spare_++ % kSpareKeys);
                    *at = c;
                }
                keyboard_changed();
            }
            code = KEY_F13 + static_cast<std::uint32_t>(at - spare_.begin());
        }
        modifiers(want);
        key(code, true, t);
        key(code, false, t);
    }
    modifiers(held);
}

void Seat::release_all() {
    // We lost the platform's focus: releases won't reach us. Let the
    // focused client know nothing is held, so it stops repeating.
    auto s = kb_focus_.lock();
    if (s && s->alive()) {
        const std::uint32_t t = comp_->server().now_ms();
        for (std::uint32_t code : keys_down_) {
            const std::uint32_t serial = comp_->server().next_serial();
            each_keyboard(s->client(), [&](Keyboard& k) {
                k.send(WlKeyboard::Ev::key, serial, t, code, WlKeyboard::KeyState::released);
            });
        }
    }
    keys_down_.clear();
    term_shift_ = 0;
    modifiers(Modifiers{.caps_lock = mods_.caps_lock, .num_lock = mods_.num_lock});
}

// -- popups -------------------------------------------------------------------------

void Seat::push_popup(const std::shared_ptr<AppWindow>& p) {
    popups_.push_back(p);
    refocus();
}

void Seat::remove_popup(const AppWindow* p) {
    const auto before = popups_.size();
    std::erase_if(popups_, [p](const auto& w) { auto s = w.lock(); return !s || s.get() == p; });
    if (popups_.size() != before) refocus();
}

void Seat::dismiss_popups() {
    auto ps = std::move(popups_);
    popups_.clear();
    for (auto it = ps.rbegin(); it != ps.rend(); ++it)
        if (auto p = it->lock(); p && p->popup()) p->popup()->dismiss();
    refocus();
}

bool Seat::in_popup_chain(const AppWindow* w) const {
    return std::any_of(popups_.begin(), popups_.end(), [w](const auto& p) { return p.lock().get() == w; });
}

// -- teardown ----------------------------------------------------------------------------

// The fingers on what is gone from the screen: the app is not to wait for them.
template <class F>
void Seat::lift(F&& gone) {
    std::vector<Client*> to;
    for (const Finger& f : fingers_)
        if (auto on = f.on.lock(); on && gone(f, *on)) {
            const std::uint32_t serial = comp_->server().next_serial();
            each_touch(on->client(), [&](Touch& c) { c.send(WlTouch::Ev::up, serial, comp_->server().now_ms(), f.id); });
            to.push_back(&on->client());
        }
    std::erase_if(fingers_, [&](const Finger& f) { auto on = f.on.lock(); return !on || gone(f, *on); });
    std::ranges::sort(to);
    to.erase(std::unique(to.begin(), to.end()), to.end());
    for (Client* c : to) each_touch(*c, [](Touch& t) { t.send(WlTouch::Ev::frame); });
}

bool Seat::touching(const AppWindow& w) const {
    return pointer_in(w) || std::ranges::any_of(fingers_, [&w](const Finger& f) { return f.win.lock().get() == &w; });
}

void Seat::look_again(AppWindow& win) {
    lift([&win](const Finger& f, const Surface& on) { return f.win.lock().get() == &win && !win.origin_of(&on); });
    if (buttons_down_ || dragging() || !pointer_in(win)) return;
    pointer_motion(win, ptr_vx_, ptr_vy_, comp_->server().now_ms());
}

void Seat::unmapped(Surface* s) {
    lift([s](const Finger&, Surface& on) { return on.root() == s; });
    drag_forget(s, true);
    auto in_tree = [s](const std::shared_ptr<Surface>& f) { return f && f->root() == s; };
    if (in_tree(ptr_focus_.lock())) { buttons_down_ = 0; send_pointer_leave(); }
    if (in_tree(kb_focus_.lock())) {
        keyboard_enter(nullptr);
        if (auto w = focused_window_.lock(); w && w->surface() == s) focused_window_.reset();
        refocus();
    }
}

void Seat::forget(Surface* s) {
    drag_forget(s, false);
    lift([s](const Finger&, const Surface& on) { return &on == s; });
    if (ptr_focus_.lock().get() == s) { ptr_focus_.reset(); buttons_down_ = 0; }
    if (kb_focus_.lock().get() == s) kb_focus_.reset();
    if (cursor_surface_.lock().get() == s) cursor_surface_.reset();
    std::erase_if(cursor_roles_, [s](const auto& e) {
        if (e.first != s->uid()) return false;
        s->clear_role_impl(e.second.get());
        return true;
    });
}

}  // namespace lx::display
