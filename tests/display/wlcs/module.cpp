// tests/display/wlcs/module.cpp -- the compositor core under WLCS, the Wayland
// conformance suite (https://github.com/canonical/wlcs).
//
//   wlcs liblx_wlcs.so [--gtest_filter=...]
//
// WLCS drives a compositor through a small C interface: sockets, where windows
// are, a pointer, a finger and a keyboard. This is that, on a host with a
// desktop in memory: windows have places on one screen and an order, the
// pointer is over the topmost one that takes input where it is. The core it
// runs is the one every other host does.
#include "core/compositor.hpp"

#include <wlcs/display_server.h>
#include <wlcs/keyboard.h>
#include <wlcs/pointer.h>
#include <wlcs/touch.h>

#include <wayland-client-core.h>

#include <algorithm>
#include <condition_variable>
#include <cstdlib>
#include <deque>
#include <map>
#include <mutex>
#include <thread>

#include <sys/eventfd.h>
#include <sys/socket.h>
#include <unistd.h>

using namespace lx::display;

namespace {

constexpr Size kScreen{1280, 1024};

class Desk;

class DeskWindow final : public HostWindow {
public:
    DeskWindow(Desk& d, const WindowSpec& spec, WindowSink& sink)
        : desk_(&d), sink_(&sink), parent_(static_cast<DeskWindow*>(spec.parent)), popup_(spec.kind == WindowSpec::Kind::popup), at_(spec.at), layer_(spec.layer) {
        if (layer_) root_ = layer_->at.origin();
    }
    ~DeskWindow() override;
    void present(const Scene& s) override;
    [[nodiscard]] Rect work_area() const override {
        const Point p = pos();
        return {-p.x, -p.y, kScreen.w, kScreen.h};
    }
    void set_size_limits(Size min, Size max) override { min_ = min; max_ = max; }
    void set_maximized(bool on) override { states_.maximized = on; big(on); }
    void set_fullscreen(bool on) override { states_.fullscreen = on; big(on); }
    void begin_move() override;
    void begin_resize(std::uint32_t edges) override;
    void move_popup(Point at) override { at_ = at; }
    void activate() override;
    void place_layer(const LayerPlace& p) override;
    void hold_pointer(PointerHold h, Rect area) override;
    [[nodiscard]] std::optional<Under> under(double x, double y) const override;

    // where its view is on the screen
    [[nodiscard]] Point pos() const {
        if (popup_ && parent_) return parent_->pos() + at_;
        return root_ + view_.origin();
    }
    void place(int x, int y) { root_ = Point{x, y} - geometry_.origin(); sink_->host_moved(); }
    void focus(bool on) {
        if (states_.activated == on) return;
        states_.activated = on;
        sink_->host_focus(on);
        sink_->host_configure(asked_, states_);
    }
    void resize_to(Size s) {
        if (min_.w) s.w = std::max(s.w, min_.w);
        if (min_.h) s.h = std::max(s.h, min_.h);
        if (max_.w) s.w = std::min(s.w, max_.w);
        if (max_.h) s.h = std::min(s.h, max_.h);
        asked_ = {std::max(s.w, 1), std::max(s.h, 1)};
        sink_->host_configure(asked_, states_);
    }
    void big(bool on) {
        if (on) { if (!saved_) saved_ = {root_, geometry_.size()}; fill(); }
        else if (saved_ && !states_.maximized && !states_.fullscreen) { root_ = saved_->first; asked_ = saved_->second; saved_.reset(); }
        sink_->host_configure(asked_, states_);
    }

    void fill();
    // which of a desktop's layers it is in: windows have one of their own
    [[nodiscard]] int level() const {
        if (popup_ && parent_) return parent_->level();
        if (!layer_) return 2;
        const int l = static_cast<int>(layer_->layer);
        return l < 2 ? l : l + 1;
    }
    [[nodiscard]] bool takes_keys() const { return !popup_ && (!layer_ || layer_->keyboard != LayerPlace::Keyboard::none); }
    [[nodiscard]] bool only_keys() const { return layer_ && layer_->keyboard == LayerPlace::Keyboard::exclusive; }

    Desk* desk_;
    WindowSink* sink_;
    DeskWindow* parent_;
    bool popup_;
    Point at_;
    std::optional<LayerPlace> layer_;
    Point root_;                         // its surface's 0,0 on the screen
    Rect view_, geometry_;
    Size min_, max_, asked_;
    WindowStates states_;
    std::optional<std::pair<Point, Size>> saved_;
    std::uint32_t edges_{0};             // held at these, it keeps the opposite ones where they are
    bool shown_{false};
};

class Desk final : public Host {
public:
    Desk() : loop_(make_poll_loop()) {}
    EventLoop& loop() override { return *loop_; }
    void attach(HostSink& s) override { sink = &s; }
    std::vector<OutputInfo> outputs() override {
        OutputInfo o;
        o.name = "WLCS-1";
        o.description = "WLCS";
        o.make = "linuxity";
        o.model = "desk";
        o.logical = {0, 0, kScreen.w, kScreen.h};
        o.pixels = kScreen;
        o.physical_mm = {340, 270};
        return {o};
    }
    [[nodiscard]] bool has_touch() const override { return true; }
    [[nodiscard]] bool has_desktop() const override { return true; }
    [[nodiscard]] std::optional<Size> large_size(bool fullscreen) const override { return fullscreen ? kScreen : room.size(); }
    void set_room_for_windows(Rect r) override {
        room = r;
        for (DeskWindow* w : std::vector(stack)) if (w->states_.maximized && !w->states_.fullscreen) w->big(true);
    }
    std::unique_ptr<HostWindow> create_window(const WindowSpec& spec, WindowSink& s) override {
        auto w = std::make_unique<DeskWindow>(*this, spec, s);
        stack.push_back(w.get());
        return w;
    }

    [[nodiscard]] DeskWindow* at(double sx, double sy) const {
        for (std::size_t k = stack.size(); k-- > 0;) {
            DeskWindow* const w = stack[k];
            const Point p = w->pos();
            const double vx = sx - p.x, vy = sy - p.y;
            if (vx < 0 || vy < 0 || vx >= w->view_.w || vy >= w->view_.h) continue;
            if (w->sink_->host_hit(vx, vy)) return w;
        }
        return nullptr;
    }
    // On top of its layer, with its menus over it, and the keyboard's.
    void raise(DeskWindow* w) {
        while (w->popup_ && w->parent_) w = w->parent_;
        std::ranges::stable_partition(stack, [w](const DeskWindow* o) {
            while (o != w && o->popup_ && o->parent_) o = o->parent_;
            return o != w;
        });
        sort();
        if (w->takes_keys()) give_keys(w);
    }
    void sort() { std::ranges::stable_sort(stack, {}, &DeskWindow::level); }
    void give_keys(DeskWindow* w) {
        for (DeskWindow* o : stack) if (o->only_keys()) w = o;
        for (DeskWindow* o : std::vector(stack)) if (o != w && !o->popup_) o->focus(false);
        if (w) w->focus(true);
    }
    // To whoever is topmost of those that take it.
    void keys_to_next() {
        DeskWindow* next = nullptr;
        for (DeskWindow* o : stack) if (o->takes_keys()) next = o;
        give_keys(next);
    }
    void gone(DeskWindow* w) {
        std::erase(stack, w);
        for (DeskWindow* o : stack) if (o->parent_ == w) o->parent_ = nullptr;
        if (over == w) over = nullptr;
        if (held == w) { held = nullptr; mode = Mode::none; }
        std::erase_if(fingers, [w](const auto& f) { return f.second == w; });
        const bool had = w->states_.activated;
        look_soon();
        if (!w->popup_ && !w->layer_) places[w->sink_] = w->root_;
        if (had) soon([this] { keys_to_next(); });
    }

    // Once what is going on in the core is done, and before clients hear of it.
    void soon(std::function<void()> f) {
        todo.push_back(std::move(f));
        if (todo.size() == 1) loop_->defer([this] { catch_up(); });
    }
    void catch_up() {
        for (auto now = std::exchange(todo, {}); !now.empty(); now = std::exchange(todo, {}))
            for (auto& f : now) f();
    }
    std::vector<std::function<void()>> todo;
    std::map<WindowSink*, Point> places;        // of windows that are gone

    // What the pointer is over may have changed under it.
    void look_soon() {
        if (looking) return;
        looking = true;
        soon([this] { looking = false; if (pointer && !buttons) tell(); });
    }
    void tell() {
        DeskWindow* const w = held ? held : at(px, py);
        if (over && over != w) { auto* const was = std::exchange(over, nullptr); was->sink_->host_pointer_leave(); }
        over = w;
        if (w) { const Point p = w->pos(); w->sink_->host_pointer_motion(px - p.x, py - p.y, now()); }
    }
    void move(double x, double y) {
        px = std::clamp(x, double(area.x), area.x + area.w - 1.0);
        py = std::clamp(y, double(area.y), area.y + area.h - 1.0);
        drag();
        if (mode == Mode::none) tell();
    }
    void button(int b, bool down) {
        if (down) {
            if (!buttons++) { tell(); held = over; if (held) raise(held); }
        } else if (buttons) {
            --buttons;
        }
        DeskWindow* const w = held ? held : over;
        const bool ended = !buttons && mode != Mode::none;
        if (!buttons) { stop_drag(); }
        if (w && std::ranges::find(stack, w) != stack.end()) w->sink_->host_pointer_button(static_cast<PointerButton>(b), down, now());
        if (!buttons) { held = nullptr; if (!ended) tell(); else look_soon(); }
    }
    void finger(int id, double x, double y, int what) {          // 0 down, 1 move, 2 up
        if (what == 0) {
            DeskWindow* const w = at(x, y);
            fx = x; fy = y;
            if (!w) return;
            raise(w);
            fingers[id] = w;
            const Point p = w->pos();
            w->sink_->host_touch_down(id, x - p.x, y - p.y, now());
            w->sink_->host_touch_frame();
            return;
        }
        if (what == 1) { fx = x; fy = y; }
        if (mode != Mode::none && !buttons) { if (what == 1) return drag(); stop_drag(); }
        const auto f = fingers.find(id);
        if (f == fingers.end()) return;
        DeskWindow* const w = f->second;
        const Point p = w->pos();
        if (what == 1) w->sink_->host_touch_motion(id, x - p.x, y - p.y, now());
        else { fingers.erase(f); w->sink_->host_touch_up(id, now()); }
        w->sink_->host_touch_frame();
    }

    enum class Mode { none, moving, sizing };
    void begin(DeskWindow* w, Mode m, std::uint32_t edges) {
        if (!buttons && fingers.empty()) return;
        mode = m; dragged = w;
        gx = buttons ? px : fx; gy = buttons ? py : fy;
        from = w->root_; size = w->geometry_.size();
        w->edges_ = edges;
        if (m == Mode::sizing) { w->states_.resizing = true; w->asked_ = size; w->sink_->host_configure(size, w->states_); }
        if (over) { auto* const was = std::exchange(over, nullptr); was->sink_->host_pointer_taken(); }
        if (!buttons) for (auto& [id, f] : fingers) f->sink_->host_touch_cancel();
    }
    void drag() {
        if (mode == Mode::none) return;
        const int dx = static_cast<int>((buttons ? px : fx) - gx), dy = static_cast<int>((buttons ? py : fy) - gy);
        if (mode == Mode::moving) { dragged->root_ = from + Point{dx, dy}; dragged->sink_->host_moved(); return; }
        const std::uint32_t e = dragged->edges_;
        dragged->resize_to({size.w + (e & edge::right ? dx : e & edge::left ? -dx : 0), size.h + (e & edge::bottom ? dy : e & edge::top ? -dy : 0)});
    }
    void stop_drag() {
        if (mode == Mode::sizing && dragged) { dragged->states_.resizing = false; dragged->sink_->host_configure(dragged->asked_, dragged->states_); }
        mode = Mode::none;
        dragged = nullptr;
    }
    [[nodiscard]] static std::uint32_t now() {
        ::timespec t{};
        ::clock_gettime(CLOCK_MONOTONIC, &t);
        return static_cast<std::uint32_t>(t.tv_sec * 1000 + t.tv_nsec / 1000000);
    }

    HostSink* sink{nullptr};
    std::vector<DeskWindow*> stack;             // the topmost last
    DeskWindow *over{nullptr}, *held{nullptr}, *dragged{nullptr};
    Rect room{0, 0, kScreen.w, kScreen.h}, area{room};      // what panels leave; where the pointer may go
    double px{kScreen.w - 1.0}, py{kScreen.h - 1.0}, fx{0}, fy{0}, gx{0}, gy{0};
    int buttons{0};
    bool pointer{false}, looking{false};
    std::map<int, DeskWindow*> fingers;
    Mode mode{Mode::none};
    Point from;
    Size size;
private:
    std::unique_ptr<EventLoop> loop_;
};

DeskWindow::~DeskWindow() { desk_->gone(this); }
void DeskWindow::present(const Scene& s) {
    const Rect was = geometry_;
    view_ = s.view;
    geometry_ = s.geometry;
    if (!shown_) {
        shown_ = true;
        // where it was, if it was here before
        if (const auto was = desk_->places.find(sink_); was != desk_->places.end()) root_ = was->second;
        else if (!popup_ && !layer_) place((kScreen.w - geometry_.w) / 2, (kScreen.h - geometry_.h) / 2);
        desk_->soon([d = desk_, this] { if (!popup_ && std::ranges::find(d->stack, this) != d->stack.end()) d->raise(this); });
    } else if (edges_ && was.size() != geometry_.size()) {
        if (edges_ & edge::left) root_.x += was.w - geometry_.w;
        if (edges_ & edge::top) root_.y += was.h - geometry_.h;
    }
    desk_->look_soon();
}
void DeskWindow::fill() {
    const Rect r = states_.fullscreen ? Rect{0, 0, kScreen.w, kScreen.h} : desk_->room;
    root_ = r.origin() - geometry_.origin();
    asked_ = r.size();
}
void DeskWindow::place_layer(const LayerPlace& p) {
    layer_ = p;
    root_ = p.at.origin();
    desk_->sort();
    if (only_keys()) desk_->give_keys(this);
    else if (states_.activated && !takes_keys()) { states_.activated = false; sink_->host_focus(false); desk_->keys_to_next(); }
    desk_->look_soon();
}
void DeskWindow::hold_pointer(PointerHold h, Rect in) {
    desk_->area = h == PointerHold::inside ? in.moved(pos()) : Rect{0, 0, kScreen.w, kScreen.h};
}
void DeskWindow::begin_move() { desk_->begin(this, Desk::Mode::moving, 0); }
void DeskWindow::begin_resize(std::uint32_t edges) { desk_->begin(this, Desk::Mode::sizing, edges); }
void DeskWindow::activate() { desk_->raise(this); }
std::optional<HostWindow::Under> DeskWindow::under(double x, double y) const {
    const Point p = pos();
    DeskWindow* const w = desk_->at(p.x + x, p.y + y);
    if (!w) return Under{nullptr, x, y};
    const Point q = w->pos();
    return Under{w->sink_, p.x + x - q.x, p.y + y - q.y};
}

// -- the C side ---------------------------------------------------------------------

struct Running {
    Desk desk;
    Server server{desk.loop()};
    Compositor comp{server, desk, {.verbose = std::getenv("LX_WLCS_VERBOSE") != nullptr}};
    Running() {
        server.before_flush = [this, core = server.before_flush] { core(); desk.catch_up(); };
    }
};

struct Display : WlcsDisplayServer {
    std::unique_ptr<Running> r;
    std::thread thread;
    int wake{-1};
    std::mutex mu;
    std::condition_variable cv;
    std::deque<std::function<void()>> todo;
    std::map<int, Client*> clients;              // by WLCS's end of the socket
    std::vector<WlcsExtensionDescriptor> has;
    WlcsIntegrationDescriptor descriptor{};

    Display() : WlcsDisplayServer{} {
        version = WLCS_DISPLAY_SERVER_VERSION;
        r = std::make_unique<Running>();
        for (const Global& g : r->server.globals_for_bind()) has.push_back({g.iface->name.data(), g.version});
        descriptor = {WLCS_INTEGRATION_DESCRIPTOR_VERSION, has.size(), has.data()};
        wake = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    }
    ~Display() { ::close(wake); }
    // On the loop's thread, and done when this returns.
    void run(std::function<void()> f) {
        bool done = false;
        std::unique_lock g{mu};
        todo.push_back([&] { f(); const std::lock_guard h{mu}; done = true; cv.notify_all(); });
        const std::uint64_t one = 1;
        (void)!::write(wake, &one, sizeof one);
        cv.wait(g, [&] { return done; });
    }
    void work() {
        std::uint64_t n = 0;
        (void)!::read(wake, &n, sizeof n);
        for (;;) {
            std::function<void()> f;
            {
                const std::lock_guard g{mu};
                if (todo.empty()) return;
                f = std::move(todo.front());
                todo.pop_front();
            }
            f();
        }
    }
};
Display& of(WlcsDisplayServer* s) { return *static_cast<Display*>(s); }
Display const& of(WlcsDisplayServer const* s) { return *static_cast<Display const*>(s); }

struct Pointer : WlcsPointer { Display* d; };
struct Finger : WlcsTouch { Display* d; int id; double x, y; };
struct Keys : WlcsKeyboard { Display* d; };

WlcsPointer* make_pointer(WlcsDisplayServer* s) {
    auto* const p = new Pointer{};
    p->d = &of(s);
    p->version = WLCS_POINTER_VERSION;
    p->move_absolute = [](WlcsPointer* w, wl_fixed_t x, wl_fixed_t y) {
        auto& d = *static_cast<Pointer*>(w)->d;
        d.run([&] { d.r->desk.move(wl_fixed_to_double(x), wl_fixed_to_double(y)); });
    };
    p->move_relative = [](WlcsPointer* w, wl_fixed_t x, wl_fixed_t y) {
        auto& d = *static_cast<Pointer*>(w)->d;
        d.run([&] { d.r->desk.move(d.r->desk.px + wl_fixed_to_double(x), d.r->desk.py + wl_fixed_to_double(y)); });
    };
    p->button_up = [](WlcsPointer* w, int b) { auto& d = *static_cast<Pointer*>(w)->d; d.run([&] { d.r->desk.button(b, false); }); };
    p->button_down = [](WlcsPointer* w, int b) { auto& d = *static_cast<Pointer*>(w)->d; d.run([&] { d.r->desk.button(b, true); }); };
    p->destroy = [](WlcsPointer* w) { delete static_cast<Pointer*>(w); };
    of(s).run([&] { of(s).r->desk.pointer = true; });
    return p;
}

WlcsTouch* make_touch(WlcsDisplayServer* s) {
    static int next = 0;
    auto* const p = new Finger{};
    p->d = &of(s);
    p->id = next++;
    p->version = WLCS_TOUCH_VERSION;
    p->touch_down = [](WlcsTouch* w, wl_fixed_t x, wl_fixed_t y) {
        auto& f = *static_cast<Finger*>(w);
        f.x = x; f.y = y;      // (wl_fixed_t by name; WLCS passes whole pixels)
        f.d->run([&] { f.d->r->desk.finger(f.id, f.x, f.y, 0); });
    };
    p->touch_move = [](WlcsTouch* w, wl_fixed_t x, wl_fixed_t y) {
        auto& f = *static_cast<Finger*>(w);
        f.x = x; f.y = y;      // (wl_fixed_t by name; WLCS passes whole pixels)
        f.d->run([&] { f.d->r->desk.finger(f.id, f.x, f.y, 1); });
    };
    p->touch_up = [](WlcsTouch* w) {
        auto& f = *static_cast<Finger*>(w);
        f.d->run([&] { f.d->r->desk.finger(f.id, f.x, f.y, 2); });
    };
    p->destroy = [](WlcsTouch* w) { delete static_cast<Finger*>(w); };
    return p;
}

WlcsKeyboard* make_keyboard(WlcsDisplayServer* s) {
    auto* const p = new Keys{};
    p->d = &of(s);
    p->version = WLCS_KEYBOARD_VERSION;
    p->key_down = [](WlcsKeyboard* w, int k) { auto& d = *static_cast<Keys*>(w)->d; d.run([&] { d.r->desk.sink->host_key(static_cast<std::uint32_t>(k), true, Desk::now()); }); };
    p->key_up = [](WlcsKeyboard* w, int k) { auto& d = *static_cast<Keys*>(w)->d; d.run([&] { d.r->desk.sink->host_key(static_cast<std::uint32_t>(k), false, Desk::now()); }); };
    p->destroy = [](WlcsKeyboard* w) { delete static_cast<Keys*>(w); };
    return p;
}

WlcsDisplayServer* create(int, char const**) {
    auto* const d = new Display;
    d->start = [](WlcsDisplayServer* s) {
        Display& me = of(s);
        me.thread = std::thread{[&me] {
            const auto src = me.r->desk.loop().on_readable(me.wake, [&me] { me.work(); });
            me.r->desk.loop().run();
        }};
    };
    d->stop = [](WlcsDisplayServer* s) {
        Display& me = of(s);
        me.run([&me] { me.r->desk.loop().stop(); });
        me.thread.join();
        me.r.reset();
    };
    d->create_client_socket = [](WlcsDisplayServer* s) {
        Display& me = of(s);
        int sv[2];
        if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) return -1;
        me.run([&] { me.clients[sv[1]] = me.r->server.adopt(wire::Fd{sv[0]}); });
        return sv[1];
    };
    d->position_window_absolute = [](WlcsDisplayServer* s, wl_display* c, wl_surface* surf, int x, int y) {
        Display& me = of(s);
        const auto id = wl_proxy_get_id(reinterpret_cast<wl_proxy*>(surf));
        me.run([&] {
            Client* const client = me.clients[wl_display_get_fd(c)];
            for (auto& w : me.r->comp.windows())
                if (Surface* const on = w->surface(); on && &on->client() == client && on->id() == id && w->window()) {
                    static_cast<DeskWindow*>(w->window())->place(x, y);
                    me.r->desk.look_soon();
                }
        });
    };
    d->create_pointer = make_pointer;
    d->create_touch = make_touch;
    d->create_keyboard = make_keyboard;
    d->get_descriptor = [](WlcsDisplayServer const* s) -> WlcsIntegrationDescriptor const* { return &of(s).descriptor; };
    return d;
}

}  // namespace

namespace lx::display {
std::unique_ptr<Host> make_host(bool) { return std::make_unique<Desk>(); }
}  // namespace lx::display

extern "C" __attribute__((visibility("default"))) WlcsServerIntegration const wlcs_server_integration{
    WLCS_SERVER_INTEGRATION_VERSION, create, [](WlcsDisplayServer* s) { delete &of(s); }};
