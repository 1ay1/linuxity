// src/display/hosts/android/android_host.cpp -- see android_host.hpp.
//
// Coordinates, from the glass in:
//   pixels   of the window's surface; what Android's events carry
//   units    pixels / screen scale (about a dp); what gestures are judged in
//   root     logical pixels of the task's main window, its view at 0,0;
//            dialogs and menus have their `pos` here
//   view     of one Linux window: root - pos; what the core takes
#include "android_host.hpp"

#include "gl.hpp"
#include "vsync.hpp"

#include <algorithm>
#include <cmath>
#include <condition_variable>
#include <cstring>
#include <ctime>
#include <deque>
#include <unordered_map>
#include <utility>

#include <android/native_window.h>
#include <sys/eventfd.h>
#include <sys/resource.h>
#include <unistd.h>

namespace lx::display {

namespace {

class HostImpl;

struct Shown {                  // a layer, as last presented
    std::uint64_t id{0};
    Rect rect;                  // relative to the view
    SourceRect source;
};

// An Android window: one Surface, a main window and what is over it.
struct Task {
    int id{0};
    EGLSurface surface{EGL_NO_SURFACE};
    ANativeWindow* native{nullptr};
    int width{0}, height{0}, inset{0};
    double fit{1};              // shrinks what is larger than the screen
    double zoom{1};             // the user's, on top
    double pinch{1};            // ... before it snaps to none
    double ox{0}, oy{0};        // where root 0,0 is, in pixels
    bool dirty{false}, text{false}, fullscreen{false};
    bool painted{false};        // since the screen last refreshed
    Size asked{};               // the size its main window was last asked for
    // Runs while the answer to that is due. Until it comes (or this ends) what
    // no longer fits is cut off, not shown smaller: shrunk to fit the room
    // over a keyboard, a window jumped small and back at every one.
    std::unique_ptr<EventLoop::Source> answer_due{};
};

class Win final : public HostWindow {
public:
    Win(HostImpl& h, const WindowSpec& s, WindowSink& k);
    ~Win() override;
    void present(const Scene& s) override;
    [[nodiscard]] Rect work_area() const override;
    [[nodiscard]] bool visible() const override { return task_->surface != EGL_NO_SURFACE; }
    void set_title(std::string_view t) override;
    void set_app_id(std::string_view a) override;
    void set_keep_awake(bool on) override;
    void set_size_limits(Size min, Size) override;
    void set_maximized(bool) override { configure(); }     // it always is
    void set_fullscreen(bool on) override;
    void minimize() override;
    void move_popup(Point at) override;
    void activate() override;
    [[nodiscard]] std::optional<Under> under(double x, double y) const override;
    void request_attention() override;
    void set_text_input(std::optional<Rect> cursor) override;
    void text_input_asked() override;
    void set_text_terminal(bool on) override { terminal_ = on; }

    [[nodiscard]] bool main() const { return !parent_; }
    [[nodiscard]] bool popup() const { return kind_ == WindowSpec::Kind::popup; }
    [[nodiscard]] Point pos() const;
    void configure();

    HostImpl* host_;
    WindowSink* sink_;
    WindowSpec::Kind kind_;
    Win* parent_;
    std::shared_ptr<Task> task_;
    Point at_;
    Size view_, min_;
    std::string title_, app_id_;
    int awake_{0};
    bool terminal_{false};
    std::vector<Shown> layers_;
    std::unordered_map<std::uint64_t, Texture> textures_;
};

// The arrow (or I-beam) shown in trackpad mode where the app names a shape
// instead of drawing one. Antialiased, `px` pixels high.
Pixels draw_cursor(bool beam, int px) {
    Pixels p{px, px, px * 4, PixelFormat::abgr8888, {}};
    p.data.resize(static_cast<std::size_t>(px) * static_cast<std::size_t>(px) * 4);
    // in a 24 x 24 box, hot spot at 2,2 (arrow) or 12,12 (beam)
    static constexpr double kArrow[][2] = {{2, 2}, {2, 19}, {6.2, 15.2}, {9, 21.4}, {12, 20}, {9.3, 14}, {15, 14}};
    static constexpr double kBeam[][2] = {{8, 3}, {16, 3}, {16, 4.6}, {12.8, 4.6}, {12.8, 19.4}, {16, 19.4},
                                          {16, 21}, {8, 21}, {8, 19.4}, {11.2, 19.4}, {11.2, 4.6}, {8, 4.6}};
    const double (*v)[2] = beam ? kBeam : kArrow;
    const std::size_t n = beam ? std::size(kBeam) : std::size(kArrow);
    const auto distance = [&](double x, double y) {     // to the outline; negative inside
        bool in = false;
        double best = 1e9;
        for (std::size_t i = 0, j = n - 1; i < n; j = i++) {
            const double ax = v[j][0], ay = v[j][1], bx = v[i][0], by = v[i][1];
            if ((by > y) != (ay > y) && x < (ax - bx) * (y - by) / (ay - by) + bx) in = !in;
            const double dx = bx - ax, dy = by - ay;
            const double u = std::clamp(((x - ax) * dx + (y - ay) * dy) / (dx * dx + dy * dy), 0.0, 1.0);
            best = std::min(best, std::hypot(x - ax - u * dx, y - ay - u * dy));
        }
        return in ? -best : best;
    };
    const double unit = 24.0 / px;
    for (int y = 0; y < px; ++y)
        for (int x = 0; x < px; ++x) {
            const double d = distance((x + 0.5) * unit, (y + 0.5) * unit) / unit;
            const double ink = std::clamp(0.5 - d, 0.0, 1.0);                  // the shape: near black
            const double all = std::clamp(0.5 - d + 1.3 / unit, 0.0, 1.0);     // with a white rim
            const auto c = static_cast<std::byte>(std::lround(255 * (all - ink * 0.92)));
            std::byte* o = &p.data[(static_cast<std::size_t>(y) * static_cast<std::size_t>(px) + static_cast<std::size_t>(x)) * 4];
            o[0] = o[1] = o[2] = c;
            o[3] = static_cast<std::byte>(std::lround(255 * all));
        }
    return p;
}

class HostImpl final : public AndroidHost, public GestureSink, public HostClipboard {
public:
    HostImpl(AndroidApp& app, AndroidScreen s)
        : app_(app), screen_(s), loop_(make_poll_loop()), wake_(::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK)),
          gestures_(*loop_, *this) {
        // (this thread's: it is what a finger waits for)
        (void)::setpriority(PRIO_PROCESS, 0, -8);
        waker_ = loop_->on_readable(wake_, [this] { drain(); });
        vsync_ = make_vsync([this] { post([this] { refreshed(); }); });
        deadline_ = make_deadline(std::chrono::milliseconds{3});
    }
    ~HostImpl() override {
        vsync_.reset();
        gl_.free(cursor_);
        waker_.reset();
        ::close(wake_);
    }
    [[nodiscard]] bool ok() const { return gl_.ok(); }

    // -- Host --------------------------------------------------------------------
    EventLoop& loop() override { return *loop_; }
    void attach(HostSink& s) override { sink_ = &s; }
    std::vector<OutputInfo> outputs() override {
        OutputInfo o;
        o.name = "android-1";
        o.description = "Android screen";
        o.model = "screen";
        o.pixels = {screen_.width, screen_.height};
        o.logical = {0, 0, logical(screen_.width), logical(screen_.height)};
        const double mm = 25.4 / (160 * screen_.scale);
        o.physical_mm = {static_cast<int>(screen_.width * mm), static_cast<int>(screen_.height * mm)};
        o.scale = static_cast<std::int32_t>(std::ceil(screen_.scale - 0.01));
        o.fractional_scale = screen_.scale;
        o.refresh_mhz = static_cast<std::int32_t>(screen_.refresh * 1000);
        return {o};
    }
    std::unique_ptr<HostWindow> create_window(const WindowSpec& spec, WindowSink& sink) override {
        return std::make_unique<Win>(*this, spec, sink);
    }
    [[nodiscard]] bool native_frames() const override { return true; }
    [[nodiscard]] bool has_touch() const override { return true; }
    [[nodiscard]] bool borrows() const override { return true; }
    [[nodiscard]] bool request_frame() override {
        frame_wanted_ = true;
        ask_refresh();
        return true;
    }
    std::optional<InitialState> initial_state(bool dialog) override {
        if (dialog) return std::nullopt;
        const int w = last_w_ ? last_w_ : screen_.width, h = last_h_ ? last_h_ : screen_.height;
        return InitialState{{logical(w), logical(h)}, {.activated = true, .maximized = true}};
    }
    void set_cursor(const CursorImage& c) override {
        hot_ = {c.hotspot.x * screen_.scale, c.hotspot.y * screen_.scale};
        cursor_shown_ = c.pixels != nullptr;
        app_.cursor_shape(cursor_shown_ ? 1 : 0);
        if (!c.pixels) return cursor_moved();
        cursor_size_ = {c.pixels->width * screen_.scale / c.scale, c.pixels->height * screen_.scale / c.scale};
        gl_.upload(cursor_, *c.pixels, {0, 0, c.pixels->width, c.pixels->height});
        cursor_kind_ = -1;
        cursor_moved();
    }
    void set_cursor_shape(CursorShape s) override {
        app_.cursor_shape(static_cast<int>(s));
        named_cursor(s == CursorShape::text || s == CursorShape::vertical_text);
    }
    void reset_cursor() override { set_cursor_shape(CursorShape::default_); }
    void bell() override { app_.bell(); }
    void notice(std::string_view text) override { app_.notice(std::string{text}); }
    HostClipboard* clipboard() override { return this; }

    // -- HostClipboard --------------------------------------------------------------
    std::optional<std::string> text() override { return app_.clipboard(); }
    void set_text(std::string t) override { app_.set_clipboard(t); }
    std::uint64_t generation() override { return clip_generation_; }

    // -- AndroidHost: from any thread --------------------------------------------------
    void post(std::function<void()> fn) override {
        {
            const std::lock_guard lk{mu_};
            queue_.push_back(std::move(fn));
        }
        const std::uint64_t one = 1;
        (void)!::write(wake_, &one, sizeof one);
    }
    void set_surface(int id, ANativeWindow* w, int width, int height) override {
        struct Done { std::mutex m; std::condition_variable cv; bool yes{false}; };
        const auto done = std::make_shared<Done>();
        post([this, id, w, width, height, done] {
            surface_changed(id, w, width, height);
            const std::lock_guard lk{done->m};
            done->yes = true;
            done->cv.notify_all();
        });
        // (bounded: the loop may have ended, taking the surfaces with it)
        std::unique_lock lk{done->m};
        done->cv.wait_for(lk, std::chrono::seconds(2), [&] { return done->yes; });
    }
    void set_bottom_inset(int id, int px) override {
        post([this, id, px] {
            Win* w = main_of(id);
            if (!w || w->task_->inset == px) return;
            w->task_->inset = px;
            w->configure();
            layout(*w->task_);
            if (task_now_ == id) bounds(*w->task_);
        });
    }
    void set_focused(int id, bool on) override {
        post([this, id, on] {
            const int was = focused_;
            if (on) focused_ = id;
            else if (focused_ == id) focused_ = 0;
            if ((was != 0) != (focused_ != 0)) sink_->host_app_active(focused_ != 0);
            refocus();
            // another window in front: the cursor, and what was under way, are not the old one's
            if (Win* w = on && id != task_now_ && !touching() ? main_of(id) : nullptr) {
                gestures_.cancel(now());
                task_now_ = id;
                bounds(*w->task_);
                cursor_moved();
            }
        });
    }
    void close_window(int id) override {
        post([this, id] { if (Win* w = main_of(id)) top_of(*w->task_)->sink_->host_close(); });
    }
    void back(int id) override {
        post([this, id] {
            Win* m = main_of(id);
            if (!m) return;
            for (Win* w : windows_)
                if (w->task_ == m->task_ && w->popup()) {
                    constexpr std::uint32_t kEsc = 1;
                    sink_->host_key(kEsc, true, now());
                    sink_->host_key(kEsc, false, now());
                    return;
                }
            if (Win* top = top_of(*m->task_); top != m) top->sink_->host_close();
            else app_.window_minimize(id);
        });
    }
    void reset_zoom(int id) override {
        post([this, id] {
            Win* m = main_of(id);
            if (!m) return;
            m->task_->zoom = m->task_->pinch = 1;
            (void)pan(*m->task_, 0, 0);
        });
    }
    void touch(int id, Touch what, std::vector<Finger> f, std::uint32_t t) override {
        post([this, id, what, f = std::move(f), t] { touched(id, what, f, t); });
    }
    void mouse_move(int id, float x, float y, std::uint32_t t) override {
        post([this, id, x, y, t] { cursor_visible_ = false; pointer_at(id, x, y, t); });
    }
    void mouse_button(int id, PointerButton b, bool pressed, std::uint32_t t) override {
        post([this, id, b, pressed, t] { gestures_.settle(t); task_now_ = id; gesture_button(b, pressed, t); });
    }
    void mouse_wheel(int id, float x, float y, std::uint32_t t) override {
        post([this, id, x, y, t] {
            Win* w = over_ ? over_ : main_of(id);
            if (!w) return;
            w->sink_->host_scroll({.dx = -x * 15, .dy = -y * 15, .steps_x = static_cast<int>(-x * 120),
                                   .steps_y = static_cast<int>(-y * 120), .source = AxisSource::wheel}, t);
        });
    }
    void key(std::uint32_t code, bool pressed, std::uint32_t t) override {
        post([this, code, pressed, t] { sink_->host_key(code, pressed, t); });
    }
    void modifiers(Modifiers m) override { post([this, m] { sink_->host_modifiers(m); }); }
    void text(std::string s) override { post([this, s = std::move(s)] { sink_->host_text_commit(s); }); }
    void preedit(std::string s, int cursor) override {
        post([this, s = std::move(s), cursor] { sink_->host_text_preedit(s, cursor, cursor); });
    }
    void set_touch_mode(TouchMode m) override {
        post([this, m] {
            let_go(now());
            gestures_.set_mode(m);
            cursor_visible_ = m == TouchMode::trackpad;
            cursor_moved();
        });
    }
    void set_screen(AndroidScreen s) override {
        post([this, s] {
            const bool rescaled = s.scale != screen_.scale;
            screen_ = s;
            sink_->host_outputs_changed();
            if (rescaled) cursor_kind_ = -1;
            for (Win* w : std::vector<Win*>{windows_})
                if (w->main()) { w->configure(); layout(*w->task_); }
        });
    }
    void clipboard_changed() override { post([this] { ++clip_generation_; }); }
    void quit() override { post([this] { loop_->stop(); }); }

    // -- GestureSink: units, of the task being touched -------------------------------------
    void gesture_motion(double x, double y, std::uint32_t t) override {
        const double px = x * screen_.scale, py = y * screen_.scale;
        Win* w = main_of(task_now_);
        if (w && cursor_visible_ && w->task_->zoom > 1) {       // zoomed in, the view follows the cursor
            const Task& k = *w->task_;
            const double edge = 40 * screen_.scale;
            const double dx = std::max(0.0, edge - px) - std::max(0.0, px - (k.width - edge));
            const double dy = std::max(0.0, edge - py) - std::max(0.0, py - (area_h(k) - edge));
            if (dx != 0 || dy != 0) (void)pan(*w->task_, dx * 0.3, dy * 0.3);
        }
        pointer_at(task_now_, px, py, t);
        if (cursor_visible_) cursor_moved();
    }
    void gesture_button(PointerButton b, bool pressed, std::uint32_t t) override {
        if (pressed) {
            // A menu may have closed under a pointer that stood still, or a
            // window opened: a click is for what is there now.
            if (!held_buttons_) pointer_at(task_now_, at_x_, at_y_, t);
            if (!over_) return;
            if (!held_buttons_++) grab_ = over_;
            focus_on(over_);
        } else if (held_buttons_ > 0) {
            --held_buttons_;
        }
        if (Win* w = grab_) w->sink_->host_pointer_button(b, pressed, t);
        if (!held_buttons_) grab_ = nullptr;
    }
    void gesture_scroll(double dx, double dy, bool stop, std::uint32_t t) override {
        Win* m = main_of(task_now_);
        if (!m) return;
        Task& k = *m->task_;
        // zoomed in, what is out of view comes first; the app scrolls the rest
        auto [rx, ry] = pan(k, dx * screen_.scale, dy * screen_.scale);
        Win* w = over_ ? over_ : m;
        const double f = 1 / scale_of(k);
        if (!stop && rx == 0 && ry == 0) return;
        w->sink_->host_scroll({.dx = -rx * f, .dy = -ry * f, .source = AxisSource::finger, .stop = stop}, t);
    }
    void gesture_zoom(double f, double x, double y, double dx, double dy) override {
        Win* m = main_of(task_now_);
        if (!m) return;
        Task& k = *m->task_;
        const double was = k.zoom;
        k.pinch = std::clamp(k.pinch * f, 1.0, 5.0);
        // (a hair off full size only blurs, and makes every scroll a pan first)
        k.zoom = k.pinch < 1.08 ? 1 : k.pinch;
        const double px = x * screen_.scale, py = y * screen_.scale, r = k.zoom / was;
        k.ox = px - (px - k.ox) * r;
        k.oy = py - (py - k.oy) * r;
        (void)pan(k, dx * screen_.scale, dy * screen_.scale);
    }
    void gesture_held() override { app_.haptic(task_now_); }

    // -- windows, on the loop --------------------------------------------------------------
    // the window that is under a point of w's view, and where in its own
    [[nodiscard]] HostWindow::Under under(const Win& w, double x, double y) const {
        const Task& k = *w.task_;
        const double s = scale_of(k);
        const Point p = w.pos();
        const double px = k.ox + (x + p.x) * s, py = k.oy + (y + p.y) * s;
        Win* const at = hit(k, px, py);
        if (!at) return {nullptr, x, y};
        const auto [ax, ay] = in_view(*at, px, py);
        return {at->sink_, ax, ay};
    }
    [[nodiscard]] int logical(double px) const { return std::max(1, static_cast<int>(std::lround(px / screen_.scale))); }
    [[nodiscard]] double scale_of(const Task& k) const { return screen_.scale * k.fit * k.zoom; }
    [[nodiscard]] static int area_h(const Task& k) { return std::max(1, k.height - k.inset); }
    [[nodiscard]] Win* main_of(int id) const {
        for (Win* w : windows_) if (w->main() && w->task_->id == id) return w;
        return nullptr;
    }
    [[nodiscard]] Win* main_of(const Task& k) const { return main_of(k.id); }
    // the window of the task that has the keyboard: the topmost that isn't a menu
    [[nodiscard]] Win* top_of(const Task& k) const {
        Win* best = nullptr;
        for (Win* w : windows_) if (w->task_.get() == &k && !w->popup()) best = w;
        return best;
    }

    [[nodiscard]] std::shared_ptr<Task> new_task() {
        auto k = std::make_shared<Task>();
        k->id = ++last_id_;
        k->width = last_w_ ? last_w_ : screen_.width;
        k->height = last_h_ ? last_h_ : screen_.height;
        return k;
    }

    void add(Win* w) { windows_.push_back(w); }
    void opened(Win* w) {
        ++opened_;
        if (w->main()) app_.window_opened(w->task_->id, w->title_, w->app_id_);
        else if (!w->popup()) titled(*w->task_);
        if (!w->popup()) refocus();
    }
    // The task's name: its dialog's while one is up (which has no title bar
    // of its own to say it in), else its window's.
    void titled(const Task& k) {
        Win* m = main_of(k);
        if (!m) return;
        const Win* top = top_of(k);
        app_.window_title(k.id, top && !top->title_.empty() ? top->title_ : m->title_);
    }
    void gone(Win* w) {
        std::erase(windows_, w);
        if (over_ == w) over_ = nullptr;
        if (grab_ == w) { grab_ = nullptr; held_buttons_ = 0; }
        if (focus_ == w) focus_ = nullptr;
        std::erase_if(app_fingers_, [w](const AppFinger& f) { return f.on == w; });
        if (app_tap_.on == w) app_tap_.on = nullptr;
        for (auto& [_, t] : w->textures_) gl_.free(t);
        const std::shared_ptr<Task> k = w->task_;
        const bool was_main = w->main();
        // what hung off it: a dialog outlives its window, as one of its own
        for (Win* c : std::vector<Win*>{windows_}) {
            if (c->parent_ != w) continue;
            if (!was_main) { c->parent_ = w->parent_; continue; }
            c->parent_ = nullptr;
            c->at_ = {};
            c->task_ = new_task();
            for (Win* d : windows_)      // and takes its own along
                for (Win* p = d; p; p = p->parent_) if (p == c) d->task_ = c->task_;
            if (!c->popup()) app_.window_opened(c->task_->id, c->title_, c->app_id_);
        }
        if (was_main) {
            drop_surface(*k);
            app_.window_closed(k->id);
            if (focused_ == k->id) focused_ = 0;
            // the finger that closed it lifts with nobody to tell us
            if (task_now_ == k->id) let_go(now());
        } else {
            layout(*k);
            if (!w->popup()) titled(*k);
        }
        refocus();
    }

    // The main window of `k` is asked for a size. News to it: an answer is due.
    void ask(Task& k, Size s) {
        if (s.w == k.asked.w && s.h == k.asked.h) return;
        k.asked = s;
        k.answer_due = loop_->every(std::chrono::milliseconds{400}, [this, id = k.id] {
            Win* m = main_of(id);
            if (!m) return;
            const std::shared_ptr<Task> t = m->task_;
            const auto once = std::move(t->answer_due);     // (this call's own: it goes when we return)
            layout(*t);
        });
    }

    // Where everything goes, after a size changed.
    void layout(Task& k) {
        Win* m = main_of(k);
        if (!m) return;
        double w = std::max(1, m->view_.w), h = std::max(1, m->view_.h);
        for (Win* d : windows_)
            if (d->task_.get() == &k && !d->popup()) { w = std::max<double>(w, d->view_.w); h = std::max<double>(h, d->view_.h); }
        const double fit = std::min({1.0, k.width / (w * screen_.scale), area_h(k) / (h * screen_.scale)});
        if (fit >= k.fit || !k.answer_due) k.fit = fit;
        // (a rounded logical size is not a reason to resample everything)
        if (k.fit > 0.985) k.fit = 1;
        (void)pan(k, 0, 0);
    }

    // Move the view by (dx, dy) pixels as far as there is something to see;
    // returns what was left over.
    [[nodiscard]] std::pair<double, double> pan(Task& k, double dx, double dy) {
        const Win* m = main_of(k);
        if (!m) return {dx, dy};
        const double s = scale_of(k);
        const auto axis = [due = k.answer_due != nullptr](double& o, double d, double content, double area) {
            // smaller than the screen: centred (but where it was, if it is
            // about to fill it); larger: no gap at either end
            const double to = content > area + 1 ? std::clamp(std::round(o + d), std::floor(area - content), 0.0)
                              : due              ? std::clamp(std::round(o), 0.0, std::max(0.0, std::floor(area - content)))
                                                 : std::round((area - content) / 2);
            const double left = content <= area + 1 ? d : o + d - to;
            o = to;
            return std::abs(left) < 1 ? 0.0 : left;
        };
        const double rx = axis(k.ox, dx, m->view_.w * s, k.width), ry = axis(k.oy, dy, m->view_.h * s, area_h(k));
        redraw(k);
        return {rx, ry};
    }

    // Drawn at once if this refresh of the screen has had nothing yet (an
    // answer to a key or a finger is on its way with no wait), else with the
    // next: more often than that nobody sees, and it holds up the input.
    void redraw(Task& k) {
        if (std::exchange(k.dirty, true)) return;
        if (k.painted) return ask_refresh();
        loop_->defer([this, id = k.id] {
            if (Win* w = main_of(id); w && w->task_->dirty && !w->task_->painted) paint(*w->task_);
        });
    }
    void refreshed() {
        refresh_asked_ = false;
        no_refresh_.reset();
        for (const Win* w : windows_) {
            if (!w->main()) continue;
            w->task_->painted = false;
            if (w->task_->dirty) paint(*w->task_);
        }
        if (std::exchange(frame_wanted_, false) && sink_) sink_->host_frame();
        if (!deadline_) return;
        // all this thread did since the last: input, the apps' frames, ours
        timespec ts{};
        ::clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts);
        const auto busy = std::chrono::seconds{ts.tv_sec} + std::chrono::nanoseconds{ts.tv_nsec};
        if (const auto work = busy - std::exchange(busy_, busy); work > std::chrono::microseconds{200}) deadline_->took(work);
    }
    void ask_refresh() {
        if (std::exchange(refresh_asked_, true)) return;
        vsync_->ask();
        // (a screen that is off may have no more of them; programs go on)
        no_refresh_ = loop_->every(std::chrono::milliseconds{100}, [this] { refreshed(); });
    }

    void paint(Task& k) {
        k.dirty = false;
        if (k.surface == EGL_NO_SURFACE || !gl_.begin(k.surface, k.width, k.height)) return;
        k.painted = true;
        ask_refresh();
        const double s = scale_of(k);
        for (Win* w : windows_) {
            if (w->task_.get() != &k) continue;
            const Point p = w->pos();
            const auto snap = [&](Rect r) {
                const double x0 = std::round(k.ox + (p.x + r.x) * s), y0 = std::round(k.oy + (p.y + r.y) * s);
                return RectF{x0, y0, std::round(k.ox + (p.x + r.x + r.w) * s) - x0, std::round(k.oy + (p.y + r.y + r.h) * s) - y0};
            };
            const RectF all = snap({0, 0, w->view_.w, w->view_.h});
            if (!w->main() && !w->popup()) {        // a dialog: dim what is behind it, and give it an edge
                gl_.clip({0, 0, double(k.width), double(k.height)});
                gl_.fill({0, 0, double(k.width), double(k.height)}, 0, 0, 0, 0.4f);
                const double b = std::max(1.0, std::round(screen_.scale / 2));
                gl_.fill({all.x - b, all.y - b, all.w + 2 * b, all.h + 2 * b}, 0.5f, 0.52f, 0.58f, 0.6f);
            }
            gl_.clip(all);
            for (const Shown& l : w->layers_)
                if (const auto t = w->textures_.find(l.id); t != w->textures_.end()) gl_.draw(t->second, l.source, snap(l.rect));
        }
        gl_.clip({0, 0, double(k.width), double(k.height)});
        if (cursor_visible_ && cursor_shown_ && k.id == task_now_) {
            if (cursor_.name == 0) named_cursor(false);
            const double x = gestures_.x() * screen_.scale, y = gestures_.y() * screen_.scale;
            gl_.draw(cursor_, {}, {std::round(x - hot_.first), std::round(y - hot_.second), cursor_size_.first, cursor_size_.second});
        }
        (void)gl_.end(k.surface);
    }

    void upload(Texture& t, const Pixels& p, Rect damage) { gl_.upload(t, p, damage); }
    void free(Texture& t) { gl_.free(t); }
    [[nodiscard]] AndroidApp& app() { return app_; }

private:
    // A finger an app has as wl_touch.
    struct AppFinger {
        std::int32_t id;
        Win* on;
        double x0, y0, x, y;            // pixels: where it came down, where the app was told it is
        double dx, dy;                  // what is added to those (double taps)
        // Not moved enough to mean it. A finger is never still, and an app
        // that is told so sees a drag: what it pressed lets go, and is not
        // clicked. When it does move the app gets all of its way.
        bool still{true};
        std::vector<std::pair<std::pair<double, double>, std::uint32_t>> way{};
    };
    struct AppTap { Win* on{nullptr}; double x{0}, y{0}; std::uint32_t t{0}; };

    [[nodiscard]] static std::uint32_t now() {
        return static_cast<std::uint32_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count());
    }

    void drain() {
        std::uint64_t n = 0;
        (void)!::read(wake_, &n, sizeof n);
        for (;;) {
            std::function<void()> fn;
            {
                const std::lock_guard lk{mu_};
                if (queue_.empty()) return;
                fn = std::move(queue_.front());
                queue_.pop_front();
            }
            fn();
        }
    }

    void drop_surface(Task& k) {
        gl_.drop(std::exchange(k.surface, EGL_NO_SURFACE));
        if (k.native) ANativeWindow_release(std::exchange(k.native, nullptr));
    }

    void surface_changed(int id, ANativeWindow* n, int width, int height) {
        Win* w = main_of(id);
        if (!w) {
            if (n) ANativeWindow_release(n);
            return;
        }
        const std::shared_ptr<Task> k = w->task_;
        drop_surface(*k);
        if (!n) return;
        k->native = n;
        k->painted = false;
        k->surface = gl_.surface_for(n);
        k->width = last_w_ = width;
        k->height = last_h_ = height;
        bounds(*k);
        w->configure();
        layout(*k);
        if (sink_) sink_->host_windows_shown();
    }

    // the topmost window under a pixel, else the main one
    [[nodiscard]] Win* hit(const Task& k, double px, double py) const {
        const double s = scale_of(k), x = (px - k.ox) / s, y = (py - k.oy) / s;
        for (auto it = windows_.rbegin(); it != windows_.rend(); ++it) {
            Win* w = *it;
            if (w->task_.get() != &k) continue;
            const Point p = w->pos();
            // (a menu's shadow is in its view, and is not it)
            if (x >= p.x && y >= p.y && x < p.x + w->view_.w && y < p.y + w->view_.h && w->sink_->host_hit(x - p.x, y - p.y)) return w;
        }
        return main_of(k);
    }
    [[nodiscard]] std::pair<double, double> in_view(const Win& w, double px, double py) const {
        const Task& k = *w.task_;
        const double s = scale_of(k);
        const Point p = w.pos();
        return {(px - k.ox) / s - p.x, (py - k.oy) / s - p.y};
    }
    // The same for what is pointed at: just off the edge of a window is its
    // edge. (A window's size is whole logical pixels: the last of the screen's
    // may be past it, where the scroll bars and close buttons are.)
    [[nodiscard]] std::pair<double, double> pointed(const Win& w, double px, double py) const {
        auto [x, y] = in_view(w, px, py);
        if (!w.main()) return {x, y};
        const double reach = 16 * screen_.scale / scale_of(*w.task_);
        const auto onto = [reach](double v, int size) {
            if (v < 0 && v > -reach) return 0.0;
            return v >= size && v < size + reach ? size - 0.5 : v;
        };
        return {onto(x, w.view_.w), onto(y, w.view_.h)};
    }
    // the trackpad's cursor keeps to what of the window is in sight
    void bounds(const Task& k) { gestures_.set_bounds(k.width / screen_.scale, area_h(k) / screen_.scale); }

    void pointer_at(int id, double px, double py, std::uint32_t t) {
        Win* m = main_of(id);
        if (!m) return;
        task_now_ = id;
        at_x_ = px;
        at_y_ = py;
        Win* w = grab_ ? grab_ : hit(*m->task_, px, py);
        if (over_ && over_ != w) over_->sink_->host_pointer_leave();
        over_ = w;
        const auto [x, y] = grab_ ? in_view(*w, px, py) : pointed(*w, px, py);
        w->sink_->host_pointer_motion(x, y, t);
    }

    [[nodiscard]] bool touching() const { return !app_fingers_.empty() || gestures_.active(); }
    // of everything a finger has hold of
    void let_go(std::uint32_t t) {
        hold_.off();
        app_tap_.on = nullptr;
        std::vector<Win*> told;
        for (const auto& f : std::exchange(app_fingers_, {}))
            if (std::ranges::find(told, f.on) == told.end()) { told.push_back(f.on); f.on->sink_->host_touch_cancel(); }
        gestures_.cancel(t);
    }

    void app_down(int id, Win* w, const Finger& f, std::uint32_t t) {
        std::erase_if(app_fingers_, [&f](const AppFinger& a) { return a.id == f.id; });
        AppFinger a{.id = f.id, .on = w, .x0 = f.x, .y0 = f.y, .x = f.x, .y = f.y, .dx = 0, .dy = 0};
        if (app_fingers_.empty()) {
            gestures_.cancel(t);
            // nothing stays lit where a pointer last was
            if (over_ && !held_buttons_) std::exchange(over_, nullptr)->sink_->host_pointer_leave();
            focus_on(w);
            // the second of two taps: a double click, if it is in one place
            if (app_tap_.on == w && t - app_tap_.t < kDoubleMs &&
                std::hypot(f.x - app_tap_.x, f.y - app_tap_.y) < kDoubleSlop * screen_.scale) {
                a.dx = app_tap_.x - f.x;
                a.dy = app_tap_.y - f.y;
            }
            // (in a menu a finger that stays is only a slow one)
            if (!w->popup())
                hold_.down(f.x / screen_.scale, f.y / screen_.scale, t, opened_, [this, id] { app_.haptic(id); });
            else hold_.off();
        } else {
            hold_.off();
        }
        app_tap_.on = nullptr;
        const auto [x, y] = pointed(*w, f.x + a.dx, f.y + a.dy);
        app_fingers_.push_back(std::move(a));
        w->sink_->host_touch_down(f.id, x, y, t);
        // (which may have closed a menu, and with it a window of ours)
        if (const auto still = std::ranges::find(app_fingers_, f.id, &AppFinger::id); still != app_fingers_.end())
            still->on->sink_->host_touch_frame();
    }
    void app_motion(AppFinger& a, double px, double py, std::uint32_t t) {
        if (px == a.x && py == a.y) return;
        a.x = px;
        a.y = py;
        const auto [x, y] = in_view(*a.on, px + a.dx, py + a.dy);
        a.on->sink_->host_touch_motion(a.id, x, y, t);
    }
    void app_move(AppFinger& a, const Finger& f, std::uint32_t t) {
        hold_.move(f.x / screen_.scale, f.y / screen_.scale);
        if (a.still) {
            if (std::hypot(f.x - a.x0, f.y - a.y0) <= kTouchSlop * screen_.scale) {
                if (a.way.size() < 128) a.way.push_back({{f.x, f.y}, t});
                return;
            }
            a.still = false;
            for (const auto& [at, when] : std::exchange(a.way, {})) {
                app_motion(a, at.first, at.second, when);
                a.on->sink_->host_touch_frame();
            }
        }
        app_motion(a, f.x, f.y, t);
    }
    void app_up(int id, std::vector<AppFinger>::iterator a, const Finger& f, std::uint32_t t) {
        Win* const w = a->on;
        const bool alone = app_fingers_.size() == 1;
        if (alone && hold_.up(t, opened_)) {
            // not a tap as well: for the app the touch never was
            const double x = a->x0, y = a->y0;
            app_fingers_.clear();
            w->sink_->host_touch_cancel();
            pointer_at(id, x, y, t);
            gesture_button(PointerButton::right, true, t);
            gesture_button(PointerButton::right, false, t);
            return;
        }
        if (!a->still) app_motion(*a, f.x, f.y, t);
        else if (alone) app_tap_ = {w, a->x0 + a->dx, a->y0 + a->dy, t};
        app_fingers_.erase(a);
        w->sink_->host_touch_up(f.id, t);
        w->sink_->host_touch_frame();
    }

    void touched(int id, Touch what, const std::vector<Finger>& fingers, std::uint32_t t) {
        // The first finger there is: one we still think is down never lifted as
        // far as we were told. Left there it made this one a second.
        if (what == Touch::first) {
            if (touching()) let_go(t);
            what = Touch::down;
        }
        Win* m = main_of(id);
        if (!m || what == Touch::cancel) {
            if (touching()) let_go(t);
            return;
        }
        bool app = false;
        for (const Finger& f : fingers) {
            if (what == Touch::down && !gestures_.active()) {
                Win* w = hit(*m->task_, f.x, f.y);
                // a gesture belongs to whoever got its first finger
                if (!app_fingers_.empty() || (gestures_.mode() == TouchMode::direct && w->sink_->host_takes_touch())) {
                    task_now_ = id;
                    app_down(id, w, f, t);
                    continue;
                }
                task_now_ = id;
                bounds(*m->task_);
                if (gestures_.mode() == TouchMode::trackpad) {      // wherever that was left
                    cursor_visible_ = true;
                    pointer_at(id, gestures_.x() * screen_.scale, gestures_.y() * screen_.scale, t);
                }
            }
            const auto a = std::ranges::find(app_fingers_, f.id, &AppFinger::id);
            if (a != app_fingers_.end()) {
                if (what == Touch::move) { app_move(*a, f, t); app = true; }
                else if (what == Touch::up) app_up(id, a, f, t);
                continue;
            }
            const double ux = f.x / screen_.scale, uy = f.y / screen_.scale;
            if (what == Touch::down) gestures_.down(f.id, ux, uy, t);
            else if (what == Touch::move) gestures_.move(f.id, ux, uy, t);
            else gestures_.up(f.id, t);
        }
        // (one frame for what moved together; to a client nothing was said to it is none)
        if (app) for (const AppFinger& a : app_fingers_) a.on->sink_->host_touch_frame();
    }

    void cursor_moved() {
        if (Win* w = main_of(task_now_)) redraw(*w->task_);
    }
    void named_cursor(bool beam) {
        cursor_shown_ = true;
        const int px = static_cast<int>(24 * screen_.scale);
        const double h = (beam ? 12 : 2) * screen_.scale;
        hot_ = {h, h};
        cursor_size_ = {px, px};
        if (std::exchange(cursor_kind_, beam ? 1 : 0) != (beam ? 1 : 0))
            gl_.upload(cursor_, draw_cursor(beam, px), {0, 0, px, px});
        cursor_moved();
    }

    // raise a window the user touched, if it can have the keyboard
    void focus_on(Win* w) {
        while (w && w->popup()) w = w->parent_;
        if (!w || w == focus_ || w->main()) return;
        std::erase(windows_, w);
        windows_.push_back(w);
        refocus();
        redraw(*w->task_);
    }
    void refocus() {
        Win* m = focused_ ? main_of(focused_) : nullptr;
        Win* want = m ? top_of(*m->task_) : nullptr;
        if (want == focus_) return;
        if (Win* old = std::exchange(focus_, want)) old->sink_->host_focus(false);
        if (want) want->sink_->host_focus(true);
    }

    AndroidApp& app_;
    AndroidScreen screen_;
    std::unique_ptr<EventLoop> loop_;
    int wake_;
    std::unique_ptr<EventLoop::Source> waker_;
    std::mutex mu_;
    std::deque<std::function<void()>> queue_;
    Gl gl_;
    HostSink* sink_{nullptr};
    Gestures gestures_;

    std::unique_ptr<Vsync> vsync_;
    bool refresh_asked_{false}, frame_wanted_{false};
    std::unique_ptr<EventLoop::Source> no_refresh_;
    std::unique_ptr<Deadline> deadline_;
    std::chrono::nanoseconds busy_{0};      // this thread's CPU time, at the last refresh

    std::vector<Win*> windows_;             // back to front
    int last_id_{0}, last_w_{0}, last_h_{0};
    int focused_{0};                        // the task Android gave the focus
    int task_now_{0};                       // the one last touched
    Win *focus_{nullptr}, *over_{nullptr}, *grab_{nullptr};
    int held_buttons_{0};
    double at_x_{0}, at_y_{0};              // the pointer, in pixels of task_now_
    std::vector<AppFinger> app_fingers_;    // that go to an app as wl_touch
    AppTap app_tap_;                        // the last that was a tap
    Hold hold_{*loop_};                     // ...and what one held still is
    std::uint64_t opened_{0};               // windows and menus so far
    std::uint64_t clip_generation_{1};

    Texture cursor_;
    int cursor_kind_{-1};                   // 0 arrow, 1 beam: what cursor_ holds, if ours
    bool cursor_shown_{true};               // the app wants one
    bool cursor_visible_{false};            // the trackpad has one
    std::pair<double, double> hot_{}, cursor_size_{};
};

// -- Win ------------------------------------------------------------------------------

Win::Win(HostImpl& h, const WindowSpec& s, WindowSink& k)
    : host_(&h), sink_(&k), kind_(s.kind), parent_(static_cast<Win*>(popup() ? s.parent : s.transient_for)), at_(s.at),
      min_(s.min), title_(s.title), app_id_(s.app_id) {
    task_ = parent_ ? parent_->task_ : h.new_task();
    h.add(this);
}
Win::~Win() { host_->gone(this); }

Point Win::pos() const {
    if (!parent_) return {};
    const Point p = parent_->pos();
    if (popup()) return {p.x + at_.x, p.y + at_.y};
    return {p.x + (parent_->view_.w - view_.w) / 2, p.y + (parent_->view_.h - view_.h) / 2};
}

void Win::present(const Scene& s) {
    const bool first = view_.w == 0;
    const Size was = view_;
    view_ = {s.view.w, s.view.h};
    layers_.clear();
    for (const Layer& l : s.layers) {
        layers_.push_back({l.id, {l.rect.x - s.view.x, l.rect.y - s.view.y, l.rect.w, l.rect.h}, l.source});
        Texture& t = textures_[l.id];
        if (!l.pixels || (t.name && t.generation == l.generation)) continue;
        host_->upload(t, *l.pixels, l.damage);
        t.generation = l.generation;
    }
    std::erase_if(textures_, [&](auto& e) {
        if (std::ranges::find(layers_, e.first, &Shown::id) != layers_.end()) return false;
        host_->free(e.second);
        return true;
    });
    if (first) host_->opened(this);
    if (view_.w != was.w || view_.h != was.h) {
        if (main()) task_->answer_due.reset();
        host_->layout(*task_);
        // a dialog that doesn't fit is asked to; one that can't is shown smaller
        if (first && !main() && !popup()) configure();
    }
    host_->redraw(*task_);
}

Rect Win::work_area() const {
    const Task& k = *task_;
    const double s = host_->scale_of(k) / k.zoom;
    const Win* m = host_->main_of(k);
    const int w = static_cast<int>(k.width / s), h = static_cast<int>(HostImpl::area_h(k) / s);
    const Point p = pos();
    return {(m ? (m->view_.w - w) / 2 : 0) - p.x, (m ? (m->view_.h - h) / 2 : 0) - p.y, w, h};
}

void Win::configure() {
    if (popup()) return;
    const Task& k = *task_;
    const int w = host_->logical(k.width), h = host_->logical(HostImpl::area_h(k));
    if (!main()) {
        if (view_.w > w || view_.h > h) sink_->host_configure({std::min(view_.w, w), std::min(view_.h, h)}, {.activated = true});
        return;
    }
    // An app that can't be this small gets the room it needs, in the shape
    // of the screen, and is shown smaller.
    const double f = std::max({1.0, double(min_.w) / w, double(min_.h) / h});
    const Size want{static_cast<int>(std::ceil(w * f)), static_cast<int>(std::ceil(h * f))};
    if (view_.w) host_->ask(*task_, want);
    sink_->host_configure(want,
                          {.activated = host_->main_of(k) == this, .maximized = true, .fullscreen = k.fullscreen});
}

void Win::set_title(std::string_view t) {
    title_ = t;
    if (!popup()) host_->titled(*task_);
}
void Win::set_keep_awake(bool on) {
    // (inhibitors count: two players, or one that makes a second before it drops the first)
    awake_ = std::max(0, awake_ + (on ? 1 : -1));
    host_->app().window_keep_awake(task_->id, awake_ > 0);
}
void Win::set_app_id(std::string_view a) {
    app_id_ = a;
    if (main()) host_->app().window_app_id(task_->id, app_id_);
}
void Win::set_size_limits(Size min, Size) {
    if (min.w == min_.w && min.h == min_.h) return;
    min_ = min;
    configure();
}
void Win::set_fullscreen(bool on) {
    if (!main()) return;
    task_->fullscreen = on;
    host_->app().window_fullscreen(task_->id, on);
    configure();
}
void Win::minimize() { host_->app().window_minimize(task_->id); }
void Win::move_popup(Point at) {
    at_ = at;
    host_->redraw(*task_);
}
std::optional<HostWindow::Under> Win::under(double x, double y) const { return host_->under(*this, x, y); }
void Win::activate() { host_->app().window_activate(task_->id); }
void Win::request_attention() { host_->app().window_attention(task_->id); }
void Win::text_input_asked() { host_->app().text_input_asked(task_->id); }
void Win::set_text_input(std::optional<Rect> cursor) {
    const bool on = cursor && !terminal_;
    if (std::exchange(task_->text, on) != on) host_->app().text_input(task_->id, on);
}

}  // namespace

std::unique_ptr<AndroidHost> make_android_host(AndroidApp& app, AndroidScreen screen) {
    auto h = std::make_unique<HostImpl>(app, screen);
    if (!h->ok()) return nullptr;
    return h;
}

}  // namespace lx::display
