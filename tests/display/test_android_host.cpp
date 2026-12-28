// tests/display/test_android_host.cpp -- the Android host as the app drives it:
// fingers in, what the Linux window is told out. On Android with its real GL
// and frame clock (offscreen: no window, no unlocked phone), and what it draws
// is read back; elsewhere with those two stubbed (android_stub/).
#include "hosts/android/android_host.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#if defined(__ANDROID__)
#include <android/native_window.h>
#include <media/NdkImageReader.h>
#endif

using namespace lx::display;
using namespace std::chrono_literals;

namespace {

int g_checks = 0, g_failed = 0;
void check(bool ok, const std::string& what) {
    ++g_checks;
    if (ok) return;
    ++g_failed;
    std::printf("FAIL %s\n", what.c_str());
}

struct App final : AndroidApp {
    std::vector<int> open;
    int felt{0};
    void window_opened(int id, const std::string&, const std::string&) override { open.push_back(id); }
    void window_title(int, const std::string&) override {}
    void window_closed(int id) override { std::erase(open, id); }
    void window_activate(int) override {}
    void window_attention(int) override {}
    void window_minimize(int) override {}
    void window_fullscreen(int, bool) override {}
    void text_input(int, bool) override {}
    void text_input_asked(int) override {}
    void cursor_shape(int) override {}
    void haptic(int) override { ++felt; }
    void bell() override {}
    void notice(const std::string&) override {}
    std::optional<std::string> clipboard() override { return std::nullopt; }
    void set_clipboard(const std::string&) override {}
};

struct Core final : HostSink {
    std::function<void()> on_frame;
    void host_key(std::uint32_t, bool, std::uint32_t) override {}
    void host_modifiers(Modifiers) override {}
    void host_frame() override { if (on_frame) on_frame(); }
    void host_outputs_changed() override {}
    void host_keyboard_changed() override {}
    void host_app_active(bool) override {}
    void host_quit() override {}
};

// A Linux window: what it hears, in short. T touch down, t motion, u up, C
// cancel; m motion, L/R/M buttons, + down, - up; e left by the pointer.
struct Window final : WindowSink {
    std::unique_ptr<HostWindow> host;
    std::string log;
    double x{0}, y{0}, scrolled{0}, first_x{0};
    std::vector<double> xs;
    bool touch{false};
    Rect input;                                 // empty: all of it
    std::function<void()> on_press;
    void host_configure(Size, WindowStates) override {}
    void host_close() override {}
    void host_focus(bool) override {}
    void host_pointer_motion(double nx, double ny, std::uint32_t) override { x = nx; y = ny; }
    void host_pointer_leave() override { log += 'e'; }
    void host_pointer_button(PointerButton b, bool on, std::uint32_t) override {
        log += b == PointerButton::left ? 'L' : b == PointerButton::right ? 'R' : 'M';
        log += on ? '+' : '-';
        if (on && on_press) on_press();
    }
    void host_scroll(const ScrollEvent& e, std::uint32_t) override { scrolled += e.dy; if (e.stop) log += 's'; }
    bool host_hit(double hx, double hy) const override { return input.empty() || input.contains(hx, hy); }
    bool host_takes_touch() const override { return touch; }
    void host_touch_down(std::int32_t, double nx, double ny, std::uint32_t) override { log += 'T'; x = first_x = nx; y = ny; xs.clear(); }
    void host_touch_motion(std::int32_t, double nx, double ny, std::uint32_t) override { log += 't'; x = nx; y = ny; xs.push_back(nx); }
    void host_touch_up(std::int32_t, std::uint32_t) override { log += 'u'; }
    void host_touch_cancel() override { log += 'C'; }
    void host_output(std::size_t) override {}
    std::string take() { return std::exchange(log, {}); }
};

constexpr int kW = 1080, kH = 2000;
constexpr double kScale = 2;                    // 540 x 1000 logical

struct Fixture {
    App app;
    Core core;
    std::unique_ptr<AndroidHost> host = make_android_host(app, {kW, kH, kScale, 60});
    std::uint32_t t{1000};
    Fixture() { host->attach(core); }

    void run(std::chrono::microseconds d) {
        const auto s = host->loop().every(d, [this] { host->loop().stop(); });
        host->loop().run();
    }
    static Scene scene(int w, int h, std::uint32_t argb, std::uint64_t id, std::uint64_t generation = 1) {
        auto p = std::make_shared<Pixels>(Pixels{w, h, w * 4, PixelFormat::xrgb8888, {}});
        p->data.resize(static_cast<std::size_t>(w) * static_cast<std::size_t>(h) * 4);
        for (std::size_t i = 0; i < p->data.size(); i += 4) std::memcpy(&p->data[i], &argb, 4);
        Scene s;
        s.view = s.geometry = {0, 0, w, h};
        s.layers.push_back({.id = id, .rect = s.view, .pixels = p, .scale = 1, .source = {}, .damage = s.view, .generation = generation, .opaque = true});
        return s;
    }
    // a window as large as the screen, or, with a parent, a menu of it
    std::unique_ptr<Window> window(bool touch, Window* parent = nullptr, Rect at = {}) {
        static std::uint64_t ids = 0;
        auto w = std::make_unique<Window>();
        w->touch = touch;
        WindowSpec spec;
        if (parent) { spec.kind = WindowSpec::Kind::popup; spec.parent = parent->host.get(); spec.at = {at.x, at.y}; }
        w->host = host->create_window(spec, *w);
        w->host->present(parent ? scene(at.w, at.h, 0xff00ff00, ++ids) : scene(540, 1000, 0xff336699, ++ids));
        return w;
    }
    int show(ANativeWindow* n) {
        const int id = app.open.back();
        // (set_surface waits for the loop, which here is this thread)
        std::thread s([&] { host->set_surface(id, n, kW, kH); });
        run(30ms);
        s.join();
        host->set_focused(id, true);
        run(2ms);
        return id;
    }
    // logical positions, as on the glass
    void touch(int id, AndroidHost::Touch what, std::vector<AndroidHost::Finger> f, std::uint32_t dt = 8) {
        t += dt;
        for (auto& p : f) { p.x *= float(kScale); p.y *= float(kScale); }
        host->touch(id, what, std::move(f), t);
        run(200us);
    }
    using T = AndroidHost::Touch;
    void first(int id, float x, float y, std::uint32_t dt = 500) { touch(id, T::first, {{0, x, y}}, dt); }
    void move(int id, float x, float y, std::uint32_t dt = 8) { touch(id, T::move, {{0, x, y}}, dt); }
    void up(int id, float x, float y, std::uint32_t dt = 30) { touch(id, T::up, {{0, x, y}}, dt); }
    void tap(int id, float x, float y, std::uint32_t dt = 500) { first(id, x, y, dt); up(id, x, y); }
};

ANativeWindow* off_screen();

// An app that takes wl_touch (GTK, Qt, Firefox).
void test_app_touch() {
    Fixture f;
    auto w = f.window(true);
    const int id = f.show(off_screen());

    f.first(id, 100, 100);
    for (int k = 0; k < 20; ++k) f.move(id, 100 + float(k % 4), 100 + float(k % 3));
    f.up(id, 102, 101);
    check(w->take() == "Tu", "touch: a tap with an unsteady finger is a tap, and nothing moved");

    f.first(id, 200, 200); f.move(id, 203, 200); f.move(id, 206, 200); f.move(id, 212, 200); f.move(id, 230, 200); f.up(id, 230, 200);
    check(w->take() == "Tttttu" && w->xs == std::vector<double>{203, 206, 212, 230}, "touch: what does move gets there by all of its way");

    f.tap(id, 300, 300); f.tap(id, 306, 295, 100);
    check(w->take() == "TuTu" && w->first_x == 300, "touch: the second tap of two is where the first was");
    f.tap(id, 300, 300); f.tap(id, 340, 300, 100);
    check(w->first_x == 340, "touch: ... but two places are two places");
    f.tap(id, 400, 300, 2000);
    w->take();

    f.first(id, 100, 100); f.run(700ms); f.up(id, 100, 100, 700);
    check(w->take() == "TCR+R-" && f.app.felt == 1, "touch: held still, a right click");
    f.tap(id, 100, 100);
    check(w->take() == "eTu", "touch: and the pointer goes when the finger is back");

    // the phone was busy: we hear of the lifting long after it happened
    f.first(id, 100, 100); f.run(700ms); f.up(id, 100, 100, 60);
    check(w->take() == "Tu", "touch: a tap we hear the end of late is a tap");

    f.tap(id, 539.9f, 500);
    check(w->x < 540, "touch: the last pixel of the screen is the window's");
    w->take();

    // the lifting never came
    f.first(id, 100, 100); f.tap(id, 200, 200);
    check(w->take() == "TCTu" && w->x == 200, "touch: a finger that was never let go of doesn't cost the next tap");
}

// One that only knows a pointer (X programs, many games).
void test_pointer_app() {
    Fixture f;
    auto w = f.window(false);
    const int id = f.show(off_screen());
    f.tap(id, 100, 100);
    check(w->log == "L+", "pointer: the button is down for a moment");
    f.run(30ms);
    check(w->take() == "L+L-" && w->x == 100, "pointer: ... and then up: a click where the finger was");

    f.tap(id, 100, 100); f.tap(id, 107, 96, 100); f.run(30ms);
    check(w->take() == "L+L-L+L-" && w->x == 100, "pointer: a double tap is a double click, in one place");

    f.first(id, 100, 100); f.move(id, 104, 109); f.up(id, 104, 109); f.run(30ms);
    check(w->take() == "L+L-", "pointer: a finger that rolled as it landed still clicks");

    f.first(id, 100, 100); f.run(700ms); f.up(id, 100, 100, 60); f.run(30ms);
    check(w->take() == "L+L-", "pointer: a tap we hear the end of late is a click, no right one");

    // typing on an on-screen pad: the next key before the last is up
    using T = AndroidHost::Touch;
    f.first(id, 100, 400);
    f.touch(id, T::down, {{1, 250, 400}}, 120);
    f.touch(id, T::up, {{0, 100, 400}}, 30);
    check(w->x == 250, "pointer: overlapping taps are two, the second where it is");
    f.touch(id, T::up, {{1, 250, 400}}, 60);
    f.run(30ms);
    check(w->take() == "L+L-L+L-", "pointer: ... both of them clicks");
    f.first(id, 100, 400);
    f.touch(id, T::down, {{1, 180, 400}}, 20);
    f.touch(id, T::up, {{0, 100, 400}}, 60);
    f.touch(id, T::up, {{1, 180, 400}}, 10);
    f.run(30ms);
    check(w->take() == "R+R-", "pointer: two at once are a right click");

    w->scrolled = 0;
    f.first(id, 100, 600);
    for (int k = 1; k <= 12; ++k) { f.move(id, 100, 600 - 12 * float(k)); f.run(4ms); }
    const double by_hand = w->scrolled;
    f.up(id, 100, 456, 4);
    f.run(200ms);
    check(by_hand > 100 && w->scrolled > by_hand + 60, "pointer: a flick scrolls, and coasts on");
    f.first(id, 100, 600);
    check(w->take() == "s", "pointer: till a finger stops it");
    f.up(id, 100, 600); f.run(30ms);
}

// What is under the pointer changes while it stands still, or windows do.
void test_windows_come_and_go() {
    Fixture f;
    auto w = f.window(false);
    const int id = f.show(off_screen());
    f.host->set_touch_mode(TouchMode::trackpad);
    f.run(1ms);
    f.tap(id, 300, 300); f.run(30ms);
    check(w->take() == "L+L-" && w->x == 270 && w->y == 500, "trackpad: a tap clicks at the cursor, not the finger");

    auto menu = f.window(false, w.get(), {200, 450, 200, 200});
    f.tap(id, 300, 300); f.run(30ms);
    check(menu->take() == "L+L-", "trackpad: a menu that opened under the cursor gets the next click");
    menu.reset();
    f.tap(id, 300, 300); f.run(30ms);
    check(w->take().ends_with("L+L-"), "trackpad: and what was under it the one after");

    f.first(id, 300, 300); f.run(600ms);
    check(w->take().empty() && f.app.felt == 1, "trackpad: a finger at rest presses nothing");
    f.move(id, 340, 300, 600); f.up(id, 340, 300);
    check(w->take().empty(), "trackpad: ... nor when it goes on");
    f.first(id, 300, 300); f.run(600ms); f.up(id, 300, 300, 600); f.run(30ms);
    check(w->take() == "R+R-", "trackpad: held and lifted, a right click");
    f.tap(id, 300, 300); f.first(id, 300, 300, 60); f.move(id, 330, 300); f.move(id, 360, 300); f.up(id, 360, 300);
    check(w->take() == "L+L-L+L-", "trackpad: tap and drag, a drag");

    auto other = f.window(false);
    const int id2 = f.show(off_screen());
    f.tap(id2, 300, 300); f.run(30ms);
    check(other->take() == "L+L-" && w->take() == "e", "trackpad: in another window a tap is that window's");

    // a program that closes its window as the finger comes down
    f.host->set_touch_mode(TouchMode::direct);
    f.run(1ms);
    f.first(id2, 300, 300);
    other.reset();
    f.up(id2, 300, 300);
    f.tap(id, 120, 130); f.run(30ms);
    check(w->take() == "L+L-" && w->x == 120, "a window that closed under a finger doesn't cost the next tap");
    f.first(id, 100, 100);
    f.tap(id, 140, 130); f.run(30ms);
    check(w->take() == "L+L-" && w->x == 140, "nor does a finger we never heard lift");

    // a menu's shadow is part of its view, and not of it
    menu = f.window(false, w.get(), {100, 100, 200, 200});
    menu->input = {20, 20, 160, 160};
    f.tap(id, 110, 110); f.run(30ms);
    check(menu->take().empty() && w->take() == "L+L-", "a tap in a menu's shadow is for what is under it");
    f.tap(id, 150, 150); f.run(30ms);
    check(menu->take() == "L+L-" && menu->x == 50, "one in the menu is the menu's");
    // which of them something dragged is over, wherever it is dragged from
    auto u = w->host->under(150, 160);
    check(u && u->sink == menu.get() && std::lround(u->x) == 50 && std::lround(u->y) == 60, "dragged over the menu is in the menu");
    u = menu->host->under(5, 5);
    check(u && u->sink == w.get() && std::lround(u->x) == 105, "and off it in the window behind");
}

// Apps are told to draw in step with the screen, whatever drawing takes them.
void test_frames() {
    Fixture f;
    auto w = f.window(false);
    (void)f.show(off_screen());
    std::vector<double> at;
    const auto t0 = std::chrono::steady_clock::now();
    std::unique_ptr<EventLoop::Source> draw;
    std::uint64_t generation = 1;
    Scene s = Fixture::scene(1080, 2000, 0xff204060, 1000);      // (made once: only its showing is timed)
    s.layers[0].rect = s.view = s.geometry = {0, 0, 540, 1000};
    f.core.on_frame = [&] {
        at.push_back(std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count());
        draw = f.host->loop().every(6ms, [&] {      // an app that takes 6 ms
            const auto once = std::move(draw);
            s.layers[0].generation = ++generation;
            w->host->present(s);
            (void)f.host->request_frame();
        });
    };
    (void)f.host->request_frame();
    f.run(700ms);
    const double each = at.size() > 1 ? (at.back() - at.front()) / double(at.size() - 1) : 0;
    std::printf("  an app that needs 6 ms a frame gets one every %.2f ms\n", each);
    check(each > 5 && each < 18.5, "frames: one a refresh");
    f.core.on_frame = nullptr;
    draw.reset();
}

#if defined(__ANDROID__)
struct Reader {
    AImageReader* r{nullptr};
    ANativeWindow* window{nullptr};
    Reader() {
        AImageReader_newWithUsage(kW, kH, AIMAGE_FORMAT_RGBA_8888, AHARDWAREBUFFER_USAGE_CPU_READ_OFTEN, 4, &r);
        AImageReader_getWindow(r, &window);
    }
    // the newest frame's pixel; 0: there is none
    std::uint32_t at(std::vector<std::pair<int, int>> where, std::vector<std::uint32_t>& out) {
        AImage* i = nullptr;
        if (AImageReader_acquireLatestImage(r, &i) != AMEDIA_OK || !i) return 0;
        std::uint8_t* d = nullptr;
        int n = 0, stride = 0;
        AImage_getPlaneData(i, 0, &d, &n);
        AImage_getPlaneRowStride(i, 0, &stride);
        out.clear();
        for (auto [x, y] : where) { std::uint32_t v; std::memcpy(&v, d + y * stride + x * 4, 4); out.push_back(v & 0xffffff); }
        AImage_delete(i);
        return 1;
    }
};
std::vector<std::unique_ptr<Reader>> g_readers;
ANativeWindow* off_screen() {
    g_readers.push_back(std::make_unique<Reader>());
    ANativeWindow_acquire(g_readers.back()->window);
    return g_readers.back()->window;
}
void drain_readers() {
    std::vector<std::uint32_t> v;
    for (auto& r : g_readers) (void)r->at({{0, 0}}, v);
}

// What is drawn is what was last presented, all of it, through buffers that
// take turns: a frame that writes only a line must not bring back an old one.
void test_pixels() {
    Fixture f;
    auto w = f.window(false);
    (void)f.show(off_screen());
    Reader& r = *g_readers.back();
    auto s = Fixture::scene(1080, 2000, 0xff000000, 77);
    s.layers[0].rect = {0, 0, 540, 1000};
    s.view = s.geometry = {0, 0, 540, 1000};
    auto* p = const_cast<Pixels*>(s.layers[0].pixels.get());
    int wrong = 0, frames = 0;
    double worst = 0, sum = 0;
    for (int k = 1; k <= 120; ++k) {
        // line k in a colour of its own, and every tenth time everything
        const bool all = k % 10 == 0;
        const auto colour = [](int y) { return 0xff000000u | std::uint32_t(y * 2654435); };
        const auto line = [&](int y, std::uint32_t c) {
            for (int x = 0; x < p->width; ++x) std::memcpy(&p->data[std::size_t(y) * std::size_t(p->stride) + std::size_t(x) * 4], &c, 4);
        };
        if (all) for (int y = 0; y < p->height; ++y) line(y, y <= k ? colour(y) : 0xff101010u + std::uint32_t(k));
        else line(k, colour(k));
        s.layers[0].damage = all ? Rect{0, 0, 1080, 2000} : Rect{0, k, 1080, 1};
        s.layers[0].generation = std::uint64_t(k) + 1;
        const auto t0 = std::chrono::steady_clock::now();
        w->host->present(s);
        const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
        if (all) { worst = std::max(worst, ms); sum += ms; }
        std::vector<std::pair<int, int>> where;
        std::vector<std::uint32_t> got;
        for (int y = std::max(1, k - 12); y <= k; ++y) where.push_back({500, y});
        const auto shown = [&](int y) {
            const std::uint32_t c = colour(y);
            return ((c & 0xff) << 16) | (c & 0xff00) | ((c >> 16) & 0xff);       // B,G,R to R,G,B
        };
        // (a frame may be the one before, late)
        bool here = false;
        for (int tries = 0; tries < 60 && !here; ++tries) {
            f.run(2ms);
            here = r.at(where, got) && got.back() == shown(k);
        }
        if (!here) { ++wrong; continue; }
        ++frames;
        for (std::size_t n = 0; n < got.size(); ++n)
            if (where[n].second > 10 && got[n] != shown(where[n].second)) ++wrong;
    }
    std::printf("  %d frames read back; a whole window's new pixels take %.2f ms (worst %.2f)\n", frames, sum / 12, worst);
    check(frames > 80 && wrong == 0, "pixels: every line of every frame is right (" + std::to_string(wrong) + " wrong)");
}
#else
ANativeWindow* off_screen() { static int n = 0; return reinterpret_cast<ANativeWindow*>(static_cast<std::intptr_t>(++n * 16)); }
void drain_readers() {}
void test_pixels() {}
#endif

}  // namespace

int main() {
    test_app_touch();
    drain_readers();
    test_pointer_app();
    drain_readers();
    test_windows_come_and_go();
    drain_readers();
    test_frames();
    drain_readers();
    test_pixels();
    std::printf("android host: %d checks, %d failed\n", g_checks, g_failed);
    return g_failed != 0;
}
