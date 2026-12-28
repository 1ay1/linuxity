// src/display/hosts/android/android_host.hpp -- Linux windows as Android ones.
//
// Unlike the other hosts this one lives inside the app: only an app's own
// process can own a Surface. The app starts it on a thread (that thread is
// "the loop" below), gives each window that opens a Surface to draw on, and
// passes on what its views hear.
//
// One app window (an Android task of its own, with its card in Recents) per
// Linux window. Its dialogs, menus and tooltips are drawn over it on the
// same surface, where a desktop would have put windows of their own: a phone
// has no room to put them beside it. Everything is composed by the GPU.
#pragma once

#include "core/gestures.hpp"
#include "core/host.hpp"

#include <atomic>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

struct ANativeWindow;

namespace lx::display {

// What the app does for the compositor. Called on the loop; must not wait
// for the UI thread, which may be waiting for us (AndroidHost::set_surface).
class AndroidApp {
public:
    virtual ~AndroidApp() = default;
    virtual void window_opened(int id, const std::string& title, const std::string& app_id) = 0;
    virtual void window_title(int id, const std::string& title) = 0;
    // whose it turned out to be (an X program's window: known once it is shown)
    virtual void window_app_id(int id, const std::string& app_id) { (void)id; (void)app_id; }
    virtual void window_closed(int id) = 0;
    virtual void window_activate(int id) = 0;       // bring it to the front
    virtual void window_attention(int id) = 0;
    virtual void window_minimize(int id) = 0;
    virtual void window_fullscreen(int id, bool on) = 0;
    // a film is on in it: the screen stays on
    virtual void window_keep_awake(int id, bool on) { (void)id; (void)on; }
    // a text field has the keyboard (or no longer has)
    virtual void text_input(int id, bool on) = 0;
    virtual void text_input_asked(int id) = 0;      // ... and it was asked for just now
    virtual void cursor_shape(int shape) = 0;       // CursorShape; 0: none
    virtual void haptic(int id) = 0;
    virtual void bell() = 0;
    virtual void notice(const std::string& text) = 0;             // to the user, for a moment
    [[nodiscard]] virtual std::optional<std::string> clipboard() = 0;
    virtual void set_clipboard(const std::string& text) = 0;
};

struct AndroidScreen { int width{1080}, height{1920}; double scale{2}, refresh{60}; };

// Everything below `post` may be called from any thread.
class AndroidHost : public Host {
public:
    // A finger of a touch event, in surface pixels.
    struct Finger { std::int32_t id; float x, y; };
    // first: a down with no other finger on the screen, whatever we think
    enum class Touch { down, move, up, cancel, first };

    virtual void post(std::function<void()> fn) = 0;             // run on the loop
    // Draw window `id` here from now on (null: nowhere). Returns once the old
    // surface is no longer in use, as SurfaceHolder.Callback demands.
    virtual void set_surface(int id, ANativeWindow* w, int width, int height) = 0;
    virtual void set_bottom_inset(int id, int px) = 0;           // what the keyboard covers
    virtual void set_focused(int id, bool on) = 0;
    virtual void close_window(int id) = 0;                       // ask the app to
    // Android's back: out of a menu, then a dialog, then to the home screen
    // (AndroidApp::window_minimize)
    virtual void back(int id) = 0;
    virtual void reset_zoom(int id) = 0;
    virtual void touch(int id, Touch what, std::vector<Finger> fingers, std::uint32_t t) = 0;
    // a mouse, or a stylus hovering
    virtual void mouse_move(int id, float x, float y, std::uint32_t t) = 0;
    virtual void mouse_button(int id, PointerButton b, bool pressed, std::uint32_t t) = 0;
    virtual void mouse_wheel(int id, float x, float y, std::uint32_t t) = 0;   // detents
    virtual void key(std::uint32_t evdev, bool pressed, std::uint32_t t) = 0;
    virtual void modifiers(Modifiers m) = 0;
    virtual void text(std::string utf8) = 0;
    virtual void preedit(std::string utf8, int cursor) = 0;      // cursor: a byte offset
    virtual void set_touch_mode(TouchMode m) = 0;
    virtual void set_screen(AndroidScreen s) = 0;                // rotated, or another scale chosen
    virtual void clipboard_changed() = 0;                        // by another app
    virtual void quit() = 0;                                     // ends loop().run()
};

[[nodiscard]] std::unique_ptr<AndroidHost> make_android_host(AndroidApp& app, AndroidScreen screen);

}  // namespace lx::display
