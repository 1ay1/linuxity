// src/display/core/host.hpp -- THE platform seam of linuxity-display.
//
// The compositor core (core/*.cpp) speaks Wayland to guest clients and
// decides everything a compositor decides: surface trees, roles, configure
// sequences, popup placement, focus, input routing. It knows nothing about
// the platform it shows windows on. A Host does the platform half:
//
//   * one native window per mapped toplevel / popup  (HostWindow)
//   * pixels in, input and window-manager decisions out (WindowSink)
//   * screens, keyboard layout, cursor, clipboard
//   * the event loop everything runs on
//
// Hosts today: cocoa/ (macOS: NSWindow per toplevel, native title bars,
// Retina scale, native fullscreen) and headless/ (no windows; tests, CI).
// An Android host maps HostWindow onto an activity's SurfaceView, a Windows
// one onto an HWND; neither needs a line of core code to change.
//
// Adding one (doc/DISPLAY.md, "Adding a host"):
//   1. hosts/<name>/: subclass Host and HostWindow. Only loop, attach,
//      outputs, create_window, present and work_area are required; every
//      other virtual has the default of a platform without that feature.
//      Reuse what is portable: make_poll_loop() for a POSIX loop,
//      soft_compose() (soft_compose.hpp) to turn a Scene into an image, and
//      keymap.hpp for scancode -> evdev tables.
//   2. Define `const HostBackend& lx_display_host_<name>()` (host_registry).
//   3. CMake: lx_display_host(<name> SOURCES ... LIBRARIES ... [CONDITION]).
//   4. Run tests/display/host_conformance.hpp against it.
//
// Coordinates are logical pixels (macOS points), y down. A window shows a
// "view" rectangle of its root surface's coordinate space (see Scene).
#pragma once

#include "geometry.hpp"
#include "loop.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace lx::display {

// -- What windows show -------------------------------------------------------

// Memory order of one pixel, as wl_shm names it (little-endian words).
enum class PixelFormat : std::uint8_t {
    argb8888,   // B G R A, premultiplied alpha
    xrgb8888,   // B G R x
    abgr8888,   // R G B A, premultiplied alpha
    xbgr8888,   // R G B x
};

// A surface's content: the compositor's own copy of what the client drew,
// kept per surface and updated in place, only where the client said it
// changed (damage). The buffer is released at once.
//
// THE CONTRACT: the bytes are only stable during the HostWindow::present()
// (or set_cursor) call that hands them over. A host copies what it needs
// then -- just Layer::damage, into its own GPU-visible store -- and never
// keeps a pointer into them. That is what makes a terminal's keystroke
// cost a few hundred bytes, not a window's worth of pixels.
// Pixels still in the memory of the app that drew them (Host::borrows).
class Loan {
public:
    virtual ~Loan() = default;
    // False: they can't be read (the app took its memory away).
    [[nodiscard]] virtual bool copy(Rect r, std::byte* to, std::size_t to_stride) const = 0;
};

struct Pixels {
    std::int32_t width{0}, height{0}, stride{0};
    PixelFormat format{PixelFormat::argb8888};
    std::vector<std::byte> data;                // empty where they are, or were, lent
    std::shared_ptr<const Loan> lent{};
    // `r` (inside the buffer) of them to `to`, which stands for r's corner.
    [[nodiscard]] bool copy(Rect r, std::byte* to, std::size_t to_stride) const {
        if (lent) return lent->copy(r, to, to_stride);
        if (data.empty()) return false;
        const std::byte* from = data.data() + static_cast<std::ptrdiff_t>(r.y) * stride + static_cast<std::ptrdiff_t>(r.x) * 4;
        for (std::int32_t y = 0; y < r.h; ++y, from += stride, to += to_stride)
            std::memcpy(to, from, static_cast<std::size_t>(r.w) * 4);
        return true;
    }
};
using PixelsRef = std::shared_ptr<const Pixels>;

// A rectangle of a buffer, in buffer pixels (wp_viewport.set_source is
// fractional). Empty: the whole buffer.
struct SourceRect {
    double x{0}, y{0}, w{0}, h{0};
    [[nodiscard]] constexpr bool whole() const noexcept { return w <= 0 || h <= 0; }
    friend constexpr bool operator==(SourceRect, SourceRect) noexcept = default;
};

// One surface of a window's tree. The part `source` of `pixels` is shown
// stretched over `rect`: with no viewport that is the whole buffer at
// 1/scale, with one it is any crop at any size.
struct Layer {
    std::uint64_t id{0};       // stable for the surface's life
    Rect rect;                 // logical, in root-surface coordinates
    PixelsRef pixels;          // the surface's content (stable for the call)
    std::int32_t scale{1};     // buffer pixels per logical pixel (no viewport)
    SourceRect source;         // crop, in buffer pixels
    // What changed since the last present of this layer, in buffer pixels;
    // `generation` bumps with every change, so an unchanged layer costs
    // nothing. A host that has never seen this layer (or sees a new size)
    // copies it all.
    Rect damage;
    std::uint64_t generation{0};
    bool opaque{false};
};

struct Scene {
    Rect view;                 // what the native window's content shows
    Rect geometry;             // the window proper (xdg window geometry)
    std::vector<Layer> layers; // back to front
};

// -- Window management -------------------------------------------------------

enum class Decorations : std::uint8_t {
    client,    // the app draws its own frame (GTK, libadwaita)
    server,    // the host draws a native title bar; view == geometry
};

// xdg_toplevel.resize_edge's encoding
namespace edge {
inline constexpr std::uint32_t top = 1, bottom = 2, left = 4, right = 8;
}

struct WindowStates {
    bool activated{false}, maximized{false}, fullscreen{false}, resizing{false};
    friend constexpr bool operator==(WindowStates, WindowStates) noexcept = default;
};

enum class PointerButton : std::uint32_t { left = 0x110, right = 0x111, middle = 0x112, side = 0x113, extra = 0x114 };

enum class AxisSource : std::uint32_t { wheel = 0, finger = 1, continuous = 2 };

struct ScrollEvent {
    double dx{0}, dy{0};           // logical pixels; positive = content moves up/left (wheel down)
    std::int32_t steps_x{0}, steps_y{0};   // wheel detents in 1/120ths (wheel source only)
    AxisSource source{AxisSource::wheel};
    bool stop{false};              // finger lifted: kinetic scrolling may begin
};

// The core's side of one window: the host reports what happened to it.
class WindowSink {
public:
    virtual ~WindowSink() = default;
    // The user (or the platform) wants this size and state; 0x0 = client picks.
    virtual void host_configure(Size size, WindowStates states) = 0;
    // The same, during an interactive resize: configure, then give the
    // client up to `budget` to draw the new size, and present it before
    // returning -- so the frame the platform shows next already has the
    // new content (no wobble, no stretched or clipped frames). A slow
    // client simply misses the budget and catches up a frame later.
    virtual void host_configure_and_wait(Size size, WindowStates states, std::chrono::milliseconds budget) {
        (void)budget;
        host_configure(size, states);
    }
    virtual void host_close() = 0;
    // "Quit" for the app this window belongs to (Cmd-Q): close all of it.
    virtual void host_close_app() { host_close(); }
    virtual void host_focus(bool focused) = 0;
    // It is elsewhere on the screen (its menus may have to go another way).
    virtual void host_moved() {}
    // Pointer, in view coordinates.
    virtual void host_pointer_motion(double x, double y, std::uint32_t time_ms) = 0;
    virtual void host_pointer_leave() = 0;
    // The host moves or resizes the window with it now (begin_move, begin_resize):
    // the app has no part in that, nor in the button's coming up.
    virtual void host_pointer_taken() {}
    // It was moved this far while the host held it still (HostWindow::hold_pointer).
    virtual void host_pointer_moved_by(double dx, double dy, std::uint32_t time_ms) { (void)dx; (void)dy; (void)time_ms; }
    virtual void host_pointer_button(PointerButton b, bool pressed, std::uint32_t time_ms) = 0;
    virtual void host_scroll(const ScrollEvent& e, std::uint32_t time_ms) = 0;
    // Does the app take input there? Not in the shadow around a menu, which
    // is part of its view: what is under that is what is pointed at.
    [[nodiscard]] virtual bool host_hit(double x, double y) const { (void)x; (void)y; return true; }
    // Fingers, in view coordinates; `id` names one for as long as it is
    // down. A finger stays with the window it came down on, wherever it
    // goes. host_touch_frame() ends each batch of simultaneous changes.
    // An app that doesn't take touch (host_takes_touch) hears nothing: the
    // host turns the gesture into pointer events instead (gestures.hpp).
    [[nodiscard]] virtual bool host_takes_touch() const { return false; }
    virtual void host_touch_down(std::int32_t id, double x, double y, std::uint32_t time_ms) { (void)id; (void)x; (void)y; (void)time_ms; }
    virtual void host_touch_motion(std::int32_t id, double x, double y, std::uint32_t time_ms) { (void)id; (void)x; (void)y; (void)time_ms; }
    virtual void host_touch_up(std::int32_t id, std::uint32_t time_ms) { (void)id; (void)time_ms; }
    virtual void host_touch_frame() {}
    virtual void host_touch_cancel() {}            // the platform took the gesture over
    // The window now shows mostly on output `index` (of Host::outputs()).
    virtual void host_output(std::size_t index) = 0;
};

// Where a part of the desktop itself is (a panel, a launcher, a wallpaper), on
// a host that has one.
struct LayerPlace {
    enum class Layer : std::uint8_t { background, bottom, top, overlay } layer{Layer::top};    // (windows are between bottom and top)
    enum class Keyboard : std::uint8_t { none, exclusive, on_demand } keyboard{Keyboard::none};
    Rect at;                             // on the first screen
    friend bool operator==(const LayerPlace&, const LayerPlace&) = default;
};

struct WindowSpec {
    enum class Kind : std::uint8_t { toplevel, popup } kind{Kind::toplevel};
    class HostWindow* parent{nullptr};   // popup: the window it hangs off
    HostWindow* transient_for{nullptr};  // toplevel: the window it is a dialog of, if any
    Point at;                            // popup: its view origin, relative to the parent's
    Decorations decorations{Decorations::client};
    std::string title, app_id;
    Size min, max;                       // 0 = unbounded
    std::optional<struct LayerPlace> layer{};   // toplevel: it is part of the desktop (Host::has_desktop)
};

class HostWindow {
public:
    virtual ~HostWindow() = default;
    // -- required: a window that shows pixels ------------------------------
    virtual void present(const Scene& s) = 0;     // first present maps it
    // The usable screen area, relative to this window's view origin.
    [[nodiscard]] virtual Rect work_area() const = 0;

    // -- optional: each default is what a host without the feature does ---
    // Can the user see it? The frames of one that is out of sight wait
    // (host_windows_shown), so an app in the background stops drawing.
    [[nodiscard]] virtual bool visible() const { return true; }
    virtual void set_title(std::string_view title) { (void)title; }
    // Whose window it turned out to be, where that is learned after it was
    // opened (an X program's: core/extras.cpp, linuxity_x11_v1).
    virtual void set_app_id(std::string_view app_id) { (void)app_id; }
    virtual void set_decorations(Decorations d) { (void)d; }
    virtual void set_size_limits(Size min, Size max) { (void)min; (void)max; }
    // A host that can't maximize or go fullscreen says so by never sending
    // the state back; the core keeps its request pending, as a desktop with
    // no such action would.
    virtual void set_maximized(bool on) { (void)on; }
    virtual void set_fullscreen(bool on) { (void)on; }
    virtual void minimize() {}
    virtual void begin_move() {}                  // the pointer button is down
    virtual void begin_resize(std::uint32_t edges) { (void)edges; }
    virtual void move_popup(Point at) { (void)at; }
    virtual void place_layer(const LayerPlace& p) { (void)p; }
    // An app keeps the pointer: still (host_pointer_moved_by says where it
    // would have gone), or inside `area` of the view. Only while the window has
    // the keyboard. A host that can't goes on as ever; the app is told of no
    // place outside.
    enum class PointerHold : std::uint8_t { none, still, inside };
    virtual void hold_pointer(PointerHold h, Rect area) { (void)h; (void)area; }
    virtual void activate() {}
    // Something is dragged from one window to another, and is at this point of
    // this one's view (or outside it: the button is down). Which of the core's
    // windows is there (null: none), and where in its view? nullopt, of a host
    // that shows one window at a time: this one.
    struct Under { WindowSink* sink; double x, y; };
    [[nodiscard]] virtual std::optional<Under> under(double x, double y) const { (void)x; (void)y; return std::nullopt; }
    // Ask for the user's attention without taking focus (the Dock icon
    // bounces, the taskbar entry flashes): a terminal's urgent bell, an
    // app that wanted focus it wasn't entitled to.
    virtual void request_attention() {}
    // What the window shows is being watched, not touched (a film, a talk):
    // the screen is not to dim or lock meanwhile (zwp_idle_inhibit).
    virtual void set_keep_awake(bool on) { (void)on; }
    // A text field of this window has the keyboard (zwp_text_input_v3):
    // route typing through the platform's input methods (IME, dead keys,
    // press-and-hold accents) and put their candidate window by `cursor`
    // (view coordinates). nullopt: plain keys again.
    virtual void set_text_input(std::optional<Rect> cursor) { (void)cursor; }
    // Said before each set_text_input: the field is a terminal's, where text
    // is typed rather than edited (no suggestions, no corrections).
    virtual void set_text_terminal(bool on) { (void)on; }
    // The app asked for that just now: its field got the keyboard, or was
    // clicked while it had it (when a phone shows its on-screen one).
    virtual void text_input_asked() {}
};

// -- The rest of the platform ------------------------------------------------

struct OutputInfo {
    std::string name, description, make{"linuxity"}, model;
    Rect logical;                  // in the global logical space
    Size pixels;                   // native mode
    Size physical_mm;
    std::int32_t scale{1};
    double fractional_scale{0};    // e.g. 1.5; 0 = exactly `scale`
    std::int32_t refresh_mhz{60000};
    friend bool operator==(const OutputInfo&, const OutputInfo&) = default;
};

struct KeyboardInfo {
    // XKB RMLVO; clients compile it against their own xkb data
    std::string rules{"evdev"}, model{"pc105"}, layout{"us"}, variant, options;
    std::int32_t repeat_rate{25};      // per second; 0 = no repeat
    std::int32_t repeat_delay_ms{600};
};

struct Modifiers {
    bool shift{false}, control{false}, alt{false}, super{false}, caps_lock{false}, num_lock{false};
    friend constexpr bool operator==(Modifiers, Modifiers) noexcept = default;
};

struct CursorImage {
    PixelsRef pixels;              // null = hide the cursor
    std::int32_t scale{1};
    Point hotspot;                 // logical
};

// The named cursors of wp_cursor_shape_v1 (same numbering): the platform's
// own cursor art, crisp at every scale, instead of the client's bitmap.
enum class CursorShape : std::uint32_t {
    default_ = 1, context_menu, help, pointer, progress, wait, cell, crosshair, text, vertical_text,
    alias, copy, move, no_drop, not_allowed, grab, grabbing, e_resize, n_resize, ne_resize, nw_resize,
    s_resize, se_resize, sw_resize, w_resize, ew_resize, ns_resize, nesw_resize, nwse_resize,
    col_resize, row_resize, all_scroll, zoom_in, zoom_out, dnd_ask, all_resize,
};
inline constexpr std::uint32_t kLastCursorShape = static_cast<std::uint32_t>(CursorShape::all_resize);

// Text on the platform clipboard, for the guest's copy and paste.
class HostClipboard {
public:
    virtual ~HostClipboard() = default;
    [[nodiscard]] virtual std::optional<std::string> text() = 0;
    virtual void set_text(std::string text) = 0;
    // Bumps whenever someone else changes the clipboard.
    [[nodiscard]] virtual std::uint64_t generation() = 0;
};

// The core's side of the platform.
class HostSink {
public:
    virtual ~HostSink() = default;
    // Keyboard, for the window that has focus. Keys are Linux evdev codes.
    virtual void host_key(std::uint32_t evdev_code, bool pressed, std::uint32_t time_ms) = 0;
    virtual void host_modifiers(Modifiers m) = 0;
    // Input-method text for the focused text field (see
    // HostWindow::set_text_input): composition in progress, with the cursor
    // as UTF-8 byte offsets into it (-1, -1: hidden); and text to insert,
    // which replaces any composition.
    virtual void host_text_preedit(std::string text, std::int32_t cursor_begin, std::int32_t cursor_end) {
        (void)text; (void)cursor_begin; (void)cursor_end;
    }
    // With no text field focused it is typed, key by key.
    virtual void host_text_commit(std::string text) { (void)text; }
    // The screen takes the next frame from now on (Host::request_frame).
    virtual void host_frame() {}
    // A window whose visible() was false is true now.
    virtual void host_windows_shown() {}
    virtual void host_outputs_changed() = 0;
    virtual void host_keyboard_changed() = 0;
    // The platform activated or deactivated us as a whole (popups close).
    virtual void host_app_active(bool active) = 0;
    // The user is quitting the display server (or logging out): ask the
    // apps to close their windows. The host then ends the process itself.
    virtual void host_quit() = 0;
};

class Host {
public:
    virtual ~Host() = default;
    // -- required: a loop, a screen, windows --------------------------------
    [[nodiscard]] virtual EventLoop& loop() = 0;
    virtual void attach(HostSink& sink) = 0;
    [[nodiscard]] virtual std::vector<OutputInfo> outputs() = 0;
    [[nodiscard]] virtual std::unique_ptr<HostWindow> create_window(const WindowSpec& spec, WindowSink& sink) = 0;

    // -- optional -------------------------------------------------------------
    // The host gives every toplevel a real platform frame -- shadow, corner
    // shape, edge resizing, tiling -- even when the app draws its own title
    // bar. Then the core shows only the window geometry (no client-drawn
    // shadow margins) and tells clients their edges are tiled, so they stop
    // drawing shadows and resize borders nobody will see. macOS, and an
    // Android/Windows desktop host, say yes; headless says no.
    [[nodiscard]] virtual bool native_frames() const { return false; }
    // Pixels are read with Pixels::copy only, and nowhere but in present():
    // then an app's frame is copied once, from its own memory to the host's,
    // and not to the core's in between.
    [[nodiscard]] virtual bool borrows() const { return false; }
    // Call host_frame() once, when the screen next refreshes: what paces the
    // apps' drawing. False: there is no such signal, and the core keeps time.
    [[nodiscard]] virtual bool request_frame() { return false; }
    // There is a touch screen: apps are offered wl_touch.
    [[nodiscard]] virtual bool has_touch() const { return false; }
    // The size and state a new window should open with, where the platform
    // decides that (a phone: all of the screen); nullopt: the app's choice.
    struct InitialState { Size size; WindowStates states; };
    [[nodiscard]] virtual std::optional<InitialState> initial_state(bool dialog) { (void)dialog; return std::nullopt; }
    // The keyboard layout clients should compile (US by default).
    [[nodiscard]] virtual KeyboardInfo keyboard() { return {}; }
    virtual void set_cursor(const CursorImage& c) { (void)c; }
    virtual void set_cursor_shape(CursorShape s) { (void)s; reset_cursor(); }
    virtual void reset_cursor() {}                 // the platform's default arrow
    virtual void bell() {}                         // the system alert sound
    virtual void notice(std::string_view text) { (void)text; }     // tell the user, for a moment
    [[nodiscard]] virtual HostClipboard* clipboard() { return nullptr; }
    // Windows exist (show us in the Dock / task switcher) or not.
    virtual void set_has_windows(bool any) { (void)any; }
    // Windows have places on a screen here, and there may be a desktop around
    // them: panels and the like are laid out by the core (WindowSpec::layer),
    // and maximized windows are to fill what those leave.
    [[nodiscard]] virtual bool has_desktop() const { return false; }
    virtual void set_room_for_windows(Rect r) { (void)r; }
    // How large a window that is to be maximized (or fullscreen) from the start
    // will be, so that its app draws it that size at once. nullopt: it is told
    // when the window is there.
    [[nodiscard]] virtual std::optional<Size> large_size(bool fullscreen) const { (void)fullscreen; return std::nullopt; }
};

// Which host to run, and its construction, live in host_registry.hpp: a
// backend registers itself there, nowhere else.

}  // namespace lx::display
