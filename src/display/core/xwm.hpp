// src/display/core/xwm.hpp -- X11 programs: we are the window manager of an
// environment's Xwayland.
//
// Rootless, as on any desktop: Xwayland gives every X window a wl_surface
// (xwayland_shell_v1), and everything else about a window -- what it is
// called, that it is a menu of another, how small it can be -- is said in X
// to the X server's window manager. That is this file. An X window is then a
// window of the host's like any other: a task of its own on a phone, with its
// menus over it.
//
// Started in the environment by src/guest/linuxity-x11.c when the first X
// program connects, and ended by us when the last is gone. X is spoken as it
// is on the wire (no Xlib or xcb: we are linked into an Android app and a Mac
// one), and nothing here waits for the X server: it is a client of ours, on
// this very thread, and would wait for us.
#pragma once

#include "compositor.hpp"

#include <array>
#include <deque>
#include <map>
#include <set>

namespace lx::display {

// The X protocol's side of the wire: requests out, replies matched to them.
class XConnection {
public:
    struct Reply {
        std::span<const std::uint8_t> head, more;          // 32 bytes, and what follows
        [[nodiscard]] std::uint32_t word(std::size_t at) const;      // of head
    };
    using Then = std::function<void(const Reply*)>;         // null: it was an error
    struct Hooks {
        std::function<void()> ready;                        // connected: root and new_id() are good
        std::function<void(std::span<const std::uint8_t>)> event;
        std::function<void()> gone;                         // the last thing it does
    };
    XConnection(EventLoop& loop, wire::Fd fd, Hooks hooks);

    // A request being written. Sent when it ends.
    class Request {
    public:
        Request(XConnection& x, std::uint8_t op, std::uint8_t data);
        ~Request();
        Request(const Request&) = delete;
        Request& operator=(const Request&) = delete;
        Request& u32(std::uint32_t v);
        Request& u16(std::uint16_t v);
        Request& bytes(std::string_view v);                 // padded to four
        Request& then(Then t) { then_ = std::move(t); return *this; }
    private:
        XConnection& x_;
        std::size_t at_;
        Then then_;
    };
    [[nodiscard]] Request request(std::uint8_t op, std::uint8_t data = 0) { return {*this, op, data}; }
    [[nodiscard]] std::uint32_t new_id() noexcept { return next_id_++; }

    std::uint32_t root{0}, id_mask{0};
    Size screen;

private:
    void readable();
    void flush();
    void end();
    [[nodiscard]] std::size_t take();                       // one message at in_; how long it was (0: not all there)

    EventLoop* loop_;
    wire::Fd fd_;
    Hooks hooks_;
    std::vector<std::uint8_t> in_, out_;
    std::size_t in_at_{0};
    bool up_{false}, dead_{false}, flushing_{false};
    std::uint16_t seq_{0};
    std::uint32_t next_id_{0};
    std::deque<std::pair<std::uint16_t, Then>> asked_;
    std::unique_ptr<EventLoop::Source> read_, write_;
    std::shared_ptr<int> alive_{std::make_shared<int>(0)};  // (for what is deferred)
};

class Xwm;
class XSurface;

// A child of the X root window.
struct XWindow {
    std::uint32_t id{0};
    bool overrides{false};      // it places itself and asks nobody: a menu, a tooltip
    bool wanted{false};         // it is to be mapped, once we know what it is
    bool mapped{false};
    Rect at;
    std::optional<std::uint64_t> serial;                    // its surface's
    std::uint32_t surface{0};                               // or that by its id (Xwayland before 23.1)
    int looked{0};                                          // for it, so often
    std::string title, app_id;
    std::uint32_t transient_for{0}, pid{0};
    Size min, max;
    bool dialog{false}, framed{true}, input{true}, takes_focus{false}, deletes{false}, net_name{false};
    bool fullscreen{false}, maximized{false}, asks_maximized{false};
    int asking{0};              // properties not heard of yet
    [[nodiscard]] bool fixed() const { return min.w > 0 && min.h > 0 && min == max; }
};

// xwayland_surface_v1: a surface that is an X window.
class XSurface final : public Object<proto::XwaylandSurfaceV1>, public AppWindow {
public:
    XSurface(Client& c, std::uint32_t v, ObjectId id, Compositor& comp, std::shared_ptr<Surface> s, std::weak_ptr<Xwm> wm)
        : Object(c, v, id), AppWindow(comp, std::move(s)), wm_(std::move(wm)) {}
    // Of an Xwayland that knows no xwayland_shell_v1: the window says which
    // surface is its (WL_SURFACE_ID), and this is no object of the client's.
    XSurface(Client& c, Compositor& comp, std::shared_ptr<Surface> s, std::weak_ptr<Xwm> wm, std::uint32_t x)
        : Object(c, 1, 0), AppWindow(comp, std::move(s)), wm_(std::move(wm)), x_(x) {}

    [[nodiscard]] std::optional<std::uint64_t> serial() const noexcept { return serial_; }
    [[nodiscard]] std::uint32_t x_id() const noexcept { return x_; }
    void show(const XWindow& w, XSurface* parent);          // it is known what it is: a window of the host's
    void hide() { close_window(); }
    void moved(Point to_parent);

    [[nodiscard]] std::shared_ptr<AppWindow> window_self() override { return std::static_pointer_cast<XSurface>(shared_from_this()); }
    [[nodiscard]] bool window_alive() const override { return alive(); }
    [[nodiscard]] bool is_main() const override { return main_; }
    [[nodiscard]] std::string_view app_name() const override { return app_id_; }
    void pointer_comes() override;
    void role_commit() override;
    void role_surface_gone() override;
    void host_configure(Size size, WindowStates states) override;
    void host_close() override;
    void host_focus(bool focused) override;
    // An X server takes touch, and most X programs don't: they get a pointer
    // made up from it, whose every drag selects or moves something, none
    // scrolls, and no finger is a right click. The host's does all of that.
    [[nodiscard]] bool host_takes_touch() const override { return false; }

protected:
    void request(std::uint16_t op, wire::Args& a) override;
    void on_destroy() override;

private:
    friend class Xwm;
    std::weak_ptr<Xwm> wm_;
    std::optional<std::uint64_t> serial_, pending_serial_;
    std::uint32_t x_{0};
    bool main_{true};
    std::string app_id_;
};

class Xwm : public std::enable_shared_from_this<Xwm> {
public:
    // `manager`: the other end of Xwayland's -wm. `ended` is called once.
    Xwm(Compositor& comp, Client& xwayland, std::function<void()> ended);
    ~Xwm();
    void start(wire::Fd manager);

    [[nodiscard]] Client* client() const noexcept { return client_; }
    void add(const std::shared_ptr<XSurface>& s) { surfaces_.push_back(s); }
    void committed(XSurface& s);                            // it has a serial, or its first picture

    void configure(std::uint32_t id, Size size, WindowStates states);
    void focus(std::uint32_t id);                           // 0: no X window
    void raise(std::uint32_t id);
    void close(std::uint32_t id);

    // The clipboard, theirs to us.
    void take(const std::string& type, wire::Fd to);
    void copied(const SelectionSource* now);                // and ours to them: it has another owner

private:
    friend class XSurface;
    enum Atom : std::size_t;
    [[nodiscard]] std::uint32_t atom(Atom a) const { return atoms_[a]; }
    void ready();
    void begin();
    void event(std::span<const std::uint8_t> e);
    void message(std::span<const std::uint8_t> e);
    void set(std::uint32_t w, std::uint32_t property, std::uint32_t type, std::span<const std::uint32_t> v);
    void set_text(std::uint32_t w, std::uint32_t property, std::uint32_t type, std::string_view v);
    void read(std::uint32_t w, std::uint32_t property);
    void understood(XWindow& w, std::uint32_t property, const XConnection::Reply& r);
    void appeared(std::uint32_t id, bool overrides, Rect at);
    void gone(std::uint32_t id);
    void settled(XWindow& w);
    void adopt(XWindow& w);
    void release(XSurface& s);
    void map(XWindow& w);
    void place(XWindow& w, Rect to);
    void say_geometry(const XWindow& w);
    void say_state(const XWindow& w);
    void say_work_area();
    void list();
    void set_focus(std::uint32_t id);
    [[nodiscard]] XWindow* find(std::uint32_t id);
    [[nodiscard]] XSurface* surface(std::uint32_t id);
    [[nodiscard]] XSurface* parent_of(const XWindow& w);
    [[nodiscard]] Size roomy(const XWindow& w, Size s) const;
    void count_programs();

    // the clipboard
    class Owner;
    void their_types(const XConnection::Reply& r);
    void selection_notify(std::span<const std::uint8_t> e);
    void selection_request(std::span<const std::uint8_t> e);
    void took(std::uint32_t window, bool whole);
    struct Wanting { std::uint32_t requestor, target, property, time; };
    void answer(const Wanting& w, std::uint32_t property);
    void give(const Wanting& w, std::string data);
    void piece(std::uint32_t to, std::uint32_t property);

    Compositor* comp_;
    Client* client_;
    std::function<void()> ended_;
    std::unique_ptr<XConnection> x_;
    std::vector<std::uint32_t> atoms_;
    std::uint8_t fixes_{0}, fixes_event_{0}, composite_{0}, resources_{0};
    std::uint32_t self_{0}, now_{0}, focused_{0}, top_{0};
    std::map<std::uint32_t, XWindow> windows_;
    std::vector<std::uint32_t> recent_;                     // main windows, the last focused at the end
    std::vector<std::weak_ptr<XSurface>> surfaces_;
    std::vector<std::shared_ptr<XSurface>> adopted_;        // those with no object of the client's to hold them
    std::unique_ptr<EventLoop::Source> idle_;
    std::unique_ptr<EventLoop::Source> unmade_;             // runs while a window's surface is not there yet
    std::uint32_t none_{0};                                 // clients there are with no program
    int quiet_{0};

    std::map<std::uint32_t, std::string> ours_;             // what we offer, by its atom
    bool own_{false};
    std::map<std::string, std::uint32_t, std::less<>> theirs_;
    std::shared_ptr<Owner> owner_;
    unsigned claim_{0};                                     // which copy: answers about an older one are dropped
    struct Taking { wire::Fd to; bool pieces{false}; std::string data; };
    std::map<std::uint32_t, Taking> taking_;
    struct Giving { std::string data; std::size_t at; std::uint32_t target; };
    std::map<std::pair<std::uint32_t, std::uint32_t>, Giving> giving_;
};

// Every environment's Xwayland.
class X11Server {
public:
    explicit X11Server(Compositor& c) : comp_(&c) {}
    void run(wire::Fd manager, wire::Fd wayland);
    [[nodiscard]] std::shared_ptr<Xwm> of(const Client& c) const;
    [[nodiscard]] std::vector<std::shared_ptr<Xwm>> all() const { return all_; }
private:
    Compositor* comp_;
    std::vector<std::shared_ptr<Xwm>> all_;
};

}  // namespace lx::display
