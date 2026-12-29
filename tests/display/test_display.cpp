// tests/display/test_display.cpp -- linuxity-display's compositor core,
// driven by a scripted Wayland client over a socketpair.
//
// No libwayland: the client speaks the wire with the same generated tables
// the server uses, which also checks that encoding and decoding agree. The
// headless host composites every presented window into a PPM, so the tests
// assert on the pixels a user would see, not just on protocol traffic.
#include "core/compositor.hpp"
#include "core/gestures.hpp"
#include "hosts/headless/headless.hpp"

#include <algorithm>
#include <atomic>
#include <cassert>
#include <chrono>
#include <thread>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <functional>
#include <map>
#include <string>
#include <vector>

#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

namespace lx::display {
std::unique_ptr<Host> make_host(bool) { return make_headless_host({}); }
}  // namespace lx::display

using namespace lx::display;
using namespace lx::display::proto;
namespace wire = lx::display::wire;

namespace {

int g_failures = 0;
void check(bool ok, const char* what) {
    std::printf("%s %s\n", ok ? "ok  " : "FAIL", what);
    if (!ok) ++g_failures;
}

struct Event {
    wire::ObjectId id{0};
    std::string iface, name;
    std::vector<std::int64_t> v;     // i u f o n, in order
    std::vector<std::string> s;      // strings, in order
    std::vector<std::string> a;      // arrays, in order
};

// A Wayland client in miniature.
class TestClient {
public:
    explicit TestClient(wire::Fd sock) : chan_(std::move(sock)) { types_[1] = &WlDisplay::iface; }

    wire::ObjectId make(const wire::Interface& i) {
        const wire::ObjectId id = next_++;
        types_[id] = &i;
        return id;
    }
    template <class... A>
    void req(wire::ObjectId id, std::uint16_t op, A&&... args) {
        wire::Encoder e{out_, fds_, id, op};
        (e.put(wire::wire_value(std::forward<A>(args))), ...);
        e.finish();
        (void)chan_.write_some(out_, fds_);
    }
    // Read and decode whatever the server sent.
    void poll() {
        while (chan_.read_some(in_) == wire::Channel::Io::ok) {}
        std::size_t at = 0;
        while (in_.size() - at >= 8) {
            std::uint32_t id = 0, w = 0;
            std::memcpy(&id, in_.data() + at, 4);
            std::memcpy(&w, in_.data() + at + 4, 4);
            const std::size_t size = w >> 16;
            if (in_.size() - at < size) break;
            const auto op = static_cast<std::uint16_t>(w & 0xffff);
            Event ev;
            ev.id = id;
            const auto t = types_.find(id);
            assert(t != types_.end() && "event for an object we never made");
            const wire::Message& m = t->second->events[op];
            ev.iface = t->second->name;
            ev.name = m.name;
            wire::Args args;
            const bool ok = wire::decode(m.signature, {in_.data() + at + 8, size - 8}, chan_, args);
            assert(ok);
            std::size_t k = 0, ti = 0;
            for (char c : m.signature) {
                if (c == '?') continue;
                switch (c) {
                    case 's': ev.s.emplace_back(args.opt_str(k).value_or("")); break;
                    case 'a': {
                        auto b = args.array(k);
                        ev.a.emplace_back(reinterpret_cast<const char*>(b.data()), b.size());
                        break;
                    }
                    case 'h': (void)args.take_fd(k); break;
                    case 'n':
                        // a server-created object: learn its type
                        if (ti < m.types.size() && m.types[ti]) types_[args.new_id(k)] = m.types[ti];
                        ev.v.push_back(args.u(k));
                        break;
                    default: ev.v.push_back(static_cast<std::int64_t>(c == 'i' ? args.i(k) : args.u(k))); break;
                }
                ++k;
                ++ti;
            }
            events.push_back(std::move(ev));
            at += size;
        }
        in_.erase(in_.begin(), in_.begin() + static_cast<std::ptrdiff_t>(at));
    }
    // The first unconsumed event matching, removed from the queue.
    std::optional<Event> take(const std::string& iface, const std::string& name, wire::ObjectId id = 0) {
        for (auto it = events.begin(); it != events.end(); ++it)
            if (it->iface == iface && it->name == name && (!id || it->id == id)) {
                Event e = std::move(*it);
                events.erase(it);
                return e;
            }
        return std::nullopt;
    }
    [[nodiscard]] bool has(const std::string& iface, const std::string& name, wire::ObjectId id = 0) const {
        for (const auto& e : events)
            if (e.iface == iface && e.name == name && (!id || e.id == id)) return true;
        return false;
    }
    std::vector<Event> events;

private:
    wire::Channel chan_;
    std::vector<std::byte> in_, out_;
    std::vector<int> fds_;
    std::map<wire::ObjectId, const wire::Interface*> types_;
    wire::ObjectId next_{2};
};

// Run the compositor's loop until `done` or a timeout.
bool pump(EventLoop& loop, TestClient& c, const std::function<bool()>& done, int ms = 2000) {
    const auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
    bool ok = false;
    auto t = loop.every(std::chrono::milliseconds(1), [&] {
        c.poll();
        if (done()) { ok = true; loop.stop(); }
        else if (std::chrono::steady_clock::now() > until) loop.stop();
    });
    loop.run();
    return ok;
}

// An shm pool of one solid-colour XRGB buffer.
struct ShmBuffer {
    int fd{-1};
    std::size_t size{0};
    int w{0};
    std::uint32_t* px{nullptr};
    ShmBuffer(int w_, int h, std::uint32_t xrgb) : w(w_) {
        char tmpl[] = "/tmp/lxd-test-XXXXXX";
        fd = ::mkstemp(tmpl);
        ::unlink(tmpl);
        size = static_cast<std::size_t>(w) * static_cast<std::size_t>(h) * 4;
        assert(::ftruncate(fd, static_cast<off_t>(size)) == 0);
        px = static_cast<std::uint32_t*>(::mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0));
        for (std::size_t k = 0; k < size / 4; ++k) px[k] = xrgb;
    }
    void fill(int x0, int y0, int fw, int fh, std::uint32_t xrgb) {
        for (int y = y0; y < y0 + fh; ++y)
            for (int x = x0; x < x0 + fw; ++x) px[static_cast<std::size_t>(y) * static_cast<std::size_t>(w) + static_cast<std::size_t>(x)] = xrgb;
    }
    ~ShmBuffer() { ::munmap(px, size); ::close(fd); }
};

struct Rgb { int r, g, b; };
std::optional<Rgb> ppm_pixel(const std::string& path, int x, int y, int* w_out = nullptr, int* h_out = nullptr) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return std::nullopt;
    std::string magic;
    int w = 0, h = 0, max = 0;
    f >> magic >> w >> h >> max;
    f.get();
    if (w_out) *w_out = w;
    if (h_out) *h_out = h;
    std::vector<unsigned char> px(static_cast<std::size_t>(w) * static_cast<std::size_t>(h) * 3);
    f.read(reinterpret_cast<char*>(px.data()), static_cast<std::streamsize>(px.size()));
    const auto* p = &px[(static_cast<std::size_t>(y) * static_cast<std::size_t>(w) + static_cast<std::size_t>(x)) * 3];
    return Rgb{p[0], p[1], p[2]};
}

// The compositor under test and one connected client.
struct Fixture {
    std::string dump;
    HeadlessLog log;
    std::unique_ptr<Host> host;
    std::unique_ptr<Server> server;
    std::unique_ptr<Compositor> comp;
    std::unique_ptr<TestClient> c;
    std::map<std::string, std::uint32_t> globals;   // interface -> name
    wire::ObjectId registry{0}, compositor{0}, shm{0}, wm{0}, sub{0};

    explicit Fixture(double scale = 0, bool native_frames = false, CompositorOptions opts = {}) {
        log.scale = scale;
        log.native_frames = native_frames;
        char tmpl[] = "/tmp/lxd-dump-XXXXXX";
        dump = ::mkdtemp(tmpl);
        host = make_headless_host(dump, &log);
        server = std::make_unique<Server>(host->loop());
        comp = std::make_unique<Compositor>(*server, *host, opts);
        int sv[2];
        assert(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
        (void)server->adopt(wire::Fd{sv[0]});
        c = std::make_unique<TestClient>(wire::Fd{sv[1]});
        registry = c->make(WlRegistry::iface);
        c->req(1, WlDisplay::Req::get_registry, wire::NewId{registry});
        const auto cb = c->make(WlCallback::iface);
        c->req(1, WlDisplay::Req::sync, wire::NewId{cb});
        pump(host->loop(), *c, [&] { return c->has("wl_callback", "done", cb); });
        while (auto g = c->take("wl_registry", "global")) globals[g->s[0]] = static_cast<std::uint32_t>(g->v[0]);
        compositor = bind(WlCompositor::iface, 6);
        shm = bind(WlShm::iface, 1);
        wm = bind(XdgWmBase::iface, 6);
        sub = bind(WlSubcompositor::iface, 1);
    }
    ~Fixture() {
        c.reset();
        comp.reset();
        server.reset();
        host.reset();
        std::string cmd = "rm -rf '" + dump + "'";
        (void)std::system(cmd.c_str());
    }
    wire::ObjectId bind(const wire::Interface& i, std::uint32_t v) {
        const auto id = c->make(i);
        c->req(registry, WlRegistry::Req::bind, globals.at(std::string{i.name}), i.name, v, wire::NewId{id});
        return id;
    }
    wire::ObjectId buffer(const ShmBuffer& b, int w, int h) {
        const auto pool = c->make(WlShmPool::iface);
        c->req(shm, WlShm::Req::create_pool, wire::NewId{pool}, wire::FdArg{b.fd}, static_cast<std::int32_t>(b.size));
        const auto buf = c->make(WlBuffer::iface);
        c->req(pool, WlShmPool::Req::create_buffer, wire::NewId{buf}, 0, w, h, w * 4, WlShm::Format::xrgb8888);
        c->req(pool, WlShmPool::Req::destroy);
        return buf;
    }
    wire::ObjectId surface() {
        const auto s = c->make(WlSurface::iface);
        c->req(compositor, WlCompositor::Req::create_surface, wire::NewId{s});
        return s;
    }
    void sync() {
        const auto cb = c->make(WlCallback::iface);
        c->req(1, WlDisplay::Req::sync, wire::NewId{cb});
        pump(host->loop(), *c, [&] { return c->has("wl_callback", "done", cb); });
        (void)c->take("wl_callback", "done", cb);
    }
    // A mapped toplevel showing `buf`; returns {surface, xdg_surface, toplevel}.
    std::array<wire::ObjectId, 3> toplevel(wire::ObjectId buf, const char* title) {
        const auto s = surface();
        const auto xs = c->make(proto::XdgSurface::iface);
        c->req(wm, XdgWmBase::Req::get_xdg_surface, wire::NewId{xs}, wire::Object{s});
        const auto tl = c->make(XdgToplevel::iface);
        c->req(xs, proto::XdgSurface::Req::get_toplevel, wire::NewId{tl});
        c->req(tl, XdgToplevel::Req::set_title, title);
        c->req(s, WlSurface::Req::commit);
        pump(host->loop(), *c, [&] { return c->has("xdg_surface", "configure", xs); });
        const auto cfg = c->take("xdg_surface", "configure", xs);
        c->req(xs, proto::XdgSurface::Req::ack_configure, static_cast<std::uint32_t>(cfg->v[0]));
        c->req(s, WlSurface::Req::attach, wire::Object{buf}, 0, 0);
        c->req(s, WlSurface::Req::commit);
        sync();
        return {s, xs, tl};
    }
    [[nodiscard]] std::string dump_of(int n, const char* title) const {
        return dump + "/" + std::to_string(n) + "-" + title + ".ppm";
    }
};

// -- tests ------------------------------------------------------------------------

void test_registry() {
    Fixture f;
    for (const char* g : {"wl_compositor", "wl_subcompositor", "wl_shm", "xdg_wm_base", "wl_seat",
                          "wl_output", "wl_data_device_manager", "zxdg_decoration_manager_v1"})
        check(f.globals.contains(g), (std::string{"global "} + g).c_str());
    f.sync();
    check(f.c->has("wl_shm", "format"), "wl_shm announces formats");
}

void test_toplevel_pixels() {
    Fixture f;
    const auto out = f.bind(WlOutput::iface, 4);
    ShmBuffer red(64, 48, 0x00ff0000);
    const auto buf = f.buffer(red, 64, 48);
    auto [s, xs, tl] = f.toplevel(buf, "red");
    check(f.c->has("wl_output", "done", out), "wl_output describes itself");
    check(f.c->has("wl_buffer", "release", buf), "buffer released after commit (copied)");
    int w = 0, h = 0;
    const auto px = ppm_pixel(f.dump_of(1, "red"), 10, 10, &w, &h);
    check(px && px->r == 255 && px->g == 0 && px->b == 0, "toplevel shows its buffer's pixels");
    check(w == 64 && h == 48, "window is the buffer's size");
    const auto enter = f.c->take("wl_surface", "enter", s);
    check(enter && enter->v[0] == out, "surface entered the output it shows on");
    check(f.c->has("wl_surface", "preferred_buffer_scale", s), "surface told the output's scale");
}

void test_subsurface_and_frame() {
    Fixture f;
    ShmBuffer blue(80, 60, 0x000000ff), green(20, 20, 0x0000ff00);
    const auto root_buf = f.buffer(blue, 80, 60);
    const auto child_buf = f.buffer(green, 20, 20);
    const auto child = f.surface();
    auto [s, xs, tl] = f.toplevel(root_buf, "tree");
    const auto ss = f.c->make(WlSubsurface::iface);
    f.c->req(f.sub, WlSubcompositor::Req::get_subsurface, wire::NewId{ss}, wire::Object{child}, wire::Object{s});
    f.c->req(ss, WlSubsurface::Req::set_position, 30, 20);
    f.c->req(child, WlSurface::Req::attach, wire::Object{child_buf}, 0, 0);
    f.c->req(child, WlSurface::Req::commit);       // synchronized: waits for the parent
    const auto cb = f.c->make(WlCallback::iface);
    f.c->req(s, WlSurface::Req::frame, wire::NewId{cb});
    f.c->req(s, WlSurface::Req::commit);
    check(pump(f.host->loop(), *f.c, [&] { return f.c->has("wl_callback", "done", cb); }), "frame callback fires");
    f.sync();
    const auto in = ppm_pixel(f.dump_of(1, "tree"), 35, 25);
    const auto out = ppm_pixel(f.dump_of(1, "tree"), 5, 5);
    check(in && in->g == 255 && in->b == 0, "subsurface drawn at its position, above the parent");
    check(out && out->b == 255 && out->g == 0, "parent visible around it");
}

void test_unconfigured_buffer_is_an_error() {
    Fixture f;
    ShmBuffer px(8, 8, 0);
    const auto buf = f.buffer(px, 8, 8);
    const auto s = f.surface();
    const auto xs = f.c->make(proto::XdgSurface::iface);
    f.c->req(f.wm, XdgWmBase::Req::get_xdg_surface, wire::NewId{xs}, wire::Object{s});
    const auto tl = f.c->make(XdgToplevel::iface);
    f.c->req(xs, proto::XdgSurface::Req::get_toplevel, wire::NewId{tl});
    f.c->req(s, WlSurface::Req::attach, wire::Object{buf}, 0, 0);
    f.c->req(s, WlSurface::Req::commit);
    const bool err = pump(f.host->loop(), *f.c, [&] { return f.c->has("wl_display", "error"); });
    const auto e = f.c->take("wl_display", "error");
    check(err && e && e->v[0] == xs &&
              e->v[1] == static_cast<std::int64_t>(proto::XdgSurface::Error::unconfigured_buffer),
          "buffer before configure: xdg_surface.unconfigured_buffer");
}

void test_bad_object_is_an_error() {
    Fixture f;
    f.c->req(999, 0);
    const bool err = pump(f.host->loop(), *f.c, [&] { return f.c->has("wl_display", "error"); });
    check(err, "request to a nonexistent object: wl_display.error");
}

void test_popup_placement() {
    Fixture f;
    ShmBuffer bg(200, 100, 0x00808080), menu(60, 30, 0x00ffffff);
    const auto bg_buf = f.buffer(bg, 200, 100);
    const auto menu_buf = f.buffer(menu, 60, 30);
    auto [s, xs, tl] = f.toplevel(bg_buf, "parent");
    const auto pos = f.c->make(XdgPositioner::iface);
    f.c->req(f.wm, XdgWmBase::Req::create_positioner, wire::NewId{pos});
    f.c->req(pos, XdgPositioner::Req::set_size, 60, 30);
    f.c->req(pos, XdgPositioner::Req::set_anchor_rect, 10, 10, 40, 20);
    f.c->req(pos, XdgPositioner::Req::set_anchor, XdgPositioner::Anchor::bottom_left);
    f.c->req(pos, XdgPositioner::Req::set_gravity, XdgPositioner::Gravity::bottom_right);
    const auto ps = f.surface();
    const auto pxs = f.c->make(proto::XdgSurface::iface);
    f.c->req(f.wm, XdgWmBase::Req::get_xdg_surface, wire::NewId{pxs}, wire::Object{ps});
    const auto popup = f.c->make(XdgPopup::iface);
    f.c->req(pxs, proto::XdgSurface::Req::get_popup, wire::NewId{popup}, wire::Object{xs}, wire::Object{pos});
    f.c->req(ps, WlSurface::Req::commit);
    pump(f.host->loop(), *f.c, [&] { return f.c->has("xdg_popup", "configure", popup); });
    const auto cfg = f.c->take("xdg_popup", "configure", popup);
    check(cfg && cfg->v[0] == 10 && cfg->v[1] == 30 && cfg->v[2] == 60 && cfg->v[3] == 30,
          "popup placed at the anchor's bottom-left, growing down-right");
    const auto pcfg = f.c->take("xdg_surface", "configure", pxs);
    f.c->req(pxs, proto::XdgSurface::Req::ack_configure, static_cast<std::uint32_t>(pcfg ? pcfg->v[0] : 0));
    f.c->req(ps, WlSurface::Req::attach, wire::Object{menu_buf}, 0, 0);
    f.c->req(ps, WlSurface::Req::commit);
    f.sync();
    const auto px = ppm_pixel(f.dump + "/2-.ppm", 5, 5);
    check(px && px->r == 255 && px->g == 255 && px->b == 255, "popup maps as its own window with its pixels");
    f.c->req(popup, XdgPopup::Req::destroy);
    f.c->req(pxs, proto::XdgSurface::Req::destroy);
    f.sync();
    check(!f.c->has("wl_display", "error"), "popup torn down cleanly");
}

void test_positioner_constraints() {
    using CA = XdgPositioner::ConstraintAdjustment;
    PositionerState p;
    p.size = {100, 50};
    p.anchor_rect = {10, 10, 20, 20};
    p.anchor = XdgPositioner::Anchor::bottom_left;
    p.gravity = XdgPositioner::Gravity::bottom_right;
    check(p.place(std::nullopt) == Rect{10, 30, 100, 50}, "unconstrained placement");
    p.adjust = CA::flip_y;
    check(p.place(Rect{0, 0, 300, 75}) == Rect{10, 30, 100, 50}, "flip_y not taken when the flipped rect doesn't fit either");
    p.adjust = CA::flip_y;
    check(p.place(Rect{0, -100, 300, 175}) == Rect{10, -40, 100, 50}, "flip_y above the anchor");
    p.adjust = CA::slide_y;
    check(p.place(Rect{0, 0, 300, 60}) == Rect{10, 10, 100, 50}, "slide_y back inside");
    p.adjust = CA::slide_x;
    check(p.place(Rect{0, 0, 80, 300}) == Rect{0, 30, 100, 50}, "slide_x keeps the left edge visible");
    p.adjust = CA::resize_x;
    check(p.place(Rect{0, 0, 60, 300}) == Rect{10, 30, 50, 50}, "resize_x shrinks to fit");
}

void test_decoration_policy() {
    Fixture f;
    const auto dm = f.bind(ZxdgDecorationManagerV1::iface, 1);
    const auto s = f.surface();
    const auto xs = f.c->make(proto::XdgSurface::iface);
    f.c->req(f.wm, XdgWmBase::Req::get_xdg_surface, wire::NewId{xs}, wire::Object{s});
    const auto tl = f.c->make(XdgToplevel::iface);
    f.c->req(xs, proto::XdgSurface::Req::get_toplevel, wire::NewId{tl});
    const auto deco = f.c->make(ZxdgToplevelDecorationV1::iface);
    f.c->req(dm, ZxdgDecorationManagerV1::Req::get_toplevel_decoration, wire::NewId{deco}, wire::Object{tl});
    f.c->req(s, WlSurface::Req::commit);
    pump(f.host->loop(), *f.c, [&] { return f.c->has("xdg_surface", "configure", xs); });
    const auto d = f.c->take("zxdg_toplevel_decoration_v1", "configure", deco);
    check(d && d->v[0] == static_cast<std::int64_t>(ZxdgToplevelDecorationV1::Mode::server_side),
          "no preference: native (server-side) decorations");
    f.c->req(deco, ZxdgToplevelDecorationV1::Req::set_mode, ZxdgToplevelDecorationV1::Mode::client_side);
    pump(f.host->loop(), *f.c, [&] { return f.c->has("zxdg_toplevel_decoration_v1", "configure", deco); });
    const auto d2 = f.c->take("zxdg_toplevel_decoration_v1", "configure", deco);
    check(d2 && d2->v[0] == static_cast<std::int64_t>(ZxdgToplevelDecorationV1::Mode::client_side),
          "a client that draws its own frame gets to");
}

// GTK's way of asking, which is not xdg-decoration: of the wl_surface, before
// it is a window.
void test_kde_decoration() {
    Fixture f;
    const auto dm = f.bind(OrgKdeKwinServerDecorationManager::iface, 1);
    f.sync();
    const auto def = f.c->take("org_kde_kwin_server_decoration_manager", "default_mode", dm);
    check(def && def->v[0] == 2, "windows are framed by us unless they say otherwise");
    const auto s = f.surface();
    const auto deco = f.c->make(OrgKdeKwinServerDecoration::iface);
    f.c->req(dm, OrgKdeKwinServerDecorationManager::Req::create, wire::NewId{deco}, wire::Object{s});
    f.sync();
    const auto first = f.c->take("org_kde_kwin_server_decoration", "mode", deco);
    check(first && first->v[0] == 2, "a new decoration starts as ours");
    f.c->req(deco, OrgKdeKwinServerDecoration::Req::request_mode, OrgKdeKwinServerDecoration::Mode::Client);
    f.sync();
    const auto own = f.c->take("org_kde_kwin_server_decoration", "mode", deco);
    check(own && own->v[0] == 1, "a window with a header bar of its own keeps it");
    check(!f.c->has("wl_display", "error"), "and nothing was refused");
}

// A layer surface (a launcher, a bar) is a window like any other.
void test_layer_shell() {
    ::setenv("LINUXITY_DISPLAY_PHONE", "400x800", 1);
    Fixture f;
    ::unsetenv("LINUXITY_DISPLAY_PHONE");
    ShmBuffer b(400, 40, 0x00112233);
    const auto buf = f.buffer(b, 400, 40);
    const auto shell = f.bind(ZwlrLayerShellV1::iface, 4);
    const auto s = f.surface();
    const auto l = f.c->make(ZwlrLayerSurfaceV1::iface);
    f.c->req(shell, ZwlrLayerShellV1::Req::get_layer_surface, wire::NewId{l}, wire::Object{s}, wire::Null{}, 2u, "launcher");
    f.c->req(l, ZwlrLayerSurfaceV1::Req::set_size, 0u, 40u);
    f.c->req(l, ZwlrLayerSurfaceV1::Req::set_anchor, 1u | 4u | 8u);
    f.c->req(s, WlSurface::Req::commit);
    f.sync();
    const auto c = f.c->take("zwlr_layer_surface_v1", "configure", l);
    check(c && c->v[1] == 400 && c->v[2] == 40, "a bar is asked to be as wide as the screen");
    f.c->req(l, ZwlrLayerSurfaceV1::Req::ack_configure, static_cast<std::uint32_t>(c ? c->v[0] : 0));
    f.c->req(s, WlSurface::Req::attach, wire::Object{buf}, 0, 0);
    f.c->req(s, WlSurface::Req::commit);
    f.sync();
    check(!f.log.presents.empty() && f.log.presents.back().rect.w == 400, "and shows");
    check(!f.c->has("wl_display", "error"), "and nothing was refused");
}

// A terminal's keystroke: only the damaged rows are copied, and the host is
// told exactly what changed.
void test_damage_only_copies() {
    Fixture f;
    ShmBuffer b(100, 80, 0x00000000);
    const auto buf = f.buffer(b, 100, 80);
    auto [s, xs, tl] = f.toplevel(buf, "term");
    const auto first = f.log.presents.back();
    check(first.damage == Rect{0, 0, 100, 80}, "the first frame is all new");
    // draw a glyph-sized cell, damage just it
    b.fill(10, 20, 8, 16, 0x00ffffff);
    b.fill(60, 60, 4, 4, 0x00ff0000);   // changed but NOT damaged: must not show
    f.c->req(s, WlSurface::Req::attach, wire::Object{buf}, 0, 0);
    f.c->req(s, WlSurface::Req::damage_buffer, 10, 20, 8, 16);
    f.c->req(s, WlSurface::Req::commit);
    f.sync();
    const auto p = f.log.presents.back();
    check(p.damage == Rect{10, 20, 8, 16}, "the host is told just the changed cell");
    check(p.generation > first.generation, "and that the content moved on");
    const auto cell = ppm_pixel(f.dump_of(1, "term"), 12, 25);
    const auto undamaged = ppm_pixel(f.dump_of(1, "term"), 61, 61);
    check(cell && cell->r == 255 && cell->g == 255, "the damaged cell shows");
    check(undamaged && undamaged->r == 0, "undamaged pixels keep the old frame (damage is what's copied)");
    // surface-coordinate damage at scale 2 becomes buffer pixels
    f.c->req(s, WlSurface::Req::set_buffer_scale, 2);
    f.c->req(s, WlSurface::Req::attach, wire::Object{buf}, 0, 0);
    f.c->req(s, WlSurface::Req::damage, 1, 2, 3, 4);
    f.c->req(s, WlSurface::Req::commit);
    f.sync();
    check(f.log.presents.back().damage == Rect{2, 4, 6, 8}, "wl_surface.damage scales to buffer pixels");
}

// The same to a host that copies for itself: from the app's own memory, which
// the app has back as soon as that is done, and never sooner.
void test_borrowed_pixels() {
    Fixture f;
    f.log.borrows = true;
    ShmBuffer a(100, 80, 0x00000000), b(100, 80, 0x00000000);
    const auto buf = f.buffer(a, 100, 80), buf2 = f.buffer(b, 100, 80);
    auto [s, xs, tl] = f.toplevel(buf, "term");
    f.c->take("wl_buffer", "release", buf);
    b.fill(10, 20, 8, 16, 0x00ffffff);
    f.c->req(s, WlSurface::Req::attach, wire::Object{buf2}, 0, 0);
    f.c->req(s, WlSurface::Req::damage_buffer, 10, 20, 8, 16);
    f.c->req(s, WlSurface::Req::commit);
    f.sync();
    const auto cell = ppm_pixel(f.dump_of(1, "term"), 12, 25);
    check(f.log.lent == 1 && cell && cell->r == 255, "a frame is copied once, from the app's memory");
    check(f.c->has("wl_buffer", "release", buf2), "which it has back");
    // two commits before we get to show either: both buffers come back, all damage shows
    a.fill(30, 30, 4, 4, 0x00ff0000);
    a.fill(50, 50, 4, 4, 0x00ff0000);
    b.fill(30, 30, 4, 4, 0x00ff0000);
    f.c->take("wl_buffer", "release", buf2);
    f.c->req(s, WlSurface::Req::attach, wire::Object{buf2}, 0, 0);
    f.c->req(s, WlSurface::Req::damage_buffer, 30, 30, 4, 4);
    f.c->req(s, WlSurface::Req::commit);
    f.c->req(s, WlSurface::Req::attach, wire::Object{buf}, 0, 0);
    f.c->req(s, WlSurface::Req::damage_buffer, 50, 50, 4, 4);
    f.c->req(s, WlSurface::Req::commit);
    f.sync();
    const auto one = ppm_pixel(f.dump_of(1, "term"), 31, 31), two = ppm_pixel(f.dump_of(1, "term"), 51, 51);
    check(one && one->r == 255 && two && two->r == 255, "two frames in one go: the changes of both show");
    check(f.c->has("wl_buffer", "release", buf) && f.c->has("wl_buffer", "release", buf2), "and both buffers are back");
    // the buffer is destroyed right after the commit
    f.c->req(s, WlSurface::Req::attach, wire::Object{buf2}, 0, 0);
    f.c->req(s, WlSurface::Req::damage_buffer, 0, 0, 100, 80);
    f.c->req(s, WlSurface::Req::commit);
    f.c->req(buf2, WlBuffer::Req::destroy);
    f.sync();
    const auto last = ppm_pixel(f.dump_of(1, "term"), 12, 25);
    check(last && last->r == 255 && !f.c->has("wl_display", "error"), "a buffer destroyed after its commit still shows");
}

// An app that draws for a while and then asks for its next frame gets one
// every refresh, not one a refresh after it asked.
void test_frame_pace() {
    Fixture f;
    ShmBuffer px(8, 8, 0);
    auto [s, xs, tl] = f.toplevel(f.buffer(px, 8, 8), "anim");
    double each = 0;
    // Some machines stand still for whole rounds; a wrong pace is wrong in all.
    for (int round = 0; round < 10 && (round == 0 || each >= 21); ++round) {
        std::vector<double> took;
        for (int k = 0; k < 21; ++k) {
            const auto t0 = std::chrono::steady_clock::now();
            const auto cb = f.c->make(WlCallback::iface);
            f.c->req(s, WlSurface::Req::frame, wire::NewId{cb});
            f.c->req(s, WlSurface::Req::commit);
            (void)pump(f.host->loop(), *f.c, [&] { return f.c->has("wl_callback", "done", cb); });
            const auto drawn = f.host->loop().every(std::chrono::milliseconds(8), [&] { f.host->loop().stop(); });
            f.host->loop().run();
            took.push_back(std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count());
        }
        // The quickest quarter: a busy machine makes frames late, never early, and
        // a refresh counted from when the last was drawn is 24.7 ms at its best.
        std::ranges::nth_element(took, took.begin() + 5);
        each = took[5];
    }
    std::printf("     an app that needs 8 ms a frame gets one every %.1f ms\n", each);
    check(each < 21, "an app that needs 8 ms a frame draws one a refresh");
}

void ack_first_configure(Fixture& f, wire::ObjectId s, wire::ObjectId xs) {
    f.c->req(s, WlSurface::Req::commit);
    pump(f.host->loop(), *f.c, [&] { return f.c->has("xdg_surface", "configure", xs); });
    const auto cfg = f.c->take("xdg_surface", "configure", xs);
    f.c->req(xs, proto::XdgSurface::Req::ack_configure, static_cast<std::uint32_t>(cfg ? cfg->v[0] : 0));
}

void test_viewport_and_single_pixel() {
    Fixture f;
    const auto vp = f.bind(WpViewporter::iface, 1);
    const auto spb = f.bind(WpSinglePixelBufferManagerV1::iface, 1);
    // a 2x2 buffer cropped to its bottom-right pixel, stretched to 40x30
    ShmBuffer b(2, 2, 0x000000ff);
    b.fill(1, 1, 1, 1, 0x0000ff00);
    const auto buf = f.buffer(b, 2, 2);
    const auto s = f.surface();
    const auto v = f.c->make(WpViewport::iface);
    f.c->req(vp, WpViewporter::Req::get_viewport, wire::NewId{v}, wire::Object{s});
    f.c->req(v, WpViewport::Req::set_source, wire::Fixed::from(1), wire::Fixed::from(1), wire::Fixed::from(1), wire::Fixed::from(1));
    f.c->req(v, WpViewport::Req::set_destination, 40, 30);
    const auto xs = f.c->make(proto::XdgSurface::iface);
    f.c->req(f.wm, XdgWmBase::Req::get_xdg_surface, wire::NewId{xs}, wire::Object{s});
    const auto tl = f.c->make(XdgToplevel::iface);
    f.c->req(xs, proto::XdgSurface::Req::get_toplevel, wire::NewId{tl});
    f.c->req(tl, XdgToplevel::Req::set_title, "vp");
    ack_first_configure(f, s, xs);
    f.c->req(s, WlSurface::Req::attach, wire::Object{buf}, 0, 0);
    f.c->req(s, WlSurface::Req::commit);
    f.sync();
    int w = 0, h = 0;
    const auto px = ppm_pixel(f.dump_of(1, "vp"), 20, 15, &w, &h);
    check(w == 40 && h == 30, "the viewport's destination is the surface size");
    check(px && px->g == 255 && px->b == 0, "only the cropped pixel shows, stretched");
    // a single-pixel buffer: a solid colour of any size, no memory
    const auto solid = f.c->make(WlBuffer::iface);
    f.c->req(spb, WpSinglePixelBufferManagerV1::Req::create_u32_rgba_buffer, wire::NewId{solid},
             0xffffffffu, 0u, 0u, 0xffffffffu);   // opaque red
    f.c->req(v, WpViewport::Req::set_source, wire::Fixed::from(-1), wire::Fixed::from(-1), wire::Fixed::from(-1), wire::Fixed::from(-1));
    f.c->req(s, WlSurface::Req::attach, wire::Object{solid}, 0, 0);
    f.c->req(s, WlSurface::Req::commit);
    f.sync();
    const auto red = ppm_pixel(f.dump_of(1, "vp"), 30, 25, &w, &h);
    check(w == 40 && h == 30 && red && red->r == 255 && red->g == 0, "a single-pixel buffer fills the viewport");
    check(!f.c->has("wl_display", "error"), "no protocol errors");
}

void test_fractional_scale() {
    Fixture f(1.5);
    (void)f.bind(WlOutput::iface, 4);
    const auto fsm = f.bind(WpFractionalScaleManagerV1::iface, 1);
    ShmBuffer b(30, 30, 0);
    const auto buf = f.buffer(b, 30, 30);
    const auto s = f.surface();
    const auto fs = f.c->make(WpFractionalScaleV1::iface);
    f.c->req(fsm, WpFractionalScaleManagerV1::Req::get_fractional_scale, wire::NewId{fs}, wire::Object{s});
    const auto xs = f.c->make(proto::XdgSurface::iface);
    f.c->req(f.wm, XdgWmBase::Req::get_xdg_surface, wire::NewId{xs}, wire::Object{s});
    const auto tl = f.c->make(XdgToplevel::iface);
    f.c->req(xs, proto::XdgSurface::Req::get_toplevel, wire::NewId{tl});
    ack_first_configure(f, s, xs);
    f.c->req(s, WlSurface::Req::attach, wire::Object{buf}, 0, 0);
    f.c->req(s, WlSurface::Req::commit);
    f.sync();
    const auto pref = f.c->take("wp_fractional_scale_v1", "preferred_scale", fs);
    check(pref && pref->v[0] == 180, "fractional_scale says 1.5 exactly (180/120)");
    const auto whole = f.c->take("wl_surface", "preferred_buffer_scale", s);
    check(whole && whole->v[0] == 2, "integer clients are told to round up (2)");
}

void test_cursor_shape_activation_bell() {
    Fixture f;
    const auto seat = f.bind(WlSeat::iface, 8);
    const auto csm = f.bind(WpCursorShapeManagerV1::iface, 1);
    const auto act = f.bind(XdgActivationV1::iface, 1);
    const auto bell = f.bind(XdgSystemBellV1::iface, 1);
    const auto ptr = f.c->make(WlPointer::iface);
    f.c->req(seat, WlSeat::Req::get_pointer, wire::NewId{ptr});
    ShmBuffer b(50, 50, 0);
    const auto buf = f.buffer(b, 50, 50);
    auto [s, xs, tl] = f.toplevel(buf, "cur");
    (void)xs; (void)tl;
    const auto dev = f.c->make(WpCursorShapeDeviceV1::iface);
    f.c->req(csm, WpCursorShapeManagerV1::Req::get_pointer, wire::NewId{dev}, wire::Object{ptr});
    auto windows = f.comp->windows();
    check(windows.size() == 1, "one window");
    windows[0]->host_pointer_motion(10, 10, 1);   // the pointer enters it
    f.sync();
    const auto enter = f.c->take("wl_pointer", "enter", ptr);
    check(enter.has_value(), "pointer entered");
    f.c->req(dev, WpCursorShapeDeviceV1::Req::set_shape, static_cast<std::uint32_t>(enter ? enter->v[0] : 0),
             WpCursorShapeDeviceV1::Shape::text);
    f.sync();
    check(f.log.cursor_shape == static_cast<std::uint32_t>(CursorShape::text), "cursor_shape: the platform's I-beam");
    // activation without user input behind it: attention, not focus
    const auto tok = f.c->make(XdgActivationTokenV1::iface);
    f.c->req(act, XdgActivationV1::Req::get_activation_token, wire::NewId{tok});
    f.c->req(tok, XdgActivationTokenV1::Req::commit);
    pump(f.host->loop(), *f.c, [&] { return f.c->has("xdg_activation_token_v1", "done", tok); });
    const auto done = f.c->take("xdg_activation_token_v1", "done", tok);
    check(done && !done->s[0].empty(), "a token is issued");
    const int acts = f.log.activations;
    f.c->req(act, XdgActivationV1::Req::activate, done ? done->s[0] : std::string{"x"}, wire::Object{s});
    f.sync();
    check(f.log.activations == acts && f.log.attention == 1, "no input serial: attention, not focus stealing");
    // with the serial of a click the user just made in it: focus
    windows[0]->host_pointer_button(PointerButton::left, true, 2);
    windows[0]->host_pointer_button(PointerButton::left, false, 3);
    f.sync();
    const auto press = f.c->take("wl_pointer", "button", ptr);
    const auto tok2 = f.c->make(XdgActivationTokenV1::iface);
    f.c->req(act, XdgActivationV1::Req::get_activation_token, wire::NewId{tok2});
    f.c->req(tok2, XdgActivationTokenV1::Req::set_serial, static_cast<std::uint32_t>(press ? press->v[0] : 0), wire::Object{seat});
    f.c->req(tok2, XdgActivationTokenV1::Req::commit);
    pump(f.host->loop(), *f.c, [&] { return f.c->has("xdg_activation_token_v1", "done", tok2); });
    const auto done2 = f.c->take("xdg_activation_token_v1", "done", tok2);
    f.c->req(act, XdgActivationV1::Req::activate, done2 ? done2->s[0] : std::string{"x"}, wire::Object{s});
    f.sync();
    check(f.log.activations == acts + 1, "with a fresh input serial: focus");
    f.c->req(bell, XdgSystemBellV1::Req::ring, wire::Null{});
    f.sync();
    check(f.log.bells == 1, "the bell rings the host's alert");
}

void test_text_input() {
    Fixture f;
    const auto seat = f.bind(WlSeat::iface, 8);
    const auto tim = f.bind(ZwpTextInputManagerV3::iface, 1);
    const auto kb = f.c->make(WlKeyboard::iface);
    f.c->req(seat, WlSeat::Req::get_keyboard, wire::NewId{kb});
    const auto ti = f.c->make(ZwpTextInputV3::iface);
    f.c->req(tim, ZwpTextInputManagerV3::Req::get_text_input, wire::NewId{ti}, wire::Object{seat});
    ShmBuffer b(80, 40, 0);
    const auto buf = f.buffer(b, 80, 40);
    (void)f.toplevel(buf, "ime");
    check(f.c->has("zwp_text_input_v3", "enter", ti), "text_input enters with the keyboard focus");
    f.c->req(ti, ZwpTextInputV3::Req::enable);
    f.c->req(ti, ZwpTextInputV3::Req::set_cursor_rectangle, 12, 8, 2, 16);
    f.c->req(ti, ZwpTextInputV3::Req::commit);
    f.sync();
    check(f.log.text_input && *f.log.text_input == Rect{12, 8, 2, 16}, "the host's IME is on, at the caret");
    f.log.sink->host_text_preedit("ni", 2, 2);
    f.log.sink->host_text_commit("\xe4\xbd\xa0");
    f.sync();
    const auto pre = f.c->take("zwp_text_input_v3", "preedit_string", ti);
    check(pre && pre->s[0] == "ni" && pre->v[0] == 2, "composition arrives as preedit");
    const auto commit = f.c->take("zwp_text_input_v3", "commit_string", ti);
    check(commit && commit->s[0] == "\xe4\xbd\xa0", "the chosen text arrives as commit_string");
    const auto done = f.c->take("zwp_text_input_v3", "done", ti);
    check(done && done->v[0] == 1, "done carries the client's commit count");
    f.c->req(ti, ZwpTextInputV3::Req::disable);
    f.c->req(ti, ZwpTextInputV3::Req::commit);
    f.sync();
    check(!f.log.text_input, "disabling turns the IME off");
}

void test_primary_selection() {
    Fixture f;
    const auto seat = f.bind(WlSeat::iface, 8);
    const auto psm = f.bind(ZwpPrimarySelectionDeviceManagerV1::iface, 1);
    const auto kb = f.c->make(WlKeyboard::iface);
    f.c->req(seat, WlSeat::Req::get_keyboard, wire::NewId{kb});
    ShmBuffer b(20, 20, 0);
    const auto buf = f.buffer(b, 20, 20);
    auto [s, xs, tl] = f.toplevel(buf, "psel");
    (void)xs; (void)tl;
    const auto dev = f.c->make(ZwpPrimarySelectionDeviceV1::iface);
    f.c->req(psm, ZwpPrimarySelectionDeviceManagerV1::Req::get_device, wire::NewId{dev}, wire::Object{seat});
    const auto src = f.c->make(ZwpPrimarySelectionSourceV1::iface);
    f.c->req(psm, ZwpPrimarySelectionDeviceManagerV1::Req::create_source, wire::NewId{src});
    f.c->req(src, ZwpPrimarySelectionSourceV1::Req::offer, "text/plain;charset=utf-8");
    f.c->req(dev, ZwpPrimarySelectionDeviceV1::Req::set_selection, wire::Object{src}, 1u);
    f.sync();
    (void)f.c->take("zwp_primary_selection_device_v1", "selection", dev);   // the empty one from get_device
    const auto sel = f.c->take("zwp_primary_selection_device_v1", "selection", dev);
    check(sel && sel->v[0] != 0, "the selection is offered back to the focused client");
    const auto offer = f.c->take("zwp_primary_selection_offer_v1", "offer");
    check(offer && offer->s[0] == "text/plain;charset=utf-8", "with its types");
}

// A GTK-style window: shadow margins around a geometry, title bar drawn by
// the app. On a host that frames windows itself, only the geometry shows
// and the app is told its edges are tiled (so it stops drawing shadows).
void test_native_frames() {
    Fixture f(0, true);
    ShmBuffer b(140, 120, 0x00000000);   // 20px transparent margins
    b.fill(20, 20, 100, 80, 0x00336699);
    const auto buf = f.buffer(b, 140, 120);
    const auto s = f.surface();
    const auto xs = f.c->make(proto::XdgSurface::iface);
    f.c->req(f.wm, XdgWmBase::Req::get_xdg_surface, wire::NewId{xs}, wire::Object{s});
    const auto tl = f.c->make(XdgToplevel::iface);
    f.c->req(xs, proto::XdgSurface::Req::get_toplevel, wire::NewId{tl});
    f.c->req(tl, XdgToplevel::Req::set_title, "csd");
    f.c->req(xs, proto::XdgSurface::Req::set_window_geometry, 20, 20, 100, 80);
    f.c->req(s, WlSurface::Req::commit);
    pump(f.host->loop(), *f.c, [&] { return f.c->has("xdg_surface", "configure", xs); });
    const auto cfg = f.c->take("xdg_toplevel", "configure", tl);
    // states array: tiled_left..bottom are 5..8
    bool tiled = false;
    if (cfg && cfg->a[0].size() >= 16) {
        std::vector<std::uint32_t> st(cfg->a[0].size() / 4);
        std::memcpy(st.data(), cfg->a[0].data(), cfg->a[0].size());
        tiled = std::count_if(st.begin(), st.end(), [](std::uint32_t v) { return v >= 5 && v <= 8; }) == 4;
    }
    check(tiled, "an app-drawn window is told all four edges are tiled");
    f.c->req(xs, proto::XdgSurface::Req::ack_configure, static_cast<std::uint32_t>(f.c->take("xdg_surface", "configure", xs)->v[0]));
    f.c->req(s, WlSurface::Req::attach, wire::Object{buf}, 0, 0);
    f.c->req(s, WlSurface::Req::commit);
    f.sync();
    int w = 0, h = 0;
    const auto px = ppm_pixel(f.dump_of(1, "csd"), 0, 0, &w, &h);
    check(w == 100 && h == 80, "the platform window shows just the geometry");
    check(px && px->b == 0x99, "starting at the geometry's corner, not the shadow margin");
}

// Dragging an edge: the host configures and waits; the client's new frame
// is presented before host_configure_and_wait returns.
void test_synchronized_resize() {
    Fixture f;
    ShmBuffer small(100, 80, 0x00ff0000), big(300, 200, 0x0000ff00);
    const auto b1 = f.buffer(small, 100, 80);
    const auto b2 = f.buffer(big, 300, 200);
    auto [s, xs, tl] = f.toplevel(b1, "rs");
    f.c->events.clear();
    std::atomic<bool> stop{false};
    std::thread app([&] {
        // the app: on a 300x200 configure, ack it and draw that size
        while (!stop) {
            f.c->poll();
            if (auto c = f.c->take("xdg_toplevel", "configure", tl); c && c->v[0] == 300) {
                auto x = f.c->take("xdg_surface", "configure", xs);
                while (!x) { f.c->poll(); x = f.c->take("xdg_surface", "configure", xs); }
                f.c->req(xs, proto::XdgSurface::Req::ack_configure, static_cast<std::uint32_t>(x->v[0]));
                f.c->req(s, WlSurface::Req::attach, wire::Object{b2}, 0, 0);
                f.c->req(s, WlSurface::Req::commit);
                return;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    });
    auto windows = f.comp->windows();
    WindowStates st;
    st.resizing = true;
    const std::size_t before = f.log.presents.size();
    windows[0]->host_configure_and_wait({300, 200}, st, std::chrono::milliseconds(2000));
    stop = true;
    app.join();
    check(f.log.presents.size() > before && f.log.presents.back().rect == Rect{0, 0, 300, 200},
          "the new size is on screen when the resize step returns");
}

// A request whose handler waits for the client (Cocoa's live resize:
// host_configure_and_wait pumps the client from inside the dispatch) while
// the client's next requests are ALREADY read into the same buffer. The
// compositor used to walk that buffer with a local cursor and erase it
// afterwards at every nesting level: the requests the inner pump ran were
// dispatched again by the outer one ("invalid new id"), and the erase hit
// freed memory once the buffer had grown -- the compositor died with
// "memory corruption of free block" as Firefox mapped its window.
void test_requests_dispatched_from_a_handler() {
    Fixture f;
    f.log.wait_on_configure = true;
    ShmBuffer small(100, 80, 0x00ff0000), big(1920, 1080, 0x0000ff00);
    const auto b1 = f.buffer(small, 100, 80);
    const auto b2 = f.buffer(big, 1920, 1080);
    auto [s, xs, tl] = f.toplevel(b1, "nest");
    f.c->events.clear();
    // The app answers the maximize configure from its own thread while the
    // compositor is still inside set_maximized's handler, waiting.
    std::atomic<bool> stop{false}, answered{false};
    std::thread app([&] {
        while (!stop) {
            f.c->poll();
            if (auto c = f.c->take("xdg_toplevel", "configure", tl); c && c->v[0] == 1920) {
                auto x = f.c->take("xdg_surface", "configure", xs);
                while (!x) { f.c->poll(); x = f.c->take("xdg_surface", "configure", xs); }
                f.c->req(xs, proto::XdgSurface::Req::ack_configure, static_cast<std::uint32_t>(x->v[0]));
                f.c->req(s, WlSurface::Req::attach, wire::Object{b2}, 0, 0);
                f.c->req(s, WlSurface::Req::commit);
                answered = true;
                return;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    });
    // One batch, already in the compositor's buffer when maximize waits:
    // maximize, then many requests after it -- enough bytes that the buffer
    // must grow when the inner pump appends the app's answer.
    std::vector<wire::ObjectId> cbs;
    f.c->req(tl, XdgToplevel::Req::set_maximized);
    for (int i = 0; i < 300; ++i) {
        cbs.push_back(f.c->make(WlCallback::iface));
        f.c->req(1, WlDisplay::Req::sync, wire::NewId{cbs.back()});
    }
    // the compositor runs; the client is the app thread's until it answered
    bool ok = false;
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    auto t = f.host->loop().every(std::chrono::milliseconds(1), [&] {
        if (answered) {
            f.c->poll();
            if (f.c->has("wl_callback", "done", cbs.back())) { ok = true; f.host->loop().stop(); }
        }
        if (std::chrono::steady_clock::now() > until) f.host->loop().stop();
    });
    f.host->loop().run();
    t.reset();
    stop = true;
    app.join();
    check(ok, "the compositor got through the batch");
    check(!f.c->has("wl_display", "error"), "no protocol error (nothing dispatched twice)");
    int done = 0;
    for (auto id : cbs) done += f.c->has("wl_callback", "done", id) ? 1 : 0;
    check(done == 300, "every request after the waiting one ran exactly once");
}

// With Command as Control, Cmd-C in a terminal is its copy (Ctrl+Shift+C),
// not an interrupt; elsewhere it stays Ctrl+C.
void test_terminal_shortcuts() {
    CompositorOptions o;
    o.command_is_control = true;
    Fixture f(0, false, o);
    const auto seat = f.bind(WlSeat::iface, 8);
    const auto kb = f.c->make(WlKeyboard::iface);
    f.c->req(seat, WlSeat::Req::get_keyboard, wire::NewId{kb});
    ShmBuffer b(40, 40, 0);
    const auto buf = f.buffer(b, 40, 40);
    auto [s, xs, tl] = f.toplevel(buf, "foot");
    auto mods_for_cmd_c = [&](const char* app_id) {
        f.c->req(tl, XdgToplevel::Req::set_app_id, app_id);
        f.sync();
        f.c->events.clear();
        Modifiers m;
        m.super = true;
        f.comp->host_modifiers(m);
        f.comp->host_key(46, true, 1);
        f.comp->host_key(46, false, 2);
        f.comp->host_modifiers({});
        f.sync();
        // the modifiers in force when the key went down
        std::int64_t depressed = -1;
        for (const auto& e : f.c->events) {
            if (e.iface == "wl_keyboard" && e.name == "modifiers") depressed = e.v[1];
            if (e.iface == "wl_keyboard" && e.name == "key") break;
        }
        return depressed;
    };
    check(mods_for_cmd_c("foot") == 5, "Cmd-C in foot arrives as Ctrl+Shift+C");
    check(mods_for_cmd_c("org.gnome.TextEditor") == 4, "Cmd-C in an editor arrives as Ctrl+C");
}

void test_keyboard_keymap() {
    Fixture f;
    const auto seat = f.bind(WlSeat::iface, 8);
    const auto kb = f.c->make(WlKeyboard::iface);
    f.c->req(seat, WlSeat::Req::get_keyboard, wire::NewId{kb});
    f.sync();
    check(f.c->has("wl_seat", "capabilities", seat), "seat capabilities");
    check(f.c->has("wl_keyboard", "keymap", kb), "keyboard gets an xkb keymap fd");
    check(f.c->has("wl_keyboard", "repeat_info", kb), "keyboard gets repeat info");
}

void test_touch() {
    Fixture f;
    f.log.touch = true;
    const auto seat = f.bind(WlSeat::iface, 8);
    f.sync();
    const auto caps = f.c->take("wl_seat", "capabilities", seat);
    check(caps && (caps->v[0] & 4), "a touch screen is announced");
    ShmBuffer b(80, 40, 0);
    auto [s, xs, tl] = f.toplevel(f.buffer(b, 80, 40), "touch");
    (void)xs; (void)tl;
    check(!f.log.window->host_takes_touch(), "an app that never asked for wl_touch takes no touch");
    const auto touch = f.c->make(WlTouch::iface);
    f.c->req(seat, WlSeat::Req::get_touch, wire::NewId{touch});
    f.sync();
    check(f.log.window->host_takes_touch(), "one that did does");
    f.log.window->host_touch_down(3, 10, 20, 100);
    f.log.window->host_touch_frame();
    f.log.window->host_touch_motion(3, 200, 21, 110);   // outside the window by now: still its finger
    f.log.window->host_touch_up(3, 120);
    f.log.window->host_touch_frame();
    f.sync();
    const auto d = f.c->take("wl_touch", "down", touch);
    check(d && d->v[2] == s && d->v[3] == 3 && d->v[4] == 10 * 256 && d->v[5] == 20 * 256, "down: surface, finger, place");
    const auto m = f.c->take("wl_touch", "motion", touch);
    check(m && m->v[2] == 200 * 256, "a finger keeps the surface it came down on");
    check(f.c->has("wl_touch", "up", touch), "up");
    check(f.c->take("wl_touch", "frame", touch) && f.c->take("wl_touch", "frame", touch) &&
              !f.c->has("wl_touch", "frame", touch), "one frame per batch");
    f.log.window->host_touch_down(1, 5, 5, 130);
    f.log.window->host_touch_cancel();
    f.sync();
    check(f.c->has("wl_touch", "cancel", touch), "cancel");
}

// Something dragged from one window to another, with the pointer and with a
// finger: what both ends hear, and that its picture is on screen meanwhile.
struct DragFixture : Fixture {
    ShmBuffer px_a{80, 40, 0x000000ff}, px_b{80, 40, 0x000000ff}, px_i{10, 10, 0x0000ff00};
    wire::ObjectId a{0}, b{0}, icon{0}, icon_buf{0}, dev{0}, mgr{0}, src{0};
    WindowSink *wa{nullptr}, *wb{nullptr};
    explicit DragFixture(bool touch = false) {
        log.touch = touch;
        const auto seat = bind(WlSeat::iface, 8);
        mgr = bind(WlDataDeviceManager::iface, 3);
        c->req(seat, WlSeat::Req::get_pointer, wire::NewId{c->make(WlPointer::iface)});
        if (touch) c->req(seat, WlSeat::Req::get_touch, wire::NewId{c->make(WlTouch::iface)});
        dev = c->make(WlDataDevice::iface);
        c->req(mgr, WlDataDeviceManager::Req::get_data_device, wire::NewId{dev}, wire::Object{seat});
        a = toplevel(buffer(px_a, 80, 40), "from")[0];
        wa = log.window;
        b = toplevel(buffer(px_b, 80, 40), "to")[0];
        wb = log.window;
        icon = surface();
        icon_buf = buffer(px_i, 10, 10);
        sync();
        c->events.clear();
    }
    void drag(std::uint32_t serial, bool with_source = true) {
        if (with_source) {
            src = c->make(WlDataSource::iface);
            c->req(mgr, WlDataDeviceManager::Req::create_data_source, wire::NewId{src});
            c->req(src, WlDataSource::Req::offer, "text/uri-list");
            c->req(src, WlDataSource::Req::set_actions, 3u);          // copy, move
        }
        c->req(dev, WlDataDevice::Req::start_drag, wire::Object{with_source ? src : 0}, wire::Object{a}, wire::Object{icon}, serial);
        c->req(icon, WlSurface::Req::attach, wire::Object{icon_buf}, 0, 0);
        c->req(icon, WlSurface::Req::commit);
        sync();
    }
    std::uint32_t press() {
        wa->host_pointer_motion(5, 5, 1);
        wa->host_pointer_button(PointerButton::left, true, 2);
        sync();
        return static_cast<std::uint32_t>(c->take("wl_pointer", "button")->v[0]);
    }
    // the offer that came with an enter of `on`
    wire::ObjectId entered(wire::ObjectId on) {
        while (const auto e = c->take("wl_data_device", "enter", dev))
            if (e->v[1] == on) return static_cast<wire::ObjectId>(e->v[4]);
        return 0;
    }
};

void test_drag_and_drop() {
    DragFixture f;
    f.drag(f.press());
    check(f.c->has("wl_pointer", "leave"), "a drag takes the pointer from the app");
    check(f.entered(f.a) != 0, "and is over the window it began in");
    f.wb->host_pointer_motion(30, 20, 3);
    f.sync();
    check(f.c->has("wl_data_device", "leave", f.dev), "gone to another window it leaves that");
    const auto offer = f.entered(f.b);
    check(offer != 0, "and enters the other, with an offer");
    const auto acts = f.c->take("wl_data_offer", "source_actions", offer);
    const auto mime = f.c->take("wl_data_offer", "offer", offer);
    check(acts && acts->v[0] == 3 && mime && mime->s[0] == "text/uri-list", "of what is dragged and what may be done with it");
    auto in = ppm_pixel(f.dump_of(2, "to"), 35, 25);
    auto out = ppm_pixel(f.dump_of(2, "to"), 25, 15);
    check(in && in->g == 255 && out && out->g == 0, "its picture is at the pointer, on the window it is over");
    in = ppm_pixel(f.dump_of(1, "from"), 8, 8);
    check(in && in->g == 0, "and no longer on the one it left");
    f.c->req(offer, WlDataOffer::Req::accept, 1u, "text/uri-list");
    f.c->req(offer, WlDataOffer::Req::set_actions, 3u, 1u);
    f.sync();
    const auto target = f.c->take("wl_data_source", "target", f.src);
    check(target && target->s[0] == "text/uri-list", "the source hears what is accepted");
    auto act = f.c->take("wl_data_source", "action", f.src);
    check(act && act->v[0] == 1 && f.c->take("wl_data_offer", "action", offer)->v[0] == 1, "and both what is to be done: the preferred, copy");
    f.log.sink->host_modifiers(Modifiers{.shift = true});
    f.sync();
    act = f.c->take("wl_data_source", "action", f.src);
    check(act && act->v[0] == 2, "Shift makes it a move");
    f.wb->host_pointer_button(PointerButton::left, false, 4);
    f.sync();
    check(f.c->has("wl_data_device", "drop", f.dev) && f.c->has("wl_data_source", "dnd_drop_performed", f.src), "let go, it is dropped");
    check(!f.c->has("wl_data_source", "cancelled", f.src) && !f.c->has("wl_pointer", "button"), "not cancelled, and no click");
    check(f.c->has("wl_pointer", "enter"), "the pointer is the app's again");
    int p[2];
    assert(::pipe(p) == 0);
    f.c->req(offer, WlDataOffer::Req::receive, "text/uri-list", wire::FdArg{p[1]});
    f.sync();
    ::close(p[0]);
    ::close(p[1]);
    check(f.c->has("wl_data_source", "send", f.src), "the data is asked of the source after the drop");
    f.c->req(offer, WlDataOffer::Req::finish);
    f.c->req(offer, WlDataOffer::Req::destroy);
    f.sync();
    check(f.c->has("wl_data_source", "dnd_finished", f.src) && !f.c->has("wl_data_source", "cancelled", f.src), "and told when that is done");
    in = ppm_pixel(f.dump_of(2, "to"), 35, 25);
    check(in && in->g == 0, "its picture is gone");
}

void test_drag_that_comes_to_nothing() {
    {
        DragFixture f;
        f.drag(f.press());
        f.wb->host_pointer_motion(30, 20, 3);
        f.sync();
        const auto offer = f.entered(f.b);
        f.c->req(offer, WlDataOffer::Req::accept, 1u, wire::Null{});
        f.sync();
        f.wb->host_pointer_button(PointerButton::left, false, 4);
        f.sync();
        check(f.c->has("wl_data_source", "cancelled", f.src) && !f.c->has("wl_data_device", "drop"), "let go where nobody accepts it: cancelled");
    }
    {
        // the app's answer and the drop cross
        DragFixture f;
        f.drag(f.press());
        f.wb->host_pointer_motion(30, 20, 3);
        f.wb->host_pointer_button(PointerButton::left, false, 4);
        f.sync();
        check(f.c->has("wl_data_source", "cancelled", f.src) && f.c->has("wl_data_device", "drop"), "let go before the app had answered: cancelled, and it hears of the drop");
        const auto offer = f.entered(f.b);
        f.c->req(offer, WlDataOffer::Req::accept, 1u, "text/uri-list");
        f.c->req(offer, WlDataOffer::Req::set_actions, 3u, 1u);
        f.c->req(offer, WlDataOffer::Req::finish);
        f.sync();
        check(!f.c->has("wl_display", "error"), "and is not to blame for finishing it");
    }
    {
        DragFixture f;
        f.drag(f.press());
        f.log.sink->host_key(1, true, 3);
        f.sync();
        check(f.c->has("wl_data_source", "cancelled", f.src) && f.c->has("wl_data_device", "leave"), "Escape cancels it");
    }
    {
        DragFixture f;
        f.drag(0);
        check(f.c->has("wl_data_source", "cancelled", f.src) && !f.c->has("wl_data_device", "enter"), "with nothing held down there is none");
    }
    {
        DragFixture f;
        f.drag(f.press());
        f.c->req(f.src, WlDataSource::Req::destroy);
        f.sync();
        check(f.c->has("wl_data_device", "leave"), "a source that goes away ends it");
        f.wb->host_pointer_motion(30, 20, 3);
        f.sync();
        check(!f.c->has("wl_error", "error") && !f.entered(f.b), "and nothing is dragged on");
    }
    {
        DragFixture f;
        f.drag(f.press(), false);
        f.wb->host_pointer_motion(30, 20, 3);
        f.sync();
        const auto first = f.c->take("wl_data_device", "enter", f.dev), then = f.c->take("wl_data_device", "enter", f.dev);
        check(first && then && then->v[1] == f.b && then->v[4] == 0, "without a source: the app's own windows, and no offer");
        f.wb->host_pointer_button(PointerButton::left, false, 4);
        f.sync();
        check(f.c->has("wl_data_device", "drop", f.dev), "and dropped there");
    }
}

void test_drag_by_finger() {
    DragFixture f{true};
    f.wa->host_touch_down(7, 5, 5, 1);
    f.wa->host_touch_frame();
    f.sync();
    f.drag(static_cast<std::uint32_t>(f.c->take("wl_touch", "down")->v[0]));
    f.wa->host_touch_motion(7, 40, 20, 2);
    f.sync();
    check(!f.c->has("wl_touch", "motion"), "a finger that drags is not the app's");
    const auto offer = f.entered(f.a);
    const auto m = f.c->take("wl_data_device", "motion", f.dev);
    check(offer && m && m->v[1] == 40 * 256, "but the drag's");
    f.c->req(offer, WlDataOffer::Req::accept, 1u, "text/uri-list");
    f.c->req(offer, WlDataOffer::Req::set_actions, 2u, 2u);
    f.sync();
    f.wa->host_touch_up(7, 3);
    f.wa->host_touch_frame();
    f.sync();
    check(f.c->has("wl_data_device", "drop", f.dev) && !f.c->has("wl_touch", "up"), "lifted, it drops");
}

void test_typing() {
    Fixture f;
    const auto seat = f.bind(WlSeat::iface, 8);
    const auto kb = f.c->make(WlKeyboard::iface);
    f.c->req(seat, WlSeat::Req::get_keyboard, wire::NewId{kb});
    ShmBuffer b(80, 40, 0);
    (void)f.toplevel(f.buffer(b, 80, 40), "typing");
    f.c->events.clear();
    f.log.sink->host_text_commit("aB\xc3\xa9");
    f.sync();
    std::vector<std::int64_t> codes, shift;
    std::int64_t mods = 0;
    bool map_before_key = false;
    for (const auto& e : f.c->events) {
        if (e.name == "modifiers") mods = e.v[1];
        if (e.name == "keymap") map_before_key = codes.size() == 2;
        if (e.name == "key" && e.v[3] == 1) { codes.push_back(e.v[2]); shift.push_back(mods & 1); }
    }
    check(codes == std::vector<std::int64_t>{30, 48, 183} && shift == std::vector<std::int64_t>{0, 1, 0},
          "with no text field, text arrives as keys, shifted where needed");
    check(map_before_key, "a character the layout lacks gets a key first");
    check(mods == 0, "and no modifier is left behind");
}

void test_typing_into_a_terminal() {
    Fixture f;
    const auto seat = f.bind(WlSeat::iface, 8);
    const auto tim = f.bind(ZwpTextInputManagerV3::iface, 1);
    const auto kb = f.c->make(WlKeyboard::iface);
    f.c->req(seat, WlSeat::Req::get_keyboard, wire::NewId{kb});
    const auto ti = f.c->make(ZwpTextInputV3::iface);
    f.c->req(tim, ZwpTextInputManagerV3::Req::get_text_input, wire::NewId{ti}, wire::Object{seat});
    ShmBuffer b(80, 40, 0);
    (void)f.toplevel(f.buffer(b, 80, 40), "term");
    f.c->req(ti, ZwpTextInputV3::Req::enable);
    f.c->req(ti, ZwpTextInputV3::Req::set_content_type, 0u, 13u);
    f.c->req(ti, ZwpTextInputV3::Req::commit);
    f.sync();
    f.c->events.clear();
    f.log.sink->host_text_commit("a");
    f.sync();
    check(f.c->has("wl_keyboard", "key", kb) && !f.c->has("zwp_text_input_v3", "commit_string", ti), "a terminal gets keys");
    f.log.sink->host_text_commit("\xe4\xbd\xa0");
    f.sync();
    check(f.c->has("zwp_text_input_v3", "commit_string", ti), "but what no key types is committed");
}

void test_dialog_and_hidden_frames() {
    Fixture f;
    ShmBuffer b(80, 40, 0);
    const auto buf = f.buffer(b, 80, 40);
    const auto main_win = f.toplevel(buf, "main");
    const auto s = f.surface();
    const auto xs = f.c->make(proto::XdgSurface::iface);
    f.c->req(f.wm, XdgWmBase::Req::get_xdg_surface, wire::NewId{xs}, wire::Object{s});
    const auto tl = f.c->make(XdgToplevel::iface);
    f.c->req(xs, proto::XdgSurface::Req::get_toplevel, wire::NewId{tl});
    f.c->req(tl, XdgToplevel::Req::set_parent, wire::Object{main_win[2]});
    f.c->req(s, WlSurface::Req::commit);
    f.sync();
    f.c->req(xs, proto::XdgSurface::Req::ack_configure, static_cast<std::uint32_t>(f.c->take("xdg_surface", "configure", xs)->v[0]));
    f.c->req(s, WlSurface::Req::attach, wire::Object{buf}, 0, 0);
    f.c->req(s, WlSurface::Req::commit);
    f.sync();
    check(f.log.dialogs == 1, "a window with a parent opens as its dialog");

    f.log.hidden = true;
    const auto cb = f.c->make(WlCallback::iface);
    f.c->req(main_win[0], WlSurface::Req::frame, wire::NewId{cb});
    f.c->req(main_win[0], WlSurface::Req::commit);
    check(!pump(f.host->loop(), *f.c, [&] { return f.c->has("wl_callback", "done", cb); }, 80), "out of sight, no frames");
    f.log.hidden = false;
    f.log.sink->host_windows_shown();
    check(pump(f.host->loop(), *f.c, [&] { return f.c->has("wl_callback", "done", cb); }), "back in sight, it goes on");
}

void test_gestures() {
    struct Sink final : GestureSink {
        std::string log;
        double x{0}, y{0}, scrolled{0}, zoom{1};
        void gesture_motion(double nx, double ny, std::uint32_t) override { x = nx; y = ny; }
        void gesture_button(PointerButton b, bool on, std::uint32_t) override {
            log += b == PointerButton::left ? 'L' : b == PointerButton::right ? 'R' : 'M';
            log += on ? '+' : '-';
        }
        void gesture_scroll(double, double dy, bool stop, std::uint32_t) override { scrolled += dy; if (stop) log += 's'; }
        void gesture_zoom(double f, double, double, double, double) override { zoom *= f; }
        void gesture_held() override { log += 'h'; }
        std::string take() { return std::exchange(log, {}); }
    };
    const auto loop = make_poll_loop();
    Sink s;
    Gestures g{*loop, s};
    g.set_bounds(400, 800);
    const auto wait_hold = [&] {
        const auto t = loop->every(std::chrono::milliseconds(560), [&] { loop->stop(); });
        loop->run();
    };
    const auto wait_click = [&] {
        const auto t = loop->every(std::chrono::milliseconds(30), [&] { loop->stop(); });
        loop->run();
        return s.take();
    };

    g.down(0, 50, 60, 0); g.up(0, 90);
    check(s.log == "L+" && wait_click() == "L+L-" && s.x == 50 && s.y == 60, "direct: a tap clicks where it is");
    g.down(0, 50, 60, 1000); g.move(0, 50, 100, 1020); g.move(0, 50, 130, 1040); g.up(0, 1200);
    check(s.take() == "s" && s.scrolled == 30, "direct: a drag scrolls, from where it plainly was one");
    g.down(0, 50, 60, 2000); wait_hold(); g.up(0, 2600);
    check(wait_click() == "hR+R-", "direct: a hold is a right click");
    g.down(0, 50, 60, 3000); wait_hold(); g.move(0, 90, 60, 3600); g.up(0, 3700);
    check(s.take() == "hL+L-" && s.x == 90, "direct: a hold, dragged, drags");

    g.set_mode(TouchMode::trackpad);
    const double x0 = g.x();
    g.down(0, 300, 300, 4000); g.move(0, 320, 300, 4020); g.move(0, 340, 300, 4040); g.up(0, 4050);
    check(s.take().empty() && g.x() > x0 + 20 && g.x() < 300, "trackpad: the cursor moves by, not to, the finger");
    g.down(0, 10, 10, 5000); g.up(0, 5050); g.down(0, 10, 10, 5150); g.move(0, 40, 10, 5170); g.up(0, 5200);
    check(s.take() == "L+L-L+L-", "trackpad: tap, then drag, drags");
    g.down(0, 10, 10, 6000); g.down(1, 60, 10, 6010); g.up(0, 6080); g.up(1, 6090);
    check(wait_click() == "R+R-", "two fingers tap: right click");
    g.down(0, 10, 10, 7000); g.down(1, 60, 10, 7010); g.move(1, 110, 10, 7050); g.move(1, 160, 10, 7060); g.up(0, 7070); g.up(1, 7080);
    check(s.take().empty() && s.zoom > 1.4, "two fingers apart: zoom");
    s.scrolled = 0;
    g.down(0, 10, 10, 8000); g.down(1, 60, 10, 8010);
    for (int k = 1; k <= 10; ++k) { g.move(0, 10, 10 + 4 * k, 8010 + 10 * k); g.move(1, 60, 10 + 4 * k, 8010 + 10 * k); }
    g.up(0, 8300); g.up(1, 8310);
    check(s.take() == "s" && s.scrolled > 25, "two fingers along: scroll");
}

void test_hold() {
    const auto loop = make_poll_loop();
    Hold h{*loop};
    int felt = 0;
    const auto down = [&](std::uint64_t opened) { h.down(50, 60, 0, opened, [&] { ++felt; }); };
    const auto wait = [&](int ms) {
        const auto t = loop->every(std::chrono::milliseconds(ms), [&] { loop->stop(); });
        loop->run();
    };
    down(3);
    check(!h.up(700, 3) && felt == 0, "an app's touch: a tap is only a tap");
    down(3); wait(700); h.move(53, 62);
    check(felt == 1 && h.up(700, 3), "an app's touch: held still, and lifted, is a right click");
    check(!h.up(700, 3), "... once");
    down(3); wait(700);
    check(!h.up(700, 4), "... not when the app opened a menu of its own");
    down(3); wait(700); h.move(80, 60);
    check(!h.up(700, 3), "... nor when it went on as a drag");
    felt = 0;
    down(3); h.move(80, 60); wait(700);
    check(felt == 0 && !h.up(700, 3), "... nor when it moved before");
    down(3); h.off(); wait(700);
    check(felt == 0 && !h.up(700, 3), "... nor with a second finger");
}

}  // namespace

int main() {
    test_touch();
    test_drag_and_drop();
    test_drag_that_comes_to_nothing();
    test_drag_by_finger();
    test_typing();
    test_typing_into_a_terminal();
    test_dialog_and_hidden_frames();
    test_gestures();
    test_hold();
    test_registry();
    test_borrowed_pixels();
    test_frame_pace();
    test_toplevel_pixels();
    test_subsurface_and_frame();
    test_unconfigured_buffer_is_an_error();
    test_bad_object_is_an_error();
    test_popup_placement();
    test_positioner_constraints();
    test_decoration_policy();
    test_kde_decoration();
    test_layer_shell();
    test_keyboard_keymap();
    test_damage_only_copies();
    test_viewport_and_single_pixel();
    test_fractional_scale();
    test_cursor_shape_activation_bell();
    test_text_input();
    test_primary_selection();
    test_native_frames();
    test_synchronized_resize();
    test_requests_dispatched_from_a_handler();
    test_terminal_shortcuts();
    std::printf("%s (%d failure%s)\n", g_failures ? "FAILED" : "PASSED", g_failures, g_failures == 1 ? "" : "s");
    return g_failures ? 1 : 0;
}
