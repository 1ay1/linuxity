// src/display/core/desktop.cpp -- what desktop programs expect of a desktop's
// compositor beyond windows:
//
//   wlr-layer-shell-v1             launchers, bars, notifications, wallpapers
//                                  (rofi, wofi, fuzzel, waybar, mako, swaybg)
//   ext/wlr-data-control-v1        clipboard managers, wl-copy without a window
//   wp-presentation-time           when a frame was shown (players, games)
//   relative-pointer, pointer-
//   constraints                    a pointer that is caught (games, 3D views)
//   xdg-foreign-v2                 a dialog of another program's window (portals)
//   xdg-dialog, xdg-toplevel-icon,
//   keyboard-shortcuts-inhibit,
//   pointer-gestures, ext-idle-
//   notify, alpha-modifier         accepted; the host has its own ways
#include "compositor.hpp"

#include <algorithm>
#include <chrono>
#include <ctime>
#include <map>

namespace lx::display {

using namespace proto;

namespace {

// One whose requests need no answer (its destructor is the server's business).
template <class I>
class Inert : public Object<I> {
public:
    using Object<I>::Object;
protected:
    void request(std::uint16_t, wire::Args&) override {}
};

// -- layer shell ------------------------------------------------------------------
//
// Here there is no desktop to be a layer of. Such a surface is a window like
// any other: alone on a phone it is a task of its own; with a window of the
// same program's on screen it still is. Its size is what it asks for, and all
// of the screen in the directions it is anchored at both edges.
class LayerSurface final : public Object<ZwlrLayerSurfaceV1>, public AppWindow {
public:
    LayerSurface(Client& c, std::uint32_t v, ObjectId id, Compositor& comp, std::shared_ptr<Surface> s, std::string name)
        : Object(c, v, id), AppWindow(comp, std::move(s)), name_(std::move(name)) {}

    [[nodiscard]] std::shared_ptr<AppWindow> window_self() override { return std::static_pointer_cast<LayerSurface>(shared_from_this()); }
    [[nodiscard]] bool window_alive() const override { return alive(); }
    [[nodiscard]] bool is_main() const override { return true; }
    [[nodiscard]] std::string_view app_name() const override { return name_; }
    void role_surface_gone() override { close_window(); }
    void host_close() override { send(ZwlrLayerSurfaceV1::Ev::closed); }
    void host_configure(Size size, WindowStates) override {
        if (size.w <= 0 || size.h <= 0 || size == room_) return;
        room_ = size;
        configure();
    }
    void role_commit() override {
        Surface* const s = surface();
        if (!s) return;
        want_ = pending_;
        if (!s->mapped_content()) {
            close_window();
            acked_ = false;
            const auto init = comp().host().initial_state(false);
            room_ = init ? init->size : screen();
            return configure();
        }
        if (!acked_) {
            post_error(ZwlrLayerSurfaceV1::Error::invalid_surface_state, "a buffer before the first configure");
            return;
        }
        if (window_) { configure(); return schedule_present(); }
        build_scene(scene_, scene_surfaces_);
        WindowSpec spec;
        spec.title = spec.app_id = name_;
        spec.decorations = Decorations::client;
        (void)open_window(spec);
    }
protected:
    void request(std::uint16_t op, wire::Args& a) override {
        using R = ZwlrLayerSurfaceV1::Req;
        switch (op) {
            case R::set_size: pending_.size = {std::clamp(a.i(0), 0, 16384), std::clamp(a.i(1), 0, 16384)}; break;
            case R::set_anchor: pending_.anchor = a.u(0); break;
            case R::ack_configure: acked_ = true; break;
            case R::get_popup:
                if (auto p = client().get<Popup>(a.obj(0))) p->set_parent(window_self());
                break;
            default: break;
        }
    }
    void on_destroy() override {
        close_window();
        if (Surface* s = surface()) s->clear_role_impl(this);
    }
private:
    struct Want { Size size; std::uint32_t anchor{0}; };
    [[nodiscard]] Size screen() const {
        return comp_->outputs().empty() ? Size{1280, 800} : Size{comp_->outputs()[0].logical.w, comp_->outputs()[0].logical.h};
    }
    void configure() {
        using A = ZwlrLayerSurfaceV1::Anchor;
        Size s = want_.size;
        if (s.w == 0 || (want_.anchor & (A::left | A::right)) == (A::left | A::right)) s.w = room_.w;
        if (s.h == 0) s.h = room_.h;
        s = {std::min(s.w, room_.w), std::min(s.h, room_.h)};
        if (s == told_ && acked_) return;
        told_ = s;
        send(ZwlrLayerSurfaceV1::Ev::configure, comp().server().next_serial(), static_cast<std::uint32_t>(s.w), static_cast<std::uint32_t>(s.h));
    }
    std::string name_;
    Want pending_, want_;
    Size room_, told_;
    bool acked_{false};
};

class LayerShell final : public Object<ZwlrLayerShellV1> {
public:
    LayerShell(Client& c, std::uint32_t v, ObjectId id, Compositor& comp) : Object(c, v, id), comp_(&comp) {}
protected:
    void request(std::uint16_t op, wire::Args& a) override {
        if (op != ZwlrLayerShellV1::Req::get_layer_surface) return;
        auto s = client().get<Surface>(a.obj(1));
        auto l = client().create<LayerSurface>(a.new_id(0), version(), *comp_, s, std::string{a.str(4)});
        if (l && s) (void)s->set_role("zwlr_layer_surface_v1", l.get(), *this, static_cast<std::uint32_t>(ZwlrLayerShellV1::Error::role));
    }
private:
    Compositor* comp_;
};

// -- data control ---------------------------------------------------------------------
//
// The clipboard for programs with no window. Two protocols, one shape: the
// first is what the second was before it was everybody's.
template <class SourceI>
class ControlSource final : public Object<SourceI>, public SelectionSource {
public:
    ControlSource(Client& c, std::uint32_t v, ObjectId id, Seat& s) : Object<SourceI>(c, v, id), seat_(&s) {}
    void send_to(std::string_view mime, wire::Fd fd) override { this->send(SourceI::Ev::send, mime, wire::FdArg{fd.get()}); }
    void cancelled() override { this->send(SourceI::Ev::cancelled); }
    [[nodiscard]] bool live() const override { return this->alive(); }
    [[nodiscard]] Client* from() const override { return &this->client(); }
protected:
    void request(std::uint16_t op, wire::Args& a) override { if (op == SourceI::Req::offer) mimes.emplace_back(a.str(0)); }
    void on_destroy() override { seat_->source_gone(this); }
private:
    Seat* seat_;
};

template <class OfferI>
class ControlOffer final : public Object<OfferI> {
public:
    ControlOffer(Client& c, std::uint32_t v, ObjectId id, Seat& s) : Object<OfferI>(c, v, id), seat_(&s) {}
protected:
    void request(std::uint16_t op, wire::Args& a) override {
        if (op == OfferI::Req::receive) seat_->read_selection(a.str(0), a.take_fd(1));
    }
private:
    Seat* seat_;
};

struct ControlDevices {
    std::vector<std::pair<std::weak_ptr<Resource>, std::function<void()>>> all;
};

template <class DeviceI, class SourceI, class OfferI>
class ControlDevice final : public Object<DeviceI> {
public:
    ControlDevice(Client& c, std::uint32_t v, ObjectId id, Seat& s) : Object<DeviceI>(c, v, id), seat_(&s) {}
    void offer() {
        const auto mimes = seat_->selection_mimes();
        if (mimes.empty()) { this->send(DeviceI::Ev::selection, wire::Null{}); return; }
        auto o = this->client().template create_server_side<ControlOffer<OfferI>>(this->version(), *seat_);
        this->send(DeviceI::Ev::data_offer, wire::NewId{o->id()});
        for (const auto& m : mimes) o->send(OfferI::Ev::offer, m);
        this->send(DeviceI::Ev::selection, wire::Object{o->id()});
    }
protected:
    void request(std::uint16_t op, wire::Args& a) override {
        if (op == DeviceI::Req::set_selection)
            seat_->set_selection(a.obj(0) ? this->client().template get<ControlSource<SourceI>>(a.obj(0)) : nullptr);
    }
private:
    Seat* seat_;
};

template <class ManagerI, class DeviceI, class SourceI, class OfferI>
class ControlManager final : public Object<ManagerI> {
public:
    ControlManager(Client& c, std::uint32_t v, ObjectId id, Seat& s, std::shared_ptr<ControlDevices> d)
        : Object<ManagerI>(c, v, id), seat_(&s), devices_(std::move(d)) {}
protected:
    void request(std::uint16_t op, wire::Args& a) override {
        if (op == ManagerI::Req::create_data_source) {
            (void)this->client().template create<ControlSource<SourceI>>(a.new_id(0), this->version(), *seat_);
        } else if (op == ManagerI::Req::get_data_device) {
            auto d = this->client().template create<ControlDevice<DeviceI, SourceI, OfferI>>(a.new_id(0), this->version(), *seat_);
            if (!d) return;
            devices_->all.push_back({d, [w = std::weak_ptr{d}] { if (auto x = w.lock(); x && x->alive()) x->offer(); }});
            d->offer();
        }
    }
private:
    Seat* seat_;
    std::shared_ptr<ControlDevices> devices_;
};

// -- presentation time -------------------------------------------------------------------

using Feedback = Inert<WpPresentationFeedback>;

class Presentation final : public Object<WpPresentation> {
public:
    Presentation(Client& c, std::uint32_t v, ObjectId id, Compositor& comp) : Object(c, v, id), comp_(&comp) {}
protected:
    void request(std::uint16_t op, wire::Args& a) override {
        if (op != WpPresentation::Req::feedback) return;
        auto f = client().create<Feedback>(a.new_id(1), version());
        if (!f) return;
        // with the next refresh, which is when what was just committed shows
        comp_->after_frame([weak = std::weak_ptr{f}, comp = comp_] {
            auto fb = weak.lock();
            if (!fb || !fb->alive()) return;
            timespec now{};
            ::clock_gettime(CLOCK_MONOTONIC, &now);
            for (const auto& o : comp->output_resources(fb->client(), 0)) fb->send(WpPresentationFeedback::Ev::sync_output, wire::Object{o->id()});
            const std::int32_t mhz = comp->outputs().empty() ? 60000 : std::max(1000, comp->outputs()[0].refresh_mhz);
            const auto s = static_cast<std::uint64_t>(now.tv_sec);
            fb->send(WpPresentationFeedback::Ev::presented, static_cast<std::uint32_t>(s >> 32), static_cast<std::uint32_t>(s),
                     static_cast<std::uint32_t>(now.tv_nsec), static_cast<std::uint32_t>(1'000'000'000'000LL / mhz), 0u, 0u,
                     static_cast<std::uint32_t>(WpPresentationFeedback::Kind::vsync));
            fb->destroy();
        });
    }
private:
    Compositor* comp_;
};

// -- a caught pointer ----------------------------------------------------------------------

struct Caught {
    std::vector<std::weak_ptr<Resource>> relative;
    std::map<const Client*, std::weak_ptr<Resource>> locks;
};

using RelativePointer = Inert<ZwpRelativePointerV1>;
class RelativeManager final : public Object<ZwpRelativePointerManagerV1> {
public:
    RelativeManager(Client& c, std::uint32_t v, ObjectId id, std::shared_ptr<Caught> k) : Object(c, v, id), k_(std::move(k)) {}
protected:
    void request(std::uint16_t op, wire::Args& a) override {
        if (op != ZwpRelativePointerManagerV1::Req::get_relative_pointer) return;
        if (auto p = client().create<RelativePointer>(a.new_id(0), version())) k_->relative.push_back(p);
    }
private:
    std::shared_ptr<Caught> k_;
};

// Locked: the app wants to hear of motion, not of a place. The host's pointer
// goes on as ever (a phone has none to hold), the app is sent only the way it
// went; so it is told at once that it has the lock.
using Locked = Inert<ZwpLockedPointerV1>;
using Confined = Inert<ZwpConfinedPointerV1>;
class Constraints final : public Object<ZwpPointerConstraintsV1> {
public:
    Constraints(Client& c, std::uint32_t v, ObjectId id, std::shared_ptr<Caught> k) : Object(c, v, id), k_(std::move(k)) {}
protected:
    void request(std::uint16_t op, wire::Args& a) override {
        if (op == ZwpPointerConstraintsV1::Req::lock_pointer) {
            if (auto l = client().create<Locked>(a.new_id(0), version())) {
                k_->locks[&client()] = l;
                l->send(ZwpLockedPointerV1::Ev::locked);
            }
        } else if (op == ZwpPointerConstraintsV1::Req::confine_pointer) {
            if (auto l = client().create<Confined>(a.new_id(0), version())) l->send(ZwpConfinedPointerV1::Ev::confined);
        }
    }
private:
    std::shared_ptr<Caught> k_;
};

// -- windows across programs --------------------------------------------------------------------

struct Handles { std::map<std::string, std::weak_ptr<Surface>> all; std::uint64_t next{1}; };

class Exported final : public Inert<ZxdgExportedV2> {
public:
    Exported(Client& c, std::uint32_t v, ObjectId id, std::shared_ptr<Handles> h, std::string name)
        : Inert(c, v, id), handles_(std::move(h)), name_(std::move(name)) {}
protected:
    void on_destroy() override { handles_->all.erase(name_); }
private:
    std::shared_ptr<Handles> handles_;
    std::string name_;
};
class Exporter final : public Object<ZxdgExporterV2> {
public:
    Exporter(Client& c, std::uint32_t v, ObjectId id, std::shared_ptr<Handles> h) : Object(c, v, id), handles_(std::move(h)) {}
protected:
    void request(std::uint16_t op, wire::Args& a) override {
        if (op != ZxdgExporterV2::Req::export_toplevel) return;
        const std::string name = "lx-" + std::to_string(handles_->next++);
        handles_->all[name] = client().get<Surface>(a.obj(1));
        if (auto e = client().create<Exported>(a.new_id(0), version(), handles_, name)) e->send(ZxdgExportedV2::Ev::handle, name);
    }
private:
    std::shared_ptr<Handles> handles_;
};
class Imported final : public Object<ZxdgImportedV2> {
public:
    Imported(Client& c, std::uint32_t v, ObjectId id, Compositor& comp, std::weak_ptr<Surface> of)
        : Object(c, v, id), comp_(&comp), of_(std::move(of)) {}
protected:
    void request(std::uint16_t op, wire::Args& a) override {
        if (op != ZxdgImportedV2::Req::set_parent_of) return;
        auto s = client().get<Surface>(a.obj(0));
        if (Toplevel* t = s && s->role() ? s->role()->role_toplevel() : nullptr) t->set_transient_for(of_);
    }
private:
    Compositor* comp_;
    std::weak_ptr<Surface> of_;
};
class Importer final : public Object<ZxdgImporterV2> {
public:
    Importer(Client& c, std::uint32_t v, ObjectId id, Compositor& comp, std::shared_ptr<Handles> h)
        : Object(c, v, id), comp_(&comp), handles_(std::move(h)) {}
protected:
    void request(std::uint16_t op, wire::Args& a) override {
        if (op != ZxdgImporterV2::Req::import_toplevel) return;
        const auto it = handles_->all.find(std::string{a.str(1)});
        const auto of = it == handles_->all.end() ? std::weak_ptr<Surface>{} : it->second;
        if (auto i = client().create<Imported>(a.new_id(0), version(), *comp_, of); i && of.expired()) i->send(ZxdgImportedV2::Ev::destroyed);
    }
private:
    Compositor* comp_;
    std::shared_ptr<Handles> handles_;
};

// -- said, and that is all ------------------------------------------------------------------------
//
// A manager of objects that need no answers.
template <class I, class... Made>
class Maker final : public Object<I> {
public:
    using Make = void (*)(Client&, std::uint32_t v, std::uint16_t op, wire::Args&);
    Maker(Client& c, std::uint32_t v, ObjectId id, Make m) : Object<I>(c, v, id), make_(m) {}
protected:
    void request(std::uint16_t op, wire::Args& a) override { make_(this->client(), this->version(), op, a); }
private:
    Make make_;
};
template <class I>
void add_maker(Server& s, std::uint32_t v, typename Maker<I>::Make m) {
    s.add_global<I>(v, [m](Client& c, std::uint32_t ver, ObjectId id) { (void)c.create<Maker<I>>(id, ver, m); });
}

}  // namespace

void bind_desktop_globals(Compositor& comp);
void bind_desktop_globals(Compositor& comp) {
    Server& s = comp.server();
    s.add_global<ZwlrLayerShellV1>(4, [&comp](Client& c, std::uint32_t v, ObjectId id) { (void)c.create<LayerShell>(id, v, comp); });

    auto devices = std::make_shared<ControlDevices>();
    comp.seat().add_selection_listener([devices](const SelectionSource*) {
        std::erase_if(devices->all, [](const auto& d) { return d.first.expired(); });
        for (const auto& d : devices->all) d.second();
    });
    s.add_global<ExtDataControlManagerV1>(1, [&comp, devices](Client& c, std::uint32_t v, ObjectId id) {
        (void)c.create<ControlManager<ExtDataControlManagerV1, ExtDataControlDeviceV1, ExtDataControlSourceV1, ExtDataControlOfferV1>>(id, v, comp.seat(), devices);
    });
    s.add_global<ZwlrDataControlManagerV1>(1, [&comp, devices](Client& c, std::uint32_t v, ObjectId id) {
        (void)c.create<ControlManager<ZwlrDataControlManagerV1, ZwlrDataControlDeviceV1, ZwlrDataControlSourceV1, ZwlrDataControlOfferV1>>(id, v, comp.seat(), devices);
    });

    s.add_global<WpPresentation>(1, [&comp](Client& c, std::uint32_t v, ObjectId id) {
        if (auto p = c.create<Presentation>(id, v, comp)) p->send(WpPresentation::Ev::clock_id, static_cast<std::uint32_t>(CLOCK_MONOTONIC));
    });

    auto caught = std::make_shared<Caught>();
    comp.seat().on_relative_motion = [caught](Client& to, double dx, double dy, std::uint32_t t) {
        std::erase_if(caught->relative, [](const auto& w) { return w.expired(); });
        for (const auto& w : caught->relative)
            if (auto p = w.lock(); p && p->alive() && &p->client() == &to) {
                const auto us = std::uint64_t{t} * 1000;
                p->send(ZwpRelativePointerV1::Ev::relative_motion, static_cast<std::uint32_t>(us >> 32), static_cast<std::uint32_t>(us),
                        wire::Fixed::from(dx), wire::Fixed::from(dy), wire::Fixed::from(dx), wire::Fixed::from(dy));
            }
        const auto l = caught->locks.find(&to);
        if (l == caught->locks.end()) return false;
        const auto lock = l->second.lock();
        if (lock && lock->alive()) return true;
        caught->locks.erase(l);
        return false;
    };
    s.add_global<ZwpRelativePointerManagerV1>(1, [caught](Client& c, std::uint32_t v, ObjectId id) { (void)c.create<RelativeManager>(id, v, caught); });
    s.add_global<ZwpPointerConstraintsV1>(1, [caught](Client& c, std::uint32_t v, ObjectId id) { (void)c.create<Constraints>(id, v, caught); });

    auto handles = std::make_shared<Handles>();
    s.add_global<ZxdgExporterV2>(1, [handles](Client& c, std::uint32_t v, ObjectId id) { (void)c.create<Exporter>(id, v, handles); });
    s.add_global<ZxdgImporterV2>(1, [&comp, handles](Client& c, std::uint32_t v, ObjectId id) { (void)c.create<Importer>(id, v, comp, handles); });

    add_maker<XdgWmDialogV1>(s, 1, [](Client& c, std::uint32_t v, std::uint16_t op, wire::Args& a) {
        if (op == XdgWmDialogV1::Req::get_xdg_dialog) (void)c.create<Inert<XdgDialogV1>>(a.new_id(0), v);
    });
    s.add_global<XdgToplevelIconManagerV1>(1, [](Client& c, std::uint32_t v, ObjectId id) {
        auto m = c.create<Maker<XdgToplevelIconManagerV1>>(id, v, [](Client& k, std::uint32_t ver, std::uint16_t op, wire::Args& a) {
            if (op == XdgToplevelIconManagerV1::Req::create_icon) (void)k.create<Inert<XdgToplevelIconV1>>(a.new_id(0), ver);
        });
        if (m) m->send(XdgToplevelIconManagerV1::Ev::done);
    });
    add_maker<ZwpKeyboardShortcutsInhibitManagerV1>(s, 1, [](Client& c, std::uint32_t v, std::uint16_t op, wire::Args& a) {
        if (op != ZwpKeyboardShortcutsInhibitManagerV1::Req::inhibit_shortcuts) return;
        if (auto i = c.create<Inert<ZwpKeyboardShortcutsInhibitorV1>>(a.new_id(0), v)) i->send(ZwpKeyboardShortcutsInhibitorV1::Ev::active);
    });
    add_maker<ZwpPointerGesturesV1>(s, 3, [](Client& c, std::uint32_t v, std::uint16_t op, wire::Args& a) {
        using R = ZwpPointerGesturesV1::Req;
        if (op == R::get_swipe_gesture) (void)c.create<Inert<ZwpPointerGestureSwipeV1>>(a.new_id(0), v);
        else if (op == R::get_pinch_gesture) (void)c.create<Inert<ZwpPointerGesturePinchV1>>(a.new_id(0), v);
        else if (op == R::get_hold_gesture) (void)c.create<Inert<ZwpPointerGestureHoldV1>>(a.new_id(0), v);
    });
    add_maker<ExtIdleNotifierV1>(s, 2, [](Client& c, std::uint32_t v, std::uint16_t op, wire::Args& a) {
        using R = ExtIdleNotifierV1::Req;
        if (op == R::get_idle_notification || op == R::get_input_idle_notification) (void)c.create<Inert<ExtIdleNotificationV1>>(a.new_id(0), v);
    });
}

}  // namespace lx::display
