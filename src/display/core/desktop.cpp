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

// surface.cpp's: a wl_region (0: none, which is all there is)
std::optional<Region> region_of(Client& c, ObjectId id);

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
// The parts of a desktop: panels, launchers, wallpapers. On a host that has a
// desktop (Host::has_desktop) they are laid out here, on the first screen: at
// the edges they are anchored to, clear of the zones others keep for
// themselves, and windows are left the rest. On one that has none (a phone, a
// Mac, whose desktop is its own) such a surface is a window like any other. Its
// size is then what it asks for, and all of the screen where it leaves that open.
class LayerSurface;
struct Layers {
    Compositor* comp;
    std::vector<LayerSurface*> all;          // in the order they came
    Rect room{};
    void arrange();
    [[nodiscard]] Rect screen() const { return comp->outputs().empty() ? Rect{0, 0, 1280, 800} : comp->outputs()[0].logical; }
};

class LayerSurface final : public Object<ZwlrLayerSurfaceV1>, public AppWindow {
    using A = ZwlrLayerSurfaceV1::Anchor;
    using E = ZwlrLayerSurfaceV1::Error;
public:
    LayerSurface(Client& c, std::uint32_t v, ObjectId id, Compositor& comp, std::shared_ptr<Surface> s, std::string name,
                 std::uint32_t layer, std::shared_ptr<Layers> in)
        : Object(c, v, id), AppWindow(comp, std::move(s)), name_(std::move(name)), layers_(std::move(in)) {
        pending_.layer = want_.layer = static_cast<LayerPlace::Layer>(layer);
    }

    [[nodiscard]] std::shared_ptr<AppWindow> window_self() override { return std::static_pointer_cast<LayerSurface>(shared_from_this()); }
    [[nodiscard]] bool window_alive() const override { return alive(); }
    [[nodiscard]] bool is_main() const override { return true; }
    [[nodiscard]] std::string_view app_name() const override { return name_; }
    void role_surface_gone() override { gone(); }
    void host_close() override { send(ZwlrLayerSurfaceV1::Ev::closed); }
    void host_configure(Size size, WindowStates) override {
        if (comp_->host().has_desktop() || size.w <= 0 || size.h <= 0 || size == room_) return;
        room_ = size;
        configure(sized());
    }
    void host_focus(bool on) override {
        focused_ = on;
        if (want_.keyboard != LayerPlace::Keyboard::none || !on) AppWindow::host_focus(on);
    }
    void role_commit() override {
        Surface* const s = surface();
        if (!s) return;
        const bool typed = want_.keyboard != LayerPlace::Keyboard::none;
        want_ = pending_;
        if ((want_.size.w == 0 && !across()) || (want_.size.h == 0 && !along()))
            return post_error(E::invalid_size, "no size, and not anchored to both edges");
        if (!s->mapped_content()) {
            close_window();
            acked_ = false;
            told_ = {-1, -1};
            if (!in_) { layers_->all.push_back(this); in_ = true; }
            const auto init = comp_->host().initial_state(false);
            room_ = init ? init->size : layers_->screen().size();
        } else if (!acked_) {
            return post_error(E::invalid_surface_state, "a buffer before the first configure");
        }
        if (comp_->host().has_desktop()) layers_->arrange();
        else configure(sized());
        if (!s->mapped_content()) return;
        if (window_) {
            if (typed != (want_.keyboard != LayerPlace::Keyboard::none) && focused_) AppWindow::host_focus(!typed);
            return schedule_present();
        }
        build_scene(scene_, scene_surfaces_);
        WindowSpec spec;
        spec.title = spec.app_id = name_;
        spec.decorations = Decorations::client;
        if (comp_->host().has_desktop()) spec.layer = place_;
        if (open_window(spec) && comp_->host().has_desktop()) layers_->arrange();      // (its zone counts from now on)
    }

    // -- for Layers
    [[nodiscard]] bool across() const noexcept { return (want_.anchor & (A::left | A::right)) == (A::left | A::right); }
    [[nodiscard]] bool along() const noexcept { return (want_.anchor & (A::top | A::bottom)) == (A::top | A::bottom); }
    [[nodiscard]] std::int32_t zone() const noexcept { return want_.zone; }
    [[nodiscard]] LayerPlace::Layer layer() const noexcept { return want_.layer; }
    // Its rectangle in `b`, and what its zone leaves of `room`.
    void lay(const Rect& b, Rect& room) {
        const auto axis = [](std::int32_t at, std::int32_t len, std::int32_t want, bool low, bool high, std::int32_t ml, std::int32_t mh) {
            if (want == 0) return std::pair{at + ml, std::max(1, len - ml - mh)};
            if (low == high) return std::pair{at + (len - want) / 2, want};
            return std::pair{low ? at + ml : at + len - want - mh, want};
        };
        const auto& w = want_;
        const auto [x, cx] = axis(b.x, b.w, w.size.w, w.anchor & A::left, w.anchor & A::right, w.left, w.right);
        const auto [y, cy] = axis(b.y, b.h, w.size.h, w.anchor & A::top, w.anchor & A::bottom, w.top, w.bottom);
        if (window_ && w.zone > 0) {
            const bool h = across() || !(w.anchor & (A::left | A::right)), v = along() || !(w.anchor & (A::top | A::bottom));
            if (h && !v) {
                const std::int32_t n = std::min(w.zone + (w.anchor & A::top ? w.top : w.bottom), room.h);
                if (w.anchor & A::top) room.y += n;
                room.h -= n;
            } else if (v && !h) {
                const std::int32_t n = std::min(w.zone + (w.anchor & A::left ? w.left : w.right), room.w);
                if (w.anchor & A::left) room.x += n;
                room.w -= n;
            }
        }
        const LayerPlace p{w.layer, w.keyboard, {x, y, cx, cy}};
        if (p != place_) {
            place_ = p;
            if (window_) window_->place_layer(p);
        }
        configure({cx, cy});
    }
protected:
    void request(std::uint16_t op, wire::Args& a) override {
        using R = ZwlrLayerSurfaceV1::Req;
        switch (op) {
            case R::set_size:
                if (a.u(0) > 16384 || a.u(1) > 16384) return post_error(E::invalid_size, "too large");
                pending_.size = {static_cast<std::int32_t>(a.u(0)), static_cast<std::int32_t>(a.u(1))};
                break;
            case R::set_anchor:
                if (a.u(0) > 15) return post_error(E::invalid_anchor, "no such edge");
                pending_.anchor = a.u(0);
                break;
            case R::set_exclusive_zone: pending_.zone = std::min(a.i(0), 16384); break;
            case R::set_margin:
                pending_.top = a.i(0);
                pending_.right = a.i(1);
                pending_.bottom = a.i(2);
                pending_.left = a.i(3);
                break;
            case R::set_keyboard_interactivity:
                if (a.u(0) > (version() >= 4 ? 2u : 1u)) return post_error(E::invalid_keyboard_interactivity, "no such interactivity");
                pending_.keyboard = static_cast<LayerPlace::Keyboard>(a.u(0));
                break;
            case R::set_layer:
                if (a.u(0) > 3) return post_error(E::invalid_surface_state, "no such layer");
                pending_.layer = static_cast<LayerPlace::Layer>(a.u(0));
                break;
            case R::ack_configure: {
                const auto it = std::ranges::find(sent_, a.u(0));
                if (it == sent_.end()) return post_error(E::invalid_surface_state, "no configure waits for this ack");
                sent_.erase(sent_.begin(), std::next(it));
                acked_ = true;
                break;
            }
            case R::get_popup:
                if (auto p = client().get<Popup>(a.obj(0))) p->set_parent(window_self());
                break;
            default: break;
        }
    }
    void on_destroy() override {
        gone();
        if (Surface* s = surface()) s->clear_role_impl(this);
    }
private:
    struct Want {
        Size size;
        std::uint32_t anchor{0};
        std::int32_t zone{0}, top{0}, right{0}, bottom{0}, left{0};
        LayerPlace::Layer layer{LayerPlace::Layer::top};
        LayerPlace::Keyboard keyboard{LayerPlace::Keyboard::none};
    };
    void gone() {
        close_window();
        if (!std::exchange(in_, false)) return;
        std::erase(layers_->all, this);
        layers_->arrange();
    }
    [[nodiscard]] Size sized() const {
        return {std::min(want_.size.w ? want_.size.w : room_.w, room_.w), std::min(want_.size.h ? want_.size.h : room_.h, room_.h)};
    }
    void configure(Size s) {
        if (s == told_) return;
        told_ = s;
        sent_.push_back(comp_->server().next_serial());
        send(ZwlrLayerSurfaceV1::Ev::configure, sent_.back(), static_cast<std::uint32_t>(s.w), static_cast<std::uint32_t>(s.h));
    }
    std::string name_;
    std::shared_ptr<Layers> layers_;
    Want pending_, want_;
    LayerPlace place_;
    Size room_, told_{-1, -1};
    std::vector<std::uint32_t> sent_;
    bool acked_{false}, in_{false}, focused_{false};
};

// Those that keep a zone for themselves first, from the top layer down; then the
// others in what is left (or, with a zone of -1, on all of the screen).
void Layers::arrange() {
    if (!comp->host().has_desktop()) return;
    const Rect all_of_it = screen();
    Rect left = all_of_it;
    for (const bool zoned : {true, false})
        for (int l = 3; l >= 0; --l)
            for (LayerSurface* s : std::vector(all))
                if (static_cast<int>(s->layer()) == l && (s->zone() > 0) == zoned) s->lay(s->zone() < 0 ? all_of_it : left, left);
    if (left == room) return;
    room = left;
    comp->host().set_room_for_windows(room);
}

class LayerShell final : public Object<ZwlrLayerShellV1> {
public:
    LayerShell(Client& c, std::uint32_t v, ObjectId id, Compositor& comp, std::shared_ptr<Layers> l)
        : Object(c, v, id), comp_(&comp), layers_(std::move(l)) {}
protected:
    void request(std::uint16_t op, wire::Args& a) override {
        if (op != ZwlrLayerShellV1::Req::get_layer_surface) return;
        auto s = client().get<Surface>(a.obj(1));
        if (a.u(3) > 3) return post_error(ZwlrLayerShellV1::Error::invalid_layer, "no such layer");
        auto l = client().create<LayerSurface>(a.new_id(0), version(), *comp_, s, std::string{a.str(4)}, a.u(3), layers_);
        if (!l || !s) return;
        if (!s->set_role("zwlr_layer_surface_v1", l.get(), *this, static_cast<std::uint32_t>(ZwlrLayerShellV1::Error::role))) return;
        if (s->has_buffer()) post_error(ZwlrLayerShellV1::Error::already_constructed, "the surface has a buffer");
    }
private:
    Compositor* comp_;
    std::shared_ptr<Layers> layers_;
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
    // False: it is, or was, a selection already.
    [[nodiscard]] bool use() { return !std::exchange(used_, true); }
protected:
    void request(std::uint16_t op, wire::Args& a) override {
        if (op != SourceI::Req::offer) return;
        if (used_) return this->post_error(SourceI::Error::invalid_offer, "it is a selection already");
        mimes.emplace_back(a.str(0));
    }
    void on_destroy() override {
        seat_->source_gone(this);
        seat_->primary_gone(this);
    }
private:
    Seat* seat_;
    bool used_{false};
};

template <class OfferI>
class ControlOffer final : public Object<OfferI> {
public:
    ControlOffer(Client& c, std::uint32_t v, ObjectId id, Seat& s, bool primary) : Object<OfferI>(c, v, id), seat_(&s), primary_(primary) {}
protected:
    void request(std::uint16_t op, wire::Args& a) override {
        if (op != OfferI::Req::receive) return;
        auto fd = a.take_fd(1);
        if (!primary_) seat_->read_selection(a.str(0), std::move(fd));
        else if (auto s = seat_->primary()) s->send_to(a.str(0), std::move(fd));
    }
private:
    Seat* seat_;
    bool primary_;
};

struct ControlDevices {
    std::vector<std::pair<std::weak_ptr<Resource>, std::function<void(bool primary)>>> all;
    void offer(bool primary) {
        std::erase_if(all, [](const auto& d) { return d.first.expired(); });
        for (const auto& d : all) d.second(primary);
    }
};

template <class DeviceI, class SourceI, class OfferI>
class ControlDevice final : public Object<DeviceI> {
public:
    ControlDevice(Client& c, std::uint32_t v, ObjectId id, Seat& s) : Object<DeviceI>(c, v, id), seat_(&s) {}
    void offer(bool primary) {
        if (primary && this->version() < DeviceI::iface.events[DeviceI::Ev::primary_selection].since) return;
        const auto say = primary ? DeviceI::Ev::primary_selection : DeviceI::Ev::selection;
        const auto marked = primary ? seat_->primary() : nullptr;
        const auto mimes = primary ? (marked ? marked->mimes : std::vector<std::string>{}) : seat_->selection_mimes();
        if (mimes.empty()) { this->send(say, wire::Null{}); return; }
        auto o = this->client().template create_server_side<ControlOffer<OfferI>>(this->version(), *seat_, primary);
        this->send(DeviceI::Ev::data_offer, wire::NewId{o->id()});
        for (const auto& m : mimes) o->send(OfferI::Ev::offer, m);
        this->send(say, wire::Object{o->id()});
    }
protected:
    void request(std::uint16_t op, wire::Args& a) override {
        if (op != DeviceI::Req::set_selection && op != DeviceI::Req::set_primary_selection) return;
        auto src = a.obj(0) ? this->client().template get<ControlSource<SourceI>>(a.obj(0)) : nullptr;
        if (src && !src->use()) return this->post_error(DeviceI::Error::used_source, "the source was used before");
        if (op == DeviceI::Req::set_selection) seat_->set_selection(src);
        else seat_->set_primary(src);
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
            devices_->all.push_back({d, [w = std::weak_ptr{d}](bool primary) { if (auto x = w.lock(); x && x->alive()) x->offer(primary); }});
            d->offer(false);
            d->offer(true);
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
//
// An app may keep the pointer on a surface: locked (it hears of motion, not of
// a place) or confined to a region of it. It has it while the pointer is there
// and the window is the one with the keyboard; it is told when that begins and
// when it ends, for good if it asked for one time only.
class Constraint : public Resource {
public:
    using Resource::Resource;
    std::weak_ptr<Surface> on;
    std::optional<Region> region;
    bool locks{false}, once{false}, active{false}, over{false};
    virtual void tell(bool active) = 0;
};
struct Caught {
    Seat* seat;
    std::vector<std::weak_ptr<Resource>> relative;
    std::vector<std::weak_ptr<Constraint>> constraints;
    bool looking{false};

    void look() {
        if (looking) return;            // (what is done here has the pointer looked for again)
        looking = true;
        std::erase_if(constraints, [](const auto& w) { auto c = w.lock(); return !c || !c->alive(); });
        Surface* const at = seat->pointer_focus();
        Surface* const keys = seat->keyboard_focus();
        const auto [x, y] = seat->pointer_at();
        for (const auto& w : std::vector(constraints)) {
            const auto c = w.lock();
            const auto s = c ? c->on.lock() : nullptr;
            if (!c || c->over) continue;
            const bool here = s && s->alive() && s.get() == at && keys && keys->root() == at->root();
            if (c->active == here || (here && c->region && !c->region->contains(x, y))) continue;
            c->active = here;
            c->over = !here && c->once;
            if (here) seat->hold_pointer(Seat::Hold{s, c->locks, c->region});
            else seat->hold_pointer(std::nullopt);
            c->tell(here);
        }
        looking = false;
    }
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

template <class I>
class Kept final : public Constraint {
public:
    Kept(Client& c, std::uint32_t v, ObjectId id, std::shared_ptr<Caught> k) : Constraint(c, I::iface, v, id), k_(std::move(k)) {}
    void tell(bool now) override { send(now ? std::uint16_t{0} : std::uint16_t{1}); }       // (locked, unlocked; confined, unconfined)
protected:
    void request(std::uint16_t op, wire::Args& a) override {
        if (op != I::Req::set_region) return;
        region = region_of(client(), a.obj(0));
        if (active) k_->seat->hold_pointer(Seat::Hold{on, locks, region});
    }
    void on_destroy() override {
        if (active) k_->seat->hold_pointer(std::nullopt);
        active = false;
    }
private:
    std::shared_ptr<Caught> k_;
};
class Constraints final : public Object<ZwpPointerConstraintsV1> {
public:
    Constraints(Client& c, std::uint32_t v, ObjectId id, std::shared_ptr<Caught> k) : Object(c, v, id), k_(std::move(k)) {}
protected:
    void request(std::uint16_t op, wire::Args& a) override {
        using R = ZwpPointerConstraintsV1::Req;
        if (op != R::lock_pointer && op != R::confine_pointer) return;
        const auto s = client().get<Surface>(a.obj(1));
        for (const auto& w : k_->constraints)
            if (auto c = w.lock(); c && c->alive() && !c->over && s && c->on.lock() == s)
                return post_error(ZwpPointerConstraintsV1::Error::already_constrained, "the pointer is kept on this surface already");
        std::shared_ptr<Constraint> c;
        if (op == R::lock_pointer) c = client().create<Kept<ZwpLockedPointerV1>>(a.new_id(0), version(), k_);
        else c = client().create<Kept<ZwpConfinedPointerV1>>(a.new_id(0), version(), k_);
        if (!c) return;
        c->on = s;
        c->locks = op == R::lock_pointer;
        c->region = region_of(client(), a.obj(3));
        c->once = a.u(4) == static_cast<std::uint32_t>(ZwpPointerConstraintsV1::Lifetime::oneshot);
        k_->constraints.push_back(c);
        k_->look();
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
    auto layers = std::make_shared<Layers>(&comp);
    s.add_global<ZwlrLayerShellV1>(4, [&comp, layers](Client& c, std::uint32_t v, ObjectId id) { (void)c.create<LayerShell>(id, v, comp, layers); });
    comp.add_outputs_listener([layers] { layers->arrange(); });

    auto devices = std::make_shared<ControlDevices>();
    comp.seat().add_selection_listener([devices](const SelectionSource*) { devices->offer(false); });
    comp.seat().add_primary_listener([devices] { devices->offer(true); });
    s.add_global<ExtDataControlManagerV1>(1, [&comp, devices](Client& c, std::uint32_t v, ObjectId id) {
        (void)c.create<ControlManager<ExtDataControlManagerV1, ExtDataControlDeviceV1, ExtDataControlSourceV1, ExtDataControlOfferV1>>(id, v, comp.seat(), devices);
    });
    s.add_global<ZwlrDataControlManagerV1>(2, [&comp, devices](Client& c, std::uint32_t v, ObjectId id) {
        (void)c.create<ControlManager<ZwlrDataControlManagerV1, ZwlrDataControlDeviceV1, ZwlrDataControlSourceV1, ZwlrDataControlOfferV1>>(id, v, comp.seat(), devices);
    });

    s.add_global<WpPresentation>(1, [&comp](Client& c, std::uint32_t v, ObjectId id) {
        if (auto p = c.create<Presentation>(id, v, comp)) p->send(WpPresentation::Ev::clock_id, static_cast<std::uint32_t>(CLOCK_MONOTONIC));
    });

    auto caught = std::make_shared<Caught>(&comp.seat());
    comp.seat().on_relative_motion = [caught](Client& to, double dx, double dy, std::uint32_t t) {
        std::erase_if(caught->relative, [](const auto& w) { return w.expired(); });
        for (const auto& w : caught->relative)
            if (auto p = w.lock(); p && p->alive() && &p->client() == &to) {
                const auto us = std::uint64_t{t} * 1000;
                p->send(ZwpRelativePointerV1::Ev::relative_motion, static_cast<std::uint32_t>(us >> 32), static_cast<std::uint32_t>(us),
                        wire::Fixed::from(dx), wire::Fixed::from(dy), wire::Fixed::from(dx), wire::Fixed::from(dy));
            }
        // (into the region of one that waits for it to come there)
        if (std::ranges::any_of(caught->constraints, [](const auto& w) { auto c = w.lock(); return c && c->region && !c->active; })) caught->look();
    };
    comp.seat().on_pointer_focus = [caught] { caught->look(); };
    comp.seat().add_focus_listener([caught](Surface*, Surface*) { caught->look(); });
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
