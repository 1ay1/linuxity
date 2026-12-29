// src/display/core/data_device.cpp -- wl_data_device: the clipboard, bridged
// to the host's, and drag and drop between the apps' windows.
//
// A drag takes the pointer (or the finger it began with) away from every app
// until it ends: they hear wl_data_device's enter, motion, leave and drop
// instead. Its picture is drawn with the window it is over, as one more layer
// on top (AppWindow::present_scene), so no host has anything to do for it;
// one with windows side by side says which of them a point is in
// (HostWindow::under).
#include "compositor.hpp"
#include "fd_io.hpp"

#include <algorithm>
#include <bit>
#include <cmath>
#include <unistd.h>

#include <fcntl.h>

namespace lx::display {

using namespace proto;

namespace {

constexpr std::string_view kTextMimes[] = {"text/plain;charset=utf-8", "text/plain", "UTF8_STRING", "TEXT", "STRING"};
[[nodiscard]] bool is_text_mime(std::string_view m) {
    return std::find(std::begin(kTextMimes), std::end(kTextMimes), m) != std::end(kTextMimes);
}

using Action = WlDataDeviceManager::DndAction;
constexpr std::uint32_t kEveryAction = Action::copy | Action::move | Action::ask;

}  // namespace

// -- objects ------------------------------------------------------------------

class DataSource final : public Object<WlDataSource>, public SelectionSource {
public:
    DataSource(Client& c, std::uint32_t v, ObjectId id, Seat& s) : Object(c, v, id), seat_(&s) {}
    void send_to(std::string_view mime, wire::Fd fd) override { send(WlDataSource::Ev::send, mime, wire::FdArg{fd.get()}); }
    void cancelled() override { send(WlDataSource::Ev::cancelled); }
    [[nodiscard]] bool live() const override { return alive(); }
    [[nodiscard]] Client* from() const override { return &client(); }
    // what may be done with what is dragged (before v3 it is only ever copied)
    [[nodiscard]] std::uint32_t actions() const noexcept { return version() >= 3 ? actions_ : +Action::copy; }
    // The drag came to nothing. (An app of before v3 does not expect to hear.)
    void undropped() { if (version() >= 3) cancelled(); }
protected:
    void request(std::uint16_t op, wire::Args& a) override {
        if (op == WlDataSource::Req::offer) {
            mimes.emplace_back(a.str(0));
        } else if (op == WlDataSource::Req::set_actions) {
            if (a.u(0) & ~kEveryAction) return post_error(WlDataSource::Error::invalid_action_mask, "no such action");
            actions_ = a.u(0);
        }
    }
    void on_destroy() override { seat_->source_gone(this); }
private:
    Seat* seat_;
    std::uint32_t actions_{0};
};

// What a drag's source and the app it is over have agreed on. It outlives the
// drag: the data is fetched, and the end of that told, after the drop.
struct Transfer {
    std::weak_ptr<DataSource> source;
    std::vector<std::weak_ptr<DataOffer>> offers;     // one for each data device of the app
    std::uint32_t source_actions{0};
    std::uint32_t actions{0}, preferred{0};           // the app's
    std::uint32_t wish{0};                            // the user's: a modifier held
    std::uint32_t action{0};                          // what it is to be
    bool accepted{false}, over{true}, dropped{false}, finished{false};
    bool answered{false};                             // the app said anything to it at all

    [[nodiscard]] std::shared_ptr<DataSource> from() const {
        auto s = source.lock();
        return s && s->alive() ? s : nullptr;
    }
    void negotiate();
};

class DataOffer final : public Object<WlDataOffer> {
public:
    DataOffer(Client& c, std::uint32_t v, ObjectId id, std::weak_ptr<SelectionSource> src,
              std::shared_ptr<const std::string> host_text, std::shared_ptr<Transfer> drag = nullptr)
        : Object(c, v, id), source_(std::move(src)), host_text_(std::move(host_text)), drag_(std::move(drag)) {}
protected:
    void request(std::uint16_t op, wire::Args& a) override {
        switch (op) {
            case WlDataOffer::Req::receive: {
                auto fd = a.take_fd(1);
                if (host_text_) {
                    write_all(client().server().loop(), std::move(fd), *host_text_);
                } else if (auto s = source_.lock(); s && s->live()) {
                    s->send_to(a.str(0), std::move(fd));
                }
                break;
            }
            case WlDataOffer::Req::accept:
                if (!drag_ || !drag_->over || drag_->dropped) break;
                drag_->answered = true;
                drag_->accepted = a.opt_str(1).has_value();
                if (auto s = drag_->from()) {
                    if (drag_->accepted) s->send(WlDataSource::Ev::target, a.str(1));
                    else s->send(WlDataSource::Ev::target, wire::Null{});
                }
                break;
            case WlDataOffer::Req::set_actions: {
                const std::uint32_t mask = a.u(0), one = a.u(1);
                if (!drag_) return post_error(WlDataOffer::Error::invalid_offer, "not a drag's");
                if (mask & ~kEveryAction) return post_error(WlDataOffer::Error::invalid_action_mask, "no such action");
                if (one && (!std::has_single_bit(one) || !(one & mask)))
                    return post_error(WlDataOffer::Error::invalid_action, "the preferred action is one of those offered");
                // (after the drop only the answer to "ask" is still open)
                if (!drag_->over || (drag_->dropped && drag_->action != Action::ask)) break;
                drag_->answered = true;
                drag_->actions = mask;
                drag_->preferred = one;
                drag_->negotiate();
                break;
            }
            case WlDataOffer::Req::finish:
                // (dropped before it had answered: it could not know that it came too late)
                if (drag_ && !drag_->over && !drag_->dropped) break;
                if (!drag_ || !drag_->dropped || drag_->finished || !drag_->accepted ||
                    drag_->action == Action::none || drag_->action == Action::ask)
                    return post_error(WlDataOffer::Error::invalid_finish, "nothing was dropped to finish");
                drag_->finished = true;
                if (auto s = drag_->from()) s->send(WlDataSource::Ev::dnd_finished);
                break;
            default: break;
        }
    }
    void on_destroy() override {
        if (!drag_) return;
        std::erase_if(drag_->offers, [this](const auto& w) { auto o = w.lock(); return !o || o.get() == this; });
        if (!drag_->dropped || drag_->finished || !drag_->offers.empty()) return;
        drag_->finished = true;
        if (auto s = drag_->from()) {
            if (version() >= 3) s->undropped();                 // it never said it was done
            else s->send(WlDataSource::Ev::dnd_finished);       // and could not have
        }
    }
private:
    std::weak_ptr<SelectionSource> source_;
    std::shared_ptr<const std::string> host_text_;
    std::shared_ptr<Transfer> drag_;
};

void Transfer::negotiate() {
    const std::uint32_t both = actions & source_actions;
    const std::uint32_t now = wish & both ? wish & both : preferred & both ? preferred & both : both & (~both + 1);
    if (now == action) return;
    action = now;
    for (const auto& w : offers)
        if (auto o = w.lock()) o->send(WlDataOffer::Ev::action, action);
    if (auto s = from()) s->send(WlDataSource::Ev::action, action);
}

class DataDevice final : public Object<WlDataDevice> {
public:
    DataDevice(Client& c, std::uint32_t v, ObjectId id, Seat& s) : Object(c, v, id), seat_(&s) {}
    void offer(const std::shared_ptr<SelectionSource>& src, const std::shared_ptr<const std::string>& host_text,
               const std::vector<std::string>& mimes) {
        if (!src && !host_text) { send(WlDataDevice::Ev::selection, wire::Null{}); return; }
        auto o = announce(mimes, src, host_text);
        send(WlDataDevice::Ev::selection, wire::Object{o->id()});
    }
    void drag_enter(std::uint32_t serial, Surface& s, double x, double y, const std::shared_ptr<Transfer>& t) {
        const auto src = t ? t->from() : nullptr;
        if (!src) {
            send(WlDataDevice::Ev::enter, serial, wire::Object{s.id()}, wire::Fixed::from(x), wire::Fixed::from(y), wire::Null{});
            return;
        }
        auto o = announce(src->mimes, src, nullptr, t);
        t->offers.push_back(o);
        if (o->version() < 3) t->actions = Action::copy;
        o->send(WlDataOffer::Ev::source_actions, t->source_actions);
        send(WlDataDevice::Ev::enter, serial, wire::Object{s.id()}, wire::Fixed::from(x), wire::Fixed::from(y), wire::Object{o->id()});
    }
protected:
    void request(std::uint16_t op, wire::Args& a) override {
        switch (op) {
            case WlDataDevice::Req::set_selection: {
                auto src = a.obj(0) ? client().get<DataSource>(a.obj(0)) : nullptr;
                seat_->set_selection(src);
                break;
            }
            case WlDataDevice::Req::start_drag:
                seat_->start_drag(*this, a.obj(0) ? client().get<DataSource>(a.obj(0)) : nullptr,
                                  client().get<Surface>(a.obj(1)), a.obj(2) ? client().get<Surface>(a.obj(2)) : nullptr, a.u(3));
                break;
            default: break;
        }
    }
private:
    std::shared_ptr<DataOffer> announce(const std::vector<std::string>& mimes, std::weak_ptr<SelectionSource> src,
                                        std::shared_ptr<const std::string> host_text, std::shared_ptr<Transfer> t = nullptr) {
        auto o = client().create_server_side<DataOffer>(version(), std::move(src), std::move(host_text), std::move(t));
        send(WlDataDevice::Ev::data_offer, wire::NewId{o->id()});
        for (const auto& m : mimes) o->send(WlDataOffer::Ev::offer, m);
        return o;
    }
    Seat* seat_;
};

class DataDeviceManager final : public Object<WlDataDeviceManager> {
public:
    DataDeviceManager(Client& c, std::uint32_t v, ObjectId id, Seat& s) : Object(c, v, id), seat_(&s) {}
protected:
    void request(std::uint16_t op, wire::Args& a) override {
        if (op == WlDataDeviceManager::Req::create_data_source) {
            (void)client().create<DataSource>(a.new_id(0), version(), *seat_);
        } else if (op == WlDataDeviceManager::Req::get_data_device) {
            if (auto d = client().create<DataDevice>(a.new_id(0), version(), *seat_)) seat_->add_data_device(d);
        }
    }
private:
    Seat* seat_;
};

void bind_data_globals(Compositor& comp);
void bind_data_globals(Compositor& comp) {
    comp.server().add_global<WlDataDeviceManager>(3, [&comp](Client& c, std::uint32_t v, ObjectId id) {
        (void)c.create<DataDeviceManager>(id, v, comp.seat());
    });
}

template <class F>
void Seat::each_data_device(Client& c, F&& f) {
    std::erase_if(data_devices_, [](const auto& w) { auto d = w.lock(); return !d || !d->alive(); });
    for (auto& w : data_devices_)
        if (auto d = w.lock(); d && &d->client() == &c) f(*d);
}

void Seat::add_data_device(const std::shared_ptr<DataDevice>& d) {
    data_devices_.push_back(d);
    if (auto s = kb_focus_.lock(); s && &s->client() == &d->client()) offer_selection(d->client());
}

// -- drag and drop ----------------------------------------------------------------

// The surface that is the picture of what is dragged.
class DragIcon final : public SurfaceRole {
public:
    DragIcon(Seat& s, std::shared_ptr<Surface> of) : seat_(&s), surf_(of), at_(of->take_delta()) {}
    ~DragIcon() override { if (auto s = surf_.lock()) s->clear_role_impl(this); }
    DragIcon(const DragIcon&) = delete;
    DragIcon& operator=(const DragIcon&) = delete;
    void role_commit() override {
        if (auto s = surf_.lock()) at_ = at_ + s->take_delta();
        seat_->drag_repaint();
    }
    void role_surface_gone() override { surf_.reset(); seat_->drag_repaint(); }
    [[nodiscard]] std::shared_ptr<Surface> surface() const { return surf_.lock(); }
    [[nodiscard]] Point at() const noexcept { return at_; }       // from the pointer
private:
    Seat* seat_;
    std::weak_ptr<Surface> surf_;
    Point at_;
};

struct Seat::Drag {
    std::weak_ptr<DataSource> source;
    bool own{false};                        // no source: its app's own business, and its windows' only
    std::weak_ptr<Surface> origin;
    std::unique_ptr<DragIcon> icon;
    std::optional<std::int32_t> finger;     // what drags: this one, or else the pointer
    std::weak_ptr<AppWindow> holds;         // the window the host tells its way in
    double hx{0}, hy{0};                    // ... how far it got there
    std::weak_ptr<AppWindow> over;          // the one it is over, and where
    double x{0}, y{0};
    std::weak_ptr<Surface> focus;
    std::shared_ptr<Transfer> transfer;     // with the app of `focus`
};

bool Seat::dragging(std::optional<std::int32_t> finger) const { return drag_ && drag_->finger == finger; }

bool Seat::is_drag_source(const Client& c) const {
    if (!drag_) return false;
    if (auto s = drag_->source.lock(); s && s->alive()) return &s->client() == &c;
    auto o = drag_->origin.lock();
    return o && &o->client() == &c;
}

void Seat::start_drag(Resource& by, const std::shared_ptr<DataSource>& src, const std::shared_ptr<Surface>& origin,
                      const std::shared_ptr<Surface>& icon, std::uint32_t serial) {
    Client& c = by.client();
    auto d = std::make_shared<Drag>();
    d->source = src;
    d->own = !src;
    d->origin = origin;
    // Only with something held down on a window of the app's.
    const auto on_app = [&c](const std::weak_ptr<Surface>& w) { auto s = w.lock(); return s && s->alive() && &s->client() == &c; };
    auto finger = std::ranges::find_if(fingers_, [&](const Finger& f) { return f.serial == serial && on_app(f.on); });
    const bool pointer = finger == fingers_.end() && buttons_down_ && on_app(ptr_focus_);
    if (!pointer && finger == fingers_.end()) finger = std::ranges::find_if(fingers_, [&](const Finger& f) { return on_app(f.on); });
    if (drag_ || !origin || (!pointer && finger == fingers_.end())) {
        if (src) src->undropped();
        return;
    }
    if (icon) {
        auto role = std::make_unique<DragIcon>(*this, icon);
        if (!icon->set_role("wl_data_device.icon", role.get(), by, static_cast<std::uint32_t>(WlDataDevice::Error::role))) return;
        d->icon = std::move(role);
        if (const auto& outs = comp_->outputs(); !outs.empty())
            icon->set_outputs(comp_->output_resources(c, 0), outs[0].fractional_scale > 0 ? outs[0].fractional_scale : outs[0].scale);
    }
    if (pointer) {
        auto w = ptr_window_.lock();
        const auto at = w ? w->origin_of(ptr_focus_.lock().get()) : std::nullopt;
        d->holds = w;
        if (at) { d->hx = ptr_x_ + at->x; d->hy = ptr_y_ + at->y; }
        send_pointer_leave();
    } else {
        // (the app hears no more of the finger, as of the pointer)
        d->finger = finger->id;
        d->holds = finger->win;
        d->hx = finger->x;
        d->hy = finger->y;
        fingers_.erase(finger);
    }
    const double x = d->hx, y = d->hy;
    drag_ = std::move(d);
    drag_finger(x, y, comp_->server().now_ms());
}

// On in the window the host tells its way in.
void Seat::drag_finger(double vx, double vy, std::uint32_t t) {
    if (auto w = drag_->holds.lock(); w && w->window_alive()) drag_motion(*w, vx, vy, t);
}

void Seat::drag_repaint() {
    if (!drag_ || !drag_->icon) return;
    if (auto w = drag_->over.lock(); w && w->window_alive()) w->schedule_present();
}

std::optional<Layer> Seat::drag_layer(const AppWindow& w) const {
    if (!drag_ || !drag_->icon || drag_->over.lock().get() != &w) return std::nullopt;
    auto s = drag_->icon->surface();
    if (!s || !s->alive() || !s->pixels()) return std::nullopt;
    const Point at = Point{static_cast<std::int32_t>(std::floor(drag_->x)), static_cast<std::int32_t>(std::floor(drag_->y))} +
                     w.view().origin() + drag_->icon->at();
    Layer l;
    l.id = s->uid();
    l.rect = {at.x, at.y, s->size().w, s->size().h};
    l.pixels = s->pixels();
    l.scale = s->scale();
    l.source = s->source();
    l.damage = {0, 0, l.pixels->width, l.pixels->height};     // (another window may have shown it last)
    l.generation = s->generation();
    return l;
}

void Seat::drag_motion(AppWindow& win, double vx, double vy, std::uint32_t t) {
    const auto d = drag_;
    d->holds = win.window_self();
    d->hx = vx;
    d->hy = vy;
    std::shared_ptr<AppWindow> over = win.window_self();
    if (const auto u = win.window() ? win.window()->under(vx, vy) : std::nullopt) {
        over = nullptr;
        for (auto& w : comp_->windows())
            if (static_cast<WindowSink*>(w.get()) == u->sink) over = w;
        vx = u->x;
        vy = u->y;
    }
    if (d->over.lock() != over) {
        drag_repaint();
        d->over = over;
    }
    d->x = vx;
    d->y = vy;
    drag_repaint();
    double lx = 0, ly = 0;
    Surface* hit = over ? over->pick(vx, vy, lx, ly) : nullptr;
    if (hit && d->own && !is_drag_source(hit->client())) hit = nullptr;
    auto focus = d->focus.lock();
    if (hit == focus.get()) {
        if (hit) each_data_device(hit->client(), [&](DataDevice& dev) {
            dev.send(WlDataDevice::Ev::motion, t, wire::Fixed::from(lx), wire::Fixed::from(ly));
        });
        return;
    }
    drag_leave();
    if (!hit) return;
    d->focus = hit->self();
    if (auto s = d->source.lock(); s && s->alive()) {
        d->transfer = std::make_shared<Transfer>();
        d->transfer->source = s;
        d->transfer->source_actions = s->actions();
        d->transfer->wish = drag_wish();
    }
    const std::uint32_t serial = comp_->server().next_serial();
    each_data_device(hit->client(), [&](DataDevice& dev) { dev.drag_enter(serial, *hit, lx, ly, d->transfer); });
    if (d->transfer) d->transfer->negotiate();
}

// Away from the app it is over.
void Seat::drag_leave() {
    const auto focus = std::exchange(drag_->focus, {}).lock();
    const auto was = std::exchange(drag_->transfer, nullptr);
    if (was && !was->dropped) {
        was->over = false;
        if (auto s = was->from()) {
            if (was->accepted) s->send(WlDataSource::Ev::target, wire::Null{});
            if (was->action) s->send(WlDataSource::Ev::action, +Action::none);
        }
    }
    if (focus) each_data_device(focus->client(), [](DataDevice& dev) { dev.send(WlDataDevice::Ev::leave); });
}

void Seat::end_drag(bool drop, std::uint32_t t) {
    if (!drag_) return;
    const auto d = drag_;
    const auto src = d->source.lock();
    const auto focus = d->focus.lock();
    const bool taken = drop && focus && focus->alive() && (d->own || (d->transfer && d->transfer->accepted && d->transfer->action));
    if (taken) {
        if (d->transfer) d->transfer->dropped = true;
        each_data_device(focus->client(), [](DataDevice& dev) { dev.send(WlDataDevice::Ev::drop); });
        if (src && src->alive()) src->send(WlDataSource::Ev::dnd_drop_performed);
    }
    // One that has not said yet hears of the drop too, though it gets nothing.
    else if (drop && focus && focus->alive() && d->transfer && !d->transfer->answered)
        each_data_device(focus->client(), [](DataDevice& dev) { dev.send(WlDataDevice::Ev::drop); });
    drag_leave();
    drag_repaint();                     // (once more, without the picture)
    drag_.reset();
    if (!taken && src && src->alive()) src->undropped();
    // the pointer is an app's again
    if (auto w = d->over.lock(); !d->finger && w && w->mapped() && w->window_alive()) pointer_motion(*w, d->x, d->y, t);
}

void Seat::cancel_drag() { end_drag(false, comp_->server().now_ms()); }

// Ctrl copies and Shift moves, where source and target can.
std::uint32_t Seat::drag_wish() const {
    if (mods_.control || (comp_->options().command_is_control && mods_.super)) return Action::copy;
    return mods_.shift ? +Action::move : +Action::none;
}

void Seat::drag_modifiers() {
    if (!drag_ || !drag_->transfer) return;
    drag_->transfer->wish = drag_wish();
    drag_->transfer->negotiate();
}

void Seat::drag_forget(const Surface* s, bool whole_tree) {
    if (!drag_) return;
    if (auto f = drag_->focus.lock(); f && (f.get() == s || (whole_tree && f->root() == s))) drag_leave();
}

// -- selection --------------------------------------------------------------------------

const std::vector<std::string>& Seat::text_mimes() {
    static const std::vector<std::string> all{std::begin(kTextMimes), std::end(kTextMimes)};
    return all;
}

void Seat::offer_selection(Client& to) {
    auto src = selection_.lock();
    if (src && !src->live()) src = nullptr;
    std::shared_ptr<const std::string> host_text;
    std::vector<std::string> mimes;
    if (src) {
        mimes = src->mimes;
    } else if (selection_from_host_) {
        if (HostClipboard* hc = comp_->host().clipboard())
            if (auto t = hc->text()) {
                host_text = std::make_shared<const std::string>(std::move(*t));
                mimes = text_mimes();
            }
    }
    each_data_device(to, [&](DataDevice& d) { d.offer(src, host_text, mimes); });
}

std::vector<std::string> Seat::selection_mimes() const {
    if (auto src = selection_.lock(); src && src->live()) return src->mimes;
    return selection_from_host_ && comp_->host().clipboard() ? text_mimes() : std::vector<std::string>{};
}

void Seat::read_selection(std::string_view mime, wire::Fd to) {
    if (auto src = selection_.lock(); src && src->live()) return src->send_to(mime, std::move(to));
    HostClipboard* const hc = selection_from_host_ ? comp_->host().clipboard() : nullptr;
    if (auto t = hc ? hc->text() : std::nullopt) write_all(comp_->server().loop(), std::move(to), std::move(*t));
}

void Seat::selection_changed() {
    const auto src = selection_.lock();
    for (auto& f : selection_listeners_) f(src.get());
    if (auto f = kb_focus_.lock(); f && f->alive()) offer_selection(f->client());
}

void Seat::set_selection(std::shared_ptr<SelectionSource> src) {
    if (auto old = selection_.lock(); old && old != src && old->live()) old->cancelled();
    selection_ = src;
    selection_from_host_ = false;
    // Copy it out to the host clipboard, so the Mac (or Android, or Windows)
    // can paste what a Linux app copied.
    if (src) {
        HostClipboard* hc = comp_->host().clipboard();
        const auto it = std::find_if(src->mimes.begin(), src->mimes.end(), [](const std::string& m) { return is_text_mime(m); });
        if (hc && it != src->mimes.end()) {
            int p[2];
            if (::pipe(p) == 0) {
                (void)::fcntl(p[0], F_SETFD, FD_CLOEXEC);
                (void)::fcntl(p[1], F_SETFD, FD_CLOEXEC);
                src->send_to(*it, wire::Fd{p[1]});
                read_all(comp_->server().loop(), wire::Fd{p[0]}, [this, hc](std::string text) {
                    if (text.empty()) return;
                    hc->set_text(std::move(text));
                    host_clip_gen_ = hc->generation();
                });
            }
        }
    }
    selection_changed();
}

void Seat::source_gone(const SelectionSource* src) {
    if (drag_ && !drag_->own) {
        const auto s = drag_->source.lock();
        if (!s || static_cast<const SelectionSource*>(s.get()) == src) cancel_drag();
    }
    if (selection_.lock().get() != src) return;
    selection_.reset();
    selection_changed();
}

void Seat::set_primary(const std::shared_ptr<SelectionSource>& src) {
    if (auto old = primary_.lock(); old && old != src && old->live()) old->cancelled();
    primary_ = src;
    for (auto& f : primary_listeners_) f();
}

void Seat::primary_gone(const SelectionSource* src) {
    // (already as good as gone to a lock(), if it is what is being destroyed)
    if (auto now = primary_.lock(); now && now.get() != src) return;
    primary_.reset();
    for (auto& f : primary_listeners_) f();
}

void Seat::host_clipboard_check() {
    HostClipboard* hc = comp_->host().clipboard();
    if (!hc) return;
    const std::uint64_t g = hc->generation();
    if (g == host_clip_gen_) return;
    host_clip_gen_ = g;
    // someone outside copied: that is the selection now
    if (auto old = selection_.lock(); old && old->live()) old->cancelled();
    selection_.reset();
    selection_from_host_ = true;
    selection_changed();
}

}  // namespace lx::display
