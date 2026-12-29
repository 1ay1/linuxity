// src/display/core/window.cpp -- AppWindow: what every window has, whatever
// protocol its program speaks.
#include "compositor.hpp"

#include <cstdio>

namespace lx::display {

void AppWindow::build_scene(Scene& out, std::vector<std::weak_ptr<Surface>>& who) const {
    out.layers.clear();
    who.clear();
    auto visit = [&](auto&& self_fn, Surface& s, Point at) -> void {
        auto add_self = [&] {
            Layer l;
            l.id = s.uid();
            l.rect = {at.x, at.y, s.size().w, s.size().h};
            l.pixels = s.pixels();
            l.scale = s.scale();
            l.source = s.source();
            l.damage = s.unpresented_damage();
            l.generation = s.generation();
            out.layers.push_back(std::move(l));
            who.push_back(s.self());
        };
        if (!s.pixels()) return;                // (nor is what is on it, of a surface that is not shown)
        if (s.stack().empty()) { add_self(); return; }
        for (const auto& w : s.stack()) {
            auto c = w.lock();
            if (!c) continue;
            if (c.get() == &s) add_self();
            else self_fn(self_fn, *c, at + c->position());
        }
    };
    if (Surface* s = surface()) visit(visit, *s, Point{});
    Rect extent;
    for (const auto& l : out.layers) extent = extent.united(l.rect);
    frame_scene(out, extent);
}

bool AppWindow::role_borrows() const { return window_ && comp_->host().borrows(); }

void AppWindow::schedule_present() {
    if (present_scheduled_ || !window_) return;
    present_scheduled_ = true;
    comp_->server().loop().defer([weak = std::weak_ptr<AppWindow>{window_self()}] {
        auto w = weak.lock();
        if (!w || !w->window_alive()) return;
        w->present_scheduled_ = false;
        w->present_now();
    });
}

void AppWindow::settle() {
    if (!present_scheduled_ || !window_ || !comp_->seat().touching(*this)) return;
    const Rect old_view = scene_.view, old_geom = scene_.geometry;
    build_scene(scene_, scene_surfaces_);
    if (old_view != scene_.view || old_geom != scene_.geometry) scene_moved();
    comp_->seat().look_again(*this);
}

void AppWindow::present_now() {
    if (!window_) return;
    const Rect old_view = scene_.view, old_geom = scene_.geometry;
    build_scene(scene_, scene_surfaces_);
    if (old_view != scene_.view || old_geom != scene_.geometry) scene_moved();
    comp_->seat().look_again(*this);
    if (window_) present_scene();
}

// Hand the scene to the host; its damage is then shown.
void AppWindow::present_scene() {
    // (what is dragged over it is shown with it, and no part of it)
    const auto dragged = comp_->seat().drag_layer(*this);
    if (dragged) scene_.layers.push_back(*dragged);
    window_->present(scene_);
    if (dragged) scene_.layers.pop_back();
    for (auto& w : scene_surfaces_)
        if (auto s = w.lock()) s->presented();
}

bool AppWindow::open_window(const WindowSpec& spec) {
    window_ = comp_->host().create_window(spec, *this);
    if (comp_->options().verbose)
        std::fprintf(stderr, "linuxity-display: map %s \"%s\" view %dx%d+%d+%d, %zu layers%s\n",
                     spec.kind == WindowSpec::Kind::toplevel ? "toplevel" : "popup", spec.title.c_str(),
                     scene_.view.w, scene_.view.h, scene_.view.x, scene_.view.y, scene_.layers.size(),
                     window_ ? "" : " (host refused)");
    if (!window_) return false;
    present_scene();
    comp_->window_mapped(*this);
    host_output(output_);
    return true;
}

void AppWindow::close_window() {
    if (!window_) return;
    comp_->seat().remove_popup(this);
    if (Surface* s = surface()) comp_->seat().unmapped(s);
    window_.reset();
    comp_->window_unmapped(*this);
}

Surface* AppWindow::pick(double vx, double vy, double& lx, double& ly) const {
    const double px = vx + scene_.view.x, py = vy + scene_.view.y;
    for (std::size_t k = scene_.layers.size(); k-- > 0;) {
        const Rect& r = scene_.layers[k].rect;
        if (!r.contains(px, py)) continue;
        auto s = scene_surfaces_[k].lock();
        if (!s) continue;
        const double sx = px - r.x, sy = py - r.y;
        if (!s->accepts_input(sx, sy)) continue;
        lx = sx;
        ly = sy;
        return s.get();
    }
    return nullptr;
}

std::optional<Point> AppWindow::origin_of(const Surface* s) const {
    for (std::size_t k = 0; k < scene_.layers.size(); ++k)
        if (scene_surfaces_[k].lock().get() == s) return scene_.layers[k].rect.origin() - scene_.view.origin();
    return std::nullopt;
}

void AppWindow::host_focus(bool focused) { comp_->seat().focus_window(focused ? this : nullptr); }
void AppWindow::host_pointer_motion(double x, double y, std::uint32_t t) { comp_->seat().pointer_motion(*this, x, y, t); }
void AppWindow::host_moved() {
    for (auto& w : comp_->windows())
        if (Popup* const p = w->popup(); p && p->parent() == this) p->parent_moved();
}
void AppWindow::host_pointer_taken() { comp_->seat().pointer_taken(*this); }
void AppWindow::host_pointer_leave() { comp_->seat().pointer_leave(*this); }
void AppWindow::host_pointer_moved_by(double dx, double dy, std::uint32_t t) { comp_->seat().pointer_moved_by(dx, dy, t); }
void AppWindow::host_pointer_button(PointerButton b, bool pressed, std::uint32_t t) {
    comp_->seat().pointer_button(*this, b, pressed, t);
}
void AppWindow::host_scroll(const ScrollEvent& e, std::uint32_t t) { comp_->seat().pointer_scroll(*this, e, t); }
bool AppWindow::host_hit(double x, double y) const {
    double lx = 0, ly = 0;
    return pick(x, y, lx, ly) != nullptr;
}
bool AppWindow::host_takes_touch() const {
    Surface* const s = surface();
    return s && comp_->seat().takes_touch(s->client());
}
void AppWindow::host_touch_down(std::int32_t id, double x, double y, std::uint32_t t) {
    comp_->seat().touch_down(*this, id, x, y, t);
}
void AppWindow::host_touch_motion(std::int32_t id, double x, double y, std::uint32_t t) {
    comp_->seat().touch_motion(id, x, y, t);
}
void AppWindow::host_touch_up(std::int32_t id, std::uint32_t t) { comp_->seat().touch_up(id, t); }
void AppWindow::host_touch_frame() { comp_->seat().touch_frame(); }
void AppWindow::host_touch_cancel() { comp_->seat().touch_cancel(); }
void AppWindow::host_output(std::size_t index) {
    if (index >= comp_->outputs().size()) index = 0;
    output_ = index;
    Surface* s = surface();
    if (!s || comp_->outputs().empty()) return;
    const OutputInfo& o = comp_->outputs()[index];
    s->set_outputs(comp_->output_resources(s->client(), index), o.fractional_scale > 0 ? o.fractional_scale : o.scale);
}

}  // namespace lx::display
