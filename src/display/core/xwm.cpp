// src/display/core/xwm.cpp -- see xwm.hpp. ICCCM and EWMH, the parts programs use.
#include "xwm.hpp"
#include "fd_io.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <iterator>

#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

namespace lx::display {

using namespace proto;

namespace {

namespace op {
enum : std::uint8_t {
    CreateWindow = 1, ChangeWindowAttributes = 2, DestroyWindow = 4, MapWindow = 8, ConfigureWindow = 12, GetGeometry = 14,
    InternAtom = 16, GetAtomName = 17, ChangeProperty = 18, GetProperty = 20, SetSelectionOwner = 22, ConvertSelection = 24,
    SendEvent = 25, SetInputFocus = 42, GetInputFocus = 43, OpenFont = 45, CreateGlyphCursor = 94, QueryExtension = 98, KillClient = 113,
};
}
namespace ev {
enum : std::uint8_t {
    FocusIn = 9, CreateNotify = 16, DestroyNotify = 17, UnmapNotify = 18, MapNotify = 19, MapRequest = 20, ReparentNotify = 21,
    ConfigureNotify = 22, ConfigureRequest = 23, PropertyNotify = 28, SelectionRequest = 30, SelectionNotify = 31, ClientMessage = 33,
    GenericEvent = 35,
};
}
enum : std::uint32_t { A_ATOM = 4, A_CARDINAL = 6, A_STRING = 31, A_WINDOW = 33, A_WM_HINTS = 35, A_WM_NAME = 39, A_WM_NORMAL_HINTS = 40,
                       A_WM_CLASS = 67, A_WM_TRANSIENT_FOR = 68 };
enum : std::uint32_t { kStructureNotify = 1u << 17, kSubstructureNotify = 1u << 19, kSubstructureRedirect = 1u << 20,
                       kFocusChange = 1u << 21, kPropertyChange = 1u << 22 };
constexpr std::uint32_t kPointerRoot = 1;

// An event or a request is little-endian, as we said on connecting; so is
// every machine we run on.
std::uint32_t u32(std::span<const std::uint8_t> b, std::size_t at) { std::uint32_t v = 0; std::memcpy(&v, &b[at], 4); return v; }
std::uint16_t u16(std::span<const std::uint8_t> b, std::size_t at) { std::uint16_t v = 0; std::memcpy(&v, &b[at], 2); return v; }
std::int16_t i16(std::span<const std::uint8_t> b, std::size_t at) { return static_cast<std::int16_t>(u16(b, at)); }

constexpr std::size_t kPiece = 128u << 10;     // more than this goes into a property piece by piece (INCR)
constexpr std::size_t kMost = 64u << 20;

// X strings are Latin-1 unless they say otherwise, and some say wrong.
std::string utf8(std::string_view s, bool said) {
    s = s.substr(0, s.find('\0'));
    const auto well_formed = [&] {
        for (std::size_t i = 0; i < s.size();) {
            const auto c = static_cast<unsigned char>(s[i]);
            const std::size_t n = c < 0x80 ? 1 : (c >> 5) == 6 ? 2 : (c >> 4) == 14 ? 3 : (c >> 3) == 30 ? 4 : 0;
            if (n == 0 || i + n > s.size()) return false;
            for (std::size_t k = 1; k < n; ++k)
                if ((static_cast<unsigned char>(s[i + k]) & 0xc0) != 0x80) return false;
            i += n;
        }
        return true;
    };
    if (said && well_formed()) return std::string{s};
    std::string out;
    for (const char ch : s) {
        const auto c = static_cast<unsigned char>(ch);
        if (c < 0x80) out += ch;
        else { out += static_cast<char>(0xc0 | (c >> 6)); out += static_cast<char>(0x80 | (c & 0x3f)); }
    }
    return out;
}

// GetProperty's reply: its format in head[1], type at 8, length (in items) at 16.
std::string_view text(const XConnection::Reply& r) {
    const std::size_t n = r.head[1] == 8 ? std::min<std::size_t>(r.word(16), r.more.size()) : 0;
    return {reinterpret_cast<const char*>(r.more.data()), n};
}
std::vector<std::uint32_t> words(const XConnection::Reply& r) {
    std::vector<std::uint32_t> v(r.head[1] == 32 ? std::min<std::size_t>(r.word(16), r.more.size() / 4) : 0);
    if (!v.empty()) std::memcpy(v.data(), r.more.data(), v.size() * 4);
    return v;
}
bool has(const std::vector<std::uint32_t>& v, std::uint32_t x) { return std::ranges::find(v, x) != v.end(); }
std::uint32_t extent(std::int32_t v) { return static_cast<std::uint32_t>(std::clamp(v, 1, 32767)); }

}  // namespace

// -- the wire --------------------------------------------------------------------

std::uint32_t XConnection::Reply::word(std::size_t at) const { return u32(head, at); }

XConnection::Request::Request(XConnection& x, std::uint8_t o, std::uint8_t data) : x_(x), at_(x.out_.size()) {
    x.out_.insert(x.out_.end(), {o, data, 0, 0});
}
XConnection::Request& XConnection::Request::u32(std::uint32_t v) {
    const auto* p = reinterpret_cast<const std::uint8_t*>(&v);
    x_.out_.insert(x_.out_.end(), p, p + 4);
    return *this;
}
XConnection::Request& XConnection::Request::u16(std::uint16_t v) {
    const auto* p = reinterpret_cast<const std::uint8_t*>(&v);
    x_.out_.insert(x_.out_.end(), p, p + 2);
    return *this;
}
XConnection::Request& XConnection::Request::bytes(std::string_view v) {
    x_.out_.insert(x_.out_.end(), v.begin(), v.end());
    x_.out_.resize(x_.out_.size() + (4 - v.size() % 4) % 4);
    return *this;
}
XConnection::Request::~Request() {
    if (x_.dead_) { x_.out_.clear(); return; }
    const auto n = static_cast<std::uint16_t>((x_.out_.size() - at_) / 4);
    std::memcpy(&x_.out_[at_ + 2], &n, 2);
    ++x_.seq_;
    if (then_) x_.asked_.emplace_back(x_.seq_, std::move(then_));
    if (std::exchange(x_.flushing_, true)) return;
    x_.loop_->defer([x = &x_, alive = std::weak_ptr<int>{x_.alive_}] {
        if (alive.expired()) return;
        x->flushing_ = false;
        x->flush();
    });
}

XConnection::XConnection(EventLoop& loop, wire::Fd fd, Hooks hooks) : loop_(&loop), fd_(std::move(fd)), hooks_(std::move(hooks)) {
    (void)::fcntl(fd_.get(), F_SETFL, ::fcntl(fd_.get(), F_GETFL) | O_NONBLOCK);
    (void)::fcntl(fd_.get(), F_SETFD, FD_CLOEXEC);
#if defined(SO_NOSIGPIPE)
    const int one = 1;
    (void)::setsockopt(fd_.get(), SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#endif
    read_ = loop.on_readable(fd_.get(), [this] { readable(); });
    out_ = {'l', 0, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    flush();
}

void XConnection::end() {
    if (std::exchange(dead_, true)) return;
    read_.reset();
    write_.reset();
    const auto gone = std::move(hooks_.gone);
    if (gone) gone();
}

void XConnection::flush() {
    std::size_t at = 0;
    while (!dead_ && at < out_.size()) {
#if defined(MSG_NOSIGNAL)
        const ssize_t n = ::send(fd_.get(), &out_[at], out_.size() - at, MSG_NOSIGNAL);
#else
        const ssize_t n = ::send(fd_.get(), &out_[at], out_.size() - at, 0);
#endif
        if (n > 0) { at += static_cast<std::size_t>(n); continue; }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
        out_.clear();
        return end();
    }
    out_.erase(out_.begin(), out_.begin() + static_cast<std::ptrdiff_t>(at));
    if (out_.empty()) write_.reset();
    else if (!write_) write_ = loop_->on_writable(fd_.get(), [this] { flush(); });
}

void XConnection::readable() {
    const std::weak_ptr<int> alive{alive_};
    bool open = true;
    std::uint8_t buf[16384];
    for (;;) {
        const ssize_t n = ::recv(fd_.get(), buf, sizeof buf, 0);
        if (n > 0) { in_.insert(in_.end(), buf, buf + n); if (n == sizeof buf) continue; break; }
        if (n < 0 && errno == EINTR) continue;
        open = n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK);
        break;
    }
    while (const std::size_t n = take()) {
        if (alive.expired() || dead_) return;
        in_at_ += n;
    }
    in_.erase(in_.begin(), in_.begin() + static_cast<std::ptrdiff_t>(in_at_));
    in_at_ = 0;
    if (!open) end();
}

std::size_t XConnection::take() {
    // (what is called below may write, not read: `b` stays where it is)
    const std::span<const std::uint8_t> b = std::span{in_}.subspan(in_at_);
    if (!up_) {
        if (b.size() < 8) return 0;
        const std::size_t n = 8 + std::size_t{u16(b, 6)} * 4;
        if (b.size() < n) return 0;
        const std::size_t vendor = (u16(b, 24) + 3u) & ~3u, at = n < 40 ? n : 40 + vendor + std::size_t{b[29]} * 8;
        if (b[0] != 1 || at + 40 > n) { end(); return 0; }
        next_id_ = u32(b, 12);
        id_mask = u32(b, 16);
        root = u32(b, at);
        screen = {u16(b, at + 20), u16(b, at + 22)};
        up_ = true;
        hooks_.ready();
        return n;
    }
    if (b.size() < 32) return 0;
    const std::uint8_t kind = b[0] & 0x7f;
    const std::size_t n = 32 + (kind == 1 || kind == ev::GenericEvent ? std::size_t{u32(b, 4)} * 4 : 0);
    if (b.size() < n) return 0;
    if (kind > 1) {
        hooks_.event(b.first(n));
        return n;
    }
    const std::uint16_t seq = u16(b, 2);
    // answers come in the order of the questions
    while (!asked_.empty() && static_cast<std::int16_t>(asked_.front().first - seq) <= 0) {
        const auto [which, then] = std::move(asked_.front());
        asked_.pop_front();
        const Reply r{b.first(32), b.subspan(32, n - 32)};
        then(which == seq && kind == 1 ? &r : nullptr);
        if (dead_) break;
    }
    return n;
}

// -- names ---------------------------------------------------------------------------

#define LX_ATOMS(X)                                                                                                       \
    X(WM_PROTOCOLS) X(WM_DELETE_WINDOW) X(WM_TAKE_FOCUS) X(WM_STATE) X(WM_CHANGE_STATE) X(WM_S0) X(UTF8_STRING) X(TEXT)    \
    X(CLIPBOARD) X(TARGETS) X(TIMESTAMP) X(INCR) X(WL_SURFACE_SERIAL) X(WL_SURFACE_ID)                                               \
    X(_NET_SUPPORTED) X(_NET_SUPPORTING_WM_CHECK) X(_NET_WM_CM_S0) X(_NET_WM_NAME) X(_NET_WM_PID) X(_NET_ACTIVE_WINDOW)    \
    X(_NET_CLIENT_LIST) X(_NET_CLOSE_WINDOW) X(_NET_NUMBER_OF_DESKTOPS) X(_NET_CURRENT_DESKTOP) X(_NET_WORKAREA)           \
    X(_NET_DESKTOP_GEOMETRY) X(_NET_DESKTOP_VIEWPORT) X(_NET_WM_MOVERESIZE) X(_NET_FRAME_EXTENTS)                          \
    X(_NET_REQUEST_FRAME_EXTENTS) X(_NET_WM_STATE) X(_NET_WM_STATE_FULLSCREEN) X(_NET_WM_STATE_MAXIMIZED_HORZ)             \
    X(_NET_WM_STATE_MAXIMIZED_VERT) X(_NET_WM_STATE_FOCUSED) X(_NET_WM_STATE_MODAL) X(_NET_WM_STATE_DEMANDS_ATTENTION)     \
    X(_NET_WM_WINDOW_TYPE) X(_NET_WM_WINDOW_TYPE_DIALOG) X(_NET_WM_WINDOW_TYPE_UTILITY) X(_NET_WM_WINDOW_TYPE_SPLASH)      \
    X(_NET_WM_WINDOW_TYPE_TOOLBAR) X(_NET_WM_WINDOW_TYPE_NORMAL) X(_MOTIF_WM_HINTS) X(_LINUXITY_TARGETS) X(_LINUXITY_DATA)

enum Xwm::Atom : std::size_t {
#define X(n) a##n,
    LX_ATOMS(X)
#undef X
        kAtoms
};
namespace {
constexpr std::string_view kNames[] = {
#define X(n) #n,
    LX_ATOMS(X)
#undef X
};
}  // namespace

// -- connecting --------------------------------------------------------------------------

class Xwm::Owner final : public SelectionSource {
public:
    explicit Owner(std::weak_ptr<Xwm> wm) : wm_(std::move(wm)) {}
    void send_to(std::string_view mime, wire::Fd fd) override { if (auto w = wm_.lock()) w->take(std::string{mime}, std::move(fd)); }
    void cancelled() override {}
    [[nodiscard]] bool live() const override { return !wm_.expired(); }
    [[nodiscard]] Client* from() const override { return nullptr; }
private:
    std::weak_ptr<Xwm> wm_;
};

Xwm::Xwm(Compositor& comp, Client& xwayland, std::function<void()> ended) : comp_(&comp), client_(&xwayland), ended_(std::move(ended)) {}
Xwm::~Xwm() = default;

void Xwm::start(wire::Fd manager) {
    x_ = std::make_unique<XConnection>(comp_->server().loop(), std::move(manager), XConnection::Hooks{
        .ready = [this] { ready(); },
        .event = [this](std::span<const std::uint8_t> e) { event(e); },
        .gone = [this] { client_ = nullptr; ended_(); },
    });
}

void Xwm::ready() {
    atoms_.resize(kAtoms);
    for (std::size_t k = 0; k < kAtoms; ++k)
        x_->request(op::InternAtom).u16(static_cast<std::uint16_t>(kNames[k].size())).u16(0).bytes(kNames[k]).then([this, k](const auto* r) {
            if (r) atoms_[k] = r->word(8);
        });
    const auto extension = [this](std::string_view name, std::uint8_t& major, std::uint8_t* first_event) {
        x_->request(op::QueryExtension).u16(static_cast<std::uint16_t>(name.size())).u16(0).bytes(name).then([&major, first_event](const auto* r) {
            if (!r || !r->head[8]) return;
            major = r->head[9];
            if (first_event) *first_event = r->head[10];
        });
    };
    extension("XFIXES", fixes_, &fixes_event_);
    extension("Composite", composite_, nullptr);
    extension("X-Resource", resources_, nullptr);
    // (the answer to this one means all of those are there)
    x_->request(op::GetInputFocus).then([this](const auto*) { begin(); });
}

void Xwm::begin() {
    if (fixes_) x_->request(fixes_, 0).u32(5).u32(0).then([](const auto*) {});
    if (composite_) {
        x_->request(composite_, 0).u32(0).u32(4).then([](const auto*) {});
        x_->request(composite_, 2 /*RedirectSubwindows*/).u32(x_->root).u32(1 /*manual*/);
    }
    // windows ask us before they are shown or moved
    x_->request(op::ChangeWindowAttributes).u32(x_->root).u32(0x800).u32(kSubstructureNotify | kSubstructureRedirect | kPropertyChange | kStructureNotify);
    self_ = x_->new_id();
    x_->request(op::CreateWindow).u32(self_).u32(x_->root).u32(0xfff6fff6u /*-10, -10*/).u32(1 | (1u << 16)).u32(2u << 16 /*InputOnly*/).u32(0)
        .u32(0x200 | 0x800).u32(1).u32(kPropertyChange);
    set_text(self_, atom(a_NET_WM_NAME), atom(aUTF8_STRING), "linuxity");
    for (const auto w : {x_->root, self_}) set(w, atom(a_NET_SUPPORTING_WM_CHECK), A_WINDOW, {{self_}});
    const std::uint32_t supported[] = {
        atom(a_NET_WM_NAME), atom(a_NET_WM_PID), atom(a_NET_ACTIVE_WINDOW), atom(a_NET_CLIENT_LIST), atom(a_NET_CLOSE_WINDOW),
        atom(a_NET_WORKAREA), atom(a_NET_WM_MOVERESIZE), atom(a_NET_FRAME_EXTENTS), atom(a_NET_REQUEST_FRAME_EXTENTS), atom(a_NET_WM_STATE),
        atom(a_NET_WM_STATE_FULLSCREEN), atom(a_NET_WM_STATE_MAXIMIZED_HORZ), atom(a_NET_WM_STATE_MAXIMIZED_VERT), atom(a_NET_WM_STATE_FOCUSED),
        atom(a_NET_WM_STATE_MODAL), atom(a_NET_WM_STATE_DEMANDS_ATTENTION), atom(a_NET_WM_WINDOW_TYPE), atom(a_NET_WM_WINDOW_TYPE_DIALOG),
        atom(a_NET_WM_WINDOW_TYPE_NORMAL)};
    set(x_->root, atom(a_NET_SUPPORTED), A_ATOM, supported);
    set(x_->root, atom(a_NET_NUMBER_OF_DESKTOPS), A_CARDINAL, {{1}});
    set(x_->root, atom(a_NET_CURRENT_DESKTOP), A_CARDINAL, {{0}});
    set(x_->root, atom(a_NET_DESKTOP_VIEWPORT), A_CARDINAL, {{0, 0}});
    say_work_area();
    // the arrow, for windows that say nothing of the pointer: X's own is a cross
    const std::uint32_t font = x_->new_id(), arrow = x_->new_id();
    x_->request(op::OpenFont).u32(font).u16(6).u16(0).bytes("cursor");
    x_->request(op::CreateGlyphCursor).u32(arrow).u32(font).u32(font).u16(68).u16(69).u16(0).u16(0).u16(0).u16(0xffff).u16(0xffff).u16(0xffff);
    x_->request(op::ChangeWindowAttributes).u32(x_->root).u32(0x4000 /*cursor*/).u32(arrow);
    set_focus(0);
    if (fixes_) x_->request(fixes_, 2 /*SelectSelectionInput*/).u32(self_).u32(atom(aCLIPBOARD)).u32(7);
    // how many clients there are while programs still wait to be let in
    if (resources_)
        x_->request(resources_, 1 /*QueryClients*/).then([this](const auto* r) { none_ = r ? r->word(8) : 0; });
    // (Xwayland lets them in once somebody has the first of these)
    for (const auto s : {aWM_S0, a_NET_WM_CM_S0}) x_->request(op::SetSelectionOwner).u32(self_).u32(atom(s)).u32(0);
    copied(nullptr);
    idle_ = comp_->server().loop().every(std::chrono::seconds{2}, [this] { count_programs(); });
}

// The server goes when no program is left on it. Not when no window is: some
// take their time between a splash and the real one.
void Xwm::count_programs() {
    if (!none_ || std::ranges::any_of(windows_, [](const auto& w) { return w.second.mapped; })) { quiet_ = 0; return; }
    x_->request(resources_, 1).then([this](const auto* r) {
        if (!r || r->word(8) > none_) { quiet_ = 0; return; }
        if (++quiet_ < 5) return;
        // (not from in here: this is the connection's own call)
        comp_->server().loop().defer([weak = weak_from_this()] {
            auto me = weak.lock();
            if (me && me->client_) me->client_->disconnect("no X program is left");
        });
    });
}

// -- windows ---------------------------------------------------------------------------------

XWindow* Xwm::find(std::uint32_t id) {
    const auto it = windows_.find(id);
    return it == windows_.end() ? nullptr : &it->second;
}
XSurface* Xwm::surface(std::uint32_t id) {
    if (id)
        for (const auto& w : surfaces_)
            if (auto s = w.lock(); s && s->alive() && s->x_ == id) return s.get();
    return nullptr;
}

void Xwm::set(std::uint32_t w, std::uint32_t property, std::uint32_t type, std::span<const std::uint32_t> v) {
    x_->request(op::ChangeProperty).u32(w).u32(property).u32(type).u32(32).u32(static_cast<std::uint32_t>(v.size()))
        .bytes({reinterpret_cast<const char*>(v.data()), v.size() * 4});
}
void Xwm::set_text(std::uint32_t w, std::uint32_t property, std::uint32_t type, std::string_view v) {
    x_->request(op::ChangeProperty).u32(w).u32(property).u32(type).u32(8).u32(static_cast<std::uint32_t>(v.size())).bytes(v);
}

void Xwm::appeared(std::uint32_t id, bool overrides, Rect at) {
    if (id == self_ || taking_.contains(id)) return;
    XWindow& w = windows_[id];
    w.id = id;
    w.overrides = overrides;
    w.at = at;
    x_->request(op::ChangeWindowAttributes).u32(id).u32(0x800).u32(kPropertyChange | kFocusChange);
    // what it said before we listened; the rest is told as it changes
    for (const std::uint32_t p : {+A_WM_CLASS, +A_WM_NAME, +A_WM_TRANSIENT_FOR, +A_WM_NORMAL_HINTS, +A_WM_HINTS, atom(a_NET_WM_NAME), atom(aWM_PROTOCOLS),
                                  atom(a_NET_WM_PID), atom(a_NET_WM_WINDOW_TYPE), atom(a_NET_WM_STATE), atom(a_MOTIF_WM_HINTS)})
        read(id, p);
}

void Xwm::read(std::uint32_t id, std::uint32_t property) {
    XWindow* w = find(id);
    if (!w) return;
    if (property != A_WM_CLASS && property != A_WM_NAME && property != A_WM_TRANSIENT_FOR && property != A_WM_NORMAL_HINTS && property != A_WM_HINTS &&
        property != atom(a_NET_WM_NAME) && property != atom(aWM_PROTOCOLS) && property != atom(a_NET_WM_PID) &&
        property != atom(a_NET_WM_WINDOW_TYPE) && property != atom(a_NET_WM_STATE) && property != atom(a_MOTIF_WM_HINTS)) return;
    if (property == atom(a_NET_WM_STATE) && w->mapped) return;          // by then it is ours to say
    ++w->asking;
    x_->request(op::GetProperty).u32(id).u32(property).u32(0).u32(0).u32(1024).then([this, id, property](const auto* r) {
        XWindow* x = find(id);
        if (!x) return;                                                 // gone meanwhile
        --x->asking;
        if (r) understood(*x, property, *r);
        settled(*x);
    });
}

void Xwm::understood(XWindow& w, std::uint32_t property, const XConnection::Reply& r) {
    const auto v = words(r);
    XSurface* const s = surface(w.id);
    HostWindow* const shown = s ? s->window() : nullptr;
    if (property == A_WM_CLASS) {
        // two strings, the instance and the class: a launcher knows it by the second
        const auto both = text(r);
        const auto end = both.find('\0');
        w.app_id = utf8(end == std::string_view::npos ? both : both.substr(end + 1), true);
        if (w.app_id.empty()) w.app_id = utf8(both, true);
        if (s) s->app_id_ = w.app_id;
        if (shown) shown->set_app_id(w.app_id);
    } else if (property == atom(a_NET_WM_NAME) || property == A_WM_NAME) {
        const bool net = property == atom(a_NET_WM_NAME);
        if (net) w.net_name = r.word(8) != 0;
        if (net ? !w.net_name : w.net_name) return;
        w.title = utf8(text(r), net || r.word(8) == atom(aUTF8_STRING));
        if (shown) shown->set_title(w.title);
    } else if (property == A_WM_TRANSIENT_FOR) {
        w.transient_for = v.empty() ? 0 : v[0];
    } else if (property == A_WM_NORMAL_HINTS) {
        w.min = w.max = {};
        if (v.size() < 9) return;
        const auto size = [&](std::size_t k) { return Size{std::clamp(static_cast<int>(v[k]), 0, 16384), std::clamp(static_cast<int>(v[k + 1]), 0, 16384)}; };
        if (v[0] & 16) w.min = size(5);
        else if (v.size() >= 17 && (v[0] & 256)) w.min = size(15);      // (its base size stands for it)
        if (v[0] & 32) w.max = size(7);
        if (shown) shown->set_size_limits(w.min, w.max);
    } else if (property == A_WM_HINTS) {
        w.input = v.size() < 2 || !(v[0] & 1) || v[1] != 0;
        if (!v.empty() && (v[0] & 256) && shown && w.id != focused_) shown->request_attention();
    } else if (property == atom(aWM_PROTOCOLS)) {
        w.deletes = has(v, atom(aWM_DELETE_WINDOW));
        w.takes_focus = has(v, atom(aWM_TAKE_FOCUS));
    } else if (property == atom(a_NET_WM_PID)) {
        w.pid = v.empty() ? 0 : v[0];
    } else if (property == atom(a_NET_WM_WINDOW_TYPE)) {
        // the first it names that is known is what it is
        for (const auto type : v) {
            if (type == atom(a_NET_WM_WINDOW_TYPE_NORMAL)) break;
            if (type == atom(a_NET_WM_WINDOW_TYPE_DIALOG) || type == atom(a_NET_WM_WINDOW_TYPE_UTILITY) ||
                type == atom(a_NET_WM_WINDOW_TYPE_SPLASH) || type == atom(a_NET_WM_WINDOW_TYPE_TOOLBAR)) { w.dialog = true; break; }
        }
    } else if (property == atom(a_NET_WM_STATE)) {
        w.fullscreen = has(v, atom(a_NET_WM_STATE_FULLSCREEN));
        w.maximized = w.asks_maximized = has(v, atom(a_NET_WM_STATE_MAXIMIZED_VERT));
        if (has(v, atom(a_NET_WM_STATE_MODAL))) w.dialog = true;
    } else if (property == atom(a_MOTIF_WM_HINTS)) {
        w.framed = v.size() < 3 || !(v[0] & 2) || v[2] != 0;
    }
}

// All it says of itself is known: on with it.
void Xwm::settled(XWindow& w) {
    if (w.asking) return;
    if (w.wanted) map(w);
    if (!w.mapped) return;
    for (const auto& weak : surfaces_) {
        auto s = weak.lock();
        if (!s || !s->alive() || !(s->x_ == w.id || (w.serial && s->serial_ == w.serial))) continue;
        s->x_ = w.id;
        if (s->window() || !s->surface() || !s->surface()->mapped_content()) return;
        XSurface* const parent = w.overrides || w.transient_for || w.dialog ? parent_of(w) : nullptr;
        s->show(w, parent);
        if (s->is_main() && std::ranges::find(recent_, w.id) == recent_.end()) recent_.push_back(w.id);
        return;
    }
}
void Xwm::committed(XSurface& s) {
    std::erase_if(surfaces_, [](const auto& w) { return w.expired(); });
    for (auto& [id, w] : windows_)
        if (s.x_ ? id == s.x_ : w.serial && w.serial == s.serial_) return settled(w);
}

// Xwayland 22 and older (Debian 12, Ubuntu 22.04, openEuler): a window names
// its surface by the object's id. That is said in X, and the surface made in
// Wayland: which of the two is heard first is anybody's guess.
void Xwm::adopt(XWindow& w) {
    const auto s = client_ ? client_->get<Surface>(w.surface) : nullptr;
    if (!s) {
        if (++w.looked > 500) { w.surface = 0; return; }
        if (unmade_) return;
        unmade_ = comp_->server().loop().every(std::chrono::milliseconds{4}, [this] {
            const auto once = std::move(unmade_);       // (this call's own)
            for (auto& [id, x] : windows_) if (x.surface) adopt(x);
        });
        return;
    }
    w.surface = 0;
    auto x = std::make_shared<XSurface>(*client_, *comp_, s, weak_from_this(), w.id);
    if (s->role() || !s->set_role("xwayland_surface", x.get(), *s, 0)) return;
    adopted_.push_back(x);
    add(x);
    settled(w);
}
void Xwm::release(XSurface& s) {
    const auto it = std::ranges::find(adopted_, &s, [](const auto& p) { return p.get(); });
    if (it == adopted_.end()) return;
    if (Surface* const of = s.surface()) of->clear_role_impl(&s);
    // (not from inside a call of its own)
    comp_->server().loop().defer([keep = std::move(*it)] {});
    adopted_.erase(it);
}

// The window on the host's screen that `w` belongs over.
XSurface* Xwm::parent_of(const XWindow& w) {
    const auto shown = [this](std::uint32_t id) { XSurface* s = surface(id); return s && s->window() ? s : nullptr; };
    if (w.transient_for && w.transient_for != w.id)
        if (XSurface* s = shown(w.transient_for)) return s;
    // else the program's own, the one it was used in last
    for (auto it = recent_.rbegin(); it != recent_.rend(); ++it) {
        const XWindow* const m = find(*it);
        if (!m || m->id == w.id) continue;
        const bool same = !((m->id ^ w.id) & ~x_->id_mask) || (m->pid && m->pid == w.pid);
        if (same) if (XSurface* s = shown(m->id)) return s;
    }
    return nullptr;
}

// What a window is to be asked for where there is room for `s`: that, or if it
// can't be drawn that small, the same shape large enough (the host shows it
// smaller).
Size Xwm::roomy(const XWindow& w, Size s) const {
    if (s.empty()) return s;
    const Size need{std::min(w.min.w, 4096), std::min(w.min.h, 4096)};
    const double f = std::max({1.0, static_cast<double>(need.w) / s.w, static_cast<double>(need.h) / s.h});
    s = {static_cast<std::int32_t>(s.w * f + 0.999), static_cast<std::int32_t>(s.h * f + 0.999)};
    return s;
}

void Xwm::map(XWindow& w) {
    w.wanted = false;
    if (!w.overrides) {
        Rect to = w.at;
        const bool own_size = w.transient_for || w.dialog || w.fixed();
        if (const auto init = comp_->host().initial_state(own_size); init && !own_size) {
            const Size s = roomy(w, init->size);
            to = {0, 0, s.w, s.h};
            w.asks_maximized = false;       // (as large as it gets already)
            w.maximized = init->states.maximized;
        } else {
            // in the middle of what it is over
            const XSurface* const p = parent_of(w);
            const XWindow* const pw = p ? find(p->x_) : nullptr;
            const Rect over = pw ? pw->at : Rect{0, 0, x_->screen.w, x_->screen.h};
            to.x = std::max(0, over.x + (over.w - to.w) / 2);
            to.y = std::max(0, over.y + (over.h - to.h) / 2);
        }
        w.at = to;
        x_->request(op::ConfigureWindow).u32(w.id).u32(1 | 2 | 4 | 8 | 16).u32(static_cast<std::uint32_t>(to.x)).u32(static_cast<std::uint32_t>(to.y))
            .u32(extent(to.w)).u32(extent(to.h)).u32(0);
        say_geometry(w);
        set(w.id, atom(aWM_STATE), atom(aWM_STATE), {{1 /*normal*/, 0}});
        set(w.id, atom(a_NET_FRAME_EXTENTS), A_CARDINAL, {{0, 0, 0, 0}});
        say_state(w);
    }
    x_->request(op::MapWindow).u32(w.id);
    w.mapped = true;
    top_ = 0;
    if (!w.overrides) list();
}

void Xwm::place(XWindow& w, Rect to) {
    if (to == w.at) return;
    w.at = to;
    x_->request(op::ConfigureWindow).u32(w.id).u32(1 | 2 | 4 | 8).u32(static_cast<std::uint32_t>(to.x)).u32(static_cast<std::uint32_t>(to.y))
        .u32(extent(to.w)).u32(extent(to.h));
    say_geometry(w);
}

// ICCCM: a window that asked for a place or size it does not get is told what it has.
void Xwm::say_geometry(const XWindow& w) {
    const auto pair = [](std::int32_t a, std::int32_t b) { return (static_cast<std::uint32_t>(a) & 0xffff) | (static_cast<std::uint32_t>(b) << 16); };
    x_->request(op::SendEvent).u32(w.id).u32(kStructureNotify).u32(ev::ConfigureNotify).u32(w.id).u32(w.id).u32(0)
        .u32(pair(w.at.x, w.at.y)).u32(pair(w.at.w, w.at.h)).u32(0).u32(0);
}

void Xwm::say_state(const XWindow& w) {
    std::vector<std::uint32_t> v;
    if (w.fullscreen) v.push_back(atom(a_NET_WM_STATE_FULLSCREEN));
    if (w.maximized) v.insert(v.end(), {atom(a_NET_WM_STATE_MAXIMIZED_HORZ), atom(a_NET_WM_STATE_MAXIMIZED_VERT)});
    if (w.id == focused_) v.push_back(atom(a_NET_WM_STATE_FOCUSED));
    set(w.id, atom(a_NET_WM_STATE), A_ATOM, v);
}

void Xwm::say_work_area() {
    const auto w = static_cast<std::uint32_t>(x_->screen.w), h = static_cast<std::uint32_t>(x_->screen.h);
    set(x_->root, atom(a_NET_WORKAREA), A_CARDINAL, {{0, 0, w, h}});
    set(x_->root, atom(a_NET_DESKTOP_GEOMETRY), A_CARDINAL, {{w, h}});
}

void Xwm::list() {
    std::vector<std::uint32_t> ids;
    for (const auto& [id, w] : windows_)
        if (w.mapped && !w.overrides) ids.push_back(id);
    set(x_->root, atom(a_NET_CLIENT_LIST), A_WINDOW, ids);
}

void Xwm::set_focus(std::uint32_t id) {
    const std::uint32_t was = std::exchange(focused_, id);
    set(x_->root, atom(a_NET_ACTIVE_WINDOW), A_WINDOW, {{id}});
    for (const auto k : {was, id})
        if (const XWindow* w = find(k); w && k && w->mapped && !w->overrides) say_state(*w);
    const XWindow* const w = find(id);
    if (!w) {
        x_->request(op::SetInputFocus, kPointerRoot).u32(kPointerRoot).u32(0);
        return;
    }
    if (w->takes_focus)
        x_->request(op::SendEvent).u32(id).u32(0).u32(ev::ClientMessage | (32u << 8)).u32(id).u32(atom(aWM_PROTOCOLS))
            .u32(atom(aWM_TAKE_FOCUS)).u32(now_).u32(0).u32(0).u32(0);
    if (w->input) x_->request(op::SetInputFocus, kPointerRoot).u32(id).u32(0);
}

void Xwm::gone(std::uint32_t id) {
    if (XSurface* s = surface(id)) { s->hide(); s->x_ = 0; release(*s); }
    std::erase(recent_, id);
    std::erase_if(giving_, [id](const auto& g) { return g.first.first == id; });
    if (focused_ == id) set_focus(0);
    if (top_ == id) top_ = 0;
}

// -- from the host --

void Xwm::configure(std::uint32_t id, Size size, WindowStates st) {
    XWindow* const w = find(id);
    if (!w || w->overrides) return;
    if (w->fullscreen != st.fullscreen || w->maximized != st.maximized) {
        w->fullscreen = st.fullscreen;
        w->maximized = st.maximized;
        say_state(*w);
    }
    if (size.w > 0 && size.h > 0 && !w->fixed()) {
        const Size s = roomy(*w, size);
        place(*w, {w->at.x, w->at.y, s.w, s.h});
    }
}
void Xwm::focus(std::uint32_t id) {
    if (id == focused_) return;
    if (id) {
        std::erase(recent_, id);
        recent_.push_back(id);
        raise(id);
    }
    set_focus(id);
}
// On top of the others in X's own order, by which it finds what is under the pointer.
void Xwm::raise(std::uint32_t id) {
    if (!id || std::exchange(top_, id) == id) return;
    x_->request(op::ConfigureWindow).u32(id).u32(64).u32(0 /*Above*/);
}
void Xwm::close(std::uint32_t id) {
    const XWindow* const w = find(id);
    if (!w) return;
    if (!w->deletes) { x_->request(op::KillClient).u32(id); return; }
    x_->request(op::SendEvent).u32(id).u32(0).u32(ev::ClientMessage | (32u << 8)).u32(id).u32(atom(aWM_PROTOCOLS))
        .u32(atom(aWM_DELETE_WINDOW)).u32(now_).u32(0).u32(0).u32(0);
}

// -- what X says ------------------------------------------------------------------------------

void Xwm::message(std::span<const std::uint8_t> e) {
    XWindow* const w = find(u32(e, 4));
    const std::uint32_t type = u32(e, 8), d0 = u32(e, 12), d1 = u32(e, 16), d2 = u32(e, 20);
    if (!w) return;
    if (type == atom(aWL_SURFACE_ID)) {
        w->surface = d0;
        w->looked = 0;
        w->mapped = true;
        adopt(*w);
        return;
    }
    if (type == atom(aWL_SURFACE_SERIAL)) {
        w->serial = (std::uint64_t{d1} << 32) | d0;
        w->mapped = true;           // it is, though word of that may still be on its way
        settled(*w);
        return;
    }
    if (type == atom(a_NET_REQUEST_FRAME_EXTENTS)) { set(w->id, atom(a_NET_FRAME_EXTENTS), A_CARDINAL, {{0, 0, 0, 0}}); return; }
    XSurface* const s = surface(w->id);
    HostWindow* const shown = s ? s->window() : nullptr;
    if (type == atom(a_NET_WM_STATE)) {
        // d0: 0 remove, 1 add, 2 toggle; then up to two states
        const auto edit = [&](Atom which, bool is, auto&& apply) {
            if (d1 == atom(which) || d2 == atom(which)) apply(d0 == 2 ? !is : d0 == 1);
        };
        edit(a_NET_WM_STATE_FULLSCREEN, w->fullscreen, [&](bool on) { if (shown) shown->set_fullscreen(on); else w->fullscreen = on; });
        edit(a_NET_WM_STATE_MAXIMIZED_VERT, w->maximized, [&](bool on) { if (shown) shown->set_maximized(on); else w->maximized = on; });
        if (d0 && (d1 == atom(a_NET_WM_STATE_DEMANDS_ATTENTION) || d2 == atom(a_NET_WM_STATE_DEMANDS_ATTENTION)) && shown) shown->request_attention();
        say_state(*w);
    } else if (!shown) {
        return;
    } else if (type == atom(a_NET_ACTIVE_WINDOW)) {
        if (w->id != focused_) shown->activate();
    } else if (type == atom(aWM_CHANGE_STATE)) {
        if (d0 == 3) shown->minimize();
    } else if (type == atom(a_NET_CLOSE_WINDOW)) {
        close(w->id);
    } else if (type == atom(a_NET_WM_MOVERESIZE)) {
        // clockwise from the top left, then 8, to move it; as xdg_toplevel's edges
        static constexpr std::uint32_t kEdges[] = {5, 1, 9, 8, 10, 2, 6, 4};
        if (d2 < 8) shown->begin_resize(kEdges[d2]);
        else if (d2 == 8) shown->begin_move();
    }
}

void Xwm::event(std::span<const std::uint8_t> e) {
    const std::uint8_t kind = e[0] & 0x7f;
    if (fixes_event_ && kind == fixes_event_) {
        // the clipboard has another owner
        if (u32(e, 12) != atom(aCLIPBOARD) || u32(e, 8) == self_) return;
        own_ = false;
        ++claim_;
        theirs_.clear();
        if (u32(e, 8)) x_->request(op::ConvertSelection).u32(self_).u32(atom(aCLIPBOARD)).u32(atom(aTARGETS)).u32(atom(a_LINUXITY_TARGETS)).u32(u32(e, 20));
        else if (auto old = std::exchange(owner_, nullptr)) comp_->seat().source_gone(old.get());
        return;
    }
    switch (kind) {
    case ev::CreateNotify:
        if (u32(e, 4) == x_->root) appeared(u32(e, 8), e[22] != 0, {i16(e, 12), i16(e, 14), u16(e, 16), u16(e, 18)});
        break;
    case ev::DestroyNotify:
        gone(u32(e, 8));
        if (windows_.erase(u32(e, 8))) list();
        break;
    case ev::ReparentNotify:
        // into another window (a tray, a plug), or out of one again
        if (u32(e, 12) == x_->root) appeared(u32(e, 8), e[20] != 0, {i16(e, 16), i16(e, 18), 1, 1});
        else { gone(u32(e, 8)); windows_.erase(u32(e, 8)); }
        break;
    case ev::MapRequest:
        if (XWindow* w = find(u32(e, 8))) { w->wanted = true; settled(*w); }
        else x_->request(op::MapWindow).u32(u32(e, 8));
        break;
    case ev::MapNotify:
        if (XWindow* w = find(u32(e, 8))) { w->mapped = true; w->overrides = e[12] != 0; }
        top_ = 0;
        break;
    case ev::UnmapNotify:
        if (XWindow* w = find(u32(e, 8)); w && u32(e, 4) == x_->root) {
            gone(w->id);
            w->mapped = w->wanted = false;
            w->serial.reset();
            w->surface = 0;
            if (!w->overrides) { set(w->id, atom(aWM_STATE), atom(aWM_STATE), {{0 /*withdrawn*/, 0}}); list(); }
        }
        break;
    case ev::ConfigureRequest: {
        XWindow* const w = find(u32(e, 8));
        if (!w) break;
        const std::uint16_t mask = u16(e, 26);
        // Before it is shown it is as it likes. After, where the host doesn't
        // say how large windows are, its size is its own to change, and where
        // it is never is.
        Rect to = w->at;
        if (!w->mapped && (mask & 1)) to.x = i16(e, 16);
        if (!w->mapped && (mask & 2)) to.y = i16(e, 18);
        if (!w->mapped || !(w->maximized || w->fullscreen)) {
            if (mask & 4) to.w = u16(e, 20);
            if (mask & 8) to.h = u16(e, 22);
        }
        if (to == w->at) say_geometry(*w);
        else place(*w, to);
        break;
    }
    case ev::ConfigureNotify: {
        const std::uint32_t id = u32(e, 8);
        if (id == x_->root) {
            // the screen: turned
            const Size now{u16(e, 20), u16(e, 22)};
            if (now != x_->screen) { x_->screen = now; say_work_area(); }
            break;
        }
        // The others are where we put them, whatever order that is heard in.
        XWindow* const w = find(id);
        if (!w || !e[26]) break;
        w->overrides = true;
        w->at = {i16(e, 16), i16(e, 18), u16(e, 20), u16(e, 22)};
        if (XSurface* s = surface(id); s && s->window() && !s->is_main())
            if (const XSurface* p = parent_of(*w))
                if (const XWindow* pw = find(p->x_)) s->moved({w->at.x - pw->at.x, w->at.y - pw->at.y});
        break;
    }
    case ev::PropertyNotify: {
        const std::uint32_t id = u32(e, 4), property = u32(e, 8);
        now_ = u32(e, 12);
        if (e[16] == 1 /*deleted*/ && giving_.contains({id, property})) piece(id, property);
        if (const auto it = taking_.find(id); it != taking_.end()) {
            if (e[16] == 0 && property == atom(a_LINUXITY_DATA) && it->second.pieces) took(id, false);
            break;
        }
        read(id, property);
        break;
    }
    case ev::FocusIn: {
        // Who has the keyboard is not for programs to say; but one may move it
        // between windows of its own.
        const std::uint8_t mode = e[8], detail = e[1];
        if (mode == 1 || mode == 2 || detail == 5) break;               // grabs; NotifyPointer
        const XWindow* const w = find(u32(e, 4));
        const XWindow* const rightful = find(focused_);
        if (!w || w->overrides || w->id == focused_ || !rightful) break;
        if (rightful->pid && rightful->pid == w->pid) break;
        set_focus(focused_);
        break;
    }
    case ev::ClientMessage: message(e); break;
    case ev::SelectionNotify: selection_notify(e); break;
    case ev::SelectionRequest: selection_request(e); break;
    default: break;
    }
}

// -- the clipboard ----------------------------------------------------------------------------

void Xwm::copied(const SelectionSource* now) {
    if (now && now == owner_.get()) return;
    owner_.reset();
    const auto types = comp_->seat().selection_mimes();
    ++claim_;
    ours_.clear();
    if (types.empty()) {
        if (std::exchange(own_, false)) x_->request(op::SetSelectionOwner).u32(0).u32(atom(aCLIPBOARD)).u32(0);
        return;
    }
    own_ = true;
    for (const auto& type : types) {
        const bool plain = type == "text/plain;charset=utf-8" || type == "UTF8_STRING" || type == "text/plain";
        if (plain)
            for (const auto a : {atom(aUTF8_STRING), std::uint32_t{A_STRING}, atom(aTEXT)}) {
                if (type.ends_with("utf-8")) ours_.insert_or_assign(a, type);
                else ours_.emplace(a, type);
            }
        if (type.find('/') == std::string::npos) continue;
        x_->request(op::InternAtom).u16(static_cast<std::uint16_t>(type.size())).u16(0).bytes(type).then([this, type, copy = claim_](const auto* r) {
            if (r && copy == claim_) ours_.insert_or_assign(r->word(8), type);
        });
    }
    x_->request(op::SetSelectionOwner).u32(self_).u32(atom(aCLIPBOARD)).u32(0);
}

void Xwm::their_types(const XConnection::Reply& r) {
    // atoms, whose names take another question each; the last answers for all
    for (const auto t : words(r)) {
        if (t == atom(aUTF8_STRING)) for (const auto& m : Seat::text_mimes()) theirs_.insert_or_assign(m, t);
        if (t == A_STRING) for (const auto& m : Seat::text_mimes()) theirs_.emplace(m, t);
        if (t <= A_WM_TRANSIENT_FOR || std::ranges::find(atoms_, t) != atoms_.end()) continue;
        x_->request(op::GetAtomName).u32(t).then([this, t, copy = claim_](const auto* n) {
            if (!n || copy != claim_) return;
            const std::string name{reinterpret_cast<const char*>(n->more.data()), std::min<std::size_t>(u16(n->head, 8), n->more.size())};
            if (name.find('/') != std::string::npos) theirs_.insert_or_assign(name, t);
        });
    }
    x_->request(op::GetInputFocus).then([this, copy = claim_](const auto*) {
        if (copy != claim_ || theirs_.empty()) return;
        owner_ = std::make_shared<Owner>(weak_from_this());
        for (const auto& [type, t] : theirs_) owner_->mimes.push_back(type);
        comp_->seat().set_selection(owner_);
    });
}

void Xwm::take(const std::string& type, wire::Fd to) {
    const auto it = theirs_.find(type);
    if (it == theirs_.end()) return;
    // a window each: two at once must not write over each other
    const std::uint32_t id = x_->new_id();
    taking_.emplace(id, Taking{std::move(to), false, {}});
    x_->request(op::CreateWindow).u32(id).u32(x_->root).u32(0xfff6fff6u).u32(1 | (1u << 16)).u32(2u << 16).u32(0).u32(0x200 | 0x800).u32(1).u32(kPropertyChange);
    x_->request(op::ConvertSelection).u32(id).u32(atom(aCLIPBOARD)).u32(it->second).u32(atom(a_LINUXITY_DATA)).u32(0);
}

void Xwm::selection_notify(std::span<const std::uint8_t> e) {
    const std::uint32_t to = u32(e, 8), property = u32(e, 20);
    if (to == self_) {
        if (property)
            x_->request(op::GetProperty, 1 /*and delete it*/).u32(self_).u32(atom(a_LINUXITY_TARGETS)).u32(0).u32(0).u32(4096)
                .then([this](const auto* r) { if (r) their_types(*r); });
        return;
    }
    if (!taking_.contains(to)) return;
    if (property) return took(to, true);
    x_->request(op::DestroyWindow).u32(to);
    taking_.erase(to);
}

void Xwm::took(std::uint32_t id, bool whole) {
    x_->request(op::GetProperty, 1).u32(id).u32(atom(a_LINUXITY_DATA)).u32(0).u32(0).u32(0x1fffffff).then([this, id, whole](const auto* r) {
        const auto t = taking_.find(id);
        if (t == taking_.end()) return;
        if (r && whole && r->word(8) == atom(aINCR)) { t->second.pieces = true; return; }      // each as we delete the last
        const std::string_view more = r ? text(*r) : std::string_view{};
        t->second.data += more;
        if (t->second.pieces && !more.empty() && t->second.data.size() < kMost) return;
        Taking done = std::move(t->second);
        taking_.erase(t);
        x_->request(op::DestroyWindow).u32(id);
        write_all(comp_->server().loop(), std::move(done.to), std::move(done.data));
    });
}

void Xwm::answer(const Wanting& w, std::uint32_t property) {
    x_->request(op::SendEvent).u32(w.requestor).u32(0).u32(ev::SelectionNotify).u32(w.time).u32(w.requestor).u32(atom(aCLIPBOARD)).u32(w.target).u32(property)
        .u32(0).u32(0);
}

void Xwm::selection_request(std::span<const std::uint8_t> e) {
    // time, owner, requestor, selection, target, property (none, from an old program: its target is meant)
    const Wanting w{u32(e, 12), u32(e, 20), u32(e, 24) ? u32(e, 24) : u32(e, 20), u32(e, 4)};
    if (u32(e, 16) != atom(aCLIPBOARD) || !own_) return answer(w, 0);
    if (w.target == atom(aTARGETS)) {
        std::vector<std::uint32_t> all{atom(aTARGETS)};
        for (const auto& [a, type] : ours_) all.push_back(a);
        set(w.requestor, w.property, A_ATOM, all);
        return answer(w, w.property);
    }
    const auto it = ours_.find(w.target);
    int p[2];
    if (it == ours_.end() || ::pipe(p) != 0) return answer(w, 0);
    for (const int fd : p) (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
    read_all(comp_->server().loop(), wire::Fd{p[0]}, [weak = weak_from_this(), w](std::string data) {
        if (auto me = weak.lock(); me && me->client_) me->give(w, std::move(data));
    });
    comp_->seat().read_selection(it->second, wire::Fd{p[1]});
}

void Xwm::give(const Wanting& w, std::string data) {
    if (data.size() <= kPiece) {
        set_text(w.requestor, w.property, w.target, data);
    } else {
        x_->request(op::ChangeWindowAttributes).u32(w.requestor).u32(0x800).u32(kPropertyChange | kFocusChange);
        set(w.requestor, w.property, atom(aINCR), {{static_cast<std::uint32_t>(data.size())}});
        giving_.insert_or_assign({w.requestor, w.property}, Giving{std::move(data), 0, w.target});
    }
    answer(w, w.property);
}

void Xwm::piece(std::uint32_t to, std::uint32_t property) {
    const auto it = giving_.find({to, property});
    Giving& g = it->second;
    const std::size_t n = std::min(kPiece, g.data.size() - g.at);
    set_text(to, property, g.target, std::string_view{g.data}.substr(g.at, n));
    g.at += n;
    if (n == 0) giving_.erase(it);          // (an empty one says it is over)
}

// -- an X window's surface -----------------------------------------------------------------------

void XSurface::request(std::uint16_t o, wire::Args& a) {
    if (o != XwaylandSurfaceV1::Req::set_serial) return;
    const std::uint64_t serial = (std::uint64_t{a.u(1)} << 32) | a.u(0);
    if (!serial) { post_error(XwaylandSurfaceV1::Error::invalid_serial, "serial 0"); return; }
    if (serial_ || pending_serial_) { post_error(XwaylandSurfaceV1::Error::already_associated, "it has a serial"); return; }
    pending_serial_ = serial;
}

void XSurface::role_commit() {
    const bool fresh = pending_serial_.has_value();
    if (fresh) serial_ = std::exchange(pending_serial_, std::nullopt);
    Surface* const s = surface();
    if (!s) return;
    if (!s->mapped_content()) return close_window();
    if (window_) return schedule_present();
    if (serial_ || x_) if (auto wm = wm_.lock()) wm->committed(*this);
}

void XSurface::show(const XWindow& w, XSurface* parent) {
    build_scene(scene_, scene_surfaces_);
    WindowSpec spec;
    spec.title = w.title;
    spec.app_id = app_id_ = w.app_id;
    spec.min = w.min;
    spec.max = w.max;
    main_ = !w.overrides || !parent;
    if (main_) {
        spec.decorations = w.framed && !w.overrides ? Decorations::server : Decorations::client;
        if (parent) spec.transient_for = parent->window();
    } else {
        spec.kind = WindowSpec::Kind::popup;
        spec.parent = parent->window();
        const auto wm = wm_.lock();
        const XWindow* const p = wm ? wm->find(parent->x_) : nullptr;
        if (p) spec.at = {w.at.x - p->at.x, w.at.y - p->at.y};
    }
    if (!open_window(spec)) return;
    if (main_ && w.fullscreen) window_->set_fullscreen(true);
    else if (main_ && w.asks_maximized) window_->set_maximized(true);
}

void XSurface::moved(Point at) { if (window_) window_->move_popup(at); }

void XSurface::role_surface_gone() {
    close_window();
    if (auto wm = wm_.lock()) wm->release(*this);
}
void XSurface::pointer_comes() { if (auto wm = wm_.lock()) wm->raise(x_); }
void XSurface::host_configure(Size size, WindowStates st) { if (auto wm = wm_.lock()) wm->configure(x_, size, st); }
void XSurface::host_close() { if (auto wm = wm_.lock()) wm->close(x_); }
void XSurface::host_focus(bool focused) {
    if (auto wm = wm_.lock()) {
        if (focused) wm->focus(x_);
        else if (wm->focused_ == x_) wm->focus(0);
    }
    AppWindow::host_focus(focused);
}
void XSurface::on_destroy() {
    close_window();
    if (Surface* s = surface()) s->clear_role_impl(this);
}

// -- globals ----------------------------------------------------------------------------------------

void X11Server::run(wire::Fd manager, wire::Fd wayland) {
    if (!manager || !wayland) return;
    Client* const c = comp_->server().adopt(std::move(wayland));
    // (never from inside the one that ends)
    auto wm = std::make_shared<Xwm>(*comp_, *c, [this, c] {
        comp_->server().loop().defer([this, c] {
            const auto it = std::ranges::find_if(all_, [c](const auto& w) { return w->client() == nullptr || w->client() == c; });
            if (it != all_.end()) all_.erase(it);
        });
    });
    all_.push_back(wm);
    wm->start(std::move(manager));
}

std::shared_ptr<Xwm> X11Server::of(const Client& c) const {
    const auto it = std::ranges::find_if(all_, [&c](const auto& w) { return w->client() == &c; });
    return it == all_.end() ? nullptr : *it;
}

namespace {

class XwaylandShell final : public Object<XwaylandShellV1> {
public:
    XwaylandShell(Client& c, std::uint32_t v, ObjectId id, Compositor& comp) : Object(c, v, id), comp_(&comp) {}
protected:
    void request(std::uint16_t o, wire::Args& a) override {
        if (o != XwaylandShellV1::Req::get_xwayland_surface) return;
        auto s = client().get<Surface>(a.obj(1));
        const auto wm = comp_->x11->of(client());
        auto x = client().create<XSurface>(a.new_id(0), version(), *comp_, s, wm);
        if (!x || !s || !s->set_role("xwayland_surface", x.get(), *this, static_cast<std::uint32_t>(XwaylandShellV1::Error::role))) return;
        if (wm) wm->add(x);
    }
private:
    Compositor* comp_;
};

class X11 final : public Object<LinuxityX11V1> {
public:
    X11(Client& c, std::uint32_t v, ObjectId id, Compositor& comp) : Object(c, v, id), comp_(&comp) {}
protected:
    void request(std::uint16_t o, wire::Args& a) override {
        if (o == LinuxityX11V1::Req::run) {
            wire::Fd manager = a.take_fd(0), wayland = a.take_fd(1);
            comp_->x11->run(std::move(manager), std::move(wayland));
        } else if (o == LinuxityX11V1::Req::notice) {
            comp_->host().notice(a.str(0));
        }
    }
private:
    Compositor* comp_;
};

}  // namespace

void bind_x11_globals(Compositor& comp);
void bind_x11_globals(Compositor& comp) {
    comp.x11 = std::make_shared<X11Server>(comp);
    comp.seat().add_selection_listener([&comp](const SelectionSource* now) {
        for (const auto& wm : comp.x11->all()) wm->copied(now);
    });
    comp.server().add_global<XwaylandShellV1>(1, [&comp](Client& c, std::uint32_t v, ObjectId id) { (void)c.create<XwaylandShell>(id, v, comp); });
    comp.server().add_global<LinuxityX11V1>(2, [&comp](Client& c, std::uint32_t v, ObjectId id) { (void)c.create<X11>(id, v, comp); });
}

}  // namespace lx::display
