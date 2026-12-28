// tests/display/test_xwayland.cpp -- the X window manager against the real
// thing: Xwayland, started as src/guest/linuxity-x11.c does, and an X program
// (this one: X spoken by hand) on it. Skipped (77) with no Xwayland.
#include "core/compositor.hpp"
#include "core/xwm.hpp"
#include "hosts/headless/headless.hpp"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

using namespace lx::display;
using namespace std::chrono_literals;

namespace {

int g_failed = 0;
void check(bool ok, const char* what) {
    std::printf("%s %s\n", ok ? "ok  " : "FAIL", what);
    if (!ok) ++g_failed;
}

std::string g_dir;

struct Rig {
    HeadlessLog log;
    std::unique_ptr<Host> host;
    std::unique_ptr<Server> server;
    std::unique_ptr<Compositor> comp;
    int listener{-1};
    pid_t x{0};
    Rig() {
        log.native_frames = true;
        host = make_headless_host("", &log);
        server = std::make_unique<Server>(host->loop());
        comp = std::make_unique<Compositor>(*server, *host);
    }
    ~Rig() {
        comp.reset();
        if (x > 0) { ::kill(x, SIGKILL); ::waitpid(x, nullptr, 0); }
        if (listener >= 0) ::close(listener);
    }
    bool until(const std::function<bool()>& done, std::chrono::milliseconds most = 8000ms) {
        const auto end = std::chrono::steady_clock::now() + most;
        while (!done()) {
            if (std::chrono::steady_clock::now() > end) return false;
            const auto t = host->loop().every(4ms, [&] { host->loop().stop(); });
            host->loop().run();
        }
        return true;
    }
    void rest(std::chrono::milliseconds d) { (void)until([] { return false; }, d); }
    [[nodiscard]] std::string socket() const { return g_dir + "/X"; }

    void start() {
        listener = ::socket(AF_UNIX, SOCK_STREAM, 0);
        sockaddr_un at{};
        at.sun_family = AF_UNIX;
        std::snprintf(at.sun_path, sizeof at.sun_path, "%s", socket().c_str());
        ::unlink(at.sun_path);
        if (::bind(listener, reinterpret_cast<sockaddr*>(&at), sizeof at) != 0 || ::listen(listener, 16) != 0) return;
        int wm[2], wl[2];
        if (::socketpair(AF_UNIX, SOCK_STREAM, 0, wm) != 0 || ::socketpair(AF_UNIX, SOCK_STREAM, 0, wl) != 0) return;
        for (const int fd : {wm[0], wl[0]}) (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
        x = ::fork();
        if (x == 0) {
            const int null = ::open("/dev/null", O_RDWR);
            ::dup2(null, 1);
            if (!std::getenv("VERBOSE")) ::dup2(null, 2);
            const std::string l = std::to_string(listener), m = std::to_string(wm[1]);
            ::setenv("WAYLAND_SOCKET", std::to_string(wl[1]).c_str(), 1);
            // (a display number nobody has: its lock and sockets are not used)
            ::execlp("Xwayland", "Xwayland", ":97", "-rootless", "-listenfd", l.c_str(), "-wm", m.c_str(), "-shm", "-ac", "-noreset", "-nolisten", "tcp",
                     nullptr);
            ::_exit(127);
        }
        ::close(wm[1]);
        ::close(wl[1]);
        comp->x11->run(wire::Fd{wm[0]}, wire::Fd{wl[0]});
    }
};

// An X program.
struct Program {
    std::unique_ptr<XConnection> x;
    bool up{false}, lost{false};
    std::vector<std::vector<std::uint8_t>> events;
    explicit Program(Rig& r) {
        const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
        sockaddr_un at{};
        at.sun_family = AF_UNIX;
        std::snprintf(at.sun_path, sizeof at.sun_path, "%s", r.socket().c_str());
        if (::connect(fd, reinterpret_cast<sockaddr*>(&at), sizeof at) != 0) { lost = true; ::close(fd); return; }
        x = std::make_unique<XConnection>(r.host->loop(), wire::Fd{fd}, XConnection::Hooks{
            .ready = [this] { up = true; },
            .event = [this](std::span<const std::uint8_t> e) { events.emplace_back(e.begin(), e.end()); },
            .gone = [this] { lost = true; }});
    }
    std::uint32_t atom(Rig& r, std::string_view name) {
        std::uint32_t a = 0;
        bool heard = false;
        x->request(16).u16(static_cast<std::uint16_t>(name.size())).u16(0).bytes(name).then([&](const auto* p) { heard = true; if (p) a = p->word(8); });
        (void)r.until([&] { return heard; });
        return a;
    }
    std::uint32_t window(int px, int py, int w, int h, std::uint32_t colour, bool overrides = false) {
        const std::uint32_t id = x->new_id();
        const auto pair = [](int a, int b) { return static_cast<std::uint32_t>(a) | (static_cast<std::uint32_t>(b) << 16); };
        // background, override-redirect, events: buttons, exposure, structure, property
        x->request(1).u32(id).u32(x->root).u32(pair(px, py)).u32(pair(w, h)).u32(1u << 16).u32(0).u32(0x2 | 0x200 | 0x800).u32(colour).u32(overrides)
            .u32(4u | 8u | (1u << 15) | (1u << 17) | (1u << 22));
        return id;
    }
    void text(std::uint32_t w, std::uint32_t property, std::uint32_t type, std::string_view v) {
        x->request(18).u32(w).u32(property).u32(type).u32(8).u32(static_cast<std::uint32_t>(v.size())).bytes(v);
    }
    void words(std::uint32_t w, std::uint32_t property, std::uint32_t type, std::vector<std::uint32_t> v) {
        x->request(18).u32(w).u32(property).u32(type).u32(32).u32(static_cast<std::uint32_t>(v.size()))
            .bytes({reinterpret_cast<const char*>(v.data()), v.size() * 4});
    }
    void map(std::uint32_t w) { x->request(8).u32(w); }
    const std::vector<std::uint8_t>* last(std::uint8_t kind) const {
        for (auto it = events.rbegin(); it != events.rend(); ++it) if (((*it)[0] & 0x7f) == kind) return &*it;
        return nullptr;
    }
    static std::uint32_t u32(const std::vector<std::uint8_t>& e, std::size_t at) { std::uint32_t v; std::memcpy(&v, &e[at], 4); return v; }
    static int i16(const std::vector<std::uint8_t>& e, std::size_t at) { std::int16_t v; std::memcpy(&v, &e[at], 2); return v; }
};

void run() {
    ::setenv("LINUXITY_DISPLAY_PHONE", "400x800", 1);
    Rig r;
    r.start();
    Program p{r};
    check(!p.lost && r.until([&] { return p.up; }), "an X program is let in");
    if (!p.up) return;

    // A window: named, sized as the phone's screen, drawn.
    const std::uint32_t w = p.window(10, 20, 300, 200, 0x00ff0000), deletes = p.atom(r, "WM_DELETE_WINDOW");
    p.text(w, 39 /*WM_NAME*/, 31, "caf\xe9");
    p.text(w, 67 /*WM_CLASS*/, 31, std::string_view{"inst\0Klass\0", 11});
    p.words(w, p.atom(r, "WM_PROTOCOLS"), 4, {deletes});
    p.map(w);
    check(r.until([&] { return !r.log.presents.empty() && r.log.window; }), "its window is a window of the host's");
    check(r.until([&] { return r.log.presents.back().rect.w == 400 && r.log.presents.back().rect.h == 800; }), "as large as a phone's screen");
    check(r.log.title == "caf\xc3\xa9" && r.log.app_id == "Klass", "called what it says, and is that program's");
    WindowSink* const main = r.log.window;

    main->host_focus(true);
    main->host_pointer_motion(120, 340, 1000);
    main->host_pointer_button(PointerButton::left, true, 1010);
    main->host_pointer_button(PointerButton::left, false, 1060);
    check(r.until([&] { return p.last(5) != nullptr; }), "a click reaches it");
    if (const auto* e = p.last(4)) check(Program::u32(*e, 12) == w && Program::i16(*e, 24) == 120 && Program::i16(*e, 26) == 340, "where it was made");

    // A menu of it.
    const std::size_t before = r.log.presents.size();
    const std::uint32_t menu = p.window(50, 60, 120, 90, 0x0000ff00, true);
    p.map(menu);
    check(r.until([&] { return r.log.window != main && r.log.presents.size() > before; }), "a menu opens over it");
    WindowSink* const over = r.log.window;
    p.events.clear();
    over->host_pointer_motion(5, 7, 2000);
    over->host_pointer_button(PointerButton::left, true, 2010);
    over->host_pointer_button(PointerButton::left, false, 2040);
    check(r.until([&] { return p.last(4) && Program::u32(*p.last(4), 12) == menu; }), "and is what is clicked");
    if (const auto* e = p.last(4)) check(Program::i16(*e, 24) == 5 && Program::i16(*e, 26) == 7, "where the finger was");
    p.x->request(10 /*unmap*/).u32(menu);
    r.rest(60ms);

    // A dialog keeps its size.
    const int dialogs = r.log.dialogs;
    const std::uint32_t d = p.window(0, 0, 240, 100, 0x000000ff);
    p.words(d, 68 /*WM_TRANSIENT_FOR*/, 33, {w});
    p.map(d);
    check(r.until([&] { return r.log.dialogs > dialogs; }) && r.log.presents.back().rect.w == 240, "a dialog opens as its dialog, no larger than it is");
    p.x->request(4 /*destroy*/).u32(d);
    r.rest(60ms);

    // Copied in X, pasted outside; and the other way.
    const std::uint32_t clip = p.atom(r, "CLIPBOARD"), utf8 = p.atom(r, "UTF8_STRING"), targets = p.atom(r, "TARGETS");
    std::string got;
    bool offered = false;
    r.comp->seat().add_selection_listener([&](const SelectionSource* s) { offered = s && !s->mimes.empty(); });
    p.events.clear();
    p.x->request(22 /*own*/).u32(w).u32(clip).u32(0);
    const std::string big(300000, 'x');
    const auto serve = [&] {
        for (auto& e : std::exchange(p.events, {})) {
            if ((e[0] & 0x7f) != 30) continue;
            const std::uint32_t to = Program::u32(e, 12), target = Program::u32(e, 20), property = Program::u32(e, 24);
            if (target == targets) p.words(to, property, 4, {targets, utf8});
            else p.text(to, property, utf8, "from X");
            p.x->request(25).u32(to).u32(0).u32(31).u32(Program::u32(e, 4)).u32(to).u32(clip).u32(target).u32(property).u32(0).u32(0);
        }
    };
    check(r.until([&] { serve(); return offered; }), "what an X program copies is on the clipboard");
    int pipefd[2];
    if (::pipe(pipefd) == 0) {
        (void)::fcntl(pipefd[0], F_SETFL, O_NONBLOCK);
        r.comp->seat().read_selection("text/plain;charset=utf-8", wire::Fd{pipefd[1]});
        (void)r.until([&] { serve(); char b[256]; const ssize_t n = ::read(pipefd[0], b, sizeof b); if (n > 0) got.append(b, static_cast<std::size_t>(n)); return got.size() >= 6; }, 3000ms);
        ::close(pipefd[0]);
    }
    check(got == "from X", "and can be pasted elsewhere");

    struct Ours final : SelectionSource {
        std::string text;
        EventLoop* loop;
        void send_to(std::string_view, wire::Fd fd) override {
            std::thread([t = text, f = std::make_shared<wire::Fd>(std::move(fd))] { for (std::size_t at = 0; at < t.size();) { const ssize_t n = ::write(f->get(), t.data() + at, t.size() - at); if (n <= 0) break; at += static_cast<std::size_t>(n); } }).detach();
        }
        void cancelled() override {}
        [[nodiscard]] bool live() const override { return true; }
        [[nodiscard]] Client* from() const override { return nullptr; }
    };
    auto ours = std::make_shared<Ours>();
    ours->mimes = {"text/plain;charset=utf-8"};
    ours->text = big;
    r.comp->seat().set_selection(ours);
    r.rest(60ms);
    p.events.clear();
    const std::uint32_t property = p.atom(r, "PASTE");
    p.x->request(24 /*convert*/).u32(w).u32(clip).u32(utf8).u32(property).u32(0);
    std::string pasted;
    bool pieces = false, whole = false;
    const std::uint32_t incr = p.atom(r, "INCR");
    const auto fetch = [&] {
        p.x->request(20, 1).u32(w).u32(property).u32(0).u32(0).u32(0x1fffffff).then([&](const auto* a) {
            if (!a) return;
            if (a->word(8) == incr) { pieces = true; return; }
            const std::size_t n = a->head[1] == 8 ? a->word(16) : 0;
            if (pieces && n == 0 && a->word(8)) whole = true;
            pasted.append(reinterpret_cast<const char*>(a->more.data()), n);
            if (!pieces) whole = true;
        });
    };
    (void)r.until([&] {
        for (auto& e : std::exchange(p.events, {})) {
            if ((e[0] & 0x7f) == 31) fetch();
            if ((e[0] & 0x7f) == 28 && Program::u32(e, 8) == property && e[16] == 0 && pieces) fetch();
        }
        return whole;
    });
    check(pasted == big, "300 KB copied elsewhere is pasted in X, whole");

    // Closed as a program is asked to, not killed.
    p.events.clear();
    main->host_close();
    check(r.until([&] { return p.last(33) && Program::u32(*p.last(33), 12) == deletes; }), "closing asks it to close");
    check(!p.lost, "and it is still there to do so");

    // The last program gone, the server goes too.
    p.x.reset();
    int st = 0;
    const bool gone = r.until([&] { return ::waitpid(r.x, &st, WNOHANG) == r.x; }, 25000ms);
    check(gone, "with no program left, Xwayland ends");
    if (gone) r.x = 0;
}

}  // namespace

int main() {
    bool have = false;
    for (std::string path = std::getenv("PATH") ? std::getenv("PATH") : ""; !path.empty() && !have;) {
        const auto c = path.find(':');
        have = ::access((path.substr(0, c) + "/Xwayland").c_str(), X_OK) == 0;
        path = c == std::string::npos ? "" : path.substr(c + 1);
    }
    if (!have) { std::puts("no Xwayland here"); return 77; }
    char dir[] = "/tmp/lx-xw.XXXXXX";
    if (const char* t = std::getenv("TMPDIR"); t && std::strlen(t) < 60) g_dir = std::string{t} + "/lx-xw.XXXXXX";
    else g_dir = dir;
    if (!::mkdtemp(g_dir.data())) return 1;
    ::unsetenv("DISPLAY");
    ::unsetenv("WAYLAND_DISPLAY");
    ::setenv("LIBGL_ALWAYS_SOFTWARE", "1", 1);
    run();
    std::printf("%s (%d failures)\n", g_failed ? "FAILED" : "PASSED", g_failed);
    const std::string rm = "rm -rf '" + g_dir + "'";
    (void)!std::system(rm.c_str());
    return g_failed != 0;
}
