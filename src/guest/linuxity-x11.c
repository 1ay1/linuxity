/* linuxity-x11: X11 programs in an environment whose display is Wayland.
 *
 * A program that speaks X11 connects to $DISPLAY and finds this: one static
 * binary that an instance runs from its start. It listens on the sockets of
 * a few displays (:0 .. :7; each session of the environment is given one in
 * turn, so each program launched has a window of its own on the host), and
 * does nothing else until somebody connects. Then, for that display:
 *
 *   - it starts the environment's own Xwayland, rootful: an X screen that is
 *     one Wayland window (so one window of the host: a task of its own on a
 *     phone). No Xwayland installed: the connection is closed, and the log
 *     says what to install;
 *   - it is that screen's window manager, the smallest one that does on a
 *     phone: a program's window is as large as the screen and has no frame,
 *     a dialog keeps its size and is centred over it, a window asked to be
 *     somewhere it cannot be seen is brought back, the screen turning or the
 *     keyboard coming up resizes them all. Menus and tooltips place
 *     themselves, as on any X screen;
 *   - when the last window is gone it stops the server; the display is
 *     listened on again.
 *
 * The X protocol is spoken as it is on the wire (no Xlib: this has to run in
 * every distribution, so it links nothing), and only what a window manager
 * needs of it.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define NDISP 8
#define NWIN 256

enum { /* requests */
    X_CreateWindow = 1, X_ChangeWindowAttributes = 2, X_MapWindow = 8, X_ConfigureWindow = 12, X_GetGeometry = 14,
    X_InternAtom = 16, X_ChangeProperty = 18, X_GetProperty = 20, X_SetSelectionOwner = 22, X_SendEvent = 25,
    X_SetInputFocus = 42, X_KillClient = 113,
};
enum { /* events */
    E_EnterNotify = 7, E_CreateNotify = 16, E_DestroyNotify = 17, E_UnmapNotify = 18, E_MapNotify = 19, E_MapRequest = 20,
    E_ConfigureNotify = 22, E_ConfigureRequest = 23, E_PropertyNotify = 28, E_ClientMessage = 33,
};
enum { A_ATOM = 4, A_CARDINAL = 6, A_STRING = 31, A_WINDOW = 33, A_WM_NORMAL_HINTS = 40, A_WM_TRANSIENT_FOR = 68 };
enum { /* atoms we ask for, in this order */
    WM_S0, WM_PROTOCOLS, WM_DELETE_WINDOW, WM_TAKE_FOCUS, WM_STATE, NET_SUPPORTED, NET_SUPPORTING_WM_CHECK, NET_WM_NAME, UTF8_STRING,
    NET_WM_WINDOW_TYPE, NET_WM_WINDOW_TYPE_NORMAL, NET_WM_STATE, NET_WM_STATE_FULLSCREEN, NET_WM_STATE_MAXIMIZED_VERT,
    NET_WM_STATE_MAXIMIZED_HORZ, NET_ACTIVE_WINDOW, NET_CLOSE_WINDOW, WM_CLASS, WM_NAME, NATOMS
};
static const char* const kAtoms[NATOMS] = {
    "WM_S0", "WM_PROTOCOLS", "WM_DELETE_WINDOW", "WM_TAKE_FOCUS", "WM_STATE", "_NET_SUPPORTED", "_NET_SUPPORTING_WM_CHECK", "_NET_WM_NAME",
    "UTF8_STRING", "_NET_WM_WINDOW_TYPE", "_NET_WM_WINDOW_TYPE_NORMAL", "_NET_WM_STATE", "_NET_WM_STATE_FULLSCREEN",
    "_NET_WM_STATE_MAXIMIZED_VERT", "_NET_WM_STATE_MAXIMIZED_HORZ", "_NET_ACTIVE_WINDOW", "_NET_CLOSE_WINDOW", "WM_CLASS", "WM_NAME",
};

struct win {
    uint32_t id, transient;
    int x, y, w, h;
    int min_w, min_h;
    char managed, mapped, full, take_focus;
};
struct disp {
    int n;              /* :n */
    int lfd;            /* its socket, listening; ours while no server runs */
    pid_t server;       /* Xwayland, or 0 */
    int fd;             /* our connection to it as its window manager, or -1 */
    uint16_t seq;       /* requests sent */
    uint32_t root, next_id, id_mask, check;
    int rw, rh;         /* the screen */
    uint32_t atom[NATOMS];
    struct win wins[NWIN];
    int nwins;
    uint32_t focus;
    int seen;           /* a program's window was there at some time */
    time_t idle;        /* since when there is none (0: there is one) */
    time_t started;
    /* events read while a reply was waited for */
    unsigned char queue[64][32];
    int queued;
};
static struct disp D[NDISP];

static void say(const char* fmt, ...) __attribute__((format(printf, 1, 2)));
static void say(const char* fmt, ...) {
    char b[512];
    __builtin_va_list ap;
    __builtin_va_start(ap, fmt);
    const int n = vsnprintf(b, sizeof b - 1, fmt, ap);
    __builtin_va_end(ap);
    if (n > 0) { b[n < (int)sizeof b - 1 ? n : (int)sizeof b - 2] = '\n'; (void)!write(2, b, (size_t)(n < (int)sizeof b - 1 ? n + 1 : (int)sizeof b - 1)); }
}

/* ---- the wire --------------------------------------------------------------------- */

static int put(struct disp* d, const void* p, size_t n) {
    const char* c = p;
    while (n) {
        const ssize_t k = send(d->fd, c, n, MSG_NOSIGNAL);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return -1;
        c += k;
        n -= (size_t)k;
    }
    return 0;
}
static int get(struct disp* d, void* p, size_t n) {
    char* c = p;
    while (n) {
        const ssize_t k = read(d->fd, c, n);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return -1;
        c += k;
        n -= (size_t)k;
    }
    return 0;
}
static uint32_t u32(const unsigned char* p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint16_t u16(const unsigned char* p) { uint16_t v; memcpy(&v, p, 2); return v; }
static int16_t i16(const unsigned char* p) { int16_t v; memcpy(&v, p, 2); return v; }

/* A request: its opcode, the byte after it, and `words` 32-bit words of body. */
static int request(struct disp* d, int op, int detail, const uint32_t* body, int words) {
    uint32_t head = (uint32_t)op | ((uint32_t)detail << 8) | ((uint32_t)(words + 1) << 16);
    ++d->seq;
    if (put(d, &head, 4) != 0) return -1;
    return words ? put(d, body, (size_t)words * 4) : 0;
}
/* The reply to the request just sent: its 32 bytes in `head`, what follows in
 * `more` (up to `room` bytes). Events that come first are kept for later.
 * 0, or -1: an error for that request, or the server is gone. */
static int reply(struct disp* d, unsigned char head[32], unsigned char* more, size_t room, size_t* got) {
    for (;;) {
        if (get(d, head, 32) != 0) return -1;
        if (head[0] == 1) {
            size_t extra = (size_t)u32(head + 4) * 4;
            if (got) *got = extra < room ? extra : room;
            while (extra) {
                unsigned char sink[256];
                const size_t k = extra < sizeof sink ? extra : sizeof sink;
                if (get(d, sink, k) != 0) return -1;
                if (more && room) { const size_t c = k < room ? k : room; memcpy(more, sink, c); more += c; room -= c; }
                extra -= k;
            }
            if (u16(head + 2) == d->seq) return 0;
            continue;                                   /* (a reply nobody waited for) */
        }
        if (head[0] == 0) { if (u16(head + 2) == d->seq) return -1; continue; }
        if (d->queued < 64) memcpy(d->queue[d->queued++], head, 32);
    }
}

static uint32_t intern(struct disp* d, const char* name) {
    uint32_t body[16] = {0};
    const size_t n = strlen(name);
    unsigned char head[32];
    body[0] = (uint32_t)n;
    memcpy(body + 1, name, n);
    if (request(d, X_InternAtom, 0, body, 1 + (int)((n + 3) / 4)) != 0 || reply(d, head, 0, 0, 0) != 0) return 0;
    return u32(head + 8);
}
/* Up to `max` 32-bit items of a property; how many there were. */
static int property(struct disp* d, uint32_t w, uint32_t prop, uint32_t* out, int max) {
    const uint32_t body[5] = {w, prop, 0, 0, (uint32_t)max};
    unsigned char head[32], data[4 * 32];
    size_t got = 0;
    if (max > 32) max = 32;
    if (request(d, X_GetProperty, 0, body, 5) != 0 || reply(d, head, data, sizeof data, &got) != 0) return 0;
    if (head[1] != 32) return 0;
    int n = (int)u32(head + 16);
    if (n > max) n = max;
    if ((size_t)n * 4 > got) n = (int)(got / 4);
    for (int i = 0; i < n; ++i) out[i] = u32(data + i * 4);
    return n;
}
static void set_property(struct disp* d, uint32_t w, uint32_t prop, uint32_t type, const uint32_t* v, int n) {
    uint32_t body[5 + 16] = {w, prop, type, 32, (uint32_t)n};
    if (n > 16) n = 16;
    memcpy(body + 5, v, (size_t)n * 4);
    (void)request(d, X_ChangeProperty, 0 /*replace*/, body, 5 + n);
}
static void configure(struct disp* d, uint32_t w, int x, int y, int cw, int ch, int raise) {
    uint32_t body[2 + 6] = {w, 1 | 2 | 4 | 8 | 16 | (raise ? 64u : 0u), (uint32_t)x, (uint32_t)y, (uint32_t)cw, (uint32_t)ch, 0, 0 /*Above*/};
    (void)request(d, X_ConfigureWindow, 0, body, raise ? 8 : 7);
}
/* ICCCM: a client that asked for a size it does not get is told what it has. */
static void tell_geometry(struct disp* d, const struct win* w) {
    uint32_t body[2 + 8] = {w->id, 1u << 17 /*StructureNotify*/};
    unsigned char* e = (unsigned char*)(body + 2);
    const int16_t x = (int16_t)w->x, y = (int16_t)w->y;
    const uint16_t cw = (uint16_t)w->w, ch = (uint16_t)w->h;
    memset(e, 0, 32);
    e[0] = E_ConfigureNotify;
    /* event, window, above-sibling; then x, y, width, height */
    { const uint32_t ids[3] = {w->id, w->id, 0}; memcpy(&e[4], ids, sizeof ids); }
    { const uint16_t box[4] = {(uint16_t)x, (uint16_t)y, cw, ch}; memcpy(&e[16], box, sizeof box); }
    (void)request(d, X_SendEvent, 0, body, 10);
}
static void client_message(struct disp* d, uint32_t w, uint32_t type, uint32_t a, uint32_t b) {
    uint32_t body[2 + 8] = {w, 0};
    unsigned char* e = (unsigned char*)(body + 2);
    memset(e, 0, 32);
    e[0] = E_ClientMessage;
    e[1] = 32;
    { const uint32_t words[4] = {w, type, a, b}; memcpy(&e[4], words, sizeof words); }
    (void)request(d, X_SendEvent, 0, body, 10);
}

/* ---- what the compositor is told --------------------------------------------------- */

/* The host's compositor sees one window, "Xwayland on :N". Whose it is, what
 * it is called and how small it can be is said to it over its own protocol
 * (linuxity_x11_v1): a few bytes of Wayland, written by hand as the X is. */
static int wl = -1;             /* the connection, or -1 */
static uint32_t wl_x11;         /* our linuxity_x11_v1 object (3), or 0: the compositor has none */

static int wl_put(const void* p, size_t n) {
    const char* c = p;
    while (n) {
        const ssize_t k = send(wl, c, n, MSG_NOSIGNAL);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) { close(wl); wl = -1; wl_x11 = 0; return -1; }
        c += k;
        n -= (size_t)k;
    }
    return 0;
}
static size_t wl_str(unsigned char* at, const char* s) {
    const uint32_t n = (uint32_t)strlen(s) + 1;
    memcpy(at, &n, 4);
    memcpy(at + 4, s, n);
    memset(at + 4 + n, 0, (4 - n % 4) % 4);
    return 4 + ((n + 3) & ~3u);
}
static void wl_connect(void) {
    const char* name = getenv("WAYLAND_DISPLAY");
    const char* dir = getenv("XDG_RUNTIME_DIR");
    struct sockaddr_un sa;
    if (wl >= 0 || !name || !*name) return;
    memset(&sa, 0, sizeof sa);
    sa.sun_family = AF_UNIX;
    if (name[0] == '/') snprintf(sa.sun_path, sizeof sa.sun_path, "%s", name);
    else snprintf(sa.sun_path, sizeof sa.sun_path, "%s/%s", dir ? dir : "/run/user/0", name);
    wl = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (wl < 0 || connect(wl, (struct sockaddr*)&sa, sizeof sa) != 0) { if (wl >= 0) close(wl); wl = -1; return; }
    /* wl_display.get_registry(2), wl_display.sync(4): the globals, then "done" */
    { const uint32_t m[6] = {1, (12u << 16) | 1, 2, 1, (12u << 16) | 0, 4}; if (wl_put(m, sizeof m) != 0) return; }
    wl_x11 = 0;
    for (;;) {
        unsigned char h[8], body[512];
        struct pollfd p = {wl, POLLIN, 0};
        if (poll(&p, 1, 3000) <= 0 || recv(wl, h, 8, MSG_WAITALL) != 8) break;
        const uint32_t obj = u32(h), size = u32(h + 4) >> 16, op = u32(h + 4) & 0xffff;
        if (size < 8 || size - 8 > sizeof body || (size > 8 && recv(wl, body, size - 8, MSG_WAITALL) != (ssize_t)(size - 8))) break;
        if (obj == 4) return;                               /* the sync is done: every global was named */
        if (obj != 2 || op != 0 || size < 16) continue;     /* wl_registry.global(name, interface, version) */
        if (u32(body + 4) == 16 && memcmp(body + 8, "linuxity_x11_v1", 16) == 0) {
            unsigned char m[64];
            uint32_t v[3] = {2, 0, u32(body)};              /* wl_registry.bind(name, interface, version, id 3) */
            size_t n = 12;
            memcpy(m, v, 12);
            n += wl_str(m + n, "linuxity_x11_v1");
            { const uint32_t tail[2] = {1, 3}; memcpy(m + n, tail, 8); n += 8; }
            v[1] = ((uint32_t)n << 16) | 0;
            memcpy(m + 4, &v[1], 4);
            if (wl_put(m, n) == 0) wl_x11 = 3;
        }
    }
    if (wl >= 0) { close(wl); wl = -1; }
    wl_x11 = 0;
}
/* What a display's screen shows now: the window on top that fills it. */
static void describe(struct disp* d, const struct win* w) {
    unsigned char m[8 + 4 + 264 + 264 + 8], prop[256];
    char title[256] = "", cls[256] = "";
    size_t got = 0, n = 8;
    unsigned char head[32];
    if (wl < 0) wl_connect();
    if (!wl_x11) return;
    if (w) {
        /* its name: _NET_WM_NAME (UTF-8), else WM_NAME */
        for (int k = 0; k < 2 && !title[0]; ++k) {
            const uint32_t body[5] = {w->id, d->atom[k ? WM_NAME : NET_WM_NAME], 0, 0, 60};
            if (request(d, X_GetProperty, 0, body, 5) == 0 && reply(d, head, prop, sizeof prop - 1, &got) == 0 && head[1] == 8) {
                size_t len = u32(head + 16);
                if (len > got) len = got;
                memcpy(title, prop, len);
                title[len] = 0;
            }
        }
        /* its class: "instance\0class\0"; the class is what a launcher knows it by */
        { const uint32_t body[5] = {w->id, d->atom[WM_CLASS], 0, 0, 60};
          if (request(d, X_GetProperty, 0, body, 5) == 0 && reply(d, head, prop, sizeof prop - 2, &got) == 0 && head[1] == 8) {
              size_t len = u32(head + 16);
              if (len > got) len = got;
              prop[len] = prop[len + 1] = 0;
              const char* second = (const char*)prop + strlen((const char*)prop) + 1;
              snprintf(cls, sizeof cls, "%s", second < (const char*)prop + len && *second ? second : (const char*)prop);
          } }
    }
    { const uint32_t dn = (uint32_t)d->n; memcpy(m + n, &dn, 4); n += 4; }
    n += wl_str(m + n, title);
    n += wl_str(m + n, cls);
    { const int32_t mm[2] = {w ? w->min_w : 0, w ? w->min_h : 0}; memcpy(m + n, mm, 8); n += 8; }
    { const uint32_t h[2] = {wl_x11, ((uint32_t)n << 16) | 1}; memcpy(m, h, 8); }
    (void)wl_put(m, n);
}
/* (nothing the compositor says to us matters; it is read so that it does not pile up) */
static void wl_drain(void) {
    unsigned char sink[512];
    while (wl >= 0) {
        const ssize_t k = recv(wl, sink, sizeof sink, MSG_DONTWAIT);
        if (k > 0) continue;
        if (k == 0 || (errno != EAGAIN && errno != EINTR)) { close(wl); wl = -1; wl_x11 = 0; }
        break;
    }
}

/* ---- the window manager ------------------------------------------------------------ */

static struct win* find(struct disp* d, uint32_t id) {
    for (int i = 0; i < d->nwins; ++i)
        if (d->wins[i].id == id) return &d->wins[i];
    return 0;
}
static void forget(struct disp* d, uint32_t id) {
    for (int i = 0; i < d->nwins; ++i)
        if (d->wins[i].id == id) { memmove(d->wins + i, d->wins + i + 1, (size_t)(d->nwins - i - 1) * sizeof d->wins[0]); --d->nwins; return; }
}
static void focus(struct disp* d, struct win* w) {
    const uint32_t body[2] = {w ? w->id : 1 /*PointerRoot*/, 0};
    (void)request(d, X_SetInputFocus, 1 /*revert to PointerRoot*/, body, 2);
    if (w && w->take_focus) client_message(d, w->id, d->atom[WM_PROTOCOLS], d->atom[WM_TAKE_FOCUS], 0);
    d->focus = w ? w->id : 0;
    { const uint32_t a = d->focus; set_property(d, d->root, d->atom[NET_ACTIVE_WINDOW], A_WINDOW, &a, 1); }
}
/* The window on top that takes typing: the newest one shown. */
static void focus_top(struct disp* d) {
    for (int i = d->nwins - 1; i >= 0; --i)
        if (d->wins[i].managed && d->wins[i].mapped) { focus(d, &d->wins[i]); return; }
    focus(d, 0);
}
/* Where a window goes: all of the screen, or (a dialog) its own size in the middle of it. */
static void place(struct disp* d, struct win* w, int raise) {
    if (w->full) { w->x = 0; w->y = 0; w->w = d->rw; w->h = d->rh; }
    else {
        if (w->w > d->rw) w->w = d->rw;
        if (w->h > d->rh) w->h = d->rh;
        w->x = (d->rw - w->w) / 2;
        w->y = (d->rh - w->h) / 2;
    }
    configure(d, w->id, w->x, w->y, w->w, w->h, raise);
    tell_geometry(d, w);
}
static int has_program_windows(const struct disp* d) {
    for (int i = 0; i < d->nwins; ++i)
        if (d->wins[i].mapped) return 1;
    return 0;
}

static void map_request(struct disp* d, uint32_t id) {
    struct win* w = find(d, id);
    uint32_t v[32];
    unsigned char head[32];
    if (!w) {
        if (d->nwins == NWIN) { const uint32_t b = id; (void)request(d, X_MapWindow, 0, &b, 1); return; }
        w = &d->wins[d->nwins++];
        memset(w, 0, sizeof *w);
        w->id = id;
    }
    { const uint32_t b = id; if (request(d, X_GetGeometry, 0, &b, 1) == 0 && reply(d, head, 0, 0, 0) == 0) { w->w = u16(head + 16); w->h = u16(head + 18); } }
    w->transient = property(d, id, A_WM_TRANSIENT_FOR, v, 1) ? v[0] : 0;
    const uint32_t type = property(d, id, d->atom[NET_WM_WINDOW_TYPE], v, 1) ? v[0] : 0;
    /* a window that cannot be resized (its smallest size is its largest) is a dialog in all but name */
    int fixed = 0;
    w->min_w = w->min_h = 0;
    { const int n = property(d, id, A_WM_NORMAL_HINTS, v, 18);
      if (n >= 7 && (v[0] & 16)) { w->min_w = (int)v[5]; w->min_h = (int)v[6]; }
      if (n >= 9 && (v[0] & 48) == 48 && v[5] == v[7] && v[6] == v[8] && v[5] > 0) fixed = 1; }
    w->take_focus = 0;
    for (int i = 0, n = property(d, id, d->atom[WM_PROTOCOLS], v, 16); i < n; ++i)
        if (v[i] == d->atom[WM_TAKE_FOCUS]) w->take_focus = 1;
    w->full = !w->transient && !fixed && (type == 0 || type == d->atom[NET_WM_WINDOW_TYPE_NORMAL]);
    w->managed = 1;
    w->mapped = 1;
    /* (the newest goes last: on top, and the one that gets the typing) */
    { const struct win me = *w; forget(d, id); d->wins[d->nwins++] = me; w = &d->wins[d->nwins - 1]; }
    { const uint32_t b[4] = {id, 0x800 /*CWEventMask*/, (1u << 4) | (1u << 22) /*EnterWindow, PropertyChange*/}; (void)request(d, X_ChangeWindowAttributes, 0, b, 3); }
    if (w->full) {
        const uint32_t st[2] = {d->atom[NET_WM_STATE_MAXIMIZED_VERT], d->atom[NET_WM_STATE_MAXIMIZED_HORZ]};
        set_property(d, id, d->atom[NET_WM_STATE], A_ATOM, st, 2);
    }
    place(d, w, 1);
    { const uint32_t st[2] = {1 /*NormalState*/, 0}; set_property(d, id, d->atom[WM_STATE], d->atom[WM_STATE], st, 2); }
    { const uint32_t b = id; (void)request(d, X_MapWindow, 0, &b, 1); }
    focus(d, w);
    d->seen = 1;
    d->idle = 0;
    /* the screen is this window's now: say whose, and how small it can be */
    if (w->full) describe(d, w);
}

static void event(struct disp* d, const unsigned char* e) {
    switch (e[0] & 0x7f) {
    case E_MapRequest: map_request(d, u32(e + 8)); break;
    case E_ConfigureRequest: {
        struct win* w = find(d, u32(e + 8));
        const uint16_t mask = u16(e + 26);
        if (w && w->managed) {
            /* its size is its own to ask for if it is a dialog; where it is, and all of a full one, is ours */
            if (!w->full) { if (mask & 4) w->w = u16(e + 20); if (mask & 8) w->h = u16(e + 22); }
            place(d, w, 0);
            break;
        }
        /* not shown yet, or one that manages itself: as it asks */
        uint32_t body[2 + 7] = {u32(e + 8), mask & 0x7f};
        int n = 2;
        if (mask & 1) body[n++] = (uint32_t)(int32_t)i16(e + 16);
        if (mask & 2) body[n++] = (uint32_t)(int32_t)i16(e + 18);
        if (mask & 4) body[n++] = u16(e + 20);
        if (mask & 8) body[n++] = u16(e + 22);
        if (mask & 16) body[n++] = u16(e + 24);
        if (mask & 32) body[n++] = u32(e + 12);
        if (mask & 64) body[n++] = e[1];
        (void)request(d, X_ConfigureWindow, 0, body, n);
        break;
    }
    case E_UnmapNotify:
    case E_DestroyNotify: {
        const uint32_t id = u32(e + 8);
        if (!find(d, id)) break;
        const int was_full = find(d, id)->full;
        forget(d, id);
        if (d->focus == id) focus_top(d);
        if (!has_program_windows(d)) d->idle = time(0);
        else if (was_full)                      /* the one under it shows again */
            for (int i = d->nwins - 1; i >= 0; --i)
                if (d->wins[i].managed && d->wins[i].full) { describe(d, &d->wins[i]); break; }
        break;
    }
    case E_ConfigureNotify:
        /* the screen itself: the host's window was resized (turned, the keyboard came up) */
        if (u32(e + 8) == d->root && (u16(e + 20) != d->rw || u16(e + 22) != d->rh)) {
            d->rw = u16(e + 20);
            d->rh = u16(e + 22);
            for (int i = 0; i < d->nwins; ++i)
                if (d->wins[i].managed) place(d, &d->wins[i], 0);
        }
        break;
    case E_PropertyNotify: {
        /* the window that fills the screen was renamed (a document's name, a page's) */
        const uint32_t atom = u32(e + 8);
        struct win* w = find(d, u32(e + 4));
        if (!w || !w->full || (atom != d->atom[NET_WM_NAME] && atom != d->atom[WM_NAME])) break;
        for (int i = d->nwins - 1; i >= 0; --i)
            if (d->wins[i].managed && d->wins[i].full) { if (&d->wins[i] == w) describe(d, w); break; }
        break;
    }
    case E_EnterNotify: {
        /* the pointer (a finger) came to another of the windows: it gets the typing */
        struct win* w = find(d, u32(e + 12));
        if (w && w->managed && e[30] == 0 && d->focus != w->id) focus(d, w);
        break;
    }
    case E_ClientMessage: {
        const uint32_t type = u32(e + 8);
        struct win* w = find(d, u32(e + 4));
        if (!w || !w->managed) break;
        if (type == d->atom[NET_ACTIVE_WINDOW]) { configure(d, w->id, w->x, w->y, w->w, w->h, 1); focus(d, w); }
        else if (type == d->atom[NET_CLOSE_WINDOW]) client_message(d, w->id, d->atom[WM_PROTOCOLS], d->atom[WM_DELETE_WINDOW], 0);
        else if (type == d->atom[NET_WM_STATE]) {
            /* full screen is what a window has here anyway: said to be granted, so the program draws for it */
            const uint32_t action = u32(e + 12), a1 = u32(e + 16), a2 = u32(e + 20);
            if (a1 == d->atom[NET_WM_STATE_FULLSCREEN] || a2 == d->atom[NET_WM_STATE_FULLSCREEN]) {
                uint32_t st[3] = {d->atom[NET_WM_STATE_MAXIMIZED_VERT], d->atom[NET_WM_STATE_MAXIMIZED_HORZ], d->atom[NET_WM_STATE_FULLSCREEN]};
                const int on = action == 1 || (action == 2 && !w->full);
                if (on) { w->full = 1; place(d, w, 1); }
                set_property(d, w->id, d->atom[NET_WM_STATE], A_ATOM, st, on ? 3 : 2);
            }
        }
        break;
    }
    default: break;
    }
}

/* Connected: say hello, become the window manager. 0, or -1. */
static int setup(struct disp* d) {
    static const unsigned char hello[12] = {'l', 0, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    unsigned char head[8], *more;
    if (put(d, hello, sizeof hello) != 0 || get(d, head, 8) != 0 || head[0] != 1) return -1;
    const size_t len = (size_t)u16(head + 6) * 4;
    if (len < 40 || !(more = malloc(len))) return -1;
    if (get(d, more, len) != 0) { free(more); return -1; }
    d->next_id = u32(more + 4);
    d->id_mask = u32(more + 8);
    const size_t vendor = (u16(more + 16) + 3u) & ~3u, formats = (size_t)more[21] * 8;
    const size_t screen = 32 + vendor + formats;
    if (screen + 24 > len) { free(more); return -1; }
    d->root = u32(more + screen);
    d->rw = u16(more + screen + 20);
    d->rh = u16(more + screen + 22);
    free(more);
    d->seq = 0;
    d->queued = 0;
    for (int i = 0; i < NATOMS; ++i)
        if (!(d->atom[i] = intern(d, kAtoms[i]))) return -1;

    /* a window of ours: what owns the manager's selection, and says who manages here */
    d->check = d->next_id++;
    { const uint32_t b[7] = {d->check, d->root, 0xFFFFFFFFu /*x -1, y -1*/, 1 | (1u << 16), 2u << 16 /*no border, InputOnly*/, 0, 0};
      (void)request(d, X_CreateWindow, 0, b, 7); }
    set_property(d, d->check, d->atom[NET_SUPPORTING_WM_CHECK], A_WINDOW, &d->check, 1);
    set_property(d, d->root, d->atom[NET_SUPPORTING_WM_CHECK], A_WINDOW, &d->check, 1);
    { uint32_t body[5 + 2] = {d->check, d->atom[NET_WM_NAME], d->atom[UTF8_STRING], 8, 8};
      memcpy(body + 5, "linuxity", 8);
      (void)request(d, X_ChangeProperty, 0, body, 7); }
    { const uint32_t s[8] = {d->atom[NET_SUPPORTING_WM_CHECK], d->atom[NET_WM_NAME], d->atom[NET_WM_STATE], d->atom[NET_WM_STATE_FULLSCREEN],
                             d->atom[NET_WM_STATE_MAXIMIZED_VERT], d->atom[NET_WM_STATE_MAXIMIZED_HORZ], d->atom[NET_ACTIVE_WINDOW], d->atom[NET_CLOSE_WINDOW]};
      set_property(d, d->root, d->atom[NET_SUPPORTED], A_ATOM, s, 8); }
    /* windows ask us before they are shown or moved; the screen tells us when it changes */
    { const uint32_t b[3] = {d->root, 0x800, (1u << 20) | (1u << 19) | (1u << 17)}; (void)request(d, X_ChangeWindowAttributes, 0, b, 3); }
    /* (Xwayland lets programs in once somebody owns this) */
    { const uint32_t b[3] = {d->check, d->atom[WM_S0], 0}; (void)request(d, X_SetSelectionOwner, 0, b, 3); }
    { const uint32_t b = d->root; unsigned char h2[32]; if (request(d, X_GetGeometry, 0, &b, 1) != 0 || reply(d, h2, 0, 0, 0) != 0) return -1;
      d->rw = u16(h2 + 16); d->rh = u16(h2 + 18); }
    return 0;
}

/* ---- the servers ------------------------------------------------------------------- */

/* Whoever waits on the display's socket is turned away (there is no server
 * for them). Never waited for: the socket's flags are shared with a server
 * that had it, and that may have made it blocking. */
static void refuse(struct disp* d) {
    for (;;) {
        struct pollfd p = {d->lfd, POLLIN, 0};
        if (poll(&p, 1, 0) <= 0 || !(p.revents & POLLIN)) return;
        const int c = accept4(d->lfd, 0, 0, SOCK_CLOEXEC | SOCK_NONBLOCK);
        if (c < 0) return;
        close(c);
    }
}
static void stop(struct disp* d, const char* why) {
    if (d->fd >= 0) close(d->fd);
    d->fd = -1;
    if (d->server > 0) {
        kill(d->server, SIGTERM);
        for (int i = 0; i < 200 && waitpid(d->server, 0, WNOHANG) == 0; ++i) usleep(10000);
        kill(d->server, SIGKILL);
        (void)waitpid(d->server, 0, WNOHANG);
        say("linuxity-x11: :%d stopped (%s)", d->n, why);
    }
    d->server = 0;
    d->nwins = 0;
    d->focus = 0;
    d->seen = 0;
    d->idle = 0;
    /* those who came for the server that is gone, and found nobody answering */
    refuse(d);
}
/* Somebody connected to :n and no server runs: start one. */
static void start(struct disp* d) {
    int wm[2], fail[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, wm) != 0) { refuse(d); return; }
    if (pipe2(fail, O_CLOEXEC) != 0) { close(wm[0]); close(wm[1]); refuse(d); return; }
    const pid_t pid = fork();
    if (pid < 0) { close(wm[0]); close(wm[1]); close(fail[0]); close(fail[1]); refuse(d); return; }
    if (pid == 0) {
        char name[16], l[16], w[16];
        /* these two are the server's to keep */
        (void)fcntl(d->lfd, F_SETFD, 0);
        (void)fcntl(wm[1], F_SETFD, 0);
        snprintf(name, sizeof name, ":%d", d->n);
        snprintf(l, sizeof l, "%d", d->lfd);
        snprintf(w, sizeof w, "%d", wm[1]);
        /* -shm: there is no GPU to share; -ac: the socket is in the environment's own /tmp, which is who may connect */
        execlp("Xwayland", "Xwayland", name, "-listenfd", l, "-wm", w, "-shm", "-ac", "-noreset", "-nolisten", "tcp", (char*)0);
        const int e = errno;
        (void)!write(fail[1], &e, sizeof e);
        _exit(127);
    }
    close(wm[1]);
    close(fail[1]);
    int e = 0;
    const ssize_t n = read(fail[0], &e, sizeof e);
    close(fail[0]);
    if (n > 0) {
        (void)waitpid(pid, 0, 0);
        close(wm[0]);
        say("linuxity-x11: a program asked for an X11 display, and this environment has no Xwayland (%s). Install it: "
            "apk add xwayland xkeyboard-config, apt install xwayland, pacman -S xorg-xwayland, dnf install xorg-x11-server-Xwayland, "
            "zypper install xwayland, xbps-install xorg-server-xwayland", strerror(e));
        refuse(d);
        return;
    }
    d->server = pid;
    d->fd = wm[0];
    d->started = time(0);
    if (setup(d) != 0) { say("linuxity-x11: Xwayland on :%d did not come up (is there a Wayland display? WAYLAND_DISPLAY=%s)", d->n, getenv("WAYLAND_DISPLAY") ? getenv("WAYLAND_DISPLAY") : ""); stop(d, "it did not start"); refuse(d); return; }
    say("linuxity-x11: :%d is up, %dx%d", d->n, d->rw, d->rh);
}

static int listen_on(int n) {
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof sa);
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof sa.sun_path, "/tmp/.X11-unix/X%d", n);
    const int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) return -1;
    (void)unlink(sa.sun_path);
    if (bind(fd, (struct sockaddr*)&sa, sizeof sa) != 0 || listen(fd, 16) != 0) { close(fd); return -1; }
    (void)chmod(sa.sun_path, 0777);
    return fd;
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    (void)mkdir("/tmp/.X11-unix", 01777);
    (void)chmod("/tmp/.X11-unix", 01777);
    int any = 0;
    for (int i = 0; i < NDISP; ++i) {
        D[i].n = i;
        D[i].fd = -1;
        D[i].lfd = listen_on(i);
        any |= D[i].lfd >= 0;
    }
    if (!any) { say("linuxity-x11: cannot listen in /tmp/.X11-unix: %s", strerror(errno)); return 1; }
    for (;;) {
        struct pollfd p[NDISP];
        for (int i = 0; i < NDISP; ++i) {
            struct disp* d = &D[i];
            p[i].fd = d->server ? d->fd : d->lfd;
            p[i].events = POLLIN;
            p[i].revents = 0;
        }
        const int r = poll(p, NDISP, 1000);
        if (r < 0 && errno != EINTR) return 1;
        const time_t now = time(0);
        wl_drain();
        for (int i = 0; i < NDISP; ++i) {
            struct disp* d = &D[i];
            if (!d->server) { if (p[i].revents & POLLIN) start(d); continue; }
            if (p[i].revents & (POLLHUP | POLLERR)) { stop(d, "the server went away"); continue; }
            if (p[i].revents & POLLIN) {
                unsigned char e[32];
                if (get(d, e, 32) != 0) { stop(d, "the server went away"); continue; }
                if (e[0] == 1) {                    /* a reply nobody waits for: skip what follows it */
                    size_t extra = (size_t)u32(e + 4) * 4;
                    unsigned char sink[256];
                    while (extra) { const size_t k = extra < sizeof sink ? extra : sizeof sink; if (get(d, sink, k) != 0) break; extra -= k; }
                } else if (e[0] > 1) event(d, e);
            }
            /* what came while a reply was waited for */
            while (d->server && d->queued > 0) {
                unsigned char e[32];
                memcpy(e, d->queue[0], 32);
                memmove(d->queue[0], d->queue[1], (size_t)(--d->queued) * 32);
                event(d, e);
            }
            /* its last window is gone (a moment is given: a splash, then the real one), or none ever came */
            if (d->server && ((d->seen && d->idle && now - d->idle >= 3) || (!d->seen && now - d->started >= 60))) stop(d, "no windows left");
            /* reap one that ended by itself (its window was closed on the host) */
            if (d->server && waitpid(d->server, 0, WNOHANG) == d->server) { d->server = 0; stop(d, "closed"); }
        }
    }
}
