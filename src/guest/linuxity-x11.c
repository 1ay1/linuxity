/* linuxity-x11: X11 programs in an environment whose display is Wayland.
 *
 * A program that speaks X11 connects to $DISPLAY and finds this: one static
 * binary that an instance runs from its start. It listens on the display's
 * socket and does nothing else until somebody connects. Then it starts the
 * environment's own Xwayland and hands the compositor both ends it needs
 * (linuxity_x11_v1.run): the compositor is the X window manager, and every X
 * window a window of the host's (src/display/core/xwm.hpp). When no program
 * is left the compositor hangs up, the server ends, and this listens again.
 *
 * An environment without Xwayland has it installed when it is first asked
 * for, by its own package manager, while the program that asked waits.
 *
 * It links nothing: it has to run in every distribution.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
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

static void say(const char* f, ...) {
    va_list a;
    va_start(a, f);
    vfprintf(stderr, f, a);
    va_end(a);
    fputc('\n', stderr);
}

/* ---- the compositor: a few bytes of Wayland, written by hand --------------------- */

static int wl = -1;             /* the connection, or -1 */

static uint32_t u32(const unsigned char* p) { uint32_t v; memcpy(&v, p, 4); return v; }
static int wl_get(void* p, size_t n) {
    char* c = p;
    while (n) {
        struct pollfd w = {wl, POLLIN, 0};
        if (poll(&w, 1, 5000) <= 0) return -1;
        const ssize_t k = recv(wl, c, n, 0);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return -1;
        c += k;
        n -= (size_t)k;
    }
    return 0;
}
static int wl_put(const void* p, size_t n, const int* fds, int nfds) {
    struct iovec v = {(void*)p, n};
    union { struct cmsghdr h; char room[CMSG_SPACE(2 * sizeof(int))]; } c;
    struct msghdr m;
    memset(&m, 0, sizeof m);
    memset(&c, 0, sizeof c);
    m.msg_iov = &v;
    m.msg_iovlen = 1;
    if (nfds) {
        m.msg_control = c.room;
        m.msg_controllen = CMSG_SPACE((size_t)nfds * sizeof(int));
        struct cmsghdr* h = CMSG_FIRSTHDR(&m);
        h->cmsg_level = SOL_SOCKET;
        h->cmsg_type = SCM_RIGHTS;
        h->cmsg_len = CMSG_LEN((size_t)nfds * sizeof(int));
        memcpy(CMSG_DATA(h), fds, (size_t)nfds * sizeof(int));
    }
    ssize_t k;
    do k = sendmsg(wl, &m, MSG_NOSIGNAL); while (k < 0 && errno == EINTR);
    return k == (ssize_t)n ? 0 : -1;        /* (a message of ours always fits) */
}
static void hang_up(void) { if (wl >= 0) close(wl); wl = -1; }

static int dial(void) {
    struct sockaddr_un sa;
    const char* name = getenv("WAYLAND_DISPLAY");
    const char* dir = getenv("XDG_RUNTIME_DIR");
    memset(&sa, 0, sizeof sa);
    sa.sun_family = AF_UNIX;
    if (!name || !*name) name = "wayland-0";
    if (name[0] == '/') snprintf(sa.sun_path, sizeof sa.sun_path, "%s", name);
    else snprintf(sa.sun_path, sizeof sa.sun_path, "%s/%s", dir ? dir : "/run/user/0", name);
    const int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd >= 0 && connect(fd, (struct sockaddr*)&sa, sizeof sa) == 0) return fd;
    if (fd >= 0) close(fd);
    return -1;
}
/* Connect and bind linuxity_x11_v1 as object 4. 0, or -1. */
static int hello(void) {
    if (wl >= 0) {                          /* still there? (an app restarts, its compositor with it) */
        unsigned char sink[4096];
        ssize_t k;
        while ((k = recv(wl, sink, sizeof sink, MSG_DONTWAIT)) > 0) {}
        if (k < 0 && (errno == EAGAIN || errno == EINTR)) return 0;
        hang_up();
    }
    if ((wl = dial()) < 0) return -1;
    /* wl_display.get_registry(2), wl_display.sync(3) */
    const uint32_t ask[6] = {1, (12u << 16) | 1, 2, 1, (12u << 16) | 0, 3};
    if (wl_put(ask, sizeof ask, 0, 0) != 0) { hang_up(); return -1; }
    int bound = 0;
    for (;;) {
        unsigned char head[8], body[1024];
        if (wl_get(head, 8) != 0) break;
        const size_t n = (u32(head + 4) >> 16) - 8;
        if (n > sizeof body || wl_get(body, n) != 0) break;
        if (u32(head) == 3) { if (bound) return 0; break; }                 /* the callback: that was all */
        if (u32(head) != 2 || (u32(head + 4) & 0xffff) != 0) continue;
        /* wl_registry.global(name, interface, version) */
        if (u32(body + 4) == 16 && !memcmp(body + 8, "linuxity_x11_v1", 16) && u32(body + 24) >= 2) {
            uint32_t m[2 + 8] = {2, (40u << 16) | 0, u32(body), 16, 0, 0, 0, 0, 2 /*version*/, 4 /*the new object*/};
            memcpy(m + 4, "linuxity_x11_v1", 16);
            if (wl_put(m, sizeof m, 0, 0) != 0) break;
            bound = 1;
        }
    }
    hang_up();
    return -1;
}
/* Tell the user. */
static void notice(const char* text) {
    unsigned char m[8 + 4 + 256];
    const uint32_t len = (uint32_t)strnlen(text, 250) + 1, padded = (len + 3) & ~3u, size = 12 + padded;
    say("linuxity-x11: %s", text);
    if (hello() != 0) return;
    memset(m, 0, sizeof m);
    { const uint32_t h[3] = {4, (size << 16) | 3, len}; memcpy(m, h, 12); }
    memcpy(m + 12, text, len - 1);
    if (wl_put(m, size, 0, 0) != 0) hang_up();
}

/* ---- the server ------------------------------------------------------------------- */

static int lfd = -1;
static pid_t server;
static time_t started;

/* Whoever waits on the display's socket is turned away. */
static void refuse(void) {
    for (;;) {
        struct pollfd p = {lfd, POLLIN, 0};
        if (poll(&p, 1, 0) <= 0 || !(p.revents & POLLIN)) return;
        const int c = accept4(lfd, 0, 0, SOCK_CLOEXEC | SOCK_NONBLOCK);
        if (c < 0) return;
        close(c);
    }
}

static int have_xwayland(void) {
    static const char* const at[] = {"/usr/bin/Xwayland", "/usr/local/bin/Xwayland", "/bin/Xwayland", "/run/current-system/sw/bin/Xwayland"};
    for (size_t i = 0; i < sizeof at / sizeof at[0]; ++i)
        if (access(at[i], X_OK) == 0) return 1;
    return 0;
}

/* With what the distribution has, and nothing it doesn't: a package manager in
 * use is waited for, and lists of packages are fetched only if the ones there
 * no longer do. */
static const char kInstall[] =
    "PATH=$PATH:/usr/local/sbin:/usr/sbin:/sbin:/usr/bin:/bin; export DEBIAN_FRONTEND=noninteractive; exec </dev/null\n"
    "if command -v pacman; then i=0; while [ -e /var/lib/pacman/db.lck ] && [ $i -lt 180 ]; do sleep 1; i=$((i+1)); done\n"
    "  p='pacman --noconfirm --needed'; $p -S xorg-xwayland || $p -Sy xorg-xwayland\n"
    "elif command -v apk; then apk add --wait 180 xwayland xkeyboard-config || apk add -U xwayland xkeyboard-config\n"
    "elif command -v apt-get; then a='apt-get -y -o DPkg::Lock::Timeout=180 --no-install-recommends install xwayland xkb-data x11-xkb-utils'\n"
    "  $a || { apt-get update; $a; }\n"
    "elif command -v dnf; then dnf -y install xorg-x11-server-Xwayland\n"
    "elif command -v zypper; then zypper -n install xwayland\n"
    "elif command -v xbps-install; then xbps-install -Sy xorg-server-xwayland\n"
    "elif command -v emerge; then emerge -q x11-base/xwayland\n"
    "else exit 3; fi 1>&2\n";

static int install(void) {
    static time_t failed;
    int st = 0;
    if (failed && time(0) - failed < 60) return -1;
    notice("Installing X11 support for this program. It opens when that is done.");
    const pid_t p = fork();
    if (p == 0) { execl("/bin/sh", "sh", "-c", kInstall, (char*)0); _exit(127); }
    while (p > 0 && waitpid(p, &st, 0) < 0 && errno == EINTR) {}
    if (p > 0 && have_xwayland()) { failed = 0; return 0; }
    failed = time(0);
    notice(p > 0 && WIFEXITED(st) && WEXITSTATUS(st) == 3
               ? "This program needs X11 support, and there is no package manager here to install Xwayland with."
               : "Could not install X11 support. Is there a network? Installing the package xwayland by hand does it too.");
    return -1;
}

/* Somebody connected and no server runs: start one. */
static void start(void) {
    int wm[2] = {-1, -1}, w[2] = {-1, -1};
    if (!have_xwayland() && install() != 0) { refuse(); return; }
    if (hello() != 0) {
        say("linuxity-x11: no compositor of linuxity's at WAYLAND_DISPLAY=%s", getenv("WAYLAND_DISPLAY") ? getenv("WAYLAND_DISPLAY") : "");
        refuse();
        return;
    }
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, wm) != 0 || socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, w) != 0) goto out;
    server = fork();
    if (server == 0) {
        char l[16], m[16], s[16];
        (void)fcntl(lfd, F_SETFD, 0);
        (void)fcntl(wm[1], F_SETFD, 0);
        (void)fcntl(w[1], F_SETFD, 0);
        snprintf(l, sizeof l, "%d", lfd);
        snprintf(m, sizeof m, "%d", wm[1]);
        snprintf(s, sizeof s, "%d", w[1]);
        setenv("WAYLAND_SOCKET", s, 1);
        unsetenv("DISPLAY");
        signal(SIGPIPE, SIG_DFL);
        /* -shm: there is no GPU to share; -ac: the socket is in the environment's own /tmp, which is who may connect */
        execlp("Xwayland", "Xwayland", ":0", "-rootless", "-listenfd", l, "-wm", m, "-shm", "-ac", "-noreset", "-nolisten", "tcp", (char*)0);
        _exit(127);
    }
    if (server < 0) { server = 0; goto out; }
    started = time(0);
    {
        const uint32_t m[2] = {4, (8u << 16) | 2 /*run*/};
        const int fds[2] = {wm[0], w[0]};
        if (wl_put(m, sizeof m, fds, 2) != 0) { hang_up(); kill(server, SIGTERM); }
    }
out:
    for (int i = 0; i < 2; ++i) { if (wm[i] >= 0) close(wm[i]); if (w[i] >= 0) close(w[i]); }
    if (!server) refuse();
}

static void on_child(int s) { (void)s; }

int main(void) {
    struct sigaction sa;
    struct sockaddr_un at;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_child;               /* (it interrupts the poll) */
    sigaction(SIGCHLD, &sa, 0);
    signal(SIGPIPE, SIG_IGN);
    (void)mkdir("/tmp/.X11-unix", 01777);
    (void)chmod("/tmp/.X11-unix", 01777);
    memset(&at, 0, sizeof at);
    at.sun_family = AF_UNIX;
    snprintf(at.sun_path, sizeof at.sun_path, "/tmp/.X11-unix/X0");
    lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    (void)unlink(at.sun_path);
    if (lfd < 0 || bind(lfd, (struct sockaddr*)&at, sizeof at) != 0 || listen(lfd, 128) != 0) {
        say("linuxity-x11: cannot listen at %s: %s", at.sun_path, strerror(errno));
        return 1;
    }
    (void)chmod(at.sun_path, 0777);
    for (;;) {
        struct pollfd p = {server ? -1 : lfd, POLLIN, 0};
        const int r = poll(&p, 1, 1000);
        if (r < 0 && errno != EINTR) return 1;
        int st = 0;
        if (server && waitpid(server, &st, WNOHANG) == server) {
            server = 0;
            if (WIFEXITED(st) && WEXITSTATUS(st) == 0) continue;
            say("linuxity-x11: Xwayland ended (%s %d)", WIFSIGNALED(st) ? "signal" : "status", WIFSIGNALED(st) ? WTERMSIG(st) : WEXITSTATUS(st));
            /* one that doesn't come up is not started over and over for whoever still waits */
            if (time(0) - started < 5) refuse();
        }
        if (!server && r > 0 && (p.revents & POLLIN)) start();
    }
}
