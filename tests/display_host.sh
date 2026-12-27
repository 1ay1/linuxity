#!/bin/bash
# display_host.sh LINUXITY LINUXITY-DISPLAY: on a desktop, a guest's programs
# open their windows on the compositor of whoever started them. The host's
# WAYLAND_DISPLAY names a socket in the host's runtime directory, which the
# guest's is not: handed on as it was, every program said "cannot open
# display". Also: an instance that came up with no display (at boot, over
# ssh) serves one to a caller that has one, and an X11 display goes the same
# way.
set -u
L=$(readlink -f "$1"); D=$(readlink -f "$2")
d=$(mktemp -d "${TMPDIR:-/tmp}/lx-disp.XXXXXX")
export LINUXITY_HOME=$d/home
x=
trap '"$L" stop box >/dev/null 2>&1; kill $(pgrep -f -- "--socket $d/rt/wayland-7") $xsrv 2>/dev/null; [ -n "$x" ] && rm -f /tmp/.X11-unix/X$x; chmod -R u+rwx "$d" 2>/dev/null; rm -rf "$d"' EXIT
xsrv=
fail() { echo "FAIL $*"; exit 1; }
until_ok() { local n=$1; shift; while [ $n -gt 0 ]; do "$@" >/dev/null 2>&1 && return 0; n=$((n-1)); timeout 0.05 tail -f /dev/null; done; return 1; }

# the guest's program: says what display it was given and whether it answers
mkdir -p "$d/root/bin" "$d/root/etc" "$d/root/root" "$d/root/tmp" "$d/root/run" "$d/rt"
cat > "$d/wl.c" <<'EOF'
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
static int dial(const char* path) {
    struct sockaddr_un sa = {.sun_family = AF_UNIX};
    if (strlen(path) >= sizeof sa.sun_path) return -1;
    strcpy(sa.sun_path, path);
    const int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (connect(fd, (struct sockaddr*)&sa, sizeof sa) != 0) { close(fd); return -1; }
    return fd;
}
int main(void) {
    const char* wd = getenv("WAYLAND_DISPLAY");
    const char* rt = getenv("XDG_RUNTIME_DIR");
    const char* xd = getenv("DISPLAY");
    char path[512];
    printf("WAYLAND_DISPLAY=%s DISPLAY=%s\n", wd ? wd : "-", xd ? xd : "-");
    if (wd && *wd) {
        if (*wd == '/') snprintf(path, sizeof path, "%s", wd);
        else snprintf(path, sizeof path, "%s/%s", rt ? rt : "", wd);
        const int fd = dial(path);
        if (fd < 0) { puts("wayland: no answer"); }
        else {
            const uint32_t m[3] = {1, (12u << 16) | 1u, 2};   /* wl_display.get_registry(2) */
            char buf[4096];
            struct pollfd p = {fd, POLLIN, 0};
            long n = write(fd, m, sizeof m) == sizeof m && poll(&p, 1, 3000) == 1 ? read(fd, buf, sizeof buf) : -1;
            puts(n >= 8 ? "wayland: a compositor" : "wayland: silence");
        }
    } else puts("wayland: none");
    if (xd && xd[0] == ':') {
        snprintf(path, sizeof path, "/tmp/.X11-unix/X%s", xd + 1);
        const int fd = dial(path);
        puts(fd >= 0 ? "x11: a server" : "x11: no answer");
    } else puts("x11: none");
    return 0;
}
EOF
cc -static -O1 -o "$d/root/bin/wl" "$d/wl.c" 2>/dev/null || { echo "no static libc to build a guest with"; exit 77; }
"$L" new "$d/root" box >/dev/null 2>&1 || fail "cannot make the environment"

# the desktop: a compositor in a runtime directory of its own, and an X socket
# (stopped by its socket's name: setsid may fork, and then $! is not it)
(cd "$d" && XDG_RUNTIME_DIR="$d/rt" setsid "$D" --socket "$d/rt/wayland-7" </dev/null >"$d/comp.log" 2>&1 &)
until_ok 100 test -S "$d/rt/wayland-7" || fail "no compositor to test with: $(tail -n 2 "$d/comp.log")"
if [ -d /tmp/.X11-unix ] && [ -w /tmp/.X11-unix ]; then
    for n in 91 92 93 94; do [ -e /tmp/.X11-unix/X$n ] || { x=$n; break; }; done
fi
if [ -n "$x" ]; then
    python3 -c 'import socket,sys,time
s=socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); s.listen(8)
while True: s.accept()' /tmp/.X11-unix/X$x </dev/null >/dev/null 2>&1 &
    xsrv=$!
    until_ok 100 test -S /tmp/.X11-unix/X$x || x=
fi
desk() { env XDG_RUNTIME_DIR="$d/rt" WAYLAND_DISPLAY=wayland-7 ${x:+DISPLAY=:$x} "$@"; }
bare() { env -u WAYLAND_DISPLAY -u DISPLAY -u XAUTHORITY XDG_RUNTIME_DIR=/nonexistent "$@"; }
want() { echo "$out" | grep -q "$1" || fail "$2: $(echo "$out" | tr '\n' '|')"; }

# 1. an instance started on the desktop
out=$(desk "$L" lx @box -T /bin/wl 2>&1)
want "^WAYLAND_DISPLAY=wayland-0 " "started on a desktop, the display is not under its own name"
want "wayland: a compositor" "started on a desktop"
[ -z "$x" ] || want "x11: a server" "started on a desktop"

# 2. the same instance, asked from where there is no display: it keeps its own
out=$(bare "$L" lx @box -T /bin/wl 2>&1)
want "wayland: a compositor" "asked from a login without a display"

# 3. an instance that came up with none, asked from the desktop
"$L" stop box >/dev/null 2>&1
out=$(bare "$L" lx @box -T /bin/wl 2>&1)
want "wayland: none" "no display anywhere"
out=$(desk "$L" lx @box -T /bin/wl 2>&1)
want "wayland: a compositor" "an instance without a display, asked from a desktop"
[ -z "$x" ] || want "x11: a server" "an instance without a display, asked from a desktop"
out=$(bare "$L" lx @box -T /bin/wl 2>&1)
want "wayland: none" "the next caller without one got the last caller's"

# 4. a display the user names is the user's
out=$(desk "$L" lx @box -T -e WAYLAND_DISPLAY=/nowhere/w /bin/wl 2>&1)
want "^WAYLAND_DISPLAY=/nowhere/w " "-e WAYLAND_DISPLAY"

# 5. a run of its own
out=$(desk "$L" --quiet --root "$d/root" /bin/wl 2>&1)
want "wayland: a compositor" "a run without an environment"
echo "ok${x:+ (with X11)}"
