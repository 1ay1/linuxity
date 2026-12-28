#!/bin/bash
# env_start.sh LINUXITY: an environment starts whenever it is asked to. Asked
# by several at once (a terminal and a program, as an app does), after its
# instance was killed, while it is stopping, with another instance's number
# left in its pid file: it is up afterwards, once, and every asker was told
# so. And when it cannot start, the asker is told why.
set -u
L=$(readlink -f "$1")
d=$(mktemp -d "${TMPDIR:-/tmp}/lx-start.XXXXXX")
export LINUXITY_HOME=$d/home
trap 'for e in box other; do "$L" stop $e >/dev/null 2>&1; done; for e in box other; do p=$(cat "$LINUXITY_HOME/envs/$e/run/pid" 2>/dev/null) && [ -n "$p" ] && kill -KILL "$p" 2>/dev/null; done; rm -rf "$d"' EXIT
fail() { echo "FAIL $*"; exit 1; }
nap() { timeout 0.02 tail -f /dev/null; }
# until the askers that write to out.* have all said how it went (no bare wait)
join() { local n=0; while [ "$(cat "$d"/out.* 2>/dev/null | grep -c '^rc=')" -lt "$1" ] && [ $n -lt 3000 ]; do n=$((n+1)); nap; done; }
# all the instances of an environment there are
instances() { n=0; for p in $(pgrep -f "^[^ ]+ __up $1 "); do case "$(tr '\0' '\n' < /proc/$p/environ 2>/dev/null)" in *"LINUXITY_HOME=$LINUXITY_HOME"*) n=$((n+1)) ;; esac; done; echo $n; }
running() { "$L" ls --json | grep -q "\"name\":\"$1\",\"running\":true"; }

mkdir -p "$d/root/bin" "$d/root/etc" "$d/root/root"
printf 'int main(void) { return 0; }\n' > "$d/ok.c"
cc -static -O1 -o "$d/root/bin/ok" "$d/ok.c" 2>/dev/null || { echo "no static libc to build a guest with"; exit 77; }
for e in box other; do "$L" new "$d/root" $e >/dev/null 2>&1 || fail "cannot make $e"; done

# -- eight ask at once, some to start it and some to run a program in it
for round in 1 2 3 4 5; do
    rm -f "$d"/out.*
    for i in 1 2 3 4 5 6 7 8; do
        if [ $((i % 2)) = 0 ]; then ("$L" start box > "$d/out.$i" 2>&1; echo "rc=$?" >> "$d/out.$i") &
        else ("$L" lx @box -T /bin/ok > "$d/out.$i" 2>&1; echo "rc=$?" >> "$d/out.$i") & fi
    done
    join 8
    bad=$(grep -L '^rc=0$' "$d"/out.* | wc -l)
    [ "$bad" = 0 ] || { cat "$d"/out.*; fail "round $round: $bad of 8 were told it did not start"; }
    [ "$(instances box)" = 1 ] || fail "round $round: $(instances box) instances of one environment"
    "$L" stop box >/dev/null 2>&1 || fail "cannot stop it"
done
echo "ok   asked by eight at once, five times: up each time, once"

# -- the program it is started for finds the session's bus, however slow that
#    one is to listen
mkdir -p "$d/root/usr/bin"
cat > "$d/bus.c" <<'C'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
int main(int c, char** v) {
    struct sockaddr_un a = {AF_UNIX, {0}};
    const char* p = c > 2 ? v[2] : getenv("DBUS_SESSION_BUS_ADDRESS");     /* the daemon's argument, or a client's */
    if (!p || !(p = strstr(p, "unix:path="))) { fprintf(stderr, "no address\n"); return 3; }
    snprintf(a.sun_path, sizeof a.sun_path, "%s", p + 10);
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (c < 3) { if (connect(s, (void*)&a, sizeof a) == 0) return 0; perror(a.sun_path); return 1; }
    usleep(200000);
    if (bind(s, (void*)&a, sizeof a)) return 1;
    usleep(100000);
    if (listen(s, 8)) return 1;
    for (;;) close(accept(s, 0, 0));
}
C
cc -static -O1 -o "$d/root/usr/bin/dbus-daemon" "$d/bus.c" || fail "cannot build the bus"
cp "$d/root/usr/bin/dbus-daemon" "$d/root/bin/ask"
for round in 1 2 3; do
    "$L" lx @box -T /bin/ask || fail "a program started with the environment found no bus"
    "$L" stop box >/dev/null 2>&1 || fail "cannot stop it"
done
echo "ok   a program that is up before the session's bus waits for it"

# -- its instance is killed: what it left (a pid file, a socket) is not in the way
"$L" start box >/dev/null 2>&1 || fail "does not start"
pid=$(cat "$LINUXITY_HOME/envs/box/run/pid")
kill -KILL "$pid"
n=0; while kill -0 "$pid" 2>/dev/null && [ $n -lt 200 ]; do n=$((n+1)); nap; done
running box && fail "a killed instance is still listed as running"
"$L" lx @box -T /bin/ok || fail "does not start after its instance was killed"
echo "ok   starts after its instance was killed"

# ... at whatever moment, one it is starting a program or a service at included
for round in $(seq 40); do
    rm -f "$LINUXITY_HOME/envs/box/run/pid"
    ("$L" start box >/dev/null 2>&1 &)
    n=0; while ! [ -s "$LINUXITY_HOME/envs/box/run/pid" ] && [ $n -lt 5000 ]; do n=$((n+1)); done
    n=0; while [ $n -lt $((round * 60)) ]; do n=$((n+1)); done
    kill -KILL "$(cat "$LINUXITY_HOME/envs/box/run/pid" 2>/dev/null)" 2>/dev/null
    timeout 20 "$L" lx @box -T /bin/ok || fail "round $round: does not start after its instance was killed while starting"
    "$L" stop box >/dev/null 2>&1
done
echo "ok   ... killed at any moment of its start"

# -- another environment's instance has the number in its pid file (a phone
#    after the app was ended: all come back, with each other's old numbers)
"$L" stop box >/dev/null 2>&1
"$L" start other >/dev/null 2>&1 || fail "the other does not start"
cp "$LINUXITY_HOME/envs/other/run/pid" "$LINUXITY_HOME/envs/box/run/pid"
running box && fail "listed as running because another environment is"
"$L" lx @box -T /bin/ok || fail "does not start with another instance's number in its pid file"
[ "$(instances box)" = 1 ] || fail "no instance of its own"
echo "ok   another instance's number in its pid file is not taken for it"

# -- asked to start while it is stopping
for round in 1 2 3 4 5 6; do
    rm -f "$d"/out.*
    ("$L" stop box > "$d/out.1" 2>&1; echo "rc=0" >> "$d/out.1") &
    ("$L" start box > "$d/out.2" 2>&1; echo "rc=$?" >> "$d/out.2") &
    join 2
    grep -q '^rc=0$' "$d/out.2" || { cat "$d/out.2"; fail "round $round: told it did not start while it was stopping"; }
    # (the stop may have come second: then it is down, and that is not this test's)
    "$L" lx @box -T /bin/ok || fail "round $round: does not run a program after a stop and a start at once"
done
echo "ok   starts while it is stopping"

# -- it cannot start: the asker is told why, not where a log is
"$L" stop box >/dev/null 2>&1
mv "$d/root" "$d/root.away"
out=$("$L" start box 2>&1) && fail "started without its files"
mv "$d/root.away" "$d/root"
case "$out" in *"$d/root"*) ;; *) fail "not told why: $out" ;; esac
"$L" lx @box -T /bin/ok || fail "does not start once what was wrong is put right"
echo "ok   told why when it cannot start: $(printf '%s' "$out" | tr '\n' ' ' | cut -c1-110)"
# -- stopped, it is gone; removed while it runs, it is gone too
"$L" stop box >/dev/null 2>&1
[ "$(instances box)" = 0 ] || fail "an instance is left after a stop"
"$L" start box >/dev/null 2>&1 || fail "does not start"
"$L" rm box --yes >/dev/null 2>&1 || fail "cannot remove it while it runs"
n=0; while [ "$(instances box)" != 0 ] && [ $n -lt 200 ]; do n=$((n+1)); nap; done
[ "$(instances box)" = 0 ] || fail "an instance is left of an environment that was removed"
echo "ok   no instance is left after a stop, or of one removed while it ran"
echo "all of it holds"
