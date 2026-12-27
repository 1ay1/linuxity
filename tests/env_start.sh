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

# -- its instance is killed: what it left (a pid file, a socket) is not in the way
"$L" start box >/dev/null 2>&1 || fail "does not start"
pid=$(cat "$LINUXITY_HOME/envs/box/run/pid")
kill -KILL "$pid"
n=0; while kill -0 "$pid" 2>/dev/null && [ $n -lt 200 ]; do n=$((n+1)); nap; done
running box && fail "a killed instance is still listed as running"
"$L" lx @box -T /bin/ok || fail "does not start after its instance was killed"
echo "ok   starts after its instance was killed"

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
