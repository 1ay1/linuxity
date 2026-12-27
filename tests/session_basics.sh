#!/bin/bash
# session_basics.sh LINUXITY ROOT: what a session finds that a booted machine
# would have made. A machine id (an image comes with none, and nothing finds
# a session bus without one), a runtime directory that is its user's alone, a
# /dev whose modes are those of this start, a
# session bus where the image has a dbus-daemon -- and the services of the
# instance's start run: dynamically linked ones died of SIGSEGV there, started
# before the in-guest handler was set up.
set -u
L=$(readlink -f "$1"); R=$(readlink -f "$2")
[ -x "$R/bin/ls" ] || [ -x "$R/usr/bin/ls" ] || { echo "SKIP: the rootfs has no ls"; exit 77; }
d=$(mktemp -d "${TMPDIR:-/tmp}/lx-sess.XXXXXX")
export LINUXITY_HOME=$d/home
trap '"$L" stop box >/dev/null 2>&1; chmod -R u+rwx "$d" 2>/dev/null; rm -rf "$d"' EXIT
fail() { echo "FAIL $*"; exit 1; }
until_ok() { local n=$1; shift; while [ $n -gt 0 ]; do "$@" >/dev/null 2>&1 && return 0; n=$((n-1)); timeout 0.05 tail -f /dev/null; done; return 1; }
lx() { env -u WAYLAND_DISPLAY -u DISPLAY -u DBUS_SESSION_BUS_ADDRESS timeout 60 "$L" "$@"; }

mkdir -p "$d/home/envs/box"
cat > "$d/home/envs/box/env.vibe" <<EOF
name box
rootfs $R
login { user root }
service {
  hello { command [ /bin/ls / ] restart no }
}
EOF

# 1. the machine id: there, well-formed, and the same after a restart
id1=$(lx lx @box -T /bin/cat /etc/machine-id 2>&1)
echo "$id1" | grep -Eq '^[0-9a-f]{32}$' || fail "no machine id: $id1"
# 2. the service of the instance's start ran, once
until_ok 100 sh -c "'$L' svc @box | grep -Eq '^hello +(stopped|failed)'" || fail "the service never ended: $(lx svc @box)"
lx svc @box | grep -Eq '^hello +stopped .*restarts 0 +last exit 0' || fail "a service at the instance's start: $(lx svc @box | grep hello)"
grep -q '^etc$' "$d/home/envs/box/logs/hello.log" || fail "the service wrote nothing"
# 3. the runtime directory is its user's alone
out=$(lx lx @box -T /bin/sh -c 'stat -c %a "$XDG_RUNTIME_DIR"' 2>&1)
[ "$out" = 700 ] || fail "XDG_RUNTIME_DIR is mode $out"
# 4. a session bus, where the image can run one
bus=
if [ -x "$R/usr/bin/dbus-daemon" ] || [ -x "$R/bin/dbus-daemon" ]; then
    out=$(lx lx @box -T /bin/sh -c 'echo "$DBUS_SESSION_BUS_ADDRESS"; i=0; until [ -S "$XDG_RUNTIME_DIR/bus" ] || [ $i -gt 50000 ]; do i=$((i+1)); done; [ -S "$XDG_RUNTIME_DIR/bus" ] && echo listening' 2>&1)
    echo "$out" | grep -q '^unix:path=/run/user/0/bus$' || fail "no bus address: $out"
    echo "$out" | grep -q '^listening$' || fail "nothing listens on the bus: $(lx svc @box | grep bus)"
    bus=" (with a session bus)"
fi
lx stop box >/dev/null 2>&1
id2=$(lx lx @box -T /bin/cat /etc/machine-id 2>&1)
[ "$id1" = "$id2" ] || fail "the machine id changed over a restart: $id1, then $id2"
# 5. /dev is made anew at every start: a mode root gave /dev/null does not outlive the instance
out=$(lx lx @box -T /bin/sh -c 'chmod 755 /dev/null && stat -c %a /dev/null' 2>&1)
[ "$out" = 755 ] || fail "chmod of /dev/null: $out"
lx stop box >/dev/null 2>&1
out=$(lx lx @box -T /bin/sh -c 'stat -c %a /dev/null' 2>&1)
[ "$out" = 666 ] || fail "/dev/null is mode $out after a restart"
# 6. an image's own id is the image's
lx lx @box -T /bin/sh -c 'echo 0123456789abcdef0123456789abcdef > /etc/machine-id' || fail "cannot write /etc/machine-id"
lx stop box >/dev/null 2>&1
out=$(lx lx @box -T /bin/cat /etc/machine-id 2>&1)
[ "$out" = 0123456789abcdef0123456789abcdef ] || fail "an id written to /etc/machine-id did not stay: $out"
echo "ok$bus"
