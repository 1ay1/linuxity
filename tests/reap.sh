#!/bin/bash
# reap.sh LINUXITY ROOT: what a killed run leaves in the temporary directory
# (its /tmp, its overlay, the handler's table, a tmpfs the guest mounted) is
# removed by the next run to start, and a live run's is left alone.
set -u
L=$(readlink -f "$1"); R=$2
d=$(mktemp -d "${TMPDIR:-/tmp}/lx-reap.XXXXXX")
trap 'kill -9 $live 2>/dev/null; chmod -R u+rwx "$d" 2>/dev/null; rm -rf "$d"' EXIT
export LINUXITY_TMPDIR=$d
live=
fail() { echo "FAIL $*"; ls "$d"; exit 1; }
until_ok() { local n=$1; shift; while [ $n -gt 0 ]; do "$@" >/dev/null 2>&1 && return 0; n=$((n-1)); timeout 0.05 tail -f /dev/null; done; return 1; }
count() { ls "$d" | grep -c "^linuxity-$1"; }

# one run that is killed in the middle, with files in its /tmp it made unreadable
"$L" --quiet --root "$R" /bin/sh -c 'mkdir -p /tmp/a/b; echo x > /tmp/a/b/f; chmod 000 /tmp/a/b /tmp/a; mkdir /mnt/t 2>/dev/null; mount -t tmpfs none /mnt 2>/dev/null; echo y > /mnt/g; echo up > /tmp/ready; exec sleep 100' &
victim=$!
until_ok 200 sh -c "ls $d/linuxity-tmp-*/ready" || fail "the first run never got going"
[ "$(count tmp-)" = 1 ] || fail "no private /tmp to leave behind"
old=$(ls "$d" | grep '^linuxity-tmp-')
kill -9 $victim; wait $victim 2>/dev/null
# (its guests go with it; until then the files are in use)
until_ok 200 sh -c "! pgrep -f 'sleep 100' -P $victim" || true
[ -d "$d/$old" ] || fail "a killed run cleaned up after itself?"

# one that stays alive
"$L" --quiet --root "$R" /bin/sh -c 'echo up > /tmp/ready; exec sleep 100' &
live=$!
until_ok 200 sh -c "ls -d $d/linuxity-tmp-*/ready | grep -v /$old/" || fail "the second run never got going"
# starting it removed the dead one's things, in the background
until_ok 200 sh -c "[ ! -e $d/$old ]" || fail "the killed run's /tmp is still there"
for kind in upper- fp- tmpfs-; do
    until_ok 100 sh -c "[ \$(ls $d | grep -c '^linuxity-$kind') -le 1 ]" || fail "the killed run's $kind is still there"
done
until_ok 200 sh -c "! ls $d | grep -q '^linuxity-dead-'" || fail "moved out of the way and left there"

# a third comes and goes: the live one's are untouched, its own are gone
"$L" --quiet --root "$R" /bin/true || fail "a run beside a live one"
[ -e "$(ls -d "$d"/linuxity-tmp-*/ready)" ] || fail "a live run's /tmp was removed"
[ "$(count tmp-)" = 1 ] && [ "$(count upper-)" = 1 ] || fail "a finished run left something"
[ "$(ls "$d/linuxity-runs" | wc -l)" = 1 ] || fail "locks: $(ls "$d/linuxity-runs")"
kill -9 $live; wait $live 2>/dev/null; live=
echo ok
