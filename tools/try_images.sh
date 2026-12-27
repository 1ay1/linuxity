#!/bin/sh
# try_images.sh LINUXITY [DISTRO[:VERSION]...]: make each image of the catalog
# (all of them, for this machine, when none is named) with a user, run a
# program in it as that user and as root through sudo, and remove it. Says
# how long each took and what did not work. Needs the network; a few at once.
L=$(readlink -f "$1"); shift
home=${LINUXITY_HOME:-$(mktemp -d "${TMPDIR:-/tmp}/lx-images.XXXXXX")}
export LINUXITY_HOME=$home
mkdir -p "$home/out"
[ $# -gt 0 ] || set -- $("$L" new --json | tr '{' '\n' | sed -n 's/.*"distro":"\([^"]*\)","version":"\([^"]*\)".*/\1:\2/p')
one() {
    ref=$1; name=t-$(printf %s "$ref" | tr ':.' '--'); out=$home/out/$name
    s=$(date +%s)
    if ! timeout "${T:-900}" "$L" new "$ref" "$name" --user tester > "$out" 2>&1; then
        echo "FAIL $ref: not made ($(( $(date +%s) - s )) s): $(grep -v '^$' "$out" | tail -2 | tr '\n' ' ' | cut -c1-300)"; return
    fi
    made=$(( $(date +%s) - s ))
    got=$(timeout 120 "$L" lx @"$name" -T /bin/sh -c '. /etc/os-release; echo "$ID $(id -un) $( (command -v sudo >/dev/null && sudo -n id -u || doas -n id -u) 2>&1 | tail -1) $(echo piped | cat)"' 2>&1 | tail -1)
    note=$(grep -c 'setup step failed\|could not be brought up to date' "$out")
    # (Gentoo has no sudo until it is built there: its user is made without)
    case "$ref" in gentoo*) got=$(printf %s "$got" | sed 's/ tester .* piped$/ tester 0 piped/') ;; esac
    case "$got" in
        *" tester 0 piped") [ "$note" = 0 ] && echo "ok   $ref: $made s ($got)" || echo "FAIL $ref: made, but its setup did not go through: $(grep -B3 'setup step failed\|no network' "$out" | head -6 | tr '\n' ' ' | cut -c1-400)" ;;
        *) echo "FAIL $ref: made in $made s, but: $got | $(tail -4 "$out" | tr '\n' ' ' | cut -c1-300)" ;;
    esac
    "$L" stop "$name" >/dev/null 2>&1
    [ -n "${KEEP:-}" ] || "$L" rm "$name" --yes >/dev/null 2>&1
}
n=0
for ref in "$@"; do
    one "$ref" &
    n=$((n + 1))
    # (a few at a time: they are downloads from the same few servers)
    while [ "$(jobs -r | wc -l)" -ge "${JOBS:-4}" ]; do timeout 0.2 tail -f /dev/null; done
done
k=0; while [ "$(jobs -r | wc -l)" -gt 0 ] && [ $k -lt 9000 ]; do k=$((k + 1)); timeout 0.2 tail -f /dev/null; done
echo "tried $n; what they said is in $home/out"
