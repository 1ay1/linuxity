#!/bin/bash
# full_dev.sh LINUXITY ROOT: /dev/full is the device Linux has, both where
# the host gives its own and where it keeps it from us (Android does from an
# app: there linuxity makes it, see host/dev_full.hpp), all calls trapped or not.
set -u
L=$(readlink -f "$1"); R=$2
here=$(cd "$(dirname "$0")" && pwd)
d=$(mktemp -d "${TMPDIR:-/tmp}/lx-full.XXXXXX")
trap 'rm -rf "$d"' EXIT
rc=0
for how in "" LINUXITY_NO_DEV_FULL=1 "LINUXITY_NO_DEV_FULL=1 LINUXITY_TEST_ALL_TRAP=1"; do
    if ! env $how LINUXITY_TMPDIR="$d" timeout 60 "$L" --quiet --root "$R" --bind "$here:/t" /bin/sh /t/full_dev.guest.sh > "$d/out" 2>&1; then
        echo "full_dev${how:+ ($how)}:"
        grep -v '^ok ' "$d/out" | head -n 20
        rc=1
    fi
    left=$(ls "$d" | grep -c '^linuxity-full-')
    [ "$left" = 0 ] || { echo "full_dev${how:+ ($how)}: the stand-in was left behind"; rc=1; }
done
[ $rc = 0 ] && echo "full_dev: $(grep -c '^ok ' "$d/out") checks, three ways"
exit $rc
