#!/bin/bash
# moved.sh LINUXITY ROOT UPPER: names given, moved, taken over and removed, and
# what each file is called, whose it is and what its mode is after. The same
# program (moved.c) with the handler doing rename and link by itself, with the
# supervisor doing them, and with the handler doing nothing; then as on a host
# that refuses link(2) (Android), where the supervisor keeps the links itself.
set -u
L=$1; R=$2; u=$3
d=$(mktemp -d)
cc -O1 -w -pthread -o "$d/moved" "$(dirname "$0")/moved.c" || exit 2
rc=0
for off in 0 0x4000000 0x7fffffff; do
    LINUXITY_IG_OFF_OPS=$off "$L" --quiet --root "$R" --persist "$u" --bind "$d:/fps" /fps/moved || { echo "FAIL with $off off"; rc=1; }
    rm -rf "${u:?}"/* 2>/dev/null
done
LINUXITY_FORCE_LINK_EMULATION=1 LINUXITY_IG_OFF_OPS=0x4000000 "$L" --quiet --root "$R" --persist "$u" --bind "$d:/fps" /fps/moved ||
    { echo "FAIL with links kept by linuxity"; rc=1; }
rm -rf "$d"
exit $rc
