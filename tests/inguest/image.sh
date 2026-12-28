#!/bin/bash
# image.sh LINUXITY ROOT UPPER: files of the image changed, removed, replaced
# and brought back right after somebody looked at them (image.c): with the
# handler keeping what it was told of the image, without, and with no handler.
set -u
L=$1; R=$2; u=$3
d=$(mktemp -d)
cc -O1 -w -o "$d/image" "$(dirname "$0")/image.c" || exit 2
# two directories with files enough, whatever the image
dirs=$(for p in "$R"/usr/include/linux "$R"/usr/share/*/ "$R"/usr/lib/*/ "$R"/etc; do
    [ "$(find "$p" -maxdepth 1 -type f -size +0 -links 1 2>/dev/null | wc -l)" -ge 8 ] && p=${p%/} && echo "${p#"$R"}"
done | head -n 2)
[ -n "$dirs" ] || { echo "no directory with files enough"; exit 2; }
rc=0
for off in 0 0x10000000 0x7fffffff; do
    # shellcheck disable=SC2086
    LINUXITY_IG_OFF_OPS=$off "$L" --quiet --root "$R" --persist "$u" --bind "$d:/fps" /fps/image $dirs || { echo "FAIL with $off off"; rc=1; }
    rm -rf "${u:?}"/* 2>/dev/null
done
rm -rf "$d"
exit $rc
