#!/bin/bash
# lower_ops.sh LINUXITY ROOT: files and directories that came with the image
# behave as they do on the kernel's own overlay of the same image: copied
# over, truncated, renamed, removed, made again. The kernel's side is
# bubblewrap with an overlayfs; skipped where that can't be had.
set -u
L=$(readlink -f "$1"); R=$2
here=$(cd "$(dirname "$0")" && pwd)
[ -d "$R/usr/share/zoneinfo/Etc" ] && [ -x "$R/usr/bin/python3" ] || { echo "SKIP: the rootfs has no zoneinfo or python3"; exit 77; }
d=$(mktemp -d "${TMPDIR:-/tmp}/lx-lower.XXXXXX")
trap 'chmod -R u+rwx "$d" 2>/dev/null; rm -rf "$d"' EXIT
bwrap --unshare-user --uid 0 --gid 0 --overlay-src "$R" --tmp-overlay / --proc /proc --dev /dev --tmpfs /tmp \
      --ro-bind "$here" /t /bin/sh /t/lower_ops.guest.sh > "$d/kernel" 2>&1 \
    || { echo "SKIP: no bubblewrap with overlayfs here ($(tail -n 1 "$d/kernel"))"; exit 77; }
rc=0
for how in "" LINUXITY_TEST_ALL_TRAP=1; do
    mkdir "$d/up"
    env $how "$L" --quiet --root "$R" --persist "$d/up" --bind "$here:/t" /bin/sh /t/lower_ops.guest.sh > "$d/guest" 2>&1
    if ! diff "$d/kernel" "$d/guest" > "$d/diff"; then
        echo "lower_ops: differs from the kernel${how:+ ($how)} (< kernel, > linuxity):"
        head -n 40 "$d/diff"
        rc=1
    fi
    chmod -R u+rwx "$d/up"; rm -rf "$d/up"
done
[ $rc = 0 ] && echo "lower_ops: $(wc -l < "$d/kernel") lines as the kernel has them"
exit $rc
