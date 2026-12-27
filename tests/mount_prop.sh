#!/bin/bash
# mount_prop.sh LINUXITY ROOT: mount propagation, step for step against the
# kernel. Each scenario runs twice, as the root of a user namespace on the
# host and in a guest, and after every step the mounts under the sandbox
# (/proc/self/mountinfo: where, what of, shared with and slave of whom) must
# be the same. The scenarios are the ones linuxity once got wrong:
#   tuck     a copy that arrived under another mount goes with its origin,
#            and the mount on top of it moves down
#   stray    a mount that merely sits where a copy would is taken as well
#   chain    one that is held only by another that goes, goes too
#   self     a moved mount gets a copy of itself if it is a peer of where
#            it lands
#   past     a slave further down gets its copy though the one between
#            doesn't show the place; and hears from its master's master
#            once the master is gone
set -u
L=$(readlink -f "$1"); R=$2
command -v unshare > /dev/null || { echo "no unshare"; exit 77; }
unshare -Urm true 2> /dev/null || { echo "no user namespaces here"; exit 77; }
[ -x "$R/usr/bin/mount" ] || [ -x "$R/bin/mount" ] || { echo "no mount in the root"; exit 77; }
d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
mkdir "$d/u" "$d/s"
cat > "$d/s/lib.sh" <<'EOF'
export LC_ALL=C
show() {
  echo "--- $*"
  awk -v s="$S" '{
    mp=$5; if (index(mp, s) != 1) next
    rel=substr(mp, length(s)+1); if (rel=="") rel="/"
    root=$4; i=index(root, "/sandbox"); if (i) root=substr(root, i+8); if (root=="") root="/"
    names=""; ids=""
    for (i=7; $i != "-"; i++) { split($i, kv, ":"); names=names" "kv[1]; ids=ids" "kv[2] }
    print rel "\t" root "\t" names "\t" ids
  }' /proc/self/mountinfo | sort -s -t "$(printf '\t')" -k1,3 | awk -F '\t' '{
    n=split($3, nm, " "); split($4, id, " "); out=""
    for (i=1; i<=n; i++) { if (!(id[i] in seen)) seen[id[i]]=++k; out=out" "nm[i]":"seen[id[i]] }
    print "   " $1 "  of " $2 out
  }'
}
t() { "$@" > /dev/null 2>&1; echo "   rc=$?"; show "$*"; }
mk() { mkdir -p "$2"; mount --bind "$2" "$2"; mount --make-$1 "$2"; }
EOF
cat > "$d/s/run.sh" <<'EOF'
S=$1/sandbox; rm -rf "$1"; mkdir -p "$S"; . "$(dirname "$0")/lib.sh"
mount --bind "$S" "$S"; mount --make-private "$S"; cd "$S"
mkdir -p d1/a d1/b d2/c d3/e
case $2 in
tuck)
  mk rshared p1; mk rshared p2; mk rshared p1/c
  t mount --bind d1 p1/c
  mkdir p2/c
  t mount --bind p1/c p2/c
  t mount --bind d2 p1/c/a
  t umount p1/c/a
  t umount p2/c
  t umount p1/c
  t umount p1/c
  t umount p2; t umount p1 ;;
stray)
  mk rshared p1; mk rshared s1; mk rshared p1/c
  t mount --bind p1/c s1
  t mount --bind d1 p1/c
  t mount --bind p1/c s1
  t umount p1/c
  t umount p1/c
  t umount p1/c
  t umount s1; t umount s1; t umount p1 ;;
chain)
  mk rshared p; mk rshared p/c1; mk rshared p/c2
  t mount --rbind d3 p/c1
  t mount --rbind p p/c2
  t umount p/c2/c1
  t umount p/c1
  t umount p/c2/c2
  t umount p/c2; t umount p ;;
self)
  mk rshared p1; mkdir p1/a p2
  t mount --bind p1 p2
  t mount --move p1 p2/a
  t umount p2/a/a
  t umount p2/a; t umount p2 ;;
past)
  mk rshared m1; mkdir -p m1/1/2/3 m1/1/2/x m2 m3
  t mount --bind m1/1/2 m2
  t mount --make-rslave m1
  t mount --make-rshared m1
  t mount --bind m1/1/2/3 m3
  t mount --make-rslave m1
  t mount --bind d2 m2/x
  t umount m2/x
  t umount m3
  t umount m2; t umount m1 ;;
esac
EOF
fail=0
for s in tuck stray chain self past; do
    unshare -Urm --propagation private sh "$d/s/run.sh" "$d/n" $s > "$d/$s.n" 2>&1
    timeout 60 "$L" --quiet --root "$R" --persist "$d/u" --bind "$d/s:/s" /bin/sh /s/run.sh /tmp/mp $s > "$d/$s.g" 2>&1
    steps=$(grep -c '^--- ' "$d/$s.n")
    if [ "$steps" -lt 5 ]; then echo "FAIL $s: the kernel's own run stopped short"; cat "$d/$s.n"; fail=1
    elif ! diff "$d/$s.n" "$d/$s.g" > "$d/$s.diff"; then
        echo "FAIL $s (kernel <, guest >):"; head -30 "$d/$s.diff"; fail=1
    fi
done
[ $fail = 0 ] && echo "mount propagation: 5 scenarios, every step as the kernel has it"
exit $fail
