#!/bin/bash
# xattrs.sh LINUXITY ROOT: extended attributes read by path. The host keeps
# security.* and trusted.* under another name and has none on a link (those
# are in a table), so the in-guest handler, which asks the host, must leave
# them to the trap: both have to answer the same, in the names the guest set.
set -u
L=$1; R=$2
d=$(mktemp -d)
cat > "$d/xa.c" <<'EOF'
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/xattr.h>
/* the same call sites every time, so they are patched after a few */
static void get(const char* p, const char* n, int follow, int say) {
    char b[64] = {0};
    const long r = follow ? getxattr(p, n, b, sizeof b - 1) : lgetxattr(p, n, b, sizeof b - 1);
    if (say) printf("%s %s %s: %ld %s\n", follow ? "get" : "lget", p, n, r < 0 ? -(long)errno : r, r < 0 ? "" : b);
}
static void list(const char* p, int follow, int say) {
    char b[512];
    const long r = follow ? listxattr(p, b, sizeof b) : llistxattr(p, b, sizeof b);
    const long e = r < 0 ? -(long)errno : r;
    const long size = follow ? listxattr(p, 0, 0) : llistxattr(p, 0, 0);
    const long tight = follow ? listxattr(p, b + 256, 1) : llistxattr(p, b + 256, 1);
    if (!say) return;
    printf("%s %s: %ld, asked its size %ld, into one byte %ld:", follow ? "list" : "llist", p, e, size, tight < 0 ? -(long)errno : tight);
    for (long i = 0; i < r; i += (long)strlen(b + i) + 1) printf(" %s", b + i);
    printf("\n");
}
int main(void) {
    static const char* const paths[] = {"/var/xa/f", "/var/xa/plain", "/var/xa/u", "/var/xa/l", "/var/xa/none"};
    static const char* const names[] = {"user.a", "security.t", "trusted.b", "user.only", "security.l", "user.none"};
    if (system("rm -rf /var/xa; mkdir -p /var/xa; echo x > /var/xa/f; echo y > /var/xa/plain; echo z > /var/xa/u; ln -s f /var/xa/l")) return 2;
    if (setxattr("/var/xa/f", "user.a", "1", 1, 0)) return errno == ENOTSUP ? 77 : 3;
    if (setxattr("/var/xa/f", "security.t", "22", 2, 0) || setxattr("/var/xa/f", "trusted.b", "333", 3, 0)) return 4;
    if (setxattr("/var/xa/u", "user.only", "4", 1, 0) || lsetxattr("/var/xa/l", "security.l", "5", 1, 0)) return 5;
    setvbuf(stdout, 0, _IOFBF, 1 << 16);
    for (int round = 0; round < 40; round++)
        for (unsigned p = 0; p < sizeof paths / sizeof *paths; p++) {
            for (unsigned n = 0; n < sizeof names / sizeof *names; n++) {
                get(paths[p], names[n], 1, round == 39);
                get(paths[p], names[n], 0, round == 39);
            }
            list(paths[p], 1, round == 39);
            list(paths[p], 0, round == 39);
        }
    return 0;
}
EOF
cc -O1 -o "$d/xa" "$d/xa.c" || exit 2
run() {
    local u r; u=$(mktemp -d); chmod 755 "$u"
    LINUXITY_PROFILE=1 "$L" --quiet --root "$R" --persist "$u" --bind "$d:/fpd" /fpd/xa 2> "$d/err"; r=$?
    chmod -R u+rwx "$u" 2>/dev/null; rm -rf "$u"
    return $r
}
hits() { sed -n 's/^linuxity in-guest: \([0-9]*\) .*/\1/p' "$d/err"; }
rc=0
run > "$d/on"; r=$?; n=$(hits)
if [ $r = 77 ]; then echo "xattrs: skipped (no attributes where the test's files are)"; rm -rf "$d"; exit 77; fi
[ $r = 0 ] || { echo "xattrs: the program failed ($r)"; rc=1; }
LINUXITY_TEST_ALL_TRAP=1 run > "$d/off" || rc=1
for want in "get /var/xa/f security.t: 2 22" "get /var/xa/f trusted.b: 3 333" "lget /var/xa/l security.l: 1 5" \
            "get /var/xa/u user.only: 1 4" "get /var/xa/plain user.a: -61" "get /var/xa/none user.a: -2"; do
    grep -qxF "$want " "$d/on" || grep -qxF "$want" "$d/on" || { echo "xattrs: no '$want'"; rc=1; }
done
grep -q "^list /var/xa/f: .* security.t" "$d/on" || { echo "xattrs: security.t is not in the file's list"; rc=1; }
grep -q "^llist /var/xa/l: 11, asked its size 11, into one byte -34: security.l$" "$d/on" || { echo "xattrs: the link's list is not its own"; rc=1; }
grep -q "linuxity" "$d/on" && { echo "xattrs: the host's name for an attribute shows"; rc=1; }
if [ "${n:-0}" -lt 300 ]; then
    echo "xattrs: only ${n:-0} calls were answered in the guest, so this compared nothing"; rc=1
elif diff "$d/off" "$d/on" > "$d/delta"; then
    [ $rc = 0 ] && echo "xattrs: $(wc -l < "$d/on") answers match, $n calls answered in the guest"
else
    echo "xattrs: answers differ (< all trapped, > in-guest):"; head -30 "$d/delta"; rc=1
fi
[ $rc = 0 ] || head -80 "$d/on"
rm -rf "$d"
exit $rc
