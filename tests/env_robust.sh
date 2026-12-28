#!/bin/bash
# env_robust.sh LINUXITY: an environment is not lost to a kill, a full disk, a
# careless delete or a damaged backup. What can't be tried here is the power
# going: that needs a machine to switch off.
set -u
umask 022   # the modes compared below are made under it
L=$(readlink -f "$1")
d=$(mktemp -d "${TMPDIR:-/tmp}/lx-robust.XXXXXX")
export LINUXITY_HOME=$d/home
lx() { "$L" lx "$@"; }
trap '"$L" stop box >/dev/null 2>&1; "$L" stop back >/dev/null 2>&1; "$L" stop copy >/dev/null 2>&1; "$L" stop live >/dev/null 2>&1; chmod -R u+rwx "$d" 2>/dev/null; rm -rf "$d"' EXIT
fail() { echo "FAIL $*"; exit 1; }
until_ok() { local n=$1; shift; while [ $n -gt 0 ]; do "$@" >/dev/null 2>&1 && return 0; n=$((n-1)); timeout 0.05 tail -f /dev/null; done; return 1; }

# -- an image: a program that works on files, a few thousand of them, 20 MB of noise
mkdir -p "$d/root/bin" "$d/root/etc" "$d/root/data" "$d/root/root"
cat > "$d/w.c" <<'C'
/* w DIR: for ever, make files whole (write, then rename), give them owners,
 * delete files of the image; each thing done is a line in DIR/log once it is.
 * w DIR check: no file is half there, and everything the log says is so.
 * w DIR whole: the first of the two. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
static char dir[512];
static int whole(const char* p, long n) {
    struct stat st; char want = (char)('a' + n % 26), buf[8192];
    int fd = open(p, O_RDONLY); long got = 0, r;
    if (fd < 0 || fstat(fd, &st) || st.st_size != 1000 + n) return 0;
    while ((r = read(fd, buf, sizeof buf)) > 0) { for (long k = 0; k < r; ++k) if (buf[k] != want) return 0; got += r; }
    close(fd);
    return got == 1000 + n;
}
int main(int argc, char** argv) {
    char p[700], q[700], line[256];
    snprintf(dir, sizeof dir, "%s", argv[1]);
    snprintf(p, sizeof p, "%s/log", dir);
    if (argc > 2) {
        FILE* f; long n, uid, lines = 0; struct stat st;
        DIR* dh = opendir(dir); struct dirent* e;
        while ((e = readdir(dh))) { char* end; n = strtol(e->d_name, &end, 10); if (*end || end == e->d_name) continue;
            snprintf(q, sizeof q, "%s/%ld", dir, n); if (!whole(q, n)) { printf("%ld is half there\n", n); return 1; } }
        if (!strcmp(argv[2], "whole")) return 0;     /* the files alone: each is all there */
        f = fopen(p, "r");
        while (f && fgets(line, sizeof line, f)) {
            if (!strchr(line, '\n')) break;
            ++lines;
            if (sscanf(line, "made %ld", &n) == 1) { snprintf(q, sizeof q, "%s/%ld", dir, n); if (!whole(q, n)) { printf("%ld is not whole\n", n); return 1; } }
            else if (sscanf(line, "owned %ld %ld", &n, &uid) == 2) { snprintf(q, sizeof q, "%s/%ld", dir, n); if (stat(q, &st) || st.st_uid != uid || (st.st_mode & 0777) != 0640) { printf("%ld: owner %d mode %o\n", n, (int)st.st_uid, st.st_mode & 0777); return 1; } }
            else if (sscanf(line, "gone %ld", &n) == 1) { snprintf(q, sizeof q, "/data/%ld", n); if (lstat(q, &st) == 0) { printf("%s is back\n", q); return 1; } }
        }
        printf("%ld things hold\n", lines);
        return lines < 30;
    }
    mkdir(dir, 0755);
    long first = 1, was;
    FILE* f = fopen(p, "r");      /* on from where the last run got to */
    while (f && fgets(line, sizeof line, f)) if (sscanf(line, "made %ld", &was) == 1 && was >= first) first = was + 1;
    if (f) fclose(f);
    int log = open(p, O_WRONLY | O_CREAT | O_APPEND, 0644);
    for (long n = first;; ++n) {
        snprintf(p, sizeof p, "%s/%ld.tmp", dir, n); snprintf(q, sizeof q, "%s/%ld", dir, n);
        int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0600); char buf[4096]; memset(buf, 'a' + n % 26, sizeof buf);
        for (long left = 1000 + n; left > 0; left -= sizeof buf) if (write(fd, buf, left < (long)sizeof buf ? left : sizeof buf) < 0) return 2;
        close(fd);
        if (rename(p, q)) return 2;
        dprintf(log, "made %ld\n", n);
        if (chown(q, 1000 + n % 5, 50) || chmod(q, 0640)) return 3;
        dprintf(log, "owned %ld %ld\n", n, 1000 + n % 5);
        snprintf(p, sizeof p, "/data/%ld", n);
        if (unlink(p) == 0) dprintf(log, "gone %ld\n", n);
    }
}
C
cc -static -O1 "$d/w.c" -o "$d/root/bin/w" 2>/dev/null || { echo "no static cc"; exit 77; }
echo 'PRETTY_NAME="Robust 1"' > "$d/root/etc/os-release"
(cd "$d/root/data" && for i in $(seq 4000); do echo "$i" > "$i"; done)
head -c 20000000 /dev/urandom > "$d/root/big"
tar -C "$d/root" -czf "$d/img.tgz" . || exit 77

# -- 1. killed while it is being made: no environment, and the name is free.
# (The image comes through a pipe that stops half way, so that the making is
# under way for certain: a small image is unpacked sooner than it is seen.)
mkfifo "$d/slow"
"$L" new "$d/slow" box --root >/dev/null 2>&1 &
pid=$!
exec 8>"$d/slow"
head -c $(( $(stat -c %s "$d/img.tgz") * 2 / 3 )) "$d/img.tgz" >&8
until_ok 100 sh -c "ls -d $LINUXITY_HOME/envs/.box.making.* && ls $LINUXITY_HOME/envs/.box.making.*/rootfs | grep -q ." || fail "new never started unpacking"
kill -9 $pid; wait $pid 2>/dev/null
exec 8>&-
[ -e "$LINUXITY_HOME/envs/box" ] && fail "a killed new left an environment called box"
"$L" ls --json | grep -q '"envs":\[\]' || fail "a killed new is listed: $("$L" ls --json)"
"$L" new "$d/img.tgz" box --root >/dev/null 2>&1 || fail "the name of a killed new is taken"
ls -d "$LINUXITY_HOME"/envs/.box.making.* >/dev/null 2>&1 && fail "what the killed new left is still there"

# -- 2. a disk that fills up while one is made: an error, and nothing half-made
if unshare -Urm true 2>/dev/null; then
    out=$(unshare -Urm sh -c "mount -t tmpfs -o size=8m none '$d/home/envs' && '$L' new '$d/img.tgz' small --root 2>&1; echo rc=\$?; ls -A '$d/home/envs'")
    echo "$out" | grep -q "rc=0" && fail "making one on a full disk says it worked"
    echo "$out" | grep -qi "space" || fail "a full disk isn't named: $out"
    echo "$out" | grep -qx "small" && fail "a full disk left half an environment"
fi

# -- 3. killed while programs write: what was done is done, nothing is half there
"$L" start box >/dev/null 2>&1 || fail "box doesn't start"
lx @box -T /bin/w /root/w >/dev/null 2>&1 &
until_ok 200 sh -c "[ \$(wc -l < $LINUXITY_HOME/envs/box/upper/root/w/log) -gt 600 ]" || fail "the writer writes nothing"
kill -9 "$(cat "$LINUXITY_HOME/envs/box/run/pid")"; wait 2>/dev/null
# and as a power cut leaves the lists linuxity keeps: half a line; zeroes
printf '/da' >> "$LINUXITY_HOME/envs/box/upper/.linuxity-whiteout"
printf '640 1000 50 3 /root/w/9\0\0\0\0\0\0\0\0' >> "$LINUXITY_HOME/envs/box/upper/.linuxity-meta"
until_ok 100 sh -c "! '$L' ls --json | grep -q '\"running\":true'" || fail "a killed environment still counts as running"
got=$(lx @box -T /bin/w /root/w check 2>&1) || fail "after a kill: $got"
lx @box -T /bin/w /root/w >/dev/null 2>&1 &
until_ok 200 sh -c "[ \$(wc -l < $LINUXITY_HOME/envs/box/upper/root/w/log) -gt 1500 ]" || fail "no writing after the kill"
"$L" stop box >/dev/null 2>&1; wait 2>/dev/null
got=$(lx @box -T /bin/w /root/w check 2>&1) || fail "after a kill, more writing and a restart: $got"

# -- 4. a backup, and back from it under another name. Made while programs
# write, it has every file as it was at some moment, whole
lx @box -T /bin/w /root/w >/dev/null 2>&1 &
"$L" backup @box "$d/live.lxb" 2>/dev/null || fail "backup of a running one"
"$L" stop box >/dev/null 2>&1; wait 2>/dev/null
"$L" recover "$d/live.lxb" live >/dev/null || fail "recover of a backup made while it ran"
got=$(lx @live -T /bin/w /root/w whole 2>&1) || fail "a backup made while it ran: $got"
"$L" stop live >/dev/null 2>&1
"$L" backup @box "$d/box.lxb" 2>/dev/null || fail "backup"
"$L" backup --check "$d/box.lxb" >/dev/null || fail "the backup isn't whole"
"$L" recover "$d/box.lxb" copy >/dev/null || fail "recover"
got=$(lx @copy -T /bin/w /root/w check 2>&1) || fail "the recovered copy: $got"
"$L" stop copy >/dev/null 2>&1
"$L" backup @box - 2>/dev/null | "$L" recover - piped >/dev/null || fail "backup | recover"
# (not the size of a directory: on ext4 one that had many files stays big)
listing() { (cd "$1" && find . \( -type d -printf '%p %m\n' -o -printf '%p %m %s %l\n' \) | sort | md5sum); }
for layer in rootfs upper; do
    diff -r --no-dereference "$LINUXITY_HOME/envs/box/$layer" "$LINUXITY_HOME/envs/piped/$layer" >"$d/diff" 2>&1 || fail "$layer differs after backup | recover: $(head -3 "$d/diff")"
    [ "$(listing "$LINUXITY_HOME/envs/box/$layer")" = "$(listing "$LINUXITY_HOME/envs/piped/$layer")" ] || fail "modes or links of $layer differ after backup | recover"
done
head -c 3000000 "$d/box.lxb" > "$d/cut.lxb"
"$L" recover "$d/cut.lxb" half >/dev/null 2>&1 && fail "a backup cut short was taken"
[ -e "$LINUXITY_HOME/envs/half" ] && fail "a backup cut short left an environment"

# -- 5. deleted, and had back; reset, and undone
"$L" rm box --trash >/dev/null || fail "rm --trash"
"$L" ls --json | grep -q '"name":"box","running"' && fail "a deleted environment is listed"
id=$("$L" trash --json | sed -n 's/.*"id":"\([^"]*\)".*/\1/p')
"$L" trash back "$id" back >/dev/null || fail "trash back"
got=$(lx @back -T /bin/w /root/w check 2>&1) || fail "back from the trash: $got"
"$L" reset back --yes --keep >/dev/null 2>&1 || fail "reset --keep"
[ -e "$LINUXITY_HOME/envs/back/upper/root/w" ] && fail "reset left the changes"
"$L" snap @back restore before-reset --keep >/dev/null 2>&1 || fail "restore"
got=$(lx @back -T /bin/w /root/w check 2>&1) || fail "after undoing a reset: $got"

# -- 6. a making that got as far as unpacking is finished later
"$L" stop back >/dev/null 2>&1
printf 'nosuchdistro\n\n' > "$LINUXITY_HOME/envs/back/setup"
"$L" ls --json | grep -q '"setup":true' || fail "an unfinished one isn't marked"
"$L" new --finish back >/dev/null 2>&1 || fail "new --finish"
[ -e "$LINUXITY_HOME/envs/back/setup" ] && fail "finished, but still marked"
echo "env_robust: all held ($got)"
