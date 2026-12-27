#!/bin/bash
# removed.sh LINUXITY ROOT: names that go away and come back. A file deleted
# and made anew must be answered in the guest again (it stayed on the trap's
# list for good, and enough of those turned the handler off altogether), and
# what is deleted while the handler is paused must be gone when it resumes.
set -u
L=$1; R=$2
d=$(mktemp -d)
cat > "$d/t.c" <<'EOF'
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
static int there(const char* p) { struct stat s; return lstat(p, &s) == 0 ? 1 : errno == ENOENT ? 0 : -errno; }
static int put(const char* p) { int f = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644); if (f < 0) return -1; close(f); return 0; }
static int fails;
static void is(const char* what, int got, int want) { if (got != want) { fails++; printf("FAIL %s: %d, not %d\n", what, got, want); } }
int main(int argc, char** argv) {
    setvbuf(stdout, 0, _IOLBF, 0);
    if (argc < 2) return 2;
    if (!strcmp(argv[1], "again")) {      /* the image's file, removed and remade */
        const char* f = "/etc/debian_version";
        for (int i = 0; i < 20; i++) is("the image's file", there(f), 1);
        if (unlink(f)) return 3;
        for (int i = 0; i < 20; i++) is("removed", there(f), 0);
        if (put(f)) return 4;
        for (int i = 0; i < 5000; i++) is("made again", there(f), 1);
        if (unlink(f)) return 5;
        for (int i = 0; i < 20; i++) is("removed again", there(f), 0);
    } else if (!strcmp(argv[1], "many")) { /* a long-lived environment's worth */
        char p[64];
        mkdir("/var/rm", 0755);
        for (int i = 0; i < 40000; i++) {
            snprintf(p, sizeof p, "/var/rm/f%d", i);
            if (put(p) || unlink(p) || put(p) || unlink(p)) return 6;
        }
        put("/var/rm/keep");
        for (int i = 0; i < 5000; i++) is("after many", there("/var/rm/keep"), 1);
    } else if (!strcmp(argv[1], "forks")) { /* the 700th process knows its cwd too */
        mkdir("/var/fk", 0755);
        if (chdir("/var/fk") || put("rel")) return 6;
        for (int i = 0; i < 700; i++) {
            pid_t c = fork();
            if (c == 0) _exit(there("rel") != 1);
            int st;
            if (waitpid(c, &st, 0) != c || st) return 7;
        }
        pid_t c = fork();
        if (c == 0) {
            for (int i = 0; i < 5000; i++) is("a relative path", there("rel"), 1);
            _exit(fails != 0);
        }
        int st;
        waitpid(c, &st, 0);
        fails += st != 0;
    } else {                               /* removed while a fanotify group is open */
        const char* f = "/etc/debian_version";
        for (int i = 0; i < 20; i++) is("before", there(f), 1);
        int g = fanotify_init(FAN_CLASS_NOTIF, O_RDONLY);
        if (g < 0) { puts("removed: no fanotify, paused case not run"); return 0; }
        if (fanotify_mark(g, FAN_MARK_ADD, FAN_OPEN, AT_FDCWD, "/tmp")) return 7;
        for (int i = 0; i < 20; i++) is("paused", there(f), 1);
        if (unlink(f)) return 8;
        is("paused, removed", there(f), 0);
        close(g);
        for (int i = 0; i < 200; i++) is("resumed", there(f), 0);
        if (put(f)) return 9;
        for (int i = 0; i < 200; i++) is("resumed, made again", there(f), 1);
    }
    return fails != 0;
}
EOF
cc -O1 -o "$d/t" "$d/t.c" || exit 2
rc=0
for what in again many forks paused; do
    for trap in "" 1; do
        [ "$what$trap" = many1 ] && continue
        u=$(mktemp -d)
        LINUXITY_TEST_ALL_TRAP=$trap LINUXITY_PROFILE=1 "$L" --quiet --root "$R" --persist "$u" --bind "$d:/fpr" /fpr/t $what > "$d/out" 2> "$d/err"; r=$?
        n=$(sed -n 's/^linuxity in-guest: \([0-9]*\) .*/\1/p' "$d/err")
        sort "$d/out" | uniq -c | head -8
        [ $r = 0 ] || { echo "removed: $what${trap:+ (all trapped)}: exit $r"; rc=1; }
        if [ -z "$trap" ] && [ $what != paused ] && [ "${n:-0}" -lt 4500 ]; then
            echo "removed: $what: only ${n:-0} of 5000 stats were answered in the guest"; rc=1
        fi
        rm -rf "$u"
    done
done
[ $rc = 0 ] && echo "removed: all good"
rm -rf "$d"
exit $rc
