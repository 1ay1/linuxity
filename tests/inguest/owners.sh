#!/bin/bash
# owners.sh LINUXITY ROOT: files that belong to somebody. The in-guest handler
# must report owners and judge permissions exactly like the trap, whoever
# asks: root, the owner, a member of the group, a stranger. Then the same
# while owners, modes and the caller's own ids change under a running process.
set -u
umask 022   # the helper's directory must be open to the guest's other users
L=$1; R=$2
here=$(cd "$(dirname "$0")" && pwd)
d=$(mktemp -d)
cc -O1 -o "$d/diff" "$here/diff.c" || exit 2
cat > "$d/ids.c" <<'EOF'
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fsuid.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
/* `ids as UID GID GROUP CMD...`: run CMD as them. `ids live`: the changes. */
static int fails;
/* the same call sites every time, so they are patched after a few */
static int op(const char* p) { int f = open(p, O_RDONLY); if (f < 0) return errno; close(f); return 0; }
static int ac(const char* p, int m) { return access(p, m) ? errno : 0; }
static int own(const char* p) { struct stat s; return stat(p, &s) ? -errno : (int)s.st_uid; }
static void warm(const char* p) { for (int i = 0; i < 12; i++) { op(p); ac(p, R_OK); own(p); } }
static void is(const char* what, int got, int want) {
    if (got != want) { fails++; printf("FAIL %s: %d, not %d\n", what, got, want); }
}
static void sh(const char* c) { if (system(c)) printf("FAIL %s\n", c), fails++; }
static int live(void) {
    sh("rm -rf /var/lv; mkdir -p /var/lv/d; echo x > /var/lv/d/f; chown -R 1000:1000 /var/lv; chmod 700 /var/lv/d; chmod 600 /var/lv/d/f");
    int go[2], done[2];
    if (pipe(go) || pipe(done)) return 9;
    const pid_t c = fork();
    if (c == 0) {
        const char* f = "/var/lv/d/f";
        char b;
#define NEXT() do { if (write(done[1], "x", 1) != 1 || read(go[0], &b, 1) != 1) _exit(9); } while (0)
        if (setgroups(0, 0) || setresgid(1000, 1000, 1000) || setresuid(1000, 1000, 0)) _exit(8);
        warm(f);
        is("own file", op(f), 0); is("own file's owner", own(f), 1000); is("own file writable", ac(f, W_OK), 0);
        NEXT();   /* the file goes to somebody else */
        is("given away", op(f), EACCES); is("its new owner", own(f), 1001);
        NEXT();   /* and comes back; its directory goes */
        is("closed directory: open", op(f), EACCES); is("closed directory: stat", own(f), -EACCES);
        NEXT();   /* the directory comes back, unsearchable */
        is("no x on own directory", op(f), EACCES);
        NEXT();   /* and searchable */
        is("x again", op(f), 0);
        NEXT();   /* the file is removed and made anew by root */
        is("root's new file", own(f), 0); is("root's new file, 0600", op(f), EACCES);
        NEXT();   /* back to ours */
        warm(f);
        is("ours again", op(f), 0);
        if (setresuid(-1, 0, -1)) _exit(7);          /* another user from here on */
        if (setresuid(1001, 1001, 0)) _exit(7);
        is("as a stranger", op(f), EACCES); is("as a stranger: stat", own(f), -EACCES);
        if (setresuid(-1, 0, -1) || setresuid(1000, 1000, 0)) _exit(7);
        is("as the owner again", op(f), 0);
        if (setresuid(-1, 0, -1)) _exit(7);
        setfsuid(1001);                             /* only for files */
        is("setfsuid to a stranger", op(f), EACCES);
        setfsuid(1000);
        is("setfsuid to the owner", op(f), 0);
        if (setresuid(1001, 1000, 0)) _exit(7);     /* access(2) asks for the real one */
        is("euid the owner: open", op(f), 0); is("ruid a stranger: access", ac(f, R_OK), EACCES);
        if (setresuid(-1, 0, -1) || setresuid(1001, 0, 0)) _exit(7);   /* a set-uid program */
        is("euid root: open", op(f), 0); is("euid root for a stranger: access", ac(f, R_OK), EACCES);
        if (setresuid(1000, 1000, 0)) _exit(7);
        const pid_t v = vfork();
        if (v == 0) { _exit(op(f) != 0); }
        int st; waitpid(v, &st, 0);
        is("a vfork child", WEXITSTATUS(st), 0);
        _exit(fails > 100 ? 100 : fails);
    }
    char b;
    const char* const step[] = {
        "chown 1001:1001 /var/lv/d/f",
        "chown 1000:1000 /var/lv/d/f; chown 0:0 /var/lv/d",
        "chown 1000:1000 /var/lv/d; chmod 600 /var/lv/d",
        "chmod 700 /var/lv/d",
        "rm /var/lv/d/f; echo y > /var/lv/d/f; chmod 600 /var/lv/d/f",
        "chown 1000:1000 /var/lv/d/f",
    };
    for (unsigned i = 0; i < sizeof step / sizeof *step; i++) {
        if (read(done[0], &b, 1) != 1) break;
        sh(step[i]);
        if (write(go[1], "x", 1) != 1) break;
    }
    int st;
    waitpid(c, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st)) { fails++; printf("FAIL child: %x\n", st); }
    printf(fails ? "owners: %d failures\n" : "owners: changes all seen\n", fails);
    return fails != 0;
}
int main(int argc, char** argv) {
    setvbuf(stdout, 0, _IOLBF, 0);
    if (argc > 1 && !strcmp(argv[1], "live")) return live();
    if (argc > 2 && !strcmp(argv[1], "stats")) {
        for (int i = 0; i < 5000; i++) if (own(argv[2]) != (int)getuid()) return 1;
        return 0;
    }
    if (argc < 6) return 2;
    const gid_t g = (gid_t)atoi(argv[4]);
    if (setgroups(1, &g) || setgid((gid_t)atoi(argv[3])) || setuid((uid_t)atoi(argv[2]))) return 3;
    execvp(argv[5], argv + 5);
    return 4;
}
EOF
cc -O1 -o "$d/ids" "$d/ids.c" || exit 2
# on the overlay and on a tmpfs, which are mounts of two kinds
run() {
    local u; u=$(mktemp -d); chmod 755 "$u"   # it is the guest's /, open to everyone
    LINUXITY_PROFILE=1 "$L" --quiet --root "$R" --persist "$u" --bind "$d:/fpd" /bin/bash -c '
        w=$1; rm -rf $w; mkdir -p $w; chmod 755 $w; n=0; list=
        for dm in 755 711 750 700 000; do for do in 0:0 1000:1000 1001:2000; do
            dir=$w/d$dm.${do/:/_}; mkdir $dir
            for fm in 644 640 600 444 400 200 755 710 700 000 4755; do for fo in 0:0 1000:1000 1001:2000; do
                f=$dir/f$fm.${fo/:/_}; echo hello > $f; chown $fo $f; chmod $fm $f; list="$list $f"
            done; done
            mkdir $dir/sub; echo s > $dir/sub/s; chown -R $do $dir/sub; ln -s sub/s $dir/ln; ln -s $dir/sub $dir/dl; chown -h 1000:1000 $dir/ln
            list="$list $dir $dir/sub $dir/sub/s $dir/ln $dir/dl $dir/dl/s $dir/nope"
            chown $do $dir; chmod $dm $dir
        done; done
        /fpd/diff $list
        for who in "1000 1000 1000" "1001 1001 2000" "1002 1002 1002" "0 0 0"; do
            echo "== as $who"; /fpd/ids as $who /fpd/diff $list
        done
        chmod -R u+rwx $w; rm -rf $w' sh "$1" 2> "$d/err" | sed -E 's/ ino=[0-9]+//; s/ btime=[0-9]+//'
    chmod -R u+rwx "$u" 2>/dev/null; rm -rf "$u"
}
hits() { sed -n 's/^linuxity in-guest: \([0-9]*\) .*/\1/p' "$d/err"; }
rc=0
# every kind of caller must be answered in the guest, or it compares nothing:
# 5000 stats of a file of its own, in a directory only it may enter
for who in "0 0 0" "1000 1000 1000" "1001 1001 2000"; do
    u=$(mktemp -d); chmod 755 "$u"; set -- $who
    LINUXITY_PROFILE=1 "$L" --quiet --root "$R" --persist "$u" --bind "$d:/fpd" /bin/bash -c "
        mkdir -p /var/me; echo x > /var/me/f; chmod 600 /var/me/f; chown -R $1:$2 /var/me; chmod 700 /var/me
        /fpd/ids as $who /fpd/ids stats /var/me/f" 2> "$d/err" || { echo "owners: $who can't stat its own file"; rc=1; }
    [ "$(hits)" -ge 4900 ] || { echo "owners: as $who only $(hits) of 5000 stats were answered in the guest"; rc=1; }
    rm -rf "$u"
done
# Through a linked directory (as /lib is on most distros) a file is the same
# file. What Linux says, from a container on a real kernel:
cat > "$d/linked.want" <<'EOF'
chown via link:   1000:1000 644 1000:1000 644
chown real:       1000:1000 644 1000:1000 644
rm via link, new: 0:0 644
mv via link:      1000:1000 644 1000:1000 644
made via link:    1000:0 644 1000:0 644
chown -h link:    1000:0 777
tar via link:     1000:1000 644
own closed dir:   0 0 1
EOF
cat > "$d/linked.sh" <<'EOF'
d=/var/q; mkdir -p $d/real; ln -s real $d/dl; s() { stat -c "%u:%g %a" $1; }
echo x > $d/real/a; chown 1000:1000 $d/dl/a; echo "chown via link:   $(s $d/real/a) $(s $d/dl/a)"
echo x > $d/real/b; chown 1000:1000 $d/real/b; echo "chown real:       $(s $d/real/b) $(s $d/dl/b)"
rm $d/dl/b; echo x > $d/real/b; echo "rm via link, new: $(s $d/real/b)"
echo x > $d/real/c; chown 1000:1000 $d/real/c; mv $d/dl/c $d/dl/e; echo "mv via link:      $(s $d/real/e) $(s $d/dl/e)"
mkdir $d/dl/h; chown 1000 $d/dl/h; setpriv --reuid 1000 bash -c "echo x > $d/dl/h/i" && echo "made via link:    $(s $d/real/h/i) $(s $d/dl/h/i)"
ln -s a $d/real/ln; chown -h 1000 $d/dl/ln; echo "chown -h link:    $(s $d/real/ln)"
tar cf /tmp/t.tar -C $d/real a; mkdir $d/real/x; tar xf /tmp/t.tar -C $d/dl/x; echo "tar via link:     $(s $d/real/x/a)"
mkdir $d/real/p; echo x > $d/real/p/f; chown -R 1000 $d/real/p; chmod 700 $d/real/p; ln -s real/p $d/pl
r() { setpriv --reuid $1 --regid $1 --clear-groups cat $2 > /dev/null 2>&1; echo $?; }
echo "own closed dir:   $(r 1000 $d/pl/f) $(r 1000 $d/dl/p/f) $(r 1001 $d/pl/f)"
EOF
for trap in "" 1; do
    u=$(mktemp -d); chmod 755 "$u"
    LINUXITY_TEST_ALL_TRAP=$trap "$L" --quiet --root "$R" --persist "$u" --bind "$d:/fpd" /bin/bash /fpd/linked.sh > "$d/linked.got" 2>&1
    diff "$d/linked.want" "$d/linked.got" || { echo "owners: through a linked directory${trap:+ (all trapped)}: not as Linux has it (<)"; rc=1; }
    rm -rf "$u"
done
for w in /var/ow /tmp/ow; do
    run $w > "$d/on"; n=$(hits)
    LINUXITY_TEST_ALL_TRAP=1 run $w > "$d/off"
    if [ "${n:-0}" -lt 20000 ]; then
        echo "owners: only ${n:-0} calls were answered in the guest, so this compared nothing"; rc=1
    elif diff "$d/off" "$d/on" > "$d/delta" && [ "$(wc -l < "$d/on")" -gt 10000 ]; then
        echo "owners: $(wc -l < "$d/on") answers match under $w, $n calls answered in the guest"
    else
        echo "owners: answers differ under $w (< all trapped, > in-guest), of $(wc -l < "$d/on"):"; head -40 "$d/delta"; rc=1
    fi
done
for trap in "" 1; do
    u=$(mktemp -d); chmod 755 "$u"
    LINUXITY_TEST_ALL_TRAP=$trap LINUXITY_PROFILE=1 "$L" --quiet --root "$R" --persist "$u" --bind "$d:/fpd" /fpd/ids live 2> "$d/err" || rc=1
    [ -n "$trap" ] || [ "$(hits)" -gt 20 ] || { echo "owners: live: nothing was answered in the guest"; rc=1; }
    chmod -R u+rwx "$u" 2>/dev/null; rm -rf "$u"
done
rm -rf "$d"
exit $rc
