#!/bin/bash
# lazy_umount.sh LINUXITY: a lazy unmount takes the name away, not the tree.
# What bubblewrap does with `--dev` as anyone but root: keep /proc open, pivot
# into a new root, drop the old one with MNT_DETACH, then make a user
# namespace and write its map through the /proc it kept. That open said "No
# such file or directory", and with it went every sandbox GTK starts to load
# an image in. The same program runs on the kernel, where it can, and the two
# have to say the same.
set -u
L=$(readlink -f "$1")
d=$(mktemp -d "${TMPDIR:-/tmp}/lx-lazy.XXXXXX")
trap 'chmod -R u+rwx "$d" 2>/dev/null; rm -rf "$d"' EXIT
mkdir -p "$d/root/bin" "$d/root/proc" "$d/root/tmp" "$d/root/dev" "$d/root/etc"
cat > "$d/t.c" <<'EOF'
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
static int put(int dir, const char* name, const char* text) {
    const int fd = openat(dir, name, O_RDWR);
    if (fd < 0) return -1;
    const int ok = write(fd, text, strlen(text)) == (long)strlen(text) ? 0 : -1;
    close(fd);
    return ok;
}
#define STEP(what, cond) do { if (!(cond)) { printf("%s: %s\n", what, strerror(errno)); return 1; } printf("%s: ok\n", what); } while (0)
int main(void) {
    char map[64];
    const unsigned uid = getuid(), gid = getgid();
    STEP("unshare user+mount", unshare(CLONE_NEWUSER | CLONE_NEWNS) == 0);
    const int proc = open("/proc", O_PATH | O_CLOEXEC);
    STEP("open /proc", proc >= 0);
    int self = openat(proc, "self", O_PATH);
    STEP("self", self >= 0);
    snprintf(map, sizeof map, "0 %u 1\n", uid);
    STEP("first uid_map", put(self, "uid_map", map) == 0);
    STEP("setgroups", put(self, "setgroups", "deny\n") == 0);
    snprintf(map, sizeof map, "0 %u 1\n", gid);
    STEP("first gid_map", put(self, "gid_map", map) == 0);
    close(self);
    STEP("root here", getuid() == 0);
    STEP("private", mount(NULL, "/", NULL, MS_SLAVE | MS_REC, NULL) == 0);
    STEP("tmpfs", mount("tmpfs", "/tmp", "tmpfs", 0, NULL) == 0);
    STEP("dirs", chdir("/tmp") == 0 && mkdir("newroot", 0755) == 0 && mkdir("oldroot", 0755) == 0);
    STEP("pivot_root", syscall(SYS_pivot_root, "/tmp", "oldroot") == 0 && chdir("/") == 0);
    const int cwd = open("/oldroot/etc", O_PATH | O_DIRECTORY);
    STEP("a directory in the old root", cwd >= 0);
    STEP("lazy unmount", umount2("oldroot", MNT_DETACH) == 0);
    struct stat st;
    STEP("the name is gone", stat("/oldroot/proc/self", &st) != 0 && stat("/proc/self", &st) != 0);
    STEP("the kept /proc is a directory", fstat(proc, &st) == 0 && S_ISDIR(st.st_mode));
    STEP("the kept directory too", fstat(cwd, &st) == 0 && S_ISDIR(st.st_mode));
    self = openat(proc, "self", O_PATH);
    STEP("self through it", self >= 0);
    char buf[256];
    int fd = openat(proc, "self/status", O_RDONLY);
    STEP("status through it", fd >= 0 && read(fd, buf, sizeof buf) > 5 && memcmp(buf, "Name:", 5) == 0);
    close(fd);
    STEP("unshare user again", unshare(CLONE_NEWUSER) == 0);
    STEP("nobody yet", getuid() == 65534);
    STEP("second uid_map", put(self, "uid_map", "7 0 1\n") == 0);
    STEP("second gid_map", put(self, "gid_map", "8 0 1\n") == 0);
    printf("uid %u gid %u\n", (unsigned)getuid(), (unsigned)getgid());
    fd = openat(self, "uid_map", O_RDONLY);
    const long n = fd >= 0 ? read(fd, buf, sizeof buf - 1) : -1;
    unsigned a = 0, b = 0, c = 0;
    if (n > 0) { buf[n] = 0; sscanf(buf, "%u %u %u", &a, &b, &c); }
    printf("uid_map %u %u %u\n", a, b, c);
    return 0;
}
EOF
cc -static -O1 -o "$d/root/bin/t" "$d/t.c" 2>"$d/cc.log" || { echo "no static libc to build a guest with"; exit 77; }
rc=0
for how in "" LINUXITY_TEST_ALL_TRAP=1; do
    env $how timeout 60 "$L" --quiet --root "$d/root" /bin/t > "$d/guest" 2>&1
    grep -q '^uid 7 gid 8$' "$d/guest" && grep -q '^uid_map 7 0 1$' "$d/guest" || { echo "lazy_umount${how:+ ($how)}:"; cat "$d/guest"; rc=1; }
done
# the kernel's word, where it lets us ask (unprivileged user namespaces, a /tmp to mount on)
if (cd "$d/root" && timeout 20 "$d/root/bin/t") > "$d/kernel" 2>&1; then
    diff "$d/kernel" "$d/guest" > "$d/diff" || { echo "lazy_umount: differs from the kernel (< kernel, > linuxity):"; cat "$d/diff"; rc=1; }
    [ $rc = 0 ] && echo "ok: $(wc -l < "$d/guest") steps, as the kernel"
else
    [ $rc = 0 ] && echo "ok: $(wc -l < "$d/guest") steps (the kernel here would not run it: $(tail -n 1 "$d/kernel"))"
fi
exit $rc
