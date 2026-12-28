#!/bin/bash
# answers.sh LINUXITY ROOT: what sandboxes ask the kernel, and go by the answer
# of: Chromium's and Electron's (threads counted by the links of /proc/self/task,
# a chroot made by a helper with CLONE_FS, /proc/1/exe in a pid namespace,
# dumpable), bwrap's (names that are there on a read-only mount) and polkit's
# (whose a pidfd is).
set -u
L=$1; R=$2
d=$(mktemp -d)
cat > "$d/t.c" <<'EOF'
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
static int fails;
#define OK(c) do { if (!(c)) { fails++; printf("FAIL line %d: %s (%s)\n", __LINE__, #c, strerror(errno)); } } while (0)
#define ERR(c, e) do { errno = 0; const long r_ = (long)(c); if (r_ != -1 || errno != (e)) { fails++; \
    printf("FAIL line %d: %s: %ld %s, not %s\n", __LINE__, #c, r_, strerror(errno), strerror(e)); } } while (0)
static void* rest(void* a) { pause(); return a; }
static long links(const char* p) { struct stat s = {0}; return stat(p, &s) ? -1 : (long)s.st_nlink; }
static int jail(void* a) { (void)a; _exit(chroot("/proc/self/fdinfo/") || chdir("/")); }
static void in_child(void (*f)(void)) {
    int w;
    fflush(stdout);
    pid_t p = fork();
    if (!p) { fails = 0; f(); fflush(stdout); _exit(fails != 0); }
    OK(waitpid(p, &w, 0) == p && w == 0);
}
static void chroots(void) {
    char* s = malloc(65536);
    int w = -1;
    pid_t c = clone(jail, s + 65536, CLONE_VM | CLONE_VFORK | CLONE_FS | SIGCHLD, 0);
    OK(c > 0 && waitpid(c, &w, 0) == c && w == 0);
    OK(open("/etc/passwd", O_RDONLY) < 0);
}
static void in_a_pid_namespace(void) {
    char me[256] = {0}, one[256] = {0};
    int w;
    OK(readlink("/proc/self/exe", me, 255) > 0);
    pid_t p = syscall(SYS_clone, CLONE_NEWUSER | CLONE_NEWPID | SIGCHLD, 0, 0, 0, 0);
    if (!p) _exit(getpid() != 1 || readlink("/proc/1/exe", one, 255) <= 0 || strcmp(me, one));
    OK(p > 0 && waitpid(p, &w, 0) == p && w == 0);
}
static void read_only(void) {
    OK(!unshare(CLONE_NEWNS) && !mount(0, "/", 0, MS_REC | MS_PRIVATE, 0) && !mount("t", "/tmp", "tmpfs", 0, 0));
    OK(!mkdir("/tmp/usr", 0755) && !mount("/usr", "/tmp/usr", 0, MS_BIND | MS_REC, 0));
    OK(!mount("none", "/tmp/usr", 0, MS_REMOUNT | MS_BIND | MS_RDONLY, 0));
    ERR(mkdir("/tmp/usr/share", 0755), EEXIST);
    ERR(mkdir("/tmp/usr", 0755), EEXIST);
    ERR(mkdir("/tmp/usr/new", 0755), EROFS);
    ERR(mkdir("/tmp/usr/no/new", 0755), ENOENT);
    OK(open("/tmp/usr/bin/env", O_CREAT | O_RDONLY, 0644) >= 0);
    ERR(open("/tmp/usr/bin/env", O_CREAT | O_EXCL, 0644), EEXIST);
    ERR(open("/tmp/usr/new", O_CREAT, 0644), EROFS);
    ERR(open("/tmp/usr/bin/env", O_WRONLY), EROFS);
    ERR(symlink("a", "/tmp/usr/bin/env"), EEXIST);
    ERR(link("/tmp/usr/bin/env", "/tmp/usr/bin/sh"), EEXIST);
    ERR(mknod("/tmp/usr/bin/env", S_IFREG, 0), EEXIST);
    ERR(rename("/tmp/usr/bin/env", "/tmp/usr/moved"), EROFS);
    ERR(rename("/tmp/usr/no", "/tmp/usr/moved"), EROFS);
    ERR(unlink("/tmp/usr/no"), EROFS);
    ERR(rmdir("/tmp/usr/no"), EROFS);
    OK(!access("/usr/bin/env", X_OK));
    OK(!mount("/etc/passwd", "/tmp/usr/bin/env", 0, MS_BIND, 0));
}
/* what a program was run as (AT_EXECFN), wherever on a page its stack begins */
static void own_name(void) {
    char pad[4200] = "PAD=";
    for (int i = 0; i < 300; i++) {
        int w;
        memset(pad + 4, 'x', i * 14);
        pad[4 + i * 14] = 0;
        fflush(stdout);
        pid_t p = vfork();
        if (!p) { execle("/fps/t", "another", "name", (char*)0, (char*[]){pad, 0}); _exit(9); }
        if (waitpid(p, &w, 0) != p || w != 0) { OK(!"a program's own name"); return; }
    }
}
/* a file by a descriptor of it: the caller's, and no other file */
static void by_fd(void) {
    char p[64];
    struct stat s, n;
    OK(!mkdir("/tmp/dir", 0755) || errno == EEXIST);
    for (int i = 0; i < 6; i++) {
        const int fd = open("/tmp/dir", i & 1 ? O_PATH : O_RDONLY);
        snprintf(p, sizeof p, i & 2 ? "/dev/fd/%d" : "/proc/self/fd/%d", fd);
        OK(!chmod(p, 0700 + i) && !fstat(fd, &s) && (s.st_mode & 07777) == 0700 + i);
        OK(!chown(p, 40 + i, 50) && !fstat(fd, &s) && s.st_uid == 40 + (uid_t)i);
        OK(!access(p, R_OK) && !stat("/dev/null", &n) && (n.st_mode & 07777) == 0666 && n.st_uid == 0);
        snprintf(p, sizeof p, "/proc/self/fd/%d/below", fd);
        OK(!mkdir(p, 0755) && !chmod(p, 0711) && !rename(p, "/tmp/dir/moved") && !stat("/tmp/dir/moved", &s) && (s.st_mode & 0777) == 0711 && !rmdir("/tmp/dir/moved"));
    }
    const int gone = open("/tmp/twin", O_CREAT | O_RDWR, 0644);
    unlink("/tmp/twin");
    close(open("/tmp/twin", O_CREAT | O_RDWR, 0600));
    snprintf(p, sizeof p, "/proc/self/fd/%d", gone);
    OK(!chmod(p, 0755) && !stat("/tmp/twin", &s) && (s.st_mode & 0777) == 0600 && !fstat(gone, &s) && (s.st_mode & 0777) == 0755);
}
static void proc_elsewhere(void) {
    char p[64], l[256] = {0};
    OK(!unshare(CLONE_NEWNS) && !mount(0, "/", 0, MS_REC | MS_PRIVATE, 0) && !mount("t", "/tmp", "tmpfs", 0, 0));
    OK(!mkdir("/tmp/old", 0755) && !mkdir("/tmp/usr", 0755));
    OK(!mount("/", "/tmp/old", 0, MS_BIND | MS_REC, 0) && !mount("/usr", "/tmp/usr", 0, MS_BIND | MS_REC, 0));
    snprintf(p, sizeof p, "/tmp/old/proc/self/fd/%d", open("/tmp/usr", O_PATH));
    OK(readlink(p, l, 255) > 0 && !strcmp(l, "/tmp/usr"));
}
int main(int argc, char** argv) {
    if (argc > 1) return strcmp((char*)getauxval(AT_EXECFN), "/fps/t") != 0;
    OK(links("/proc/self/task") == 3);
    pthread_t t;
    pthread_create(&t, 0, rest, 0);
    pthread_create(&t, 0, rest, 0);
    OK(links("/proc/self/task") == 5);
    OK(prctl(PR_GET_DUMPABLE) == 1 && !prctl(PR_SET_DUMPABLE, 0) && prctl(PR_GET_DUMPABLE) == 0);
    char p[64], l[128];
    int whose = 0;
    snprintf(p, sizeof p, "/proc/self/fdinfo/%d", (int)syscall(SYS_pidfd_open, getpid(), 0));
    FILE* f = fopen(p, "r");
    while (f && fgets(l, sizeof l, f)) if (!strncmp(l, "Pid:", 4)) whose = atoi(l + 4);
    OK(whose == getpid());
    in_child(chroots);
    in_child(in_a_pid_namespace);
    in_child(read_only);
    in_child(proc_elsewhere);
    in_child(own_name);
    in_child(by_fd);
    puts(fails ? "answers: failed" : "answers: all good");
    return fails != 0;
}
EOF
cc -O1 -w -pthread -o "$d/t" "$d/t.c" || exit 2
u=$(mktemp -d)
"$L" --quiet --root "$R" --persist "$u" --bind "$d:/fps" /fps/t; rc=$?
rm -rf "$d" "$u"
exit $rc
