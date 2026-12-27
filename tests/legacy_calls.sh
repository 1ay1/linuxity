#!/bin/bash
# legacy_calls.sh LINUXITY: on a host that refuses the calls of the 1990s
# (Android refuses an app those its own libc no longer makes: open, stat,
# pipe, poll, fork...), a guest that makes them gets what the kernel would
# give -- the result, and every register it did not ask to have changed.
# linuxity makes such a call again as the one that replaced it, and the
# replacement takes its arguments in other registers: musl keeps stat()'s
# buffer in r8 across `stat`, found it zeroed, and every `ls` on an x86-64
# Android died of SIGSEGV. The host is played by LINUXITY_TEST_HOST_REFUSES.
set -u
[ "$(uname -m)" = x86_64 ] || { echo "SKIP: the old calls are x86-64's"; exit 77; }
L=$(readlink -f "$1")
d=$(mktemp -d "${TMPDIR:-/tmp}/lx-legacy.XXXXXX")
trap 'chmod -R u+rwx "$d" 2>/dev/null; rm -rf "$d"' EXIT
mkdir -p "$d/root/bin" "$d/root/proc" "$d/root/tmp" "$d/root/dev" "$d/root/etc"
cat > "$d/t.c" <<'EOF'
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#define C(i) (0x5a5a000000000000L + 0x1111 * ((i) + 1))
struct call { long a[6]; long ret; };
/* the call, with all six argument registers loaded, and what they hold after */
#define RAW(nr, c) do { \
    register long r10_ __asm__("r10") = (c).a[3]; \
    register long r8_ __asm__("r8") = (c).a[4]; \
    register long r9_ __asm__("r9") = (c).a[5]; \
    long rax_ = (nr), rdi_ = (c).a[0], rsi_ = (c).a[1], rdx_ = (c).a[2]; \
    __asm__ volatile("syscall" : "+a"(rax_), "+D"(rdi_), "+S"(rsi_), "+d"(rdx_), "+r"(r10_), "+r"(r8_), "+r"(r9_) \
                     : : "rcx", "r11", "memory"); \
    (c).ret = rax_; (c).a[0] = rdi_; (c).a[1] = rsi_; (c).a[2] = rdx_; (c).a[3] = r10_; (c).a[4] = r8_; (c).a[5] = r9_; \
} while (0)

static int kept(const struct call* was, const struct call* is) {
    for (int i = 0; i < 6; ++i) if (was->a[i] != is->a[i]) return 0;
    return 1;
}
static const char* which(const struct call* was, const struct call* is) {
    static const char* const names[] = {"rdi", "rsi", "rdx", "r10", "r8", "r9"};
    for (int i = 0; i < 6; ++i) if (was->a[i] != is->a[i]) return names[i];
    return "";
}
/* one call: n of its arguments are given, the rest are canaries */
static long call(const char* name, long nr, int n, long a0, long a1, long a2, long a3, int good_if_ge, long want) {
    struct call c = {{a0, a1, a2, a3, C(4), C(5)}, 0}, was;
    for (int i = n; i < 4; ++i) c.a[i] = C(i);
    was = c;
    RAW(nr, c);
    const int good = good_if_ge ? c.ret >= want : c.ret == want;
    printf("%-13s %s, registers %s%s\n", name, good ? "ok" : "WRONG", kept(&was, &c) ? "kept" : "CHANGED: ", which(&was, &c));
    if (!good) printf("  (got %ld)\n", c.ret);
    return c.ret;
}

static void on_alarm(int s) { (void)s; struct stat st; (void)syscall(SYS_stat, "/", &st); }

int main(void) {
    char p[4][64], buf[64];
    struct stat st;
    int fds[2];
    for (int i = 0; i < 4; ++i) snprintf(p[i], sizeof p[i], "/tmp/lxlg-%d-%d", (int)getpid(), i);
    setvbuf(stdout, NULL, _IONBF, 0);

    call("stat", SYS_stat, 2, (long)"/proc/self/exe", (long)&st, 0, 0, 0, 0);
    printf("  a file of %s\n", S_ISREG(st.st_mode) && st.st_size > 1000 ? "some size" : "NO SIZE");
    call("lstat", SYS_lstat, 2, (long)"/proc/self/exe", (long)&st, 0, 0, 0, 0);
    printf("  a %s\n", S_ISLNK(st.st_mode) ? "link" : "NON-LINK");
    call("access", SYS_access, 2, (long)"/proc/self/exe", X_OK, 0, 0, 0, 0);
    call("access, none", SYS_access, 2, (long)"/nowhere", F_OK, 0, 0, 0, -ENOENT);
    long fd = call("open", SYS_open, 3, (long)"/proc/self/exe", O_RDONLY, 0, 0, 1, 3);
    call("dup2", SYS_dup2, 2, fd, 40, 0, 0, 0, 40);
    call("dup2, same", SYS_dup2, 2, fd, fd, 0, 0, 0, fd);
    close(40); close((int)fd);
    call("pipe", SYS_pipe, 1, (long)fds, 0, 0, 0, 0, 0);
    printf("  through it: %s\n", write(fds[1], "x", 1) == 1 && read(fds[0], buf, 1) == 1 && buf[0] == 'x' ? "yes" : "NO");
    struct pollfd pf = {fds[0], POLLIN, 0};
    call("poll, wait", SYS_poll, 3, (long)&pf, 1, 20, 0, 0, 0);
    (void)!write(fds[1], "y", 1);
    call("poll, ready", SYS_poll, 3, (long)&pf, 1, -1, 0, 0, 1);
    struct timeval tv = {0, 20000};
    { struct call c = {{0, 0, 0, 0, (long)&tv, C(5)}, 0}, was = c; RAW(SYS_select, c);
      printf("%-13s %s, registers %s%s\n", "select", c.ret == 0 ? "ok" : "WRONG", kept(&was, &c) ? "kept" : "CHANGED: ", which(&was, &c)); }
    close(fds[0]); close(fds[1]);

    call("mkdir", SYS_mkdir, 2, (long)p[0], 0755, 0, 0, 0, 0);
    call("rename", SYS_rename, 2, (long)p[0], (long)p[1], 0, 0, 0, 0);
    call("rmdir", SYS_rmdir, 1, (long)p[1], 0, 0, 0, 0, 0);
    fd = call("creat", SYS_creat, 2, (long)p[0], 0644, 0, 0, 1, 3);
    close((int)fd);
    call("link", SYS_link, 2, (long)p[0], (long)p[1], 0, 0, 0, 0);
    call("symlink", SYS_symlink, 2, (long)"target", (long)p[2], 0, 0, 0, 0);
    call("readlink", SYS_readlink, 3, (long)p[2], (long)buf, sizeof buf, 0, 0, 6);
    call("chmod", SYS_chmod, 2, (long)p[0], 0600, 0, 0, 0, 0);
    call("chown", SYS_chown, 3, (long)p[0], -1, -1, 0, 0, 0);
    call("lchown", SYS_lchown, 3, (long)p[2], -1, -1, 0, 0, 0);
    call("mknod", SYS_mknod, 3, (long)p[3], S_IFREG | 0644, 0, 0, 0, 0);
    for (int i = 0; i < 4; ++i) call("unlink", SYS_unlink, 1, (long)p[i], 0, 0, 0, 0, 0);

    call("getpgrp", SYS_getpgrp, 0, 0, 0, 0, 0, 0, getpgid(0));
    long ep = call("epoll_create", SYS_epoll_create, 1, 8, 0, 0, 0, 1, 3);
    struct epoll_event ev;
    call("epoll_wait", SYS_epoll_wait, 4, ep, (long)&ev, 1, 0, 0, 0);
    close((int)ep);
    fd = call("eventfd", SYS_eventfd, 1, 0, 0, 0, 0, 1, 3);
    close((int)fd);
    fd = call("inotify_init", SYS_inotify_init, 0, 0, 0, 0, 0, 1, 3);
    close((int)fd);
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGUSR1);
    fd = call("signalfd", SYS_signalfd, 3, -1, (long)&mask, 8, 0, 1, 3);
    close((int)fd);

    /* a child starts with its maker's registers */
    for (int v = 0; v < 2; ++v) {
        struct call c = {{C(0), C(1), C(2), C(3), C(4), C(5)}, 0}, was = c;
        RAW(v ? SYS_vfork : SYS_fork, c);
        if (c.ret == 0) {
            const long code = kept(&was, &c) ? 7 : 9;
            __asm__ volatile("syscall" : : "a"((long)SYS_exit), "D"(code) : "rcx", "r11", "memory");
        }
        int status = 0;
        const long got = c.ret > 0 ? waitpid((pid_t)c.ret, &status, 0) : -1;
        printf("%-13s %s, registers %s%s, the child's %s\n", v ? "vfork" : "fork", c.ret > 0 && got == c.ret ? "ok" : "WRONG",
               kept(&was, &c) ? "kept" : "CHANGED: ", which(&was, &c),
               WIFEXITED(status) && WEXITSTATUS(status) == 7 ? "kept" : "CHANGED");
    }

    /* one that waits and is cut short by a signal it has a handler for says
       EINTR, registers kept; the handler makes an old call of its own */
    {
        struct sigaction sa;
        memset(&sa, 0, sizeof sa);
        sa.sa_handler = on_alarm;
        sigaction(SIGALRM, &sa, NULL);
        struct itimerval it = {{0, 0}, {0, 30000}};
        setitimer(ITIMER_REAL, &it, NULL);
        call("poll, signal", SYS_poll, 3, 0, 0, 5000, 0, 0, -EINTR);
        sa.sa_flags = SA_RESTART;
        sigaction(SIGALRM, &sa, NULL);
        setitimer(ITIMER_REAL, &it, NULL);
        call("pause", SYS_pause, 0, 0, 0, 0, 0, 0, -EINTR);
    }
    return 0;
}
EOF
cc -static -O1 -o "$d/root/bin/t" "$d/t.c" 2>"$d/cc.log" || { echo "no static libc to build a guest with ($(head -n 1 "$d/cc.log"))"; exit 77; }
"$d/root/bin/t" > "$d/kernel" 2>&1 || { echo "the program fails on the kernel itself:"; cat "$d/kernel"; exit 1; }
if grep -qE 'WRONG|CHANGED|NO ' "$d/kernel"; then echo "the kernel's own answers are not what the test expects:"; grep -E 'WRONG|CHANGED|NO |got' "$d/kernel"; exit 1; fi
rc=0
for how in "" LINUXITY_TEST_HOST_REFUSES=1 "LINUXITY_TEST_HOST_REFUSES=1 LINUXITY_TEST_ALL_TRAP=1" \
           "LINUXITY_TEST_HOST_REFUSES=1 LINUXITY_NO_DSO_PATCH=1"; do
    env $how timeout 60 "$L" --quiet --root "$d/root" /bin/t > "$d/guest" 2>&1
    if ! diff "$d/kernel" "$d/guest" > "$d/diff"; then
        echo "legacy_calls${how:+ ($how)}: differs from the kernel (< kernel, > linuxity):"
        head -n 30 "$d/diff"
        rc=1
    fi
done
[ $rc = 0 ] && echo "ok: $(wc -l < "$d/kernel") lines as the kernel, with the old calls refused and not"
exit $rc
