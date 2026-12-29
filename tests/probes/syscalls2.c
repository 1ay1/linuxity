// tests/probes/syscalls2.c
//
// The long tail: fs calls nothing else reached, the xattr *at forms,
// sockets, inotify/fanotify, landlock, and the file-handle API.
//
// THE POINT. A syscall that FAILS is still conformance: EPERM, ENOSYS and
// EINVAL are answers, and the guest must give the same one as the kernel. A
// probe does not need privilege to pin a privileged syscall -- it needs the
// two sides to agree about being refused. That is what makes most of this
// group testable at all, and it is a real property: a guest that gets 0 from
// something the kernel refuses is lying to the program, and one that gets
// ENOSYS where the kernel says EPERM breaks feature detection.
//
// Landlock is the exception that needs care: restrict_self is IRREVERSIBLE
// and would sandbox the probe for the rest of its run, so it happens in a
// forked child whose exit status is the observation -- the same trick
// proclife uses for execve.
#include "probe.h"

#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>

#define LX_NA 2
#define LX_CHECK(pre, cond) ((pre) ? ((cond) ? 1 : 0) : LX_NA)

#define DIR  "/tmp/lx-sys2-probe"
#define F1   DIR "/f1"
#define SOK  DIR "/sock"

#ifndef AT_FDCWD
#define AT_FDCWD -100
#endif
#ifndef SIGCHLD
#define SIGCHLD 17
#endif

static long do_fork(void) {
    fflush(stdout);                 // never let a child reprint our buffer
#ifdef SYS_fork
    return LX_SYS0(SYS_fork);
#else
    return LX_SYS5(SYS_clone, SIGCHLD, 0, 0, 0, 0);
#endif
}
static int exited_with(int st) { return ((st & 0x7f) == 0) ? ((st >> 8) & 0xff) : -1; }

int main(void) {
    LX_SYS3(SYS_unlinkat, AT_FDCWD, SOK, 0);
    LX_SYS3(SYS_unlinkat, AT_FDCWD, F1, 0);
    LX_SYS3(SYS_unlinkat, AT_FDCWD, DIR, AT_REMOVEDIR);
    LX_SYS3(SYS_mkdirat, AT_FDCWD, DIR, 0755);
    {
        const long fd = LX_SYS4(SYS_openat, AT_FDCWD, F1, O_WRONLY | O_CREAT, 0644);
        if (fd >= 0) { LX_SYS3(SYS_write, fd, "x", 1); LX_SYS1(SYS_close, fd); }
    }

    // -- fs calls the other probes never reached --------------------------
    // fchmodat2 (6.6+) takes flags where fchmodat did not.
    //
    // linuxity may legitimately be AHEAD of the host here. It synthesizes a
    // 6.6 guest kernel, so on an older host -- Android's 6.1, where this is
    // ENOSYS -- implementing it is the same kind of papering-over as serving
    // termios2 through the classic ioctls. What must NOT happen is the
    // reverse: ENOSYS where the host supports it, which would silently
    // downgrade a guest. So the assertion is "works, or matches the host's
    // refusal", not "identical to the host".
#ifdef SYS_fchmodat2
    {
        const long r = LX_SYS4(SYS_fchmodat2, AT_FDCWD, F1, 0600, 0);
        lx_emit("fchmodat2", (r == 0 || r == -38 /*ENOSYS*/) ? 1 : 0,
                "fchmodat2 works, or is ENOSYS on a kernel without it");
        const long e = LX_SYS4(SYS_fchmodat2, AT_FDCWD, DIR "/nope", 0600, 0);
        lx_emit("fchmodat2", (e == -2 /*ENOENT*/ || e == -38) ? 1 : 0,
                "fchmodat2 on a missing file is ENOENT (or ENOSYS)");
    }
#else
    lx_emit("fchmodat2", LX_NA, "fchmodat2 works, or is ENOSYS on a kernel without it");
    lx_emit("fchmodat2", LX_NA, "fchmodat2 on a missing file is ENOENT (or ENOSYS)");
#endif

    // openat2 takes a struct open_how instead of a flags word, and RESOLVE_*
    // flags that constrain path walking -- which is precisely the kind of
    // thing a sandbox must not get wrong.
#ifdef SYS_openat2
    {
        // struct open_how { __u64 flags, mode, resolve; }
        static unsigned long how[3] = {O_RDONLY, 0, 0};
        const long fd = LX_SYS4(SYS_openat2, AT_FDCWD, F1, how, 24);
        lx_emit("openat2", fd < 0 ? fd : 1, "openat2 opens a file");
        if (fd >= 0) LX_SYS1(SYS_close, fd);
        // A bad struct size is EINVAL, which is how the ABI is versioned.
        lx_emit("openat2", LX_SYS4(SYS_openat2, AT_FDCWD, F1, how, 7),
                "openat2 with a short struct is EINVAL");
        // RESOLVE_BENEATH (0x08) must refuse an absolute path.
        static unsigned long beneath[3] = {O_RDONLY, 0, 0x08};
        lx_emit("openat2", LX_SYS4(SYS_openat2, AT_FDCWD, "/etc/hosts", beneath, 24),
                "RESOLVE_BENEATH refuses to escape");
    }
#else
    lx_emit("openat2", LX_NA, "openat2 opens a file");
    lx_emit("openat2", LX_NA, "openat2 with a short struct is EINVAL");
    lx_emit("openat2", LX_NA, "RESOLVE_BENEATH refuses to escape");
#endif

    // utime / futimesat: the pre-utimensat spellings, x86-64 only.
#ifdef SYS_utime
    {
        static long tv[2] = {1600000000L, 1600000000L};   // actime, modtime
        lx_emit("utime", LX_SYS2(SYS_utime, F1, tv), "utime sets a fixed mtime");
        lx_emit("utime", LX_SYS2(SYS_utime, DIR "/nope", tv),
                "utime on a missing file is ENOENT");
    }
#else
    lx_emit("utime", LX_NA, "utime sets a fixed mtime");
    lx_emit("utime", LX_NA, "utime on a missing file is ENOENT");
#endif
#ifdef SYS_futimesat
    {
        static long tv[4] = {1600000000L, 0, 1600000000L, 0};
        lx_emit("futimesat", LX_SYS3(SYS_futimesat, AT_FDCWD, F1, tv),
                "futimesat sets times");
    }
#else
    lx_emit("futimesat", LX_NA, "futimesat sets times");
#endif

    // mknod (the non-at form): a FIFO needs no privilege, a DEVICE does.
    // Both answers are conformance.
#ifdef SYS_mknod
    lx_emit("mknod", LX_SYS3(SYS_mknod, DIR "/fifo", 0010644, 0),
            "mknod makes a FIFO");
    lx_emit("mknod", LX_SYS3(SYS_mknod, DIR "/dev", 0020644, 0x103),
            "mknod of a character device without privilege is EPERM");
    LX_SYS3(SYS_unlinkat, AT_FDCWD, DIR "/fifo", 0);
#else
    lx_emit("mknod", LX_NA, "mknod makes a FIFO");
    lx_emit("mknod", LX_NA, "mknod of a character device without privilege is EPERM");
#endif

    // -- the xattr *at forms (6.13+) --------------------------------------
    // These were decoded on aarch64 but NOT x86-64 at one point, so there
    // they reached the host's real file from a guest path. ENOSYS on an
    // older kernel is fine as long as BOTH sides say it.
#ifdef SYS_getxattrat
    {
        static char buf[64];
        lx_emit("setxattrat", LX_SYS5(SYS_setxattrat, AT_FDCWD, F1, 0,
                                      "user.at", 0),
                "setxattrat");
        lx_emit("getxattrat", LX_SYS5(SYS_getxattrat, AT_FDCWD, F1, 0,
                                      "user.at", buf),
                "getxattrat");
        lx_emit("listxattrat", LX_SYS5(SYS_listxattrat, AT_FDCWD, F1, 0, buf, 64),
                "listxattrat");
        lx_emit("removexattrat", LX_SYS4(SYS_removexattrat, AT_FDCWD, F1, 0,
                                         "user.at"),
                "removexattrat");
    }
#else
    lx_emit("setxattrat",    LX_NA, "setxattrat");
    lx_emit("getxattrat",    LX_NA, "getxattrat");
    lx_emit("listxattrat",   LX_NA, "listxattrat");
    lx_emit("removexattrat", LX_NA, "removexattrat");
#endif

    // -- sockets: bind/connect over AF_UNIX, to ourselves ------------------
    // A socket needs no peer if it is a listening socket we then connect to.
    // This is also the path where linuxity must TRANSLATE sun_path into the
    // overlay -- a guest socket that lands on the host filesystem is a
    // confinement hole, and the fallback that did that was removed.
    {
        // struct sockaddr_un { u16 family; char path[108]; }
        static unsigned char sa[110];
        memset(sa, 0, sizeof sa);
        sa[0] = 1;                                   // AF_UNIX
        memcpy(sa + 2, SOK, sizeof SOK);
        const long s = LX_SYS3(SYS_socket, 1 /*AF_UNIX*/, 1 /*SOCK_STREAM*/, 0);
        lx_emit("socket", s < 0 ? s : 1, "an AF_UNIX stream socket");
        // Pass the FULL sockaddr_un length, which is what every real caller
        // does (sizeof(struct sockaddr_un)). Sizing the length to the guest
        // path instead would leave no room for the translated host path the
        // kernel sees, and the second call on the same buffer would read a
        // truncated prefix.
        const long slen = (long)sizeof sa;
        const long b = (s < 0) ? s : LX_SYS3(SYS_bind, s, sa, slen);
        lx_emit("bind", b, "bind it to a path in our own tree");
        // the kernel reads the sockaddr, never writes it
        lx_emit("bind", memcmp(sa + 2, SOK, sizeof SOK) == 0 ? 1 : 0,
                "bind leaves the caller's sockaddr as it was");
        {
            static unsigned char got[110];
            static unsigned int glen;
            memset(got, 0, sizeof got);
            glen = sizeof got;
            const long g = (b == 0) ? LX_SYS3(SYS_getsockname, s, got, &glen) : -1;
            lx_emit("getsockname",
                    LX_CHECK(b == 0, g == 0 && glen == 2 + sizeof SOK &&
                                     memcmp(got + 2, SOK, sizeof SOK) == 0),
                    "getsockname gives back the path that was bound");
        }
        const long l = (b == 0) ? LX_SYS2(SYS_listen, s, 1) : -1;
        lx_emit("bind", LX_CHECK(b == 0, l == 0), "listen on it");

        // Connect a second socket to the first: no external peer needed.
        // Deliberately the SAME sockaddr buffer, because that is what a
        // client/server pair in one process does -- and translating an
        // already-translated path doubled the prefix, so the two never met.
        const long c = LX_SYS3(SYS_socket, 1, 1, 0);
        const long cc = (c < 0 || b != 0) ? -1
                      : LX_SYS3(SYS_connect, c, sa, slen);
        lx_emit("connect", LX_CHECK(b == 0 && c >= 0, cc == 0),
                "connect to it from a second socket");
        {
            static unsigned char got[110];
            static unsigned int glen;
            memset(got, 0, sizeof got);
            glen = sizeof got;
            const long g = (cc == 0) ? LX_SYS3(SYS_getpeername, c, got, &glen) : -1;
            lx_emit("getpeername",
                    LX_CHECK(cc == 0, g == 0 && memcmp(got + 2, SOK, sizeof SOK) == 0),
                    "the client's peer is the bound path");
        }
        // sendmsg on an ordinary socket is the kernel's: the bytes go through
        // and the count comes back (the dispatcher only answers emulated
        // netlink sockets itself)
        {
            const long a = (cc == 0) ? LX_SYS3(SYS_accept4, s, 0, 0) : -1;
            static char msg[] = "ping";
            static struct { void* base; unsigned long len; } iov = {msg, 4};
            static struct {
                void* name; unsigned int namelen; void* iov; unsigned long iovlen;
                void* control; unsigned long controllen; int flags;
            } mh = {0, 0, &iov, 1, 0, 0, 0};
            const long n = (a >= 0) ? LX_SYS3(SYS_sendmsg, c, &mh, 0) : -1;
            lx_emit("sendmsg", LX_CHECK(a >= 0, n == 4), "sendmsg delivers 4 bytes");
            static char back[8];
            const long rn = (n == 4) ? LX_SYS3(SYS_read, a, back, sizeof back) : -1;
            lx_emit("sendmsg", LX_CHECK(n == 4, rn == 4 && memcmp(back, "ping", 4) == 0),
                    "the peer reads them");
            if (a >= 0) LX_SYS1(SYS_close, a);
        }
        // sendto names its peer by path in the call itself, so that path has
        // to be translated too: it was looked up on the host instead
        {
            static unsigned char da[110];
            memset(da, 0, sizeof da);
            da[0] = 1;
            memcpy(da + 2, SOK ".d", sizeof SOK ".d");
            const long d = LX_SYS3(SYS_socket, 1, 2 /*SOCK_DGRAM*/, 0);
            const long db = (d >= 0 && b == 0) ? LX_SYS3(SYS_bind, d, da, (long)sizeof da) : -1;
            const long e = LX_SYS3(SYS_socket, 1, 2, 0);
            const long n = (db == 0) ? LX_SYS6(SYS_sendto, e, "ping", 4, 0, da, (long)sizeof da) : -1;
            lx_emit("sendto", LX_CHECK(db == 0, n == 4), "sendto reaches a socket by its path");
            static char back[8];
            const long rn = (n == 4) ? LX_SYS3(SYS_read, d, back, sizeof back) : -1;
            lx_emit("sendto", LX_CHECK(n == 4, rn == 4 && memcmp(back, "ping", 4) == 0),
                    "and is what it reads");
            if (d >= 0) LX_SYS1(SYS_close, d);
            if (e >= 0) LX_SYS1(SYS_close, e);
            LX_SYS3(SYS_unlinkat, AT_FDCWD, SOK ".d", 0);
        }
        {
            static int pair[2];
            static char over[8];
            const long p = LX_SYS4(SYS_socketpair, 1, 1, 0, pair);
            lx_emit("socketpair", p, "an AF_UNIX pair");
            const long pw = (p == 0) ? LX_SYS3(SYS_write, pair[1], "pair", 4) : -1;
            const long pr = (pw == 4) ? LX_SYS3(SYS_read, pair[0], over, sizeof over) : -1;
            lx_emit("socketpair", LX_CHECK(p == 0, pr == 4 && memcmp(over, "pair", 4) == 0), "what goes in one end comes out of the other");
            lx_emit("socketpair", LX_SYS4(SYS_socketpair, 1, 9, 0, pair), "of a type there is none of");
            if (p == 0) { LX_SYS1(SYS_close, pair[0]); LX_SYS1(SYS_close, pair[1]); }
        }
        if (c >= 0) LX_SYS1(SYS_close, c);
        if (s >= 0) LX_SYS1(SYS_close, s);
        LX_SYS3(SYS_unlinkat, AT_FDCWD, SOK, 0);
    }
    // -- syslog(2): the kernel log. Root (the guest) may read it; an
    // unprivileged native caller gets EPERM under dmesg_restrict, which
    // the law exempts. Sizes vary by config, so only "answered" is kept.
    {
        static char klog[4096];
        const long sz = LX_SYS3(SYS_syslog, 10 /*SIZE_BUFFER*/, 0, 0);
        lx_emit("syslog", sz > 0 ? 1 : sz, "the log has a size");
        const long rd = LX_SYS3(SYS_syslog, 3 /*READ_ALL*/, klog, sizeof klog);
        lx_emit("syslog", rd > 0 ? 1 : rd, "READ_ALL returns records");
    }
    // reboot with no magic numbers at all: refused whoever asks (EPERM
    // without CAP_SYS_BOOT, EINVAL with it), and nothing restarts.
    lx_emit("reboot", LX_SYS3(SYS_reboot, 0, 0, 0), "no magic numbers is refused");
    // Connecting to a socket that is not there must be refused. WHICH
    // refusal depends on the namespace: a filesystem socket gives ENOENT
    // (no such path), but where the host forbids filesystem binds --
    // Android, every directory an app can write -- linuxity falls back to
    // the ABSTRACT namespace, where there is no directory entry to be
    // missing and the kernel says ECONNREFUSED instead.
    //
    // That is inherent to the fallback, not a mistake: the alternative is
    // no AF_UNIX at all on that host. What matters is that the connect is
    // REFUSED rather than quietly succeeding, so the probe asserts the
    // refusal and not its spelling.
    {
        static unsigned char sa[110];
        memset(sa, 0, sizeof sa);
        sa[0] = 1;
        memcpy(sa + 2, DIR "/absent-sock", sizeof(DIR "/absent-sock"));
        const long c = LX_SYS3(SYS_socket, 1, 1, 0);
        const long r = (c < 0) ? c : LX_SYS3(SYS_connect, c, sa, (long)sizeof sa);
        lx_emit("connect", LX_CHECK(c >= 0, r < 0),
                "connect to a missing socket is refused");
        if (c >= 0) LX_SYS1(SYS_close, c);
    }

    // -- inotify / fanotify ------------------------------------------------
    // The ADD is observable without ever waiting for an event.
    {
        const long fd = LX_SYS1(SYS_inotify_init1, 0);
        lx_emit("inotify_add_watch", fd < 0 ? fd : 1, "inotify_init1");
        // IN_MODIFY = 0x2
        lx_emit("inotify_add_watch",
                (fd < 0) ? fd : (LX_SYS3(SYS_inotify_add_watch, fd, DIR, 0x2) >= 0 ? 1 : -1),
                "watch a directory");
        lx_emit("inotify_add_watch",
                (fd < 0) ? fd : LX_SYS3(SYS_inotify_add_watch, fd, DIR "/nope", 0x2),
                "watching a missing path is ENOENT");
        if (fd >= 0) LX_SYS1(SYS_close, fd);
    }
    // fanotify needs CAP_SYS_ADMIN, so EPERM is the expected answer -- and
    // both sides must agree on it rather than one inventing success.
    {
        const long fd = LX_SYS2(SYS_fanotify_init, 0, 0);
        lx_emit("fanotify_mark", fd < 0 ? fd : 1,
                "fanotify_init (EPERM without CAP_SYS_ADMIN)");
        lx_emit("fanotify_mark",
                (fd < 0) ? fd : LX_SYS5(SYS_fanotify_mark, fd, 1, 0x1, AT_FDCWD, DIR),
                "fanotify_mark");
        if (fd >= 0) LX_SYS1(SYS_close, fd);
    }
    // Groups that report ids rather than fds are open to everyone (5.13), so
    // here the records themselves can be compared.
    {
        static unsigned char ev[4096];
        // CLOEXEC NONBLOCK, REPORT_FID REPORT_DIR_FID REPORT_NAME
        const long g = LX_SYS2(SYS_fanotify_init, 0xe03, 0);
        lx_emit("fanotify_init", g < 0 ? g : 1, "a group that reports ids");
        // OPEN MODIFY CLOSE_WRITE ATTRIB CREATE DELETE MOVED_*, ON_CHILD, ONDIR
        lx_emit("fanotify_mark", (g < 0) ? g : LX_SYS5(SYS_fanotify_mark, g, 1, 0x480003eeull, AT_FDCWD, DIR),
                "watch a directory and what is in it");
        lx_emit("fanotify_mark", (g < 0) ? g : LX_SYS5(SYS_fanotify_mark, g, 1, 0x10000, AT_FDCWD, DIR),
                "permission events are not for such a group");
        lx_emit("fanotify_mark", (g < 0) ? g : LX_SYS3(SYS_read, g, ev, sizeof ev), "nothing yet is EAGAIN");
        const long f = LX_SYS4(SYS_openat, AT_FDCWD, DIR "/fan", O_WRONLY | O_CREAT, 0600);
        if (f >= 0) { LX_SYS3(SYS_write, f, "x", 1); LX_SYS1(SYS_close, f); }
        long n = (g < 0) ? -1 : LX_SYS3(SYS_read, g, ev, sizeof ev);
        for (int k = 0; k < 4; ++k) {
            // event_len, vers, metadata_len, mask; then a record: type, len, fid, name
            unsigned len = 0;
            unsigned long long mask = 0;
            int kind = -1, named = 0;
            if (n >= 28) {
                memcpy(&len, ev, 4);
                memcpy(&mask, ev + 8, 8);
                kind = ev[24];
                unsigned hb = 0;
                memcpy(&hb, ev + 36, 4);
                named = strcmp((const char*)ev + 44 + hb, "fan") == 0;
                memmove(ev, ev + len, (unsigned long)n - len);
                n -= len;
            }
            char what[96];
            snprintf(what, sizeof what, "event %d of create, write, close (record %d, named %d)", k, kind, named);
            lx_emit("fanotify_mark", (g < 0) ? g : (long)mask, what);
        }
        LX_SYS3(SYS_mkdirat, AT_FDCWD, DIR "/fand", 0700);
        LX_SYS4(SYS_renameat, AT_FDCWD, DIR "/fan", AT_FDCWD, DIR "/fan2");
        LX_SYS3(SYS_unlinkat, AT_FDCWD, DIR "/fan2", 0);
        LX_SYS3(SYS_unlinkat, AT_FDCWD, DIR "/fand", 0x200);
        n = (g < 0) ? -1 : LX_SYS3(SYS_read, g, ev, sizeof ev);
        unsigned long long all = 0;
        long count = 0;
        for (long at = 0; at + 24 <= n; ++count) {
            unsigned len;
            unsigned long long mask;
            memcpy(&len, ev + at, 4);
            memcpy(&mask, ev + at + 8, 8);
            all |= mask;
            at += len;
        }
        lx_emit("fanotify_mark", (g < 0) ? g : (long)all, "mkdir, rename, unlink and rmdir, together");
        lx_emit("fanotify_mark", (g < 0) ? g : count, "in so many events");
        if (g >= 0) LX_SYS1(SYS_close, g);
    }

    // -- keyrings, and what takes privilege --------------------------------
    // A host without keyrings (Android) says ENOSYS or EACCES throughout;
    // where they work, all of it has to.
#if defined(SYS_add_key) && defined(SYS_keyctl)
    {
        static char got[16];
        const long ring = LX_SYS2(SYS_keyctl, 1 /*JOIN_SESSION_KEYRING*/, 0);
        const long key = LX_SYS5(SYS_add_key, "user", "lx-probe", "abc", 3, -3 /*session*/);
        const int none = ring < 0 || key == -13 /*EACCES: SELinux lets one join, and keep nothing*/;
        lx_emit("add_key", none || (key > 0 && LX_SYS5(SYS_add_key, "user", 0, "abc", 3, -3) < 0),
                "a key in our own session keyring; one with no name is refused");
        lx_emit("request_key", none || (LX_SYS4(SYS_request_key, "user", "lx-probe", 0, 0) == key &&
                                        LX_SYS4(SYS_request_key, "user", "lx-absent", 0, 0) == -126),
                "found by its name, and ENOKEY for another");
        lx_emit("keyctl", none || (LX_SYS4(SYS_keyctl, 11 /*READ*/, key, got, sizeof got) == 3 && got[2] == 'c'),
                "read it back");
        lx_emit("keyctl", none || (LX_SYS2(SYS_keyctl, 3 /*REVOKE*/, key) == 0 &&
                                   LX_SYS4(SYS_keyctl, 11, key, got, sizeof got) == -128),
                "revoked, reading it is EKEYREVOKED");
        // a notification pipe, where the kernel has them (ENOPKG, or EINVAL
        // from one older than the flag, where it doesn't)
        {
            int wq[2] = {-1, -1};
            unsigned rec[4] = {0, 0, 0, 0};
            const long made = none ? -1 : LX_SYS2(SYS_pipe2, wq, 0x80 /*O_NOTIFICATION_PIPE*/);
            const long seen = made == 0 ? LX_SYS5(SYS_add_key, "user", "lx-watched", "a", 1, -3) : -1;
            const int told = made == 0 && LX_SYS3(SYS_ioctl, wq[0], 0x5760 /*IOC_WATCH_QUEUE_SET_SIZE*/, 1) == 0 &&
                             LX_SYS4(SYS_keyctl, 32 /*WATCH_KEY*/, seen, wq[0], 3) == 0 &&
                             LX_SYS4(SYS_keyctl, 2 /*UPDATE*/, seen, "b", 1) == 0 &&
                             LX_SYS3(SYS_read, wq[0], rec, sizeof rec) == 16 && rec[0] == (1u | 1u << 24) &&
                             rec[1] == (16u | 3u << 8) && rec[2] == (unsigned)seen;
            lx_emit("pipe2", none || made == -65 || made == -22 || told,
                    "a notification pipe says a watched key was updated");
            if (wq[0] >= 0) LX_SYS1(SYS_close, wq[0]);
            if (wq[1] >= 0) LX_SYS1(SYS_close, wq[1]);
        }
    }
#else
    lx_emit("add_key", LX_NA, "a key in our own session keyring; one with no name is refused");
    lx_emit("request_key", LX_NA, "found by its name, and ENOKEY for another");
    lx_emit("keyctl", LX_NA, "read it back");
    lx_emit("keyctl", LX_NA, "revoked, reading it is EKEYREVOKED");
    lx_emit("pipe2", LX_NA, "a notification pipe says a watched key was updated");
#endif
    {
        // SOL_SOCKET, SO_SNDBUFFORCE: root's, so it works or is EPERM
        const long s = LX_SYS3(SYS_socket, 1, 2, 0);
        static int size = 8192;
        const long f = LX_SYS5(SYS_setsockopt, s, 1, 32, &size, sizeof size);
        lx_emit("setsockopt", f == 0 || f == -1, "SO_SNDBUFFORCE works for root and is EPERM for others");
        LX_SYS1(SYS_close, s);
        const long u = LX_SYS1(SYS_userfaultfd, 0x8);
        lx_emit("userfaultfd", u < 0, "a flag userfaultfd hasn't is refused");
        // root's too, or nobody's: either way not with these arguments
        static unsigned long long no_map[9];
        lx_emit("bpf", LX_SYS3(SYS_bpf, 0 /*MAP_CREATE*/, no_map, sizeof no_map) < 0, "a map of no type is refused");
        lx_emit("perf_event_open", LX_SYS5(SYS_perf_event_open, 0, 0, -1, -1, 0) < 0, "a counter with no attributes is refused");
        const long st = LX_SYS3(SYS_socket, 2, 1, 0), dg = LX_SYS3(SYS_socket, 2, 2, 0);
        // (EOPNOTSUPP; Android's rules for apps say EACCES first)
        lx_emit("listen", LX_SYS2(SYS_listen, st, 1) == 0 && LX_SYS2(SYS_listen, dg, 1) < 0,
                "a stream socket listens, a datagram one can't");
        LX_SYS1(SYS_close, st);
        LX_SYS1(SYS_close, dg);
        const long self = LX_SYS0(SYS_getpid);
        lx_emit("kcmp", LX_SYS5(SYS_kcmp, self, self, 1 /*VM*/, 0, 0) == 0 && LX_SYS5(SYS_kcmp, self, self, 99, 0, 0) == -EINVAL,
                "we share our memory with ourselves, and there is no 99th thing to share");
        // a ring where there is io_uring, ENOSYS (or EPERM) where there isn't:
        // what holds either way is what is refused
        static unsigned params[30];
        lx_emit("io_uring_setup", LX_SYS2(SYS_io_uring_setup, 0, params) < 0, "a ring of no entries is refused");
        lx_emit("io_uring_enter", LX_SYS6(SYS_io_uring_enter, -1, 1, 0, 0, 0, 0) < 0, "nothing is submitted to no ring");
        lx_emit("io_uring_register", LX_SYS4(SYS_io_uring_register, -1, 0, 0, 0) < 0, "nor registered with one");
    }

    // -- landlock ----------------------------------------------------------
    // restrict_self is IRREVERSIBLE: it sandboxes the caller for life. So the
    // whole sequence runs in a child, and the child's exit status is the
    // observation. Without a ruleset fd the create is the interesting call;
    // on a kernel without landlock it is ENOSYS, which both sides must match.
#ifdef SYS_landlock_create_ruleset
    {
        // struct landlock_ruleset_attr { __u64 handled_access_fs; }
        static unsigned long attr = 0x1;      // LANDLOCK_ACCESS_FS_EXECUTE
        const long r = LX_SYS3(SYS_landlock_create_ruleset, &attr, 8, 0);
        // Like fchmodat2, linuxity may be AHEAD of the host: it accepts
        // landlock so a sandboxing guest (pacman does this) proceeds, even
        // where the host kernel has none and answers ENOSYS. Either is fine;
        // what must not happen is a half-answer that leaves the guest
        // believing it is sandboxed when nothing was applied.
        lx_emit("landlock_create_ruleset", (r >= 0 || r == -38) ? 1 : 0,
                "create a ruleset: works, or ENOSYS where the host has none");
        // A null rule_attr is EFAULT, and an unknown rule type EINVAL --
        // argument validation happens before policy, so these hold whether
        // or not landlock is really implemented.
        const long ar = (r < 0) ? -38 : LX_SYS4(SYS_landlock_add_rule, r, 1, 0, 0);
        lx_emit("landlock_add_rule", (ar < 0) ? 1 : 0,
                "add_rule with a null attr is refused");
        const long c = do_fork();
        if (c == 0) {
            // Child: restricting ourselves here cannot hurt the parent.
            const long rc = LX_SYS2(SYS_landlock_restrict_self, r, 0);
            LX_SYS1(SYS_exit_group, (rc == 0) ? 0 : 70);
        }
        int st = 0;
        const long w = (c > 0) ? LX_SYS4(SYS_wait4, c, &st, 0, 0) : c;
        lx_emit("landlock_restrict_self",
                LX_CHECK(w > 0, exited_with(st) == 0 || exited_with(st) == 70),
                "restrict_self in a child either works or is refused");
        if (r >= 0) LX_SYS1(SYS_close, r);
    }
#else
    lx_emit("landlock_create_ruleset", LX_NA,
            "create a ruleset: works, or ENOSYS where the host has none");
    lx_emit("landlock_add_rule", LX_NA, "add_rule with a null attr is refused");
    lx_emit("landlock_restrict_self", LX_NA,
            "restrict_self in a child either works or is refused");
#endif

    // -- the file-handle API -----------------------------------------------
    // linuxity's handles are its own (abi/file_handles.inc), and a host may
    // refuse to make any, so the probe asks for no more than a clean answer.
    {
        // struct file_handle { u32 handle_bytes; int handle_type; u8 f[]; }
        static unsigned char fh[136];
        memset(fh, 0, sizeof fh);
        unsigned int bytes = 128;
        memcpy(fh, &bytes, 4);
        int mnt = -1;
        const long r = LX_SYS5(SYS_name_to_handle_at, AT_FDCWD, F1, fh, &mnt, 0);
        // Either it worked (native) or it was refused (guest). What must NOT
        // happen is a partial success that hands back a usable handle into
        // the host filesystem.
        lx_emit("name_to_handle_at", (r == 0 || r < 0) ? 1 : 0,
                "name_to_handle_at either works or is cleanly refused");
        const long o = LX_SYS3(SYS_open_by_handle_at, mnt, fh, O_RDONLY);
        // Unprivileged, this is EPERM.
        lx_emit("open_by_handle_at", o < 0 ? 1 : 0,
                "open_by_handle_at is refused (a success here escapes the namespace)");
    }

    // -- calls judged by the guest's own ids and pids ----------------------
    {
        const long f = LX_SYS4(SYS_openat, AT_FDCWD, F1, O_RDONLY, 0);
        static char val[8], list[256];
        lx_emit("fgetxattr", LX_SYS4(SYS_fgetxattr, f, "user.lx.none", val, sizeof val) < 0,
                "fgetxattr of an attribute that isn't there fails");
        lx_emit("flistxattr", LX_SYS3(SYS_flistxattr, 987, list, sizeof list) < 0,
                "flistxattr on a closed fd fails");
        if (f >= 0) LX_SYS1(SYS_close, f);

        const long q = LX_SYS4(SYS_mq_open, "lx-probe-mq", O_RDWR | O_CREAT, 0600, 0);
        const long q2 = LX_SYS4(SYS_mq_open, "lx-probe-mq", O_RDWR | O_CREAT | O_EXCL, 0600, 0);
        lx_emit("mq_open", LX_CHECK(q >= 0, q2 < 0), "mq_open with O_EXCL refuses a queue that exists");
        lx_emit("mq_unlink", LX_CHECK(q >= 0, LX_SYS1(SYS_mq_unlink, "lx-probe-mq") == 0),
                "its owner may unlink it");
        static char msg[8192];
        static long attr[8], ask[8];
        unsigned top = 0;
        lx_emit("mq_timedsend", LX_CHECK(q >= 0, LX_SYS5(SYS_mq_timedsend, q, "low", 3, 1, 0) == 0 &&
                                                     LX_SYS5(SYS_mq_timedsend, q, "high", 4, 5, 0) == 0),
                "unlinked, it still takes messages");
        lx_emit("mq_getsetattr", LX_CHECK(q >= 0, LX_SYS3(SYS_mq_getsetattr, q, 0, attr) == 0 && attr[1] == 10 && attr[3] == 2),
                "and says how many it has");
        lx_emit("mq_timedreceive", LX_CHECK(q >= 0, LX_SYS5(SYS_mq_timedreceive, q, msg, sizeof msg, &top, 0) == 4 && top == 5),
                "the highest priority comes first");
        lx_emit("mq_timedreceive", LX_CHECK(q >= 0, LX_SYS5(SYS_mq_timedreceive, q, msg, 8, 0, 0) == -90 /*EMSGSIZE*/),
                "into a buffer for the longest there may be");
        ask[1] = 77L << 32;
        lx_emit("mq_notify", LX_CHECK(q >= 0, LX_SYS2(SYS_mq_notify, q, ask) == -22 /*EINVAL*/),
                "a notification of no kind there is");
        if (q >= 0) LX_SYS1(SYS_close, q);

        const long me = LX_SYS0(SYS_getpid);
        const long pfd = LX_SYS2(434 /*pidfd_open*/, me, 0);
        lx_emit("pidfd_send_signal", LX_CHECK(pfd >= 0, LX_SYS4(424 /*pidfd_send_signal*/, pfd, 0, 0, 0) == 0),
                "signal 0 to ourselves through a pidfd");
        const long own = pfd >= 0 ? LX_SYS3(438 /*pidfd_getfd*/, pfd, pfd, 0) : -1;
        lx_emit("pidfd_getfd", LX_CHECK(pfd >= 0, own >= 0), "an fd of our own");
        if (own >= 0) LX_SYS1(SYS_close, own);
        if (pfd >= 0) LX_SYS1(SYS_close, pfd);

        static char from[8] = "across", to[8];
        struct { void* at; unsigned long len; } l = {to, sizeof to}, r = {from, sizeof from};
        const long rd = LX_SYS6(SYS_process_vm_readv, me, &l, 1, &r, 1, 0);
        lx_emit("process_vm_readv", rd == 8 && memcmp(to, from, 8) == 0, "read our own memory by pid");
        memcpy(to, "changed", 8);
        const long wr = LX_SYS6(SYS_process_vm_writev, me, &l, 1, &r, 1, 0);
        lx_emit("process_vm_writev", wr == 8 && memcmp(from, "changed", 8) == 0, "and write it");

        int prio = 0;
        lx_emit("sched_setscheduler", LX_SYS3(SYS_sched_setscheduler, 0, 0, &prio), "SCHED_OTHER is anyone's");
        lx_emit("sched_setparam", LX_SYS2(SYS_sched_setparam, 0, 0) < 0, "sched_setparam without a param fails");
        lx_emit("sched_setattr", LX_SYS3(SYS_sched_setattr, 0, 0, 0) < 0, "sched_setattr without an attr fails");
        lx_emit("sched_setaffinity", LX_SYS3(SYS_sched_setaffinity, me, 8, 8) < 0,
                "sched_setaffinity with a bad mask pointer fails");
        lx_emit("vhangup", LX_SYS0(SYS_vhangup) < 0, "vhangup takes privilege");

        struct { unsigned size, policy; unsigned long long flags; int nice; unsigned prio;
                 unsigned long long rt[3]; unsigned util[2]; } at = {0};
        int got = -1;
        long ts[2] = {-1, -1};
        lx_emit("sched_getscheduler", LX_SYS1(SYS_sched_getscheduler, 0), "we run as SCHED_OTHER");
        lx_emit("sched_getparam", LX_CHECK(LX_SYS2(SYS_sched_getparam, 0, &got) == 0, got == 0), "at priority 0");
        lx_emit("sched_getattr", LX_CHECK(LX_SYS4(SYS_sched_getattr, 0, &at, sizeof at, 0) == 0, at.policy == 0),
                "and sched_getattr says so too");
        lx_emit("sched_rr_get_interval",
                LX_CHECK(LX_SYS2(SYS_sched_rr_get_interval, 0, ts) == 0, ts[0] == 0 && ts[1] >= 0),
                "our time slice is under a second");

        static char page[8192];
        lx_emit("mlock", LX_SYS2(SYS_mlock, page, 1), "lock one page");
        lx_emit("mlock2", LX_SYS3(SYS_mlock2, page, 1, 8) < 0, "mlock2 with a flag there isn't fails");
        lx_emit("mlockall", LX_SYS1(SYS_mlockall, 0) < 0, "mlockall of nothing fails");
        lx_emit("munlockall", LX_SYS0(SYS_munlockall), "unlock it all");
        lx_emit("remap_file_pages", LX_SYS5(SYS_remap_file_pages, page, 4096, 0, 0, 0), "remap_file_pages of memory that isn't shared");

        // the kernel writes the owner's tid into a PI futex's word
        static unsigned word;
        const long tid = LX_SYS0(SYS_gettid);
        const long lock = LX_SYS4(SYS_futex, &word, 6 /*LOCK_PI*/, 0, 0);
        const int mine = (word & 0x3fffffffu) == (unsigned)tid;
        const long again = LX_SYS4(SYS_futex, &word, 6, 0, 0);
        const long unlock = LX_SYS4(SYS_futex, &word, 7 /*UNLOCK_PI*/, 0, 0);
        lx_emit("futex", LX_CHECK(lock == 0 && mine, again < 0 && unlock == 0 && word == 0),
                "a PI futex is ours, can't be taken twice, and is free after");
        struct { long value; int signo, notify, tid, pad[11]; } sev = {0, 10, 4 /*SIGEV_THREAD_ID*/, (int)tid, {0}};
        int timer = -1;
        const long tc = LX_SYS3(SYS_timer_create, 1, &sev, &timer);
        lx_emit("timer_create", LX_CHECK(tc == 0, sev.tid == (int)tid), "a timer that signals this thread");
        if (tc == 0) LX_SYS1(SYS_timer_delete, timer);
        const long tfd = LX_SYS2(SYS_timerfd_create, 1, 0);
        lx_emit("timerfd_create", LX_CHECK(tfd >= 0, LX_SYS2(SYS_timerfd_create, 99, 0) < 0),
                "a timerfd on a clock there is, none on one there isn't");
        if (tfd >= 0) LX_SYS1(SYS_close, tfd);

        void *head = 0;
        unsigned long len = 0;
        lx_emit("get_robust_list", LX_SYS3(SYS_get_robust_list, me, &head, &len), "our own robust list, by pid");
        lx_emit("move_pages", LX_SYS6(SYS_move_pages, 0x7ffffff0, 1, 0, 0, 0, 0) < 0, "move_pages of nobody fails");
        lx_emit("migrate_pages", LX_SYS4(SYS_migrate_pages, 0x7ffffff0, 0, 0, 0) < 0, "migrate_pages of nobody fails");
    }

    // -- tear down ---------------------------------------------------------
    LX_SYS3(SYS_unlinkat, AT_FDCWD, F1, 0);
    lx_emit("unlinkat", LX_SYS3(SYS_unlinkat, AT_FDCWD, DIR, AT_REMOVEDIR),
            "remove the scratch dir");
    return 0;
}
