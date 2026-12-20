// tests/probes/probe.h
//
// The probe-side harness: emit one trace line per syscall, in the format
// conform/trace_text.hpp parses.
//
// A probe is a tiny FREESTANDING program. It is run twice -- natively and
// under linuxity -- and the two outputs are compared, so it must obey three
// rules or it reports differences that are not linuxity's fault:
//
//   1. Make raw syscalls, not libc calls. glibc caches (telldir), retries
//      (EINTR), and emulates (open -> openat on aarch64), so a libc call does
//      not observe the kernel, it observes glibc's opinion of the kernel.
//   2. Emit NOTHING that varies between two runs of the same program: no
//      pids, no timestamps, no addresses, no inode numbers. Those legitimately
//      differ and belong in the law's exemptions, not in a trace.
//   3. Never fail silently. A probe that dies mid-way must exit non-zero so
//      the oracle reports probe_failed instead of judging a truncated trace.
//
// Written in C against raw syscall() so it has no C++ runtime and no
// allocation -- a probe must behave identically under linuxity and natively,
// and the less machinery it carries the fewer things can differ.
#ifndef LX_PROBE_H
#define LX_PROBE_H

#include <errno.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

// Syscall numbers newer than the build machine's headers.
//
// A probe's trace SHAPE must not depend on how old the C library on the
// build machine is. `#ifdef SYS_getxattrat` did exactly that: CI's Ubuntu
// glibc predates the xattr *at calls, so the probe compiled the not-
// applicable branch, emitted `setxattrat = 2`, and conform_replay failed
// against a golden recorded where the headers were newer -- linuxity was
// never asked. Whether the KERNEL has a call is a runtime answer (ENOSYS),
// and that is what the trace should record.
//
// Every call from 424 on has the same number on every architecture that uses
// the unified table (all of them but alpha, ia64 and mips, which offset it),
// so one list serves x86-64 and aarch64 alike. `#ifdef SYS_x` stays
// meaningful for the calls that are really per-ARCH (fork, mknod, utime:
// aarch64 never had them).
#if !defined(__alpha__) && !defined(__ia64__) && !defined(__mips__)
#ifndef SYS_open_tree
#define SYS_open_tree 428
#endif
#ifndef SYS_move_mount
#define SYS_move_mount 429
#endif
#ifndef SYS_fsopen
#define SYS_fsopen 430
#endif
#ifndef SYS_fsconfig
#define SYS_fsconfig 431
#endif
#ifndef SYS_fsmount
#define SYS_fsmount 432
#endif
#ifndef SYS_fspick
#define SYS_fspick 433
#endif
#ifndef SYS_clone3
#define SYS_clone3 435
#endif
#ifndef SYS_openat2
#define SYS_openat2 437
#endif
#ifndef SYS_mount_setattr
#define SYS_mount_setattr 442
#endif
#ifndef SYS_landlock_create_ruleset
#define SYS_landlock_create_ruleset 444
#endif
#ifndef SYS_landlock_add_rule
#define SYS_landlock_add_rule 445
#endif
#ifndef SYS_landlock_restrict_self
#define SYS_landlock_restrict_self 446
#endif
#ifndef SYS_fchmodat2
#define SYS_fchmodat2 452
#endif
#ifndef SYS_statmount
#define SYS_statmount 457
#endif
#ifndef SYS_listmount
#define SYS_listmount 458
#endif
#ifndef SYS_setxattrat
#define SYS_setxattrat 463
#endif
#ifndef SYS_getxattrat
#define SYS_getxattrat 464
#endif
#ifndef SYS_listxattrat
#define SYS_listxattrat 465
#endif
#ifndef SYS_removexattrat
#define SYS_removexattrat 466
#endif
#ifndef SYS_open_tree_attr
#define SYS_open_tree_attr 467
#endif
#ifndef SYS_file_getattr
#define SYS_file_getattr 468
#endif
#ifndef SYS_file_setattr
#define SYS_file_setattr 469
#endif
#ifndef SYS_listns
#define SYS_listns 470
#endif
#endif

// errno -> the name the trace format uses. Must agree with the renderer in
// conform/report.hpp; the round-trip test is what keeps them honest.
static const char* lx_errno_name(int e) {
    switch (e) {
        case EPERM:   return "EPERM";
        case ENOENT:  return "ENOENT";
        case EBADF:   return "EBADF";
        case EACCES:  return "EACCES";
        case EEXIST:  return "EEXIST";
        case ENOTDIR: return "ENOTDIR";
        case EISDIR:  return "EISDIR";
        case EINVAL:  return "EINVAL";
        case ENOSYS:  return "ENOSYS";
        case ERANGE:  return "ERANGE";
        case ESPIPE:  return "ESPIPE";
        case ELOOP:   return "ELOOP";
        case ENOTTY:  return "ENOTTY";
        case ESRCH:   return "ESRCH";
        case ENODATA: return "ENODATA";
        case EOPNOTSUPP: return "EOPNOTSUPP";
        case EFAULT:  return "EFAULT";
        case ECHILD:  return "ECHILD";
        case EXDEV:   return "EXDEV";
        default:      return 0;
    }
}

// Emit one observation. `ret` is the raw syscall return: negative small
// magnitude is -errno, exactly as the kernel encodes it, so the probe does no
// interpretation of its own.
static void lx_emit(const char* call, long ret, const char* note) {
    if (ret < 0 && ret >= -4095) {
        const char* n = lx_errno_name((int)-ret);
        if (n) printf("%s = -%s", call, n);
        else   printf("%s = -errno(%d)", call, (int)-ret);
    } else {
        printf("%s = %ld", call, ret);
    }
    if (note && *note) printf(" | %s", note);
    printf("\n");
}

// Emit an observation plus a buffer the call wrote. Hex, lossless, so a
// golden reproduces the bytes exactly.
static void lx_emit_buf(const char* call, long ret, int arg,
                        const void* buf, size_t len, const char* note) {
    if (ret < 0 && ret >= -4095) {
        const char* n = lx_errno_name((int)-ret);
        if (n) printf("%s = -%s", call, n);
        else   printf("%s = -errno(%d)", call, (int)-ret);
    } else {
        printf("%s = %ld", call, ret);
    }
    printf(" @%d:", arg);
    const unsigned char* p = (const unsigned char*)buf;
    for (size_t i = 0; i < len; ++i) printf("%02x", p[i]);
    if (note && *note) printf(" | %s", note);
    printf("\n");
}

// A raw syscall, returning the kernel's encoding rather than libc's -1/errno.
// This is the only way the probe talks to the kernel.
static long lx_sys(long nr, long a, long b, long c, long d, long e, long f) {
    errno = 0;
    const long r = syscall(nr, a, b, c, d, e, f);
    return r < 0 ? -errno : r;
}

// Where a probe puts its scratch files.
//
// /tmp is the obvious choice and the wrong one for anything that needs a
// filesystem FEATURE. Under linuxity /tmp is a private tmpfs, and Android
// mounts tmpfs without user_xattr -- so the whole xattr probe came back
// EOPNOTSUPP on the device and eight checks went unverified for a reason
// that has nothing to do with linuxity. /data/local/tmp there is f2fs with
// user_xattr and works.
//
// LX_SCRATCH lets the caller say where. Probes that need no special support
// can keep using /tmp directly; those that do should take the dir from here
// so the same binary works on both hosts.
static const char* lx_scratch(void) {
    const char* e = getenv("LX_SCRATCH");
    if (e && *e) return e;
#if defined(__ANDROID__)
    return "/data/local/tmp";
#else
    return "/tmp";
#endif
}

// Join the scratch dir and a name into a caller-supplied buffer. Returns the
// buffer so it can be used inline.
static char* lx_path(char* buf, size_t cap, const char* name) {
    const char* d = lx_scratch();
    size_t i = 0;
    while (d[i] && i + 1 < cap) { buf[i] = d[i]; ++i; }
    if (i + 1 < cap && name[0] != '/') buf[i++] = '/';
    size_t j = 0;
    while (name[j] && i + 1 < cap) buf[i++] = name[j++];
    buf[i] = 0;
    return buf;
}

#define LX_SYS0(nr)                lx_sys((nr), 0, 0, 0, 0, 0, 0)
#define LX_SYS1(nr, a)             lx_sys((nr), (long)(a), 0, 0, 0, 0, 0)
#define LX_SYS2(nr, a, b)          lx_sys((nr), (long)(a), (long)(b), 0, 0, 0, 0)
#define LX_SYS3(nr, a, b, c)       lx_sys((nr), (long)(a), (long)(b), (long)(c), 0, 0, 0)
#define LX_SYS4(nr, a, b, c, d)    lx_sys((nr), (long)(a), (long)(b), (long)(c), (long)(d), 0, 0)
#define LX_SYS5(nr, a, b, c, d, e) lx_sys((nr), (long)(a), (long)(b), (long)(c), (long)(d), (long)(e), 0)
// mmap is the one call that genuinely needs all six.
#define LX_SYS6(nr, a, b, c, d, e, f) lx_sys((nr), (long)(a), (long)(b), (long)(c), (long)(d), (long)(e), (long)(f))

#endif // LX_PROBE_H
