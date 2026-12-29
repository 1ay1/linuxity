/* In-guest handler. Answers path queries (stat, statx, readlink, xattrs,
 * access) and does the plain fd operations (read-only open, close, dup,
 * getdents, lseek) inside the guest, the way the supervisor would, without
 * a ptrace stop. Freestanding: no libc, general registers only, no
 * writable data of its own.
 *
 * It is only a shortcut. Anything it can't prove it does exactly like the
 * supervisor (a symlink to follow, a chmod'd file, a virtual mount, a
 * directory whose listing is a merge of two layers, an unusual error)
 * returns LX_IG_FALLBACK and the stub runs the real syscall, which traps.
 *
 * fd changes are logged to a ring the supervisor drains before it handles
 * the process's next trapped call, so its fd table never runs behind what
 * the dispatcher looks at. Every use of an fd map entry is checked against
 * the real fd's inode first: a stale entry costs a fallback, never a wrong
 * answer or a wrong action.
 */
#include <stddef.h>
#include <stdint.h>

#include "linuxity/runtime/linux/inguest_abi.h"

#define AT_FDCWD_ (-100)
#define AT_SYMLINK_NOFOLLOW_ 0x100
#define AT_NO_AUTOMOUNT_ 0x800
#define AT_EMPTY_PATH_ 0x1000
#define AT_STATX_SYNC_MASK_ 0x6000

#define ENOENT_ 2
#define ESRCH_ 3
#define EACCES_ 13
#define EINVAL_ 22
#define ENOTTY_ 25
#define EBADF_ 9
#define ENOTSOCK_ 88
#define ERANGE_ 34
#define ENODATA_ 61
#define ENOTSUP_ 95

#define S_IFMT_ 0170000u
#define S_IFLNK_ 0120000u
#define S_IFDIR_ 0040000u
#define S_IFREG_ 0100000u
#define S_IFCHR_ 0020000u
#define S_IFIFO_ 0010000u
#define S_IFSOCK_ 0140000u

#define F_DUPFD_ 0
#define F_DUPFD_CLOEXEC_ 1030
#define TIOCGPGRP_ 0x540f

/* Once in a program's life, if that: small rather than fast (the blob has 64 KB). */
#define RARE __attribute__((noinline, cold))

#define O_ACCMODE_ 3
#define O_CREAT_ 0100
#define O_TRUNC_ 01000
#define O_EXCL_ 0200
#define AT_REMOVEDIR_ 0x200
#define EEXIST_ 17
#define ENOSYS_ 38
#define O_APPEND_ 02000
#define O_NOCTTY_ 0400
#define O_NONBLOCK_ 04000
#define O_CLOEXEC_ 02000000
#define O_PATH_ 010000000

#if defined(__x86_64__)
#define O_DIRECTORY_ 0200000
#define O_NOFOLLOW_ 0400000
#define O_LARGEFILE_ 0100000
enum {
    NR_stat = 4, NR_lstat = 6, NR_newfstatat = 262, NR_statx = 332, NR_fstat = 5,
    NR_readlink = 89, NR_readlinkat = 267,
    NR_getxattr = 191, NR_lgetxattr = 192, NR_listxattr = 194, NR_llistxattr = 195,
    NR_open = 2, NR_openat = 257, NR_close = 3,
    NR_dup = 32, NR_dup2 = 33, NR_dup3 = 292, NR_fcntl = 72,
    NR_getdents64 = 217, NR_lseek = 8,
    NR_access = 21, NR_faccessat = 269, NR_faccessat2 = 439,
    NR_rt_sigprocmask = 14, NR_getpid = 39, NR_getpgid = 121, NR_getsid = 124,
    NR_gettid = 186, NR_getuid = 102, NR_geteuid = 107, NR_getgid = 104, NR_getegid = 108,
    NR_set_tid_address = 218, NR_getcwd = 79, NR_ioctl = 16, NR_pread64 = 17,
    NR_prlimit64 = 302, NR_wait4 = 61, NR_set_robust_list = 273, NR_rseq = 334, NR_clone = 56, NR_fork = 57, NR_mkdir = 83, NR_mkdirat = 258, NR_unlink = 87, NR_unlinkat = 263,
    NR_fchmod = 91, NR_fchown = 93, NR_statfs = 137, NR_utimensat = 280, NR_fgetxattr = 193, NR_flistxattr = 196,
    NR_vfork = 58, NR_clone3 = 435, NR_nanosleep = 35, NR_chdir = 80, NR_fchdir = 81,
    NR_kill = 62, NR_tkill = 200, NR_tgkill = 234,
    NR_rename = 82, NR_renameat = 264, NR_renameat2 = 316, NR_link = 86, NR_linkat = 265, NR_mmap = 9, NR_rmdir = 84,
    NR_sched_getaffinity = 204, NR_read = 0, NR_write = 1, NR_getppid = 110, NR_getresuid = 118, NR_getresgid = 120,
    NR_uname = 63, NR_getsockname = 51, NR_getpeername = 52, NR_memfd_create = 319,
    NR_chmod = 90, NR_fchmodat = 268, NR_fchmodat2 = 452, NR_symlink = 88, NR_symlinkat = 266,
};
struct kstat {
    uint64_t dev, ino, nlink;
    uint32_t mode, uid, gid, pad0;
    uint64_t rdev;
    int64_t size, blksize, blocks;
    uint64_t atime, atime_ns, mtime, mtime_ns, ctime, ctime_ns;
    int64_t reserved[3];
};
/* lx_ig_common's frame, from the pointer it passes: r9 r8 r10 rdx rsi rdi
   upwards, so arg i sits at index 5 - i. */
#define ARG(f, i) ((f)[5 - (i)])
#elif defined(__aarch64__)
#define O_DIRECTORY_ 040000
#define O_NOFOLLOW_ 0100000
#define O_LARGEFILE_ 0400000
enum {
    NR_stat = -1, NR_lstat = -2, NR_newfstatat = 79, NR_statx = 291, NR_fstat = 80,
    NR_readlink = -3, NR_readlinkat = 78,
    NR_getxattr = 8, NR_lgetxattr = 9, NR_listxattr = 11, NR_llistxattr = 12,
    NR_open = -4, NR_openat = 56, NR_close = 57,
    NR_dup = 23, NR_dup2 = -5, NR_dup3 = 24, NR_fcntl = 25,
    NR_getdents64 = 61, NR_lseek = 62,
    NR_access = -6, NR_faccessat = 48, NR_faccessat2 = 439,
    NR_rt_sigprocmask = 135, NR_getpid = 172, NR_getpgid = 155, NR_getsid = 156,
    NR_gettid = 178, NR_getuid = 174, NR_geteuid = 175, NR_getgid = 176, NR_getegid = 177,
    NR_set_tid_address = 96, NR_getcwd = 17, NR_ioctl = 29, NR_pread64 = 67,
    NR_prlimit64 = 261, NR_wait4 = 260, NR_set_robust_list = 99, NR_rseq = 293, NR_clone = 220, NR_fork = -10, NR_mkdir = -7, NR_mkdirat = 34, NR_unlink = -9, NR_unlinkat = 35,
    NR_fchmod = 52, NR_fchown = 55, NR_statfs = 43, NR_utimensat = 88, NR_fgetxattr = 10, NR_flistxattr = 13,
    NR_vfork = -11, NR_clone3 = 435, NR_nanosleep = 101, NR_chdir = 49, NR_fchdir = 50,
    NR_kill = 129, NR_tkill = 130, NR_tgkill = 131,
    NR_rename = -12, NR_renameat = 38, NR_renameat2 = 276, NR_link = -13, NR_linkat = 37, NR_mmap = 222, NR_rmdir = -14,
    NR_sched_getaffinity = 123, NR_read = 63, NR_write = 64, NR_getppid = 173, NR_getresuid = 148, NR_getresgid = 150,
    NR_uname = 160, NR_getsockname = 204, NR_getpeername = 205, NR_memfd_create = 279,
    NR_chmod = -15, NR_fchmodat = 53, NR_fchmodat2 = 452, NR_symlink = -16, NR_symlinkat = 36,
};
struct kstat {
    uint64_t dev, ino;
    uint32_t mode, nlink, uid, gid;
    uint64_t rdev, pad1;
    int64_t size;
    int32_t blksize, pad2;
    int64_t blocks;
    int64_t atime, atime_ns, mtime, mtime_ns, ctime, ctime_ns;
    uint32_t unused[2];
};
#define ARG(f, i) ((f)[(i)])
#else
#error "in-guest handler: x86-64 and aarch64 only"
#endif

struct kstatx_ts { int64_t sec; uint32_t nsec; int32_t pad; };
struct kstatx {
    uint32_t mask, blksize;
    uint64_t attributes;
    uint32_t nlink, uid, gid;
    uint16_t mode, spare0;
    uint64_t ino, size, blocks, attributes_mask;
    struct kstatx_ts atime, btime, ctime, mtime;
    uint32_t rdev_major, rdev_minor, dev_major, dev_minor;
    uint64_t mnt_id, spare2;
    uint64_t spare3[12];
};
_Static_assert(sizeof(struct kstatx) == 256, "statx layout");

/* entry asm */
char* lx_ig_base(void);
long lx_ig_gate(long nr, long a0, long a1, long a2, long a3, const uint64_t* key);
long lx_ig_wait(long who, long status, long options, long rusage, const uint64_t* key, const uint32_t* no_wait);
long lx_ig_copy(void* dst, const void* src, unsigned long n);
long lx_ig_strcpy(char* dst, const char* src, unsigned long max);
long lx_ig_ticks(void);
long lx_ig_on_stack(long (*fn)(void*), void* arg, void* top);
struct lx_fork;
void lx_ig_vfork(struct lx_fork* v) __attribute__((noreturn));
long lx_ig_thread(void* args, unsigned long size, const uint64_t* key);

#define FALLBACK LX_IG_FALLBACK

static inline uint32_t load_acq(const uint32_t* p) { return __atomic_load_n(p, __ATOMIC_ACQUIRE); }
static inline uint64_t load_acq64(const uint64_t* p) { return __atomic_load_n(p, __ATOMIC_ACQUIRE); }
/* The end of a seqlock read: the reads before it happened before this. */
static inline int seq_same(const uint32_t* p, uint32_t s1) {
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    return __atomic_load_n(p, __ATOMIC_RELAXED) == s1;
}

static void zero(void* p, unsigned long n) {
    char* c = (char*)p;
    while (n >= 8) { uint64_t z = 0; __builtin_memcpy(c, &z, 8); c += 8; n -= 8; }
    while (n--) *c++ = 0;
}
static void move(char* d, const char* s, unsigned long n) {
    while (n >= 8) {
        uint64_t w;
        __builtin_memcpy(&w, s, 8);
        __builtin_memcpy(d, &w, 8);
        d += 8; s += 8; n -= 8;
    }
    while (n--) *d++ = *s++;
}
/* The compiler may turn struct copies into these calls: a stat result, an
   fd's entry (144 and 256 bytes), several for every call answered here. A
   byte at a time they were a tenth of an open. (The barriers keep the
   compiler from turning the loops back into calls to themselves.) */
void* memcpy(void* d, const void* s, unsigned long n) {
#if defined(__x86_64__)
    if (n >= 16) {
        void* dd = d;
        __asm__ volatile("rep movsb" : "+D"(dd), "+S"(s), "+c"(n) : : "memory");
        return d;
    }
#endif
    char* dc = (char*)d;
    const char* sc = (const char*)s;
    while (n >= 8) {
        uint64_t w;
        __builtin_memcpy(&w, sc, 8);
        __asm__ volatile("" : "+r"(w));
        __builtin_memcpy(dc, &w, 8);
        dc += 8; sc += 8; n -= 8;
    }
    while (n--) { char c = *sc++; __asm__ volatile("" : "+r"(c)); *dc++ = c; }
    return d;
}
void* memset(void* d, int c, unsigned long n) {
#if defined(__x86_64__)
    if (n >= 16) {
        void* dd = d;
        __asm__ volatile("rep stosb" : "+D"(dd), "+c"(n) : "a"(c) : "memory");
        return d;
    }
#endif
    char* dc = (char*)d;
    uint64_t w = 0x0101010101010101ULL * (unsigned char)c;
    while (n >= 8) {
        __asm__ volatile("" : "+r"(w));
        __builtin_memcpy(dc, &w, 8);
        dc += 8; n -= 8;
    }
    while (n--) { char b = (char)c; __asm__ volatile("" : "+r"(b)); *dc++ = b; }
    return d;
}

/* Which bytes of w are '/': 0x80 in each that is. */
static inline uint64_t slashes(uint64_t w) {
    const uint64_t lo = 0x7f7f7f7f7f7f7f7fULL, x = w ^ 0x2f2f2f2f2f2f2f2fULL;
    return ~(((x & lo) + lo) | x | lo);
}

struct env {
    const struct lx_ig_table* t;
    struct lx_ig_proc* p;
    struct lx_ig_fd* fds;
    struct lx_ig_union* u;
    struct lx_ig_stats* s;
    const uint64_t* key;
    uint32_t seq;   /* table seq at the start of the call */
    uint32_t moved; /* stats.moved then */
};

static int exc_has(const struct env* e, uint64_t h) {
    /* most paths have no exception at all: two bits in 4 KB say so */
    const uint32_t bits = LX_IG_EXC_BLOOM_WORDS * 64;
    const uint32_t b1 = (uint32_t)h & (bits - 1), b2 = (uint32_t)(h >> 32) & (bits - 1);
    if (!(load_acq64(&e->t->exc_bloom[b1 / 64]) & (1ULL << (b1 % 64))) ||
        !(load_acq64(&e->t->exc_bloom[b2 / 64]) & (1ULL << (b2 % 64))))
        return 0;
    const uint64_t* x = e->t->exc;
    const uint32_t i = (uint32_t)h & (LX_IG_EXC_SLOTS - 1);
    for (uint32_t k = 0; k < LX_IG_PROBES; ++k) {
        const uint64_t v = load_acq64(&x[(i + k) & (LX_IG_EXC_SLOTS - 1)]);
        if (v == h) return 1;
        if (v == 0) return 0;
    }
    return 1;   /* a long run: can't tell, so assume it is there */
}
/* The same for one path alone, p[0..n), guest's or host's. */
static int leaf_exc(const struct env* e, const char* p, uint32_t n) {
    if (!(load_acq64(&e->t->leaf_lens[(n & 511u) / 64]) >> (n % 64) & 1)) return 0;
    return exc_has(e, lx_ig_hash(p, n) ^ LX_IG_LEAF_SALT);
}

/* Make `st` (a host inode's) what the guest sees at path g[0..n): its owner
   root, or the one on record, and the recorded mode where there is one. A
   write under way shows in table.seq, which every answer checks last. */
/* Is this file one the blob made or named anew (NAME_MADE) or removed
   (NAME_GONE) that isn't on record yet? */
struct pend { uint32_t uid, gid, mode; };
static int name_pending(const struct env* e, const struct kstat* st, struct pend* p) {
    const uint32_t rd = load_acq(&e->s->names_rd), wr = load_acq(&e->s->names_wr);
    for (uint32_t i = wr, k = 0; i != rd && k < LX_IG_NAMES; ++k) {
        const struct lx_ig_name* m = &e->s->names[--i & (LX_IG_NAMES - 1)];
        const uint32_t done = i << 2 | LX_IG_NAME_DONE;
        uint32_t s = load_acq(&m->state);
        /* one being made this moment has no inode yet: let it have one */
        for (int spin = 0; s == (i << 2 | LX_IG_NAME_BUSY) && spin < 2000; ++spin) s = load_acq(&m->state);
        if (s != done || m->ino != st->ino || m->dev != st->dev) continue;
        const int op = m->op;
        p->uid = m->uid;
        p->gid = m->gid;
        p->mode = m->mode;
        if (seq_same(&m->state, done)) return op == LX_IG_NAME_MADE || op == LX_IG_NAME_TO ? LX_IG_NAME_MADE : LX_IG_NAME_GONE;
    }
    return 0;
}

static void guest_meta(const struct env* e, const char* g, uint32_t n, struct kstat* st) {
    if (!e->t->host_owners) {
        st->uid = 0;
        st->gid = 0;
    }
    struct pend p;
    const int fresh = name_pending(e, st, &p);
    if (fresh) {
        if (fresh != LX_IG_NAME_MADE) return;
        if (p.uid || p.gid) { st->uid = p.uid; st->gid = p.gid; }
        if (p.mode != LX_IG_OWN_HOST_MODE) st->mode = (st->mode & S_IFMT_) | (p.mode & 07777u);
        return;
    }
    const uint64_t h = lx_ig_hash(g, n);
    for (uint32_t k = 0; k < LX_IG_NEAR_PROBES + LX_IG_PROBES; ++k) {
        const struct lx_ig_own* o = &e->t->own[lx_ig_slot(h, k, LX_IG_OWN_NEAR, LX_IG_OWN_SLOTS)];
        const uint64_t oh = load_acq64(&o->hash);
        if (oh == 0) return;
        if (oh != h) continue;
        st->uid = o->uid;
        st->gid = o->gid;
        const uint32_t m = o->mode;
        if (m != LX_IG_OWN_HOST_MODE) st->mode = (st->mode & S_IFMT_) | (m & 07777u);
        return;
    }
}

/* 0: not known clean; 1: clean; 2: clean and not in the upper layer */
static int dir_clean(const struct env* e, uint64_t h, uint32_t len) {
    const uint32_t gen = load_acq(&e->t->dir_gen);
    for (uint32_t k = 0; k < LX_IG_NEAR_PROBES + LX_IG_PROBES; ++k) {
        const struct lx_ig_dir* d = &e->t->dirs[lx_ig_slot(h, k, LX_IG_DIR_NEAR, LX_IG_DIR_SLOTS)];
        const uint32_t g1 = load_acq(&d->gen);
        if (g1 == 0) return 0;
        const uint64_t dh = load_acq64(&d->hash);
        const uint32_t dl = d->len;
        const uint32_t nu = d->no_upper;
        if (!seq_same(&d->gen, g1)) return 0;
        if (g1 == gen && dh == h && dl == len) return nu ? 2 : 1;
    }
    return 0;
}

/* "/a/b": absolute, no empty, "." or ".." component, no trailing slash.
   Anything else is the supervisor's business. */
static int canonical(const char* p, uint32_t n) {
    if (n == 0 || p[0] != '/') return 0;
    if (n == 1) return 1;
    if (p[n - 1] == '/') return 0;
    for (uint32_t at = 0; at < n; at += 8) {
        uint64_t w;
        if (at + 8 <= n) __builtin_memcpy(&w, p + at, 8);
        else w = lx_ig_tail(p + at, n - at);
        for (uint64_t m = slashes(w); m; m &= m - 1) {
            const uint32_t i = at + ((uint32_t)__builtin_ctzll(m) >> 3);
            const char* c = p + i + 1;
            const uint32_t left = n - i - 1;
            if (left == 0 || c[0] == '/') return 0;
            if (c[0] == '.' && (left == 1 || c[1] == '/')) return 0;
            if (c[0] == '.' && left >= 2 && c[1] == '.' && (left == 2 || c[2] == '/')) return 0;
        }
    }
    return 1;
}

static const struct lx_ig_mount* deepest(const struct env* e, const char* p, uint32_t n) {
    const struct lx_ig_mount* best = 0;
    uint32_t best_len = 0;
    const uint32_t nm = e->t->n_mounts;
    for (uint32_t i = 0; i < nm && i < LX_IG_MAX_MOUNTS; ++i) {
        const struct lx_ig_mount* m = &e->t->mounts[i];
        const uint32_t pl = m->prefix_len;
        int match;
        if (pl == 1 && m->prefix[0] == '/') {
            match = 1;
        } else {
            match = pl <= n && (pl == n || p[pl] == '/');
            for (uint32_t k = 0; match && k < pl; ++k) match = p[k] == m->prefix[k];
        }
        if (match && pl >= best_len) { best = m; best_len = pl; }
    }
    return best;
}

/* base + "/" + rel, like FileNamespace::join_host. */
static int join(char* out, const char* base, uint32_t bl, const char* rel, uint32_t rl) {
    if (bl + 1 + rl + 1 > LX_IG_HOST_MAX) return -1;
    move(out, base, bl);
    uint32_t n = bl;
    if (rl) {
        if (n == 0 || out[n - 1] != '/') out[n++] = '/';
        move(out + n, rel, rl);
        n += rl;
    }
    out[n] = 0;
    return (int)n;
}

static uint32_t dev_major(uint64_t d) { return (uint32_t)(((d >> 8) & 0xfffu) | ((d >> 32) & 0xfffff000u)); }
static uint32_t dev_minor(uint64_t d) { return (uint32_t)((d & 0xffu) | ((d >> 12) & 0xffffff00u)); }

/* The files outside the guest's tree that it is given as they are: the memory
   devices, and the list of filesystems, which every program linked with
   libselinux (sed, ls, cp, tar) reads as it starts. Which one g[0..n) names,
   + 1, if the supervisor said that it is the host's own (table.host_nodes), or
   for the last that it keeps one of its own (table.fs_list). */
static const uint8_t node_minor[LX_IG_HOST_NODES] = {3, 5, 8, 9, 0};
static uint32_t host_node(const struct env* e, const char* g, uint32_t n) {
    static const char names[LX_IG_HOST_NODES][20] = {"/dev/null", "/dev/zero", "/dev/random", "/dev/urandom", "/proc/filesystems"};
    if (n < 9 || n > 17 || (g[1] != 'd' && g[1] != 'p') || (g[4] != '/' && g[5] != '/')) return 0;
    const uint32_t there = load_acq(&e->t->host_nodes);
    for (uint32_t i = 0; i < LX_IG_HOST_NODES; ++i) {
        if (!(there >> i & 1)) continue;
        uint32_t k = 0;
        while (k < n && names[i][k] == g[k]) ++k;
        if (k == n && names[i][n] == 0) return i + 1;
    }
    return 0;
}
static int is_node(uint32_t node, const struct kstat* st) {
    const uint32_t m = node_minor[node - 1];
    return m ? (st->mode & S_IFMT_) == S_IFCHR_ && st->rdev == (0x100u | m) : (st->mode & S_IFMT_) == S_IFREG_;
}
/* A terminal's own side of a pty (Unix98: majors 136 to 143). */
static int is_pts(const struct kstat* st) {
    const uint32_t major = (uint32_t)(st->rdev >> 8) & 0xfff;
    return (st->mode & S_IFMT_) == S_IFCHR_ && major >= 136 && major <= 143;
}
/* The stat of a file the supervisor makes up (synth_hstat() in
   abi/syscall.hpp), `size` bytes long. */
static void synth_stat(struct kstat* st, uint64_t size) {
    zero(st, sizeof *st);
    st->mode = S_IFREG_ | 0444u;
    st->ino = 1;
    st->nlink = 1;
    st->blksize = 4096;
    st->size = (int64_t)size;
    st->blocks = (int64_t)((size + 511) / 512);
}

static int starts_with(const char* p, uint32_t n, const char* d, uint32_t dn) {
    uint32_t i = 0;
    while (i < dn && i < n && p[i] == d[i]) ++i;
    return i == dn;
}
static int starts_dir(const char* p, int n, const char* d, int dn) {
    if (n < dn) return 0;
    for (int i = 0; i < dn; ++i) if (p[i] != d[i]) return 0;
    return n == dn || p[dn] == '/';
}
static int host_special(const char* p, int n) {
    return starts_dir(p, n, "/proc", 5) || starts_dir(p, n, "/dev", 4);
}

static long sys(const struct env* e, long nr, long a0, long a1, long a2, long a3) {
    if (__builtin_expect(e->t->off_ops >> 31, 0) && nr >= 0 && nr < 512)
        __atomic_fetch_add(&e->s->gate[nr], 1, __ATOMIC_RELAXED);
    return lx_ig_gate(nr, a0, a1, a2, a3, e->key);
}
/* renameat2 and linkat, whose flags are a fifth argument: an int, so that the
   other half of the word has room for half of the key's (seccomp_filter.hpp). */
static long sys_flags(const struct env* e, long nr, long a0, long a1, long a2, long a3, uint32_t flags) {
    const uint64_t k[2] = {(e->key[0] & ~0xffffffffULL) | flags, e->key[1]};
    return lx_ig_gate(nr, a0, a1, a2, a3, k);
}
/* What an fd's path is current by (lx_ig_fd.gen): a file renamed here is the
   same to every directory on record, so table.dir_gen says nothing of it. */
static uint32_t fd_gen(const struct env* e) { return load_acq(&e->t->dir_gen) + e->moved; }

/* -- the fd map ---------------------------------------------------------- */

/* A consistent copy of fd's map entry, or -1. */
static int fd_read(const struct env* e, long fd, struct lx_ig_fd* out) {
    if (fd < 0 || fd >= (long)LX_IG_FDS) return -1;
    const struct lx_ig_fd* ent = &e->fds[fd];
    const uint32_t s1 = load_acq(&ent->seq);
    if (s1 & 1) return -1;
    out->kind = ent->kind;
    out->flags = ent->flags;
    out->len = ent->len;
    out->gen = ent->gen;
    out->ref = ent->ref;
    out->dev = ent->dev;
    out->ino = ent->ino;
    const uint32_t len = out->len;
    if (len >= LX_IG_FD_PATH) return -1;
    move(out->path, ent->path, len);
    out->path[len] = 0;
    if (!seq_same(&ent->seq, s1)) return -1;
    return 0;
}

/* A host file or dir entry that still describes the real fd: `st` gets the
   fd's own stat. Also checks the path is current (no rename since). */
static int fd_host(const struct env* e, long fd, struct lx_ig_fd* ent, struct kstat* st) {
    if (fd_read(e, fd, ent) != 0 || ent->kind != LX_IG_FD_HOST) return -1;
    if (sys(e, NR_fstat, fd, (long)st, 0, 0) != 0) return -1;
    if (st->dev != ent->dev || st->ino != ent->ino) return -1;
    return 0;
}

/* src->seq gets what its event is to say (lx_ig_ev.at). */
static int fd_write(const struct env* e, long fd, struct lx_ig_fd* src) {
    src->seq = 0;
    if (fd < 0 || fd >= (long)LX_IG_FDS) return -1;
    struct lx_ig_fd* ent = &e->fds[fd];
    uint32_t s = load_acq(&ent->seq);
    if (s & 1) return -1;
    if (!__atomic_compare_exchange_n(&ent->seq, &s, s + 1, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
        return -1;
    __atomic_thread_fence(__ATOMIC_RELEASE);
    ent->kind = src->kind;
    ent->flags = src->flags;
    ent->len = src->len;
    ent->gen = src->gen;
    ent->ref = src->ref;
    ent->dev = src->dev;
    ent->ino = src->ino;
    if (src->len < LX_IG_FD_PATH) {
        move(ent->path, src->path, src->len);
        ent->path[src->len] = 0;
    }
    __atomic_store_n(&ent->seq, s + 2, __ATOMIC_RELEASE);
    src->seq = (s + 2) | 1;
    return 0;
}

/* An fd that is about to be another file, or none: its record goes, here and
   in what the page says of the supervisor's (which hears of it by an event,
   and may be long in reading that: a shell's every redirect would be left to
   it, for the one before). To follow: a CLOSE event, or fd_restore. */
static uint32_t fd_clear(const struct env* e, long fd) {
    struct lx_ig_fd z;
    zero(&z, sizeof z);
    (void)fd_write(e, fd, &z);
    if (fd >= 0 && fd < (long)LX_IG_FDS)
        __atomic_fetch_and(&e->p->held[fd / 64], ~((uint64_t)1 << (fd % 64)), __ATOMIC_ACQ_REL);
    return z.seq;
}
static void fd_restore(const struct env* e, long fd, struct lx_ig_fd* was) {
    __atomic_fetch_or(&e->p->held[fd / 64], (uint64_t)1 << (fd % 64), __ATOMIC_ACQ_REL);
    (void)fd_write(e, fd, was);
}

/* Is fd number `fd` nothing to the supervisor: no entry here, and nothing in
   its own table (see lx_ig_proc.held)? */
static int fd_plain(const struct env* e, long fd, const struct lx_ig_fd* ent) {
    if (fd < 0 || fd >= (long)LX_IG_FDS || ent->kind != LX_IG_FD_NONE) return 0;
    if (!load_acq(&e->p->held_ok)) return 0;
    return !(load_acq64(&e->p->held[fd / 64]) >> (fd % 64) & 1);
}

/* -- the event ring --------------------------------------------------------
   Reserve before acting, so a full ring means "fall back" with nothing
   done; commit after (a NOOP when the action didn't happen). No signal
   handler runs in between (struct lx_ig_crit), so none that never returns
   can leave a slot unfinished and stall every later event. */
struct evh { long idx; uint32_t at; };   /* at: a CLOSE's, from fd_clear */
static int ev_reserve(const struct env* e, struct evh* h) {
    for (;;) {
        uint32_t w = load_acq(&e->p->ev_wr);
        const uint32_t r = load_acq(&e->p->ev_rd);
        if (w - r >= LX_IG_EVENTS) return -1;
        if (__atomic_compare_exchange_n(&e->p->ev_wr, &w, w + 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            h->idx = (long)w;
            h->at = 0;
            if (__builtin_expect(e->t->off_ops >> 28 & 1, 0) && w % 16 == 0) {   /* tests: or here */
                const uint64_t ts[2] = {0, 2000000};
                (void)sys(e, NR_nanosleep, (long)ts, 0, 0, 0);
            }
            return 0;
        }
    }
}
static void ev_commit(const struct env* e, const struct evh* h, long tg, uint8_t op, long fd,
                      const struct lx_ig_fd* now) {
    const long idx = h->idx;
    struct lx_ig_ev* ev = &e->p->ev[(uint32_t)idx & (LX_IG_EVENTS - 1)];
    ev->op = op;
    ev->fd = (int32_t)fd;
    ev->flags = now ? now->flags : 0;
    ev->len = now ? now->len : 0;
    ev->at = now ? now->seq : h->at;
    if (now && now->len < LX_IG_FD_PATH) move(ev->path, now->path, now->len);
    if (__builtin_expect(e->t->off_ops >> 29 & 1, 0) && idx % 64 == 0) {   /* tests: off the CPU right here */
        const uint64_t ts[2] = {0, 100000000};
        (void)sys(e, NR_nanosleep, (long)ts, 0, 0, 0);
    }
    __atomic_store_n(&ev->seq, (uint32_t)idx + 1, __ATOMIC_RELEASE);
    __atomic_fetch_add(&e->s->ev[(uint32_t)tg & (LX_IG_CWD_SLOTS - 1)], 1, __ATOMIC_RELEASE);
    __atomic_fetch_add(&e->s->evsum, 1, __ATOMIC_RELEASE);
}

/* The calling process, if it owns this region's fd map; else 0. The page
   names somebody only while nobody else is in this memory. */
static long owner(const struct env* e) {
    const long tg = (long)__atomic_load_n(&e->p->owner, __ATOMIC_ACQUIRE);
    if (__builtin_expect(e->t->off_ops >> 30 & 1, 0) && tg > 0 && sys(e, NR_getpid, 0, 0, 0, 0) != tg)
        __atomic_fetch_add(&e->s->gate[511], 1, __ATOMIC_RELAXED);   /* debug: must stay 0 */
    return tg;
}
/* The calling process, whoever else is in this memory. */
static long self(const struct env* e) {
    const long tg = owner(e);
    return tg > 0 ? tg : sys(e, NR_getpid, 0, 0, 0, 0);
}

/* -- resolving a guest path -------------------------------------------------- */

struct res {
    uint32_t gn;
    int upn, lon, hn;
    uint64_t gh;        /* lx_ig_hash(g), once layers() has been over it */
    int plain;          /* g is known to be canonical() */
    int dots;           /* the call's path ended in ".", ".." or a slash: g is a directory, or there is no answer */
    uint32_t dir_check; /* g[0..this) must be the directory that is fst's inode (0: by path) */
    int fd_upper;       /* the dirfd is the upper copy of its directory */
    int no_upper;       /* the leaf's parent is not in the upper layer */
    int fd_copy;        /* by fd, and the fd is a rewritten copy of the file at g */
    int judged;         /* by fd, and its open found nothing special about g (lx_ig_fd.ref) */
    int leaf_link;      /* the name itself was a symlink, followed */
    int dir_gone;       /* a directory on the way isn't there */
    int unpriv;         /* the caller is no root: the way there must be open to it */
    const struct lx_ig_mount* m;
    const char* hp;     /* the layer that holds the leaf */
    struct kstat st;    /* its lstat */
    struct kstat fst;   /* the dirfd's own stat, or the fd's for AT_EMPTY_PATH */
    char g[LX_IG_PATH_MAX];
    char up[LX_IG_HOST_MAX], lo[LX_IG_HOST_MAX];
};

static int fd_current(const struct env* e, long fd, struct lx_ig_fd* ent, const struct kstat* fst);
static int fd_node(const struct env* e, long fd, struct lx_ig_fd* ent, struct kstat* st);
static int undot(const struct env* e, struct res* r, uint32_t n, uint32_t phys);

/* The calling process's slot of the cwd table, or 0. */
static struct lx_ig_cwd* cwd_slot(const struct env* e, long tg) {
    const uint32_t start = (uint32_t)tg & (LX_IG_CWD_SLOTS - 1);
    for (uint32_t k = 0; k < LX_IG_CWD_SLOTS; ++k) {
        struct lx_ig_cwd* c = &e->s->cwds[(start + k) & (LX_IG_CWD_SLOTS - 1)];
        const int32_t t = __atomic_load_n(&c->tgid, __ATOMIC_ACQUIRE);
        if (t == (int32_t)tg) return c;
        if (t == 0) break;
    }
    return 0;
}
static int cwd_same(const struct lx_ig_cwd* cw, uint32_t s1, long tg) {
    return seq_same(&cw->seq, s1) && __atomic_load_n(&cw->tgid, __ATOMIC_ACQUIRE) == (int32_t)tg;
}

/* The guest path the call names, made absolute, in r->g. `by_fd` lets an
   empty path mean the fd itself (then r->fst is that fd's stat and the
   return is 2). 0 ok, -1 fall back. */
static int guest_path(const struct env* e, long dirfd, uint64_t path_ptr, int by_fd, struct res* r) {
    char* g = r->g;
    long n = 0;
    uint32_t phys = 0;
    r->plain = 0;
    r->dots = 0;
    r->dir_check = 0;
    r->fd_upper = 0;
    r->fd_copy = 0;
    r->judged = 0;
    r->unpriv = 0;
    if (path_ptr) {
        n = lx_ig_strcpy(g, (const char*)path_ptr, LX_IG_PATH_MAX - 1);
        if (n < 0 || n >= (long)LX_IG_PATH_MAX - 1) return -1;
        /* "./name" is "name" (scripts, find and git spell it so) */
        long skip = 0;
        while (n - skip > 2 && g[skip] == '.' && g[skip + 1] == '/' && g[skip + 2] != '/') skip += 2;
        if (skip) {
            n -= skip;
            for (long i = 0; i < n; ++i) g[i] = g[i + skip];
        }
    }
    g[n] = 0;
    struct lx_ig_fd ent;
    if (n == 0) {
        /* only "the fd itself" makes an empty path legal */
        if (!by_fd || dirfd < 0) return -1;
        if (fd_host(e, dirfd, &ent, &r->fst) != 0) return -1;
        if (fd_current(e, dirfd, &ent, &r->fst) != 0) return -1;
        move(g, ent.path, ent.len);
        g[ent.len] = 0;
        r->gn = ent.len;
        r->fd_copy = (ent.flags & LX_IG_FD_COPY) != 0;
        /* (a file with no name left may have another under it by now) */
        r->judged = !(ent.flags & (LX_IG_FD_COPY | LX_IG_FD_UNION)) && ent.ref == e->seq && r->fst.nlink != 0;
        return 2;
    }
    if (g[0] != '/' && dirfd >= 0) {
        /* relative to a directory fd, if its recorded path still names the
           directory it has open (checked after the layers are known) */
        if (fd_host(e, dirfd, &ent, &r->fst) != 0 || !(ent.flags & LX_IG_FD_DIR)) return -1;
        if (fd_current(e, dirfd, &ent, &r->fst) != 0) return -1;
        r->fd_upper = (ent.flags & LX_IG_FD_UPPER) != 0;
        const uint32_t dl = ent.len;
        const uint32_t lead = dl == 1 ? 1 : dl + 1;
        if (lead + (uint32_t)n >= LX_IG_PATH_MAX) return -1;
        for (long i = n; i >= 0; --i) g[i + lead] = g[i];
        move(g, ent.path, dl);
        g[lead - 1] = '/';
        n += lead;
        r->dir_check = dl;
        r->gn = (uint32_t)n;
        return 0;
    } else if (g[0] != '/') {
        if (dirfd != AT_FDCWD_) return -1;
        const long tg = self(e);
        if (tg <= 0) return -1;
        const struct lx_ig_cwd* const cw = cwd_slot(e, tg);
        if (!cw) return -1;
        const uint32_t s1 = load_acq(&cw->seq);
        const uint32_t cl = cw->len;
        if ((s1 & 1) || cl == 0 || cl >= LX_IG_CWD_MAX || cl + 1 + (uint32_t)n >= LX_IG_PATH_MAX)
            return -1;
        const uint32_t lead = cl == 1 ? 1 : cl + 1;   /* cwd "/" needs no extra slash */
        for (long i = n; i >= 0; --i) g[i + lead] = g[i];
        move(g, cw->path, cl);
        g[lead - 1] = '/';
        n += lead;
        if (!cwd_same(cw, s1, tg)) return -1;
        phys = cl == 1 ? 0 : cl;
    }
    r->gn = (uint32_t)n;
    r->plain = 1;
    if (__builtin_expect(!canonical(g, (uint32_t)n), 0)) return undot(e, r, (uint32_t)n, phys);
    return 0;
}

/* The directories dir_verify found clean, by any process (a direct-mapped
   table in the shared page). Valid while dir_gen hasn't moved: a write
   anywhere bumps it, as for the supervisor's own. */
static uint64_t vdir_mix(uint64_t what) { return (what ^ what >> 29) * 0x9e3779b97f4a7c15ULL; }
static int vdir_get(const struct env* e, uint64_t h, uint32_t len) {
    const struct lx_ig_vdir* d = &e->s->vdirs[(uint32_t)h & (LX_IG_VDIRS - 1)];
    const uint64_t what = load_acq64(&d->what);
    if ((uint32_t)what == 0 || (uint32_t)what != load_acq(&e->t->dir_gen) || (what >> 32 & 0xffffu) != len) return 0;
    if ((load_acq64(&d->check) ^ vdir_mix(what)) != h) return 0;
    return what >> 48 ? 2 : 1;
}
static void vdir_put(const struct env* e, uint64_t h, uint32_t len, uint32_t gen, int no_upper) {
    struct lx_ig_vdir* d = &e->s->vdirs[(uint32_t)h & (LX_IG_VDIRS - 1)];
    if (len > 0xffffu) return;
    const uint64_t what = gen | (uint64_t)len << 32 | (uint64_t)(no_upper ? 1 : 0) << 48;
    __atomic_store_n(&d->check, h ^ vdir_mix(what), __ATOMIC_RELAXED);
    __atomic_store_n(&d->what, what, __ATOMIC_RELEASE);
}

/* A symlink the walk met: guest path g[0..end), at host path hp. */
struct lnk { uint32_t end; int hn; char hp[LX_IG_HOST_MAX]; };
#define IS_LINK (-2)
#define ABSENT (-3)

static long low_stat(const struct env* e, const struct lx_ig_mount* m, uint64_t gh, uint32_t n,
                     long dir, const char* name, struct kstat* st);
static long low_leaf(const struct env* e, struct res* r, struct kstat* st);

/* Is guest dir g[0..dn) (in mount m, whose prefix is g[0..skip)) a real
   directory all the way down, as the supervisor's parent walk would find?
   Walks up to the nearest dir it has cached, then checks each step below
   it with an lstat: the upper copy if there is one (it wins), else the
   lower. -1: no (or can't tell); 0: yes; 1: yes, and not in the upper;
   and, for a caller that asks (lk), IS_LINK: a step is a symlink, described
   in *lk; ABSENT: a step is in neither layer, under directories that are
   real ones, so the path names nothing (ENOENT, as the kernel's walk says). */
static int dir_verify(const struct env* e, const struct lx_ig_mount* m, const char* g,
                      uint32_t dn, uint32_t skip, struct lnk* lk) {
    uint32_t cuts[8];
    int n = 0;
    uint32_t at = dn;
    int up_absent = 0;   /* the cached ancestor isn't in upper */
    for (;;) {
        if (n == 8) return -1;
        cuts[n++] = at;
        uint32_t p = at;
        while (p > 0 && g[p - 1] != '/') --p;
        if (p == 0) return -1;
        const uint32_t parent = p - 1;   /* the slash before the last name */
        if (parent <= skip) break;       /* reached the mount's root */
        const uint64_t ph = lx_ig_hash(g, parent);
        int dc = dir_clean(e, ph, parent);
        if (!dc) dc = vdir_get(e, ph, parent);
        if (dc) { up_absent = dc == 2; break; }
        at = parent;
    }
    const uint32_t pl = m->prefix_len == 1 ? 0 : m->prefix_len;
    char hp[LX_IG_HOST_MAX];
    int no_up = up_absent || m->kind != LX_IG_MNT_OVERLAY;
    for (int i = n - 1; i >= 0; --i) {
        const uint32_t end = cuts[i];
        const char* rel = g + pl;
        uint32_t rl = end - pl;
        while (rl && rel[0] == '/') { ++rel; --rl; }
        struct kstat st;
        long rc = -ENOENT_;
        int hl = 0;
        if (!no_up) {
            if ((hl = join(hp, m->upper, m->upper_len, rel, rl)) < 0) return -1;
            rc = sys(e, NR_newfstatat, AT_FDCWD_, (long)hp, (long)&st, AT_SYMLINK_NOFOLLOW_);
            if (rc != 0 && rc != -ENOENT_) return -1;
            if (rc != 0) no_up = 1;   /* nothing below it is in upper either */
        }
        if (rc != 0) {
            if ((hl = join(hp, m->base, m->base_len, rel, rl)) < 0) return -1;
            rc = low_stat(e, m, lx_ig_hash(g, end), end, AT_FDCWD_, hp, &st);
            if (rc == -ENOENT_ && lk) return ABSENT;
            if (rc != 0) return -1;
        }
        if (lk && (st.mode & S_IFMT_) == S_IFLNK_) {
            lk->end = end;
            lk->hn = hl;
            move(lk->hp, hp, (unsigned long)hl + 1);
            return IS_LINK;
        }
        if ((st.mode & S_IFMT_) != S_IFDIR_) return -1;
    }
    return no_up;
}

/* Paths the supervisor answers differently: a removed path or one under it,
   a chmod/chown record, a socket placeholder. Also hands back the leaf's
   parent (position of the last slash, and its hash) for the dir cache, and
   the path's own hash.
   0 ok, -1 excepted. */
static int exc_walk(const struct env* e, const char* g, uint32_t gn, uint32_t* last, uint64_t* last_h, uint64_t* gh) {
    uint64_t h = LX_IG_HASH_INIT, w = 0;
    *last = 0;
    *last_h = 0;
    for (uint32_t at = 0; at < gn; at += 8) {
        const int whole = at + 8 <= gn;
        if (whole) __builtin_memcpy(&w, g + at, 8);
        else w = lx_ig_tail(g + at, gn - at);
        for (uint64_t m = slashes(w); m; m &= m - 1) {
            const uint32_t bit = (uint32_t)__builtin_ctzll(m) & ~7u, i = at + (bit >> 3);
            if (i == 0) continue;
            const uint64_t ph = lx_ig_finish(h, w & ((1ULL << bit) - 1), i);
            if (exc_has(e, ph)) return -1;
            *last = i;
            *last_h = ph;
        }
        if (whole) { h = lx_ig_mix(h, w); w = 0; }
    }
    const uint64_t full = *gh = lx_ig_finish(h, w, gn);
    if (exc_has(e, full) || exc_has(e, full ^ LX_IG_LEAF_SALT)) return -1;
    return 0;
}

/* layers() for the dirfd case: the same exception and mount checks,
   and the leaf's parent known (cached) to be a clean dir; the name is then
   looked up relative to the fd, the directory it really has open. 0 ok. */
static int layers_quick(const struct env* e, struct res* r) {
    const char* g = r->g;
    const uint32_t gn = r->gn;
    if (!r->plain && !canonical(g, gn)) return -1;
    uint32_t last;
    uint64_t last_h;
    if (exc_walk(e, g, gn, &last, &last_h, &r->gh) != 0) return -1;
    const struct lx_ig_mount* m = deepest(e, g, gn);
    if (!m || m->kind == LX_IG_MNT_VIRTUAL) return -1;
    r->m = m;
    const uint32_t skip = m->prefix_len == 1 ? 0 : m->prefix_len;
    if (last <= skip) return -1;
    int dc = dir_clean(e, last_h, last);
    if (dc == 0) dc = vdir_get(e, last_h, last);
    if (dc == 0) return -1;
    const char* rel = g + skip;
    uint32_t rl = gn - skip;
    while (rl && rel[0] == '/') { ++rel; --rl; }
    r->upn = -1;
    r->lon = join(r->lo, m->base, m->base_len, rel, rl);
    if (r->lon < 0 || host_special(r->lo, r->lon)) return -1;
    r->hp = r->lo;
    r->hn = r->lon;
    r->no_upper = 1;
    if (m->kind == LX_IG_MNT_OVERLAY && dc != 2) {
        /* the dir is in the upper: the fd must be that copy, and a name
           missing from it may still be in the lower (asked by path) */
        if (!r->fd_upper) return -1;
        r->upn = join(r->up, m->upper, m->upper_len, rel, rl);
        if (r->upn < 0 || host_special(r->up, r->upn)) return -1;
        r->hp = r->up;
        r->hn = r->upn;
        r->no_upper = 0;
    }
    return 0;
}

/* Which host paths r->g maps to (r->up for an overlay's upper, r->lo),
   after every check that the supervisor would answer it the plain way.
   With `lk`, a symlink among the directories on the way is IS_LINK (and
   *lk says which) instead of a plain no. */
static int layers(const struct env* e, struct res* r, struct lnk* lk) {
    const char* g = r->g;
    const uint32_t gn = r->gn;
    if (!r->plain && !canonical(g, gn)) return -1;
    uint32_t last;
    uint64_t last_h;
    if (exc_walk(e, g, gn, &last, &last_h, &r->gh) != 0) return -1;

    const struct lx_ig_mount* m = deepest(e, g, gn);
    if (!m || m->kind == LX_IG_MNT_VIRTUAL) return -1;
    r->m = m;
    const uint32_t pl = m->prefix_len;
    const uint32_t skip = pl == 1 ? 0 : pl;
    const char* rel = g + skip;
    uint32_t rl = gn - skip;
    while (rl && rel[0] == '/') { ++rel; --rl; }

    /* every directory on the way must be a real directory, no symlink, as
       the supervisor's parent walk would find (merged-/usr's /lib is a link
       it follows itself). A dir it hasn't cached yet is checked here: up to
       the nearest cached ancestor, each step is a plain directory in the
       layer the supervisor's probe would pick (upper, else lower). */
    int no_upper = 0;
    {
        if (last > skip) {
            int dc = dir_clean(e, last_h, last);
            if (!dc) dc = vdir_get(e, last_h, last);
            if (dc) no_upper = dc == 2;
            else {
                const uint32_t gen = load_acq(&e->t->dir_gen);
                if ((no_upper = dir_verify(e, m, g, last, skip, lk)) < 0)
                    return no_upper == IS_LINK || no_upper == ABSENT ? no_upper : -1;
                vdir_put(e, last_h, last, gen, no_upper);
            }
        }
    }

    r->upn = -1;
    r->lon = join(r->lo, m->base, m->base_len, rel, rl);
    if (r->lon < 0) return -1;
    /* a host /proc or /dev path reads differently from here than from the
       supervisor (/proc/self); the dispatcher redirects those */
    if (host_special(r->lo, r->lon)) return -1;
    if (m->kind == LX_IG_MNT_OVERLAY) {
        r->upn = join(r->up, m->upper, m->upper_len, rel, rl);
        if (r->upn < 0 || host_special(r->up, r->upn)) return -1;
    }
    r->no_upper = no_upper;

    if (r->dir_check) {
        if (r->dir_check < skip) return -1;   /* a mount in between */
    }
    /* A bind mount changes behind the supervisor's back: the directory the
       name starts from must be the one the fd has open; otherwise the name
       now means something else. (Elsewhere fd_current() has seen to it: a
       rename, a removal or a mount since would show in dir_gen.) */
    if (r->dir_check && m->kind != LX_IG_MNT_OVERLAY) {
        const int tail = (int)(r->dir_check == 1 ? gn : gn - r->dir_check);   /* "/a/b" */
        const int cut = r->lon - tail;
        struct kstat ds;
        if (cut <= 0 || r->lo[cut] != '/') return -1;
        r->lo[cut] = 0;
        const long rc = sys(e, NR_newfstatat, AT_FDCWD_, (long)r->lo, (long)&ds, 0);
        r->lo[cut] = '/';
        if (rc != 0 || ds.dev != r->fst.dev || ds.ino != r->fst.ino) return -1;
    }
    return 0;
}

/* -- the image's own files -----------------------------------------------

   The lower layer of an overlay is only ever read: what an lstat of a path in
   it said once is said again from memory (struct lx_ig_low), "no such name"
   as well. Only the host's answer is kept. What the guest has changed is in
   the upper layer, or on record, and that is looked at every time. */
/* The answer kept for `key` (a guest path n long), or 1: none. *at is where one
   would go, *seq what that slot said. */
static long low_kept(const struct env* e, uint64_t key, uint32_t n, uint32_t now, struct kstat* st,
                     struct lx_ig_low** at, uint32_t* seq) {
    struct lx_ig_low* d;
    uint32_t s;
    for (uint32_t k = 0;; ++k) {
        const int far = k == LX_IG_LOWS_TRIES;
        d = &e->s->lows[far ? LX_IG_LOWS_NEAR + (key >> 32) % (LX_IG_LOWS - LX_IG_LOWS_NEAR) : (key + k) & (LX_IG_LOWS_NEAR - 1)];
        s = load_acq(&d->seq);
        const int good = s && !(s & 1) && now - d->when < LX_IG_LOW_TTL;
        if (good && d->key == key && d->len == n) {
            const uint32_t there = d->there;
            if (there && st) move((char*)st, (const char*)d->st, sizeof *st);
            if (seq_same(&d->seq, s)) return there ? 0 : -ENOENT_;
        }
        if (far || !good) break;   /* (nothing goes to a later one while this is free) */
    }
    *at = d;
    *seq = s;
    return 1;
}
/* ...and one put there: an lstat, or (0) that there is no such name. */
static void low_keep(struct lx_ig_low* d, uint32_t s, uint64_t key, uint32_t n, uint32_t now, const struct kstat* st) {
    if ((s & 1) || !__atomic_compare_exchange_n(&d->seq, &s, s + 1, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return;
    __atomic_thread_fence(__ATOMIC_RELEASE);
    d->key = key;
    d->len = n;
    d->when = now;
    d->there = st != 0;
    if (st) move((char*)d->st, (const char*)st, sizeof *st);
    __atomic_store_n(&d->seq, s + 2 ? s + 2 : 2, __ATOMIC_RELEASE);
}
static uint64_t low_key(const struct lx_ig_mount* m, uint64_t gh) { return lx_ig_mix(gh, lx_ig_hash(m->base, m->base_len)); }
/* The lstat of the lower layer's file for guest path g[0..n) of hash gh, by
   the name it has from directory fd `dir`. */
static long low_stat(const struct env* e, const struct lx_ig_mount* m, uint64_t gh, uint32_t n,
                     long dir, const char* name, struct kstat* st) {
    _Static_assert(sizeof(struct kstat) <= sizeof(((struct lx_ig_low*)0)->st), "a stat");
    const long now = m->kind != LX_IG_MNT_OVERLAY || (e->t->off_ops >> 28 & 1) ? -1 : lx_ig_ticks();
    if (now < 0) return sys(e, NR_newfstatat, dir, (long)name, (long)st, AT_SYMLINK_NOFOLLOW_);
    const uint64_t key = low_key(m, gh);
    struct lx_ig_low* d;
    uint32_t s;
    const long kept = low_kept(e, key, n, (uint32_t)now, st, &d, &s);
    if (kept <= 0) return kept;
    const long rc = sys(e, NR_newfstatat, dir, (long)name, (long)st, AT_SYMLINK_NOFOLLOW_);
    if (rc == 0 || rc == -ENOENT_) low_keep(d, s, key, n, (uint32_t)now, rc == 0 ? st : 0);
    return rc;
}
/* The same for the name r is, when the upper layer has its directory. That is
   often one the guest made, and then nothing in it is in the lower: found out
   for the directory once, and not for each name. */
static long low_leaf(const struct env* e, struct res* r, struct kstat* st) {
    const long now = r->no_upper || r->m->kind != LX_IG_MNT_OVERLAY ? -1 : lx_ig_ticks();
    if (now >= 0) {
        struct lx_ig_low* d;
        uint32_t s;
        const long kept = low_kept(e, low_key(r->m, r->gh), r->gn, (uint32_t)now, st, &d, &s);
        if (kept <= 0) return kept;
        uint32_t gc = r->gn;
        int hc = r->lon;
        while (gc > 0 && r->g[gc - 1] != '/') --gc;
        while (hc > 0 && r->lo[hc - 1] != '/') --hc;
        if (gc > 1 && gc - 1 > r->m->prefix_len && hc > 1) {
            struct kstat ds;
            r->lo[hc - 1] = 0;
            const long up = low_stat(e, r->m, lx_ig_hash(r->g, gc - 1), gc - 1, AT_FDCWD_, r->lo, &ds);
            r->lo[hc - 1] = '/';
            if (up == -ENOENT_) return up;
        }
    }
    return low_stat(e, r->m, r->gh, r->gn, AT_FDCWD_, r->lo, st);
}

/* The layer that holds the leaf, as the supervisor's probe picks it (upper
   first), with its lstat. 1: the leaf is in neither layer (its parent is a
   verified real directory, so the supervisor says ENOENT too); 0: found;
   -1: fall back. */
static int pick(const struct env* e, struct res* r) {
    long rc = -ENOENT_;
    r->hp = r->lo;
    r->hn = r->lon;
    if (r->upn >= 0 && !r->no_upper) {
        rc = sys(e, NR_newfstatat, AT_FDCWD_, (long)r->up, (long)&r->st, AT_SYMLINK_NOFOLLOW_);
        if (rc == 0) { r->hp = r->up; r->hn = r->upn; }
        else if (rc != -ENOENT_) return -1;
    }
    if (rc != 0) {
        rc = low_leaf(e, r, &r->st);
        if (rc == -ENOENT_) return 1;
        if (rc != 0) return -1;
    }
    /* an emulated hardlink's placeholder */
    if (leaf_exc(e, r->hp, (uint32_t)r->hn)) return -1;
    return 0;
}

static int table_unchanged(const struct env* e) { return seq_same(&e->t->seq, e->seq); }

/* What do_stat() asks of an fd's path (lx_ig_fd.ref), when it was just opened
   as r->g with no link on the way: the paths are in r. */
static uint32_t judge(const struct env* e, const struct res* r) {
    return (r->upn >= 0 && leaf_exc(e, r->up, (uint32_t)r->upn)) || leaf_exc(e, r->lo, (uint32_t)r->lon) ? 0 : e->seq;
}

/* r->g[0..end) is a symlink, at host path hp: put what it points to in its
   place, as the kernel's walk does. The directories before it are real
   ones (the walk checked each), so a ".." the target starts with is the
   parent it names; a "." or ".." further in is left to the supervisor.
   A link's text is the guest's own (do_readlink hands it out as it is).
   0 ok, -1 fall back. */
RARE static int expand(const struct env* e, struct res* r, uint32_t end, const char* hp, int hn) {
    char* g = r->g;
    const uint32_t gn = (uint32_t)r->gn;
    if (end == 0 || end > gn) return -1;
    /* a link the supervisor keeps a record for is its to follow */
    if (leaf_exc(e, g, end)) return -1;
    if (leaf_exc(e, hp, (uint32_t)hn)) return -1;
    char t[256];
    const long tn = sys(e, NR_readlinkat, AT_FDCWD_, (long)hp, (long)t, (long)sizeof t);
    if (tn <= 0 || tn >= (long)sizeof t) return -1;
    /* the directory the target starts from: g[0..dl), "" for the root */
    uint32_t dl = end;
    while (dl > 0 && g[dl - 1] != '/') --dl;
    if (dl == 0) return -1;
    --dl;
    /* fs.protected_symlinks: a link in a sticky directory anyone may write
       is followed by its owner, or if it is the directory owner's, and by
       nobody else. Who is who the supervisor knows. */
    if (dl > 0) {
        char dir[LX_IG_HOST_MAX];
        int k = hn;
        while (k > 0 && hp[k - 1] != '/') --k;
        if (k <= 1 || k > (int)sizeof dir) return -1;
        move(dir, hp, (unsigned long)k - 1);
        dir[k - 1] = 0;
        struct kstat ds;
        if (sys(e, NR_newfstatat, AT_FDCWD_, (long)dir, (long)&ds, 0) != 0) return -1;
        guest_meta(e, g, dl, &ds);
        if ((ds.mode & 01002u) == 01002u) return -1;
    }
    uint32_t ti = 0;
    if (t[0] == '/') {
        dl = 0;
        ti = 1;
    } else {
        for (;;) {
            const uint32_t left = (uint32_t)tn - ti;
            if (left >= 2 && t[ti] == '.' && t[ti + 1] == '.' && (left == 2 || t[ti + 2] == '/')) {
                while (dl > 0 && g[dl - 1] != '/') --dl;   /* "/.." is "/" */
                if (dl > 0) --dl;
                ti += left == 2 ? 2 : 3;
            } else if (left >= 1 && t[ti] == '.' && (left == 1 || t[ti + 1] == '/')) {
                ti += left == 1 ? 1 : 2;
            } else {
                break;
            }
        }
    }
    const uint32_t tl = (uint32_t)tn - ti, rest = gn - end;
    if (dl + 1 + tl + rest + 1 > LX_IG_PATH_MAX) return -1;
    char out[LX_IG_PATH_MAX];
    uint32_t n = 0;
    move(out, g, dl);
    n = dl;
    if (tl) {
        out[n++] = '/';
        move(out + n, t + ti, tl);
        n += tl;
    }
    move(out + n, g + end, rest);   /* "" or "/more" */
    n += rest;
    if (n == 0) out[n++] = '/';
    out[n] = 0;
    if (!canonical(out, n)) return -1;
    move(g, out, (unsigned long)n + 1);
    r->gn = n;
    r->dir_check = 0;   /* an absolute path now, checked by its own walk */
    return 0;
}

/* In the dir cache: "anyone may search every directory down to
   and including this one"; mixed with an fsuid, "that user may". */
#define LX_IG_OPEN_SALT 0x51a3f7c2d9b8e645ULL
/* In lows[], where nothing else has such a key: that a directory has no
   set-group-ID bit, and that user may make and remove any name in it
   (may_change_dir()). */
#define LX_IG_WRITE_SALT 0x8c5f2b91e07d3a69ULL

/* Whom the caller's file permissions are judged for, as the supervisor last
   said; -1 if it hasn't. access(2) asks for the real uid instead, so with
   `real` the two must be one. */
static long caller_fsuid(const struct env* e, int real) {
    const struct lx_ig_proc* p = e->p;
    if (!load_acq(&p->ids_ok) || !owner(e)) return -1;
    const uint32_t u = p->fsuid, ru = p->uid;
    if (!load_acq(&p->ids_ok) || (real && ru != u)) return -1;
    return (long)u;
}

/* May the caller do `want` (4 r, 2 w, 1 x) to the file `st` describes (as
   the guest sees it)? Yes when the bits say so for everyone, or for its
   owner and that is who asks. 0: no, or it takes groups or capabilities to
   say, which are the supervisor's. */
static int everyone_may(const struct kstat* st, uint32_t want) {
    return (st->mode >> 6 & st->mode >> 3 & st->mode & want) == want;
}
static int caller_may(const struct env* e, const struct kstat* st, uint32_t want, int real) {
    if (everyone_may(st, want)) return 1;
    if ((st->mode >> 6 & want) != want) return 0;
    return caller_fsuid(e, real) == (long)st->uid;
}

/* May the caller search every directory on the way to guest path g[0..n):
   "/" and each directory above the name? Each must be, as the guest sees
   it, a directory with x for its owner, its group and everyone else, or
   the caller's own with x for its owner.
   A directory that isn't there asks nothing (the walk ends above it).
   1: yes. 0: no, or can't tell (the supervisor judges it for this caller). */
static int caller_may_walk(const struct env* e, const char* g, uint32_t n) {
    if (n == 0 || g[0] != '/') return 0;
    const long fsuid = caller_fsuid(e, 1);
    /* (a directory removed here and made again may be closed to them) */
    const uint64_t open = LX_IG_OPEN_SALT ^ (uint64_t)load_acq(&e->s->dirs_gone) * 0xd6e8feb86659fd93ULL;
    const uint64_t mine = open ^ ((uint64_t)(fsuid + 2) * 0x9e3779b97f4a7c15ULL);
    uint64_t salt = open;
    uint32_t cuts[24];
    int nc = 0;
    uint32_t at = n;
    for (;;) {
        uint32_t p = at;
        while (p > 0 && g[p - 1] != '/') --p;
        if (p == 0) return 0;
        const uint32_t plen = p == 1 ? 1 : p - 1;   /* "/" or "/a/b" */
        const uint64_t kh = lx_ig_hash(g, plen);
        if (vdir_get(e, kh ^ open, plen)) break;   /* known good to here */
        if (fsuid >= 0 && vdir_get(e, kh ^ mine, plen)) { salt = mine; break; }
        if (nc == 24) return 0;
        cuts[nc++] = plen;
        if (plen == 1) break;
        at = plen;
    }
    const uint32_t gen = load_acq(&e->t->dir_gen);
    /* from the top down, so each is cached only under good ones */
    for (int i = nc - 1; i >= 0; --i) {
        const uint32_t plen = cuts[i];
        const uint64_t ph = lx_ig_hash(g, plen);
        if (exc_has(e, ph ^ LX_IG_LEAF_SALT)) return 0;
        const struct lx_ig_mount* m = deepest(e, g, plen);
        if (!m || m->kind == LX_IG_MNT_VIRTUAL) return 0;
        const uint32_t skip = m->prefix_len == 1 ? 0 : m->prefix_len;
        const char* rel = g + skip;
        uint32_t rl = plen > skip ? plen - skip : 0;
        while (rl && rel[0] == '/') { ++rel; --rl; }
        char hp[LX_IG_HOST_MAX];
        struct kstat st;
        long rc = -ENOENT_;
        int hl = 0;
        if (m->kind == LX_IG_MNT_OVERLAY) {
            /* the upper copy is the one the guest sees, where there is one */
            if ((hl = join(hp, m->upper, m->upper_len, rel, rl)) < 0) return 0;
            rc = sys(e, NR_newfstatat, AT_FDCWD_, (long)hp, (long)&st, AT_SYMLINK_NOFOLLOW_);
            if (rc != 0 && rc != -ENOENT_) return 0;
        }
        if (rc != 0) {
            if ((hl = join(hp, m->base, m->base_len, rel, rl)) < 0) return 0;
            rc = sys(e, NR_newfstatat, AT_FDCWD_, (long)hp, (long)&st, AT_SYMLINK_NOFOLLOW_);
            if (rc == -ENOENT_) return 1;   /* nothing here or below to search */
            if (rc != 0) return 0;
        }
        if (leaf_exc(e, hp, (uint32_t)hl)) return 0;
        guest_meta(e, g, plen, &st);
        if ((st.mode & S_IFMT_) != S_IFDIR_) return 0;
        if (!everyone_may(&st, 1)) {
            if (fsuid < 0 || (uint32_t)fsuid != st.uid || !(st.mode & 0100u)) return 0;
            salt = mine;   /* good for this user, and so is all below it */
        }
        vdir_put(e, ph ^ salt, plen, gen, 0);
    }
    return 1;
}

/* layers() and pick() for r->g, following the symlinks on the way as the
   kernel does, and the one it ends in if `follow`. 0: found, r->st is its
   lstat and r->g the path it was found by; 1: not there; -1: fall back.
   For a caller that is no root (r->unpriv) the answer is given only when
   it may walk the whole way: to each link met, and to the end. */
static int resolve(const struct env* e, struct res* r, int follow) {
    struct lnk lk;
    r->leaf_link = 0;
    r->dir_gone = 0;
    for (int hops = 0; hops < 8; ++hops) {
        const int la = layers(e, r, &lk);
        if (la == IS_LINK) {
            /* under a directory fd: only its own entries are answered here */
            if (r->dir_check) return -1;
            if (r->unpriv && !caller_may_walk(e, r->g, lk.end)) return -1;
            if (expand(e, r, lk.end, lk.hp, lk.hn) != 0) return -1;
            continue;
        }
        /* a directory on the way is not there (under a directory fd its
           recorded path has not been checked yet: the supervisor's) */
        if (la == ABSENT) {
            r->dir_gone = 1;
            if (r->dir_check || r->dots) return -1;
            return r->unpriv && !caller_may_walk(e, r->g, (uint32_t)r->gn) ? -1 : 1;
        }
        if (la != 0) return -1;
        const int pk = pick(e, r);
        if (pk < 0) return pk;
        if (r->unpriv && !caller_may_walk(e, r->g, (uint32_t)r->gn)) return -1;
        if (pk > 0 && r->dots) return -1;
        if (pk > 0 || !follow || (r->st.mode & S_IFMT_) != S_IFLNK_) return pk;
        r->leaf_link = 1;
        if (expand(e, r, (uint32_t)r->gn, r->hp, r->hn) != 0) return -1;
    }
    return -1;   /* a long chain (or a loop): the supervisor counts */
}

static int may_walk(const struct env* e);

/* r->g[0..*o) must be a directory the caller may search: put the place it
   really is there instead. */
RARE static int settle(const struct env* e, struct res* r, uint32_t* o) {
    struct res q;
    q.gn = *o ? *o : 1;
    q.g[0] = '/';
    move(q.g, r->g, *o);
    q.g[q.gn] = 0;
    q.plain = 1;
    q.dots = 1;
    q.dir_check = 0;
    q.fd_upper = 0;
    q.fd_copy = 0;
    q.unpriv = !may_walk(e);
    if (resolve(e, &q, 1) != 0 || (q.st.mode & S_IFMT_) != S_IFDIR_) return -1;
    if (q.unpriv) {
        guest_meta(e, q.g, q.gn, &q.st);
        if (!caller_may(e, &q.st, 1, 0)) return -1;
    }
    *o = q.gn == 1 ? 0 : q.gn;
    move(r->g, q.g, *o);
    return 0;
}

/* r->g[0..n) has a ".", a "..", a double slash or one at its end: make it
   the plain path to the same thing. ".." is the parent of the directory
   before it as the kernel's walk finds that one, through any links; of
   g[0..phys), the cwd, there are none to follow. A "." that more follows
   says nothing, one at the end that the name is a directory. 0 ok, -1 fall
   back. */
RARE static int undot(const struct env* e, struct res* r, uint32_t n, uint32_t phys) {
    char in[LX_IG_PATH_MAX];
    char* const g = r->g;
    if (n >= LX_IG_PATH_MAX) return -1;
    move(in, g, n);
    const int strict = !may_walk(e);
    uint32_t o = phys, real = phys, i = phys;   /* g[0..o): so far ("" is the root); g[0..real): no link in it */
    int dir = 0;
    while (i < n) {
        while (i < n && in[i] == '/') ++i;
        if (i == n) { dir = 1; break; }
        const uint32_t s = i;
        while (i < n && in[i] != '/') ++i;
        const uint32_t l = i - s;
        if (l == 1 && in[s] == '.') { dir = 1; continue; }
        if (l == 2 && in[s] == '.' && in[s + 1] == '.') {
            if ((strict || o != real) && settle(e, r, &o) != 0) return -1;
            while (o > 0 && g[o - 1] != '/') --o;   /* "/.." is "/" */
            if (o > 0) --o;
            real = o;
            dir = 1;
            continue;
        }
        if (o + 1 + l + 1 >= LX_IG_PATH_MAX) return -1;
        g[o++] = '/';
        move(g + o, in + s, l);
        o += l;
        dir = 0;
    }
    if (dir && o != real && settle(e, r, &o) != 0) return -1;
    if (o == 0) g[o++] = '/';
    g[o] = 0;
    r->gn = o;
    r->dots = dir;
    return 0;
}

/* An fd's recorded path was right when it was written (its gen). Something
   has been written somewhere since: see that the path still leads to the
   file the fd has open, and mark the entry current. 0: it is. */
static int fd_current(const struct env* e, long fd, struct lx_ig_fd* ent, const struct kstat* fst) {
    const uint32_t gen = fd_gen(e);
    if (ent->gen == gen) return 0;
    /* a rewritten copy is another file than the one its path names */
    if ((ent->flags & LX_IG_FD_COPY) || ent->len == 0 || ent->len >= LX_IG_FD_PATH) return -1;
    struct res r;
    move(r.g, ent->path, ent->len);
    r.g[ent->len] = 0;
    r.gn = ent->len;
    r.plain = 0;
    r.dots = 0;
    r.dir_check = 0;
    r.fd_upper = 0;
    r.fd_copy = 0;
    r.unpriv = 0;       /* whose file it is, not who may reach it */
    if (resolve(e, &r, 1) != 0) return -1;
    if (r.st.dev != fst->dev || r.st.ino != fst->ino) return -1;
    if (!table_unchanged(e) || fd_gen(e) != gen) return -1;
    ent->gen = gen;
    (void)fd_write(e, fd, ent);
    return 0;
}

/* -- path queries ---------------------------------------------------------- */

/* Is the caller root, for whom no directory is closed? An ordinary user's
   path is answered here only where its mode bits let everyone, or its owner
   who is the caller, walk it (resolve() sees to that, by r->unpriv) and do
   what is asked to the file; a no, and a yes that takes a group or a
   capability, is the supervisor's to give. */
static int may_walk(const struct env* e) {
    return __atomic_load_n(&e->p->privileged, __ATOMIC_ACQUIRE) != 0;
}

static long do_stat(const struct env* e, uint64_t* f, long nr) {
    long dirfd = AT_FDCWD_;
    uint64_t path_ptr, buf;
    int follow = 1, by_fd = 0, is_statx = 0;
    if (nr == NR_stat || nr == NR_lstat) {
        path_ptr = ARG(f, 0); buf = ARG(f, 1); follow = nr == NR_stat;
    } else if (nr == NR_fstat) {
        dirfd = (long)(int)ARG(f, 0); path_ptr = 0; buf = ARG(f, 1); by_fd = 1;
    } else if (nr == NR_newfstatat) {
        dirfd = (long)(int)ARG(f, 0); path_ptr = ARG(f, 1); buf = ARG(f, 2);
        const long flags = (long)(int)ARG(f, 3);
        if (flags & ~(AT_SYMLINK_NOFOLLOW_ | AT_NO_AUTOMOUNT_ | AT_EMPTY_PATH_)) return FALLBACK;
        follow = !(flags & AT_SYMLINK_NOFOLLOW_);
        by_fd = (flags & AT_EMPTY_PATH_) != 0;
    } else {
        is_statx = 1;
        dirfd = (long)(int)ARG(f, 0); path_ptr = ARG(f, 1); buf = ARG(f, 4);
        const long flags = (long)(int)ARG(f, 2);
        if (flags & ~(AT_SYMLINK_NOFOLLOW_ | AT_NO_AUTOMOUNT_ | AT_EMPTY_PATH_ | AT_STATX_SYNC_MASK_))
            return FALLBACK;
        follow = !(flags & AT_SYMLINK_NOFOLLOW_);
        by_fd = (flags & AT_EMPTY_PATH_) != 0;
        if (ARG(f, 3) & 0x4000u) return FALLBACK;   /* MNT_ID_UNIQUE: another id */
    }
    struct res r;
    char c1[2];
    if (nr == NR_fstat || (nr == NR_newfstatat && by_fd && path_ptr && lx_ig_strcpy(c1, (const char*)path_ptr, 1) == 0)) {
        /* a program's output is /dev/null or a pipe as often as not, and it asks */
        struct lx_ig_fd ent;
        struct kstat st;
        uint32_t last;
        uint64_t last_h, gh;
        if (fd_read(e, dirfd, &ent) == 0 && ent.kind == LX_IG_FD_NAMED &&
            (ent.ref >= LX_IG_REF_SYNTH && ent.ref <= LX_IG_REF_MEM)) {
            /* (it is its process's, and that may have become another user's) */
            if (!load_acq(&e->p->ids_ok) || (ent.ref == LX_IG_REF_SYNTH && e->p->euid != 0) || !owner(e) ||
                sys(e, NR_fstat, dirfd, (long)&st, 0, 0) != 0 || st.dev != ent.dev || st.ino != ent.ino) return FALLBACK;
            synth_stat(&st, 0);
            if (ent.ref != LX_IG_REF_SYNTH) { st.uid = e->p->euid; st.gid = e->p->egid; }
            return table_unchanged(e) && lx_ig_copy((void*)buf, &st, sizeof st) == 0 ? 0 : FALLBACK;
        }
        if (fd_node(e, dirfd, &ent, &st) == 0) {
            if (exc_walk(e, ent.path, ent.len, &last, &last_h, &gh) != 0) return FALLBACK;
            if ((st.mode & S_IFMT_) == S_IFREG_ && e->t->fs_list[0]) synth_stat(&st, (uint64_t)st.size);
            else guest_meta(e, ent.path, ent.len, &st);
            return table_unchanged(e) && lx_ig_copy((void*)buf, &st, sizeof st) == 0 ? 0 : FALLBACK;
        }
        if (fd_read(e, dirfd, &ent) == 0 && fd_plain(e, dirfd, &ent)) {
            /* it has no name, so nobody can have given it another owner */
            if (!owner(e) || sys(e, NR_fstat, dirfd, (long)&st, 0, 0) != 0) return FALLBACK;
            const uint32_t t = st.mode & S_IFMT_;
            if (t != S_IFIFO_ && t != S_IFSOCK_ && !is_pts(&st)) return FALLBACK;
            st.uid = 0;
            st.gid = 0;
            return table_unchanged(e) && lx_ig_copy((void*)buf, &st, sizeof st) == 0 ? 0 : FALLBACK;
        }
    }
    const int gp = guest_path(e, dirfd, path_ptr, by_fd, &r);
    if (gp < 0) return FALLBACK;
    /* (an fd's own stat asks no leave of the directories it was found by) */
    r.unpriv = gp != 2 && !may_walk(e);
    /* relative to a dirfd whose directory is the only layer the name can be
       in (a bind mount, or an overlay dir with no upper copy): stat it
       relative to the fd itself, the directory it really has open. Same
       checks on the guest path as layers(), no parent walk. */
    int quick = r.dir_check != 0;
    for (uint32_t i = r.dir_check == 1 ? 1 : r.dir_check + 1; quick && i < r.gn; ++i)
        if (r.g[i] == '/') quick = 0;   /* a name in a directory in it: the long way */
    quick = quick && layers_quick(e, &r) == 0;
    if (quick) {
        const char* name = (const char*)path_ptr;
        char nm[256];
        const long nl = lx_ig_strcpy(nm, name, sizeof nm - 1);
        if (nl <= 0 || nl >= (long)sizeof nm - 1) return FALLBACK;
        nm[nl] = 0;
        for (long i = 0; i < nl; ++i) if (nm[i] == '/') return FALLBACK;
        const long rc = r.upn < 0 ? low_stat(e, r.m, r.gh, r.gn, dirfd, nm, &r.st)
                                  : sys(e, NR_newfstatat, dirfd, (long)nm, (long)&r.st, AT_SYMLINK_NOFOLLOW_);
        if (rc == -ENOENT_ && r.upn >= 0) {
            /* not in the upper copy: the lower decides (the supervisor's order) */
            r.hp = r.lo; r.hn = r.lon;
            const long r2 = low_leaf(e, &r, &r.st);
            if (r2 == -ENOENT_) return table_unchanged(e) ? -ENOENT_ : FALLBACK;
            if (r2 != 0) return FALLBACK;
        } else if (rc == -ENOENT_) {
            return table_unchanged(e) ? -ENOENT_ : FALLBACK;
        } else if (rc != 0) {
            return FALLBACK;
        }
        if (r.unpriv && !caller_may_walk(e, r.g, r.gn)) return FALLBACK;
        if (follow && (r.st.mode & S_IFMT_) == S_IFLNK_) quick = 0;   /* the long way follows it */
        else if (leaf_exc(e, r.hp, (uint32_t)r.hn)) return FALLBACK;
    }
    if (!quick && gp == 2 && r.judged) {
        r.st = r.fst;
        if (is_statx && !(r.m = deepest(e, r.g, r.gn))) return FALLBACK;
    } else if (!quick && gp == 2 && !r.fd_copy) {
        /* the fd's own inode, whichever layer it was opened in */
        struct lnk lk;
        const int la = layers(e, &r, &lk);
        if (la == IS_LINK) {
            /* opened by a path with links in it: the file they lead to
               must be the one the fd has */
            if (expand(e, &r, lk.end, lk.hp, lk.hn) != 0 || resolve(e, &r, 1) != 0) return FALLBACK;
            if (r.st.dev != r.fst.dev || r.st.ino != r.fst.ino) return FALLBACK;
        } else if (la != 0) {
            return FALLBACK;
        } else if ((r.fst.mode & S_IFMT_) != S_IFLNK_) {
            /* or by one that ends in a link: the owner on record is the
               file's, under its own name */
            const int pk = pick(e, &r);
            if (pk < 0) return FALLBACK;
            if (pk == 0 && (r.st.mode & S_IFMT_) == S_IFLNK_) {
                if (resolve(e, &r, 1) != 0) return FALLBACK;
                if (r.st.dev != r.fst.dev || r.st.ino != r.fst.ino) return FALLBACK;
            }
        }
        r.st = r.fst;
        r.hp = r.lo; r.hn = r.lon;
        if (r.upn >= 0 && leaf_exc(e, r.up, (uint32_t)r.upn)) return FALLBACK;
        if (leaf_exc(e, r.lo, (uint32_t)r.lon)) return FALLBACK;
    } else if (!quick) {
        /* by path; or by an fd that is a rewritten copy, whose stat is the
           file's it was opened as */
        const int rs = resolve(e, &r, follow || gp == 2);
        if (rs < 0) return FALLBACK;
        if (rs > 0) return gp != 2 && table_unchanged(e) ? -ENOENT_ : FALLBACK;
    }
    struct kstat st = r.st;
    guest_meta(e, r.g, (uint32_t)r.gn, &st);
    if (!is_statx) {
        if (!table_unchanged(e)) return FALLBACK;
        if (lx_ig_copy((void*)buf, &st, sizeof st) != 0) return FALLBACK;
        return 0;
    }
    struct kstatx sx;
    zero(&sx, sizeof sx);
    sx.mask = 0x7ffu | 0x1000u;             /* BASIC_STATS | MNT_ID */
    sx.blksize = (uint32_t)st.blksize;
    sx.nlink = (uint32_t)st.nlink;
    sx.mode = (uint16_t)st.mode;
    sx.uid = st.uid;
    sx.gid = st.gid;
    sx.ino = st.ino;
    sx.size = (uint64_t)st.size;
    sx.blocks = (uint64_t)st.blocks;
    sx.atime.sec = (int64_t)st.atime; sx.atime.nsec = (uint32_t)st.atime_ns;
    sx.mtime.sec = (int64_t)st.mtime; sx.mtime.nsec = (uint32_t)st.mtime_ns;
    sx.ctime.sec = (int64_t)st.ctime; sx.ctime.nsec = (uint32_t)st.ctime_ns;
    sx.btime = sx.ctime;
    sx.rdev_major = dev_major(st.rdev);
    sx.rdev_minor = dev_minor(st.rdev);
    sx.dev_major = dev_major(st.dev);
    sx.dev_minor = dev_minor(st.dev);
    sx.mnt_id = r.m->mnt_id;
    sx.attributes_mask = 0x2000 | 0x10 | 0x20;   /* MOUNT_ROOT, IMMUTABLE, APPEND */
    if (r.gn == r.m->prefix_len) {            /* abs == prefix, as mount_of says */
        uint32_t k = 0;
        while (k < r.gn && r.g[k] == r.m->prefix[k]) ++k;
        if (k == r.gn) sx.attributes = 0x2000;
    }
    if (!table_unchanged(e)) return FALLBACK;
    if (lx_ig_copy((void*)buf, &sx, sizeof sx) != 0) return FALLBACK;
    return 0;
}

/* readlink of /proc/self/exe and /proc/self/fd/N, one of which every start
   of glibc's loader asks. `r` holds the path, and is used up. */
static long own_link(const struct env* e, struct res* r, uint64_t buf, uint64_t size) {
    static const char name[] = "/proc/self/";
    const uint32_t nn = sizeof name - 1, left = r->gn - nn;
    if (r->gn < nn + 3 || left > 7 || r->dir_check) return FALLBACK;
    for (uint32_t i = 0; i < nn; ++i)
        if (r->g[i] != name[i]) return FALLBACK;
    /* something else mounted over /proc */
    const struct lx_ig_mount* m = deepest(e, r->g, r->gn);
    if (!m || m->kind != LX_IG_MNT_VIRTUAL) return FALLBACK;
    const char* leaf = r->g + nn;
    const char* from;
    uint32_t n;
    if (left == 3 && leaf[0] == 'e' && leaf[1] == 'x' && leaf[2] == 'e') {
        from = e->p->exe;
        n = load_acq(&e->p->exe_len);
        if (n == 0 || n > sizeof e->p->exe) return FALLBACK;
    } else if (leaf[0] == 'f' && leaf[1] == 'd' && leaf[2] == '/' && left > 3) {
        long fd = 0;
        for (uint32_t i = 3; i < left; ++i) {
            if (leaf[i] < '0' || leaf[i] > '9') return FALLBACK;
            fd = fd * 10 + (leaf[i] - '0');
        }
        if (leaf[3] == '0' && left > 4) return FALLBACK;   /* "07" is no fd's name */
        /* the path it was opened by, links followed, if that is still it */
        if (guest_path(e, fd, 0, 1, r) != 2 || r->fd_copy) return FALLBACK;
        const uint64_t dev = r->fst.dev, ino = r->fst.ino;
        if (resolve(e, r, 1) != 0 || r->st.dev != dev || r->st.ino != ino) return FALLBACK;
        from = r->g;
        n = r->gn;
    } else {
        return FALLBACK;
    }
    const uint32_t out = size < n ? (uint32_t)size : n;
    if (!table_unchanged(e) || lx_ig_copy((void*)buf, from, out) != 0) return FALLBACK;
    return out;
}

static long do_readlink(const struct env* e, uint64_t* f, long nr) {
    long dirfd = AT_FDCWD_;
    uint64_t path_ptr, buf, size;
    if (nr == NR_readlink) {
        path_ptr = ARG(f, 0); buf = ARG(f, 1); size = ARG(f, 2);
    } else {
        dirfd = (long)(int)ARG(f, 0); path_ptr = ARG(f, 1); buf = ARG(f, 2); size = ARG(f, 3);
    }
    if ((long)size <= 0) return FALLBACK;
    struct res r;
    if (guest_path(e, dirfd, path_ptr, 0, &r) != 0) return FALLBACK;
    if (r.gn > 6 && r.g[1] == 'p' && r.g[5] == '/') {
        const long own = own_link(e, &r, buf, (uint64_t)(uint32_t)size);
        if (own != FALLBACK) return own;
        if (guest_path(e, dirfd, path_ptr, 0, &r) != 0) return FALLBACK;   /* (it may have been a real path) */
    }
    r.unpriv = !may_walk(e);
    { const int rs = resolve(e, &r, 0); if (rs < 0) return FALLBACK; if (rs > 0) return table_unchanged(e) ? -ENOENT_ : FALLBACK; }
    long rc = -EINVAL_;
    if ((r.st.mode & S_IFMT_) == S_IFLNK_)
        rc = sys(e, NR_readlinkat, AT_FDCWD_, (long)r.hp, (long)buf, (long)size);
    if (rc < 0 && rc != -EINVAL_) return FALLBACK;
    if (!table_unchanged(e)) return FALLBACK;
    return rc;
}

/* An attribute the host wouldn't take as named is kept under this prefix
   (abi/syscall.hpp, kShadowXattr): the supervisor translates. */
static int shadowed(const char* s, long n) {
    static const char pre[] = "user.linuxity.";
    for (long i = 0; i + (long)sizeof pre - 1 <= n; ++i) {
        unsigned k = 0;
        if (i && s[i - 1] != 0) continue;
        while (k < sizeof pre - 1 && s[i + k] == pre[k]) ++k;
        if (k == sizeof pre - 1) return 1;
    }
    return 0;
}
/* fgetxattr and flistxattr: the file is open, so whose it is was settled
   then. Names linuxity keeps some other way are left to the supervisor. */
RARE static long do_fxattr(const struct env* e, const uint64_t* f, long nr) {
    const long fd = (long)(int)ARG(f, 0);
    struct lx_ig_fd ent;
    struct kstat st;
    if (fd_host(e, fd, &ent, &st) != 0 || (ent.flags & LX_IG_FD_COPY)) return FALLBACK;
    char names[2048];
    const long all = sys(e, NR_flistxattr, fd, (long)names, (long)sizeof names, 0);
    if (all < 0 || shadowed(names, all)) return FALLBACK;
    for (long i = 0; i + 8 <= all; ++i)
        if ((i == 0 || names[i - 1] == 0) && names[i] == 't' && names[i + 1] == 'r' && names[i + 2] == 'u') return FALLBACK;
    if (nr == NR_flistxattr) {
        const uint64_t cap = ARG(f, 2);
        if (cap == 0) return all;
        if ((uint64_t)all > cap) return -ERANGE_;
        return all == 0 || lx_ig_copy((void*)ARG(f, 1), names, (unsigned long)all) == 0 ? all : FALLBACK;
    }
    char name[256];
    const long n = lx_ig_strcpy(name, (const char*)ARG(f, 1), sizeof name - 1);
    if (n <= 0 || n >= (long)sizeof name - 1 || (name[0] == 't' && name[1] == 'r')) return FALLBACK;
    const long rc = sys(e, NR_fgetxattr, fd, (long)name, (long)ARG(f, 2), (long)(ARG(f, 3) > 65536 ? 65536 : ARG(f, 3)));
    return rc < 0 && rc != -ENODATA_ && rc != -ERANGE_ ? FALLBACK : rc;
}

RARE static long do_xattr(const struct env* e, uint64_t* f, long nr) {
    uint64_t name = 0, buf, size;
    const uint64_t path_ptr = ARG(f, 0);
    if (nr == NR_getxattr || nr == NR_lgetxattr) { name = ARG(f, 1); buf = ARG(f, 2); size = ARG(f, 3); }
    else { buf = ARG(f, 1); size = ARG(f, 2); }
    const int follow = nr == NR_getxattr || nr == NR_listxattr;
    struct res r;
    if (guest_path(e, AT_FDCWD_, path_ptr, 0, &r) != 0) return FALLBACK;
    r.unpriv = !may_walk(e);
    { const int rs = resolve(e, &r, follow); if (rs < 0) return FALLBACK; if (rs > 0) return table_unchanged(e) ? -ENOENT_ : FALLBACK; }
    /* a link's attributes are in the supervisor's table: the host has none */
    if ((r.st.mode & S_IFMT_) == S_IFLNK_) return FALLBACK;
    if (r.unpriv) {   /* user.* takes reading the file */
        guest_meta(e, r.g, (uint32_t)r.gn, &r.st);
        if (!caller_may(e, &r.st, 4, 0)) return FALLBACK;
    }
    if (size > 65536) size = 65536;
    long rc;
    if (name) {
        /* security.* and trusted.* are kept under another name (shadowed) */
        char first[2];
        if (lx_ig_strcpy(first, (const char*)name, sizeof first) < 0 || first[0] == 's' || first[0] == 't') return FALLBACK;
        rc = sys(e, nr, (long)r.hp, (long)name, (long)buf, (long)size);
    } else {
        char names[2048];
        rc = sys(e, nr, (long)r.hp, (long)names, (long)sizeof names, 0);
        if (rc < 0 || shadowed(names, rc)) return FALLBACK;
        for (long i = 0; i + 8 <= rc; ++i)
            if ((i == 0 || names[i - 1] == 0) && names[i] == 't' && names[i + 1] == 'r' && names[i + 2] == 'u') return FALLBACK;
        if (size != 0) {
            if ((uint64_t)rc > size) rc = -ERANGE_;
            else if (rc != 0 && lx_ig_copy((void*)buf, names, (unsigned long)rc) != 0) return FALLBACK;
        }
    }
    if (rc < 0 && rc != -ENODATA_ && rc != -ERANGE_ && rc != -ENOTSUP_) return FALLBACK;
    if (!table_unchanged(e)) return FALLBACK;
    return rc;
}

static long do_access(const struct env* e, uint64_t* f, long nr) {
    long dirfd = AT_FDCWD_;
    uint64_t path_ptr;
    long mode;
    if (nr == NR_access) {
        path_ptr = ARG(f, 0); mode = (long)(int)ARG(f, 1);
    } else {
        dirfd = (long)(int)ARG(f, 0); path_ptr = ARG(f, 1); mode = (long)(int)ARG(f, 2);
        if (nr == NR_faccessat2 && (int)ARG(f, 3) != 0) return FALLBACK;
    }
    if (mode & ~7L) return FALLBACK;
    struct res r;
    if (guest_path(e, dirfd, path_ptr, 0, &r) != 0) return FALLBACK;
    r.unpriv = !may_walk(e);
    /* it asks for the real user, who may not be the root this runs as */
    if (!r.unpriv && (!load_acq(&e->p->ids_ok) || e->p->uid != e->p->fsuid)) return FALLBACK;
    { const int rs = resolve(e, &r, 1); if (rs < 0) return FALLBACK; if (rs > 0) return table_unchanged(e) ? -ENOENT_ : FALLBACK; }
    if ((r.st.mode & S_IFMT_) == S_IFLNK_) return FALLBACK;
    if (r.unpriv) {
        guest_meta(e, r.g, (uint32_t)r.gn, &r.st);
        if (!caller_may(e, &r.st, (uint32_t)mode, 1)) return FALLBACK;
        return table_unchanged(e) ? 0 : FALLBACK;
    }
    long rc = 0;
    /* root reads and writes anything but needs an x bit to execute */
    if (mode & 1) {
        const uint32_t host_mode = r.st.mode;
        guest_meta(e, r.g, (uint32_t)r.gn, &r.st);
        if (r.st.mode != host_mode) return FALLBACK;   /* a mode on record */
        rc = sys(e, NR_faccessat, AT_FDCWD_, (long)r.hp, mode, 0);
        if (rc != 0 && rc != -EACCES_) return FALLBACK;
    }
    if (!table_unchanged(e)) return FALLBACK;
    return rc;
}

/* -- fd operations ------------------------------------------------------------ */

/* The rewritten copy of the host file `st` describes (dso_patch.hpp), for
   the dynamic loader to map in its place. 1: `path` and its dev/ino filled
   in; 0: the file needs none; -1: nothing on record, the supervisor decides. */
static int subst_find(const struct env* e, const struct kstat* st, char* path, uint64_t* cdev, uint64_t* cino) {
    const uint32_t i = (uint32_t)(st->ino * 0x9e3779b97f4a7c15ULL >> 40) & (LX_IG_SUBSTS - 1);
    for (uint32_t k = 0; k < 8; ++k) {
        const struct lx_ig_subst* s = &e->t->subst[(i + k) & (LX_IG_SUBSTS - 1)];
        const uint32_t s1 = load_acq(&s->seq);
        if (s1 == 0) return -1;
        if (s1 & 1) continue;
        if (s->dev != st->dev || s->ino != st->ino) continue;
        const int same = s->size == st->size && s->mtime == (int64_t)st->mtime && s->mtime_ns == (int64_t)st->mtime_ns;
        const uint32_t len = s->len;
        if (len >= LX_IG_SUBST_PATH) return -1;
        move(path, s->path, len);
        path[len] = 0;
        *cdev = s->cdev;
        *cino = s->cino;
        if (!seq_same(&s->seq, s1) || !same) return -1;
        return len ? 1 : 0;
    }
    return -1;
}

/* Is guest path g[0..n) named like a library or a loader? Only those are
   ever rewritten (dso_patch.hpp has the same rule). */
static int lib_name(const char* g, uint32_t n) {
    uint32_t s = n;
    while (s > 0 && g[s - 1] != '/') --s;
    if (n - s >= 3 && g[s] == 'l' && g[s + 1] == 'd' && g[s + 2] == '-') return 1;
    for (uint32_t i = s; i + 3 <= n; ++i)
        if (g[i] == '.' && g[i + 1] == 's' && g[i + 2] == 'o') return 1;
    return 0;
}

/* --- names made and removed ------------------------------------------- */

/* Does the supervisor have an owner or a mode on record for guest path g? */
static int on_record(const struct env* e, const char* g, uint32_t n) {
    const uint64_t h = lx_ig_hash(g, n);
    for (uint32_t k = 0; k < LX_IG_NEAR_PROBES + LX_IG_PROBES; ++k) {
        const struct lx_ig_own* o = &e->t->own[lx_ig_slot(h, k, LX_IG_OWN_NEAR, LX_IG_OWN_SLOTS)];
        const uint64_t oh = load_acq64(&o->hash);
        if (oh == 0) return 0;
        if (oh == h) return o->mode != LX_IG_OWN_HOST_MODE ? 2 : (o->uid || o->gid);
    }
    return 1;
}
/* n slots in names[], one after the other: the first one's number in *at. */
static int names_reserve(const struct env* e, uint32_t n, uint32_t* at) {
    struct lx_ig_stats* s = e->s;
    uint32_t w = load_acq(&s->names_wr);
    do {
        if (w + n - load_acq(&s->names_rd) > LX_IG_NAMES) return -1;
    } while (!__atomic_compare_exchange_n(&s->names_wr, &w, w + n, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE));
    *at = w;
    return 0;
}
static struct lx_ig_name* name_fill(const struct env* e, uint32_t w, const struct res* r, uint16_t op, const struct pend* p) {
    struct lx_ig_name* m = &e->s->names[w & (LX_IG_NAMES - 1)];
    m->op = op;
    m->len = (uint16_t)r->gn;
    m->dev = 0;
    m->ino = 0;
    m->uid = p->uid;
    m->gid = p->gid;
    m->mode = p->mode;
    move(m->path, r->g, r->gn);
    __atomic_store_n(&m->state, w << 2 | LX_IG_NAME_BUSY, __ATOMIC_RELEASE);
    return m;
}
/* A slot in names[], filled in and marked busy: before the call it is about,
   so that nothing is made that nobody hears of. */
static struct lx_ig_name* name_take(const struct env* e, const struct res* r, uint16_t op, uint32_t uid, uint32_t gid,
                                    uint32_t mode, uint32_t* idx) {
    const struct pend p = {uid, gid, mode};
    uint32_t w;
    if (names_reserve(e, 1, &w) != 0) return 0;
    *idx = w << 2;
    return name_fill(e, w, r, op, &p);
}
static void name_done(struct lx_ig_name* m, uint32_t idx, const struct kstat* st) {
    if (!m) return;
    if (st) { m->dev = st->dev; m->ino = st->ino; }
    uint32_t busy = idx | LX_IG_NAME_BUSY;
    __atomic_compare_exchange_n(&m->state, &busy, idx | (st ? LX_IG_NAME_DONE : LX_IG_NAME_NOOP), 0,
                                __ATOMIC_RELEASE, __ATOMIC_RELAXED);
}

/* May the caller make a name in r's directory, or remove one there that is
   st? Puts the ids a new file gets in *uid, *gid, and the layer's path in
   r->hp. Only in a directory that is in the layer written to, and hands no
   group of its own on. 0 yes, -1 the supervisor's to say. */
RARE static int may_change_dir(const struct env* e, struct res* r, const struct kstat* st, uint32_t* uid, uint32_t* gid) {
    const struct lx_ig_proc* p = e->p;
    if (r->gn >= LX_IG_FD_PATH || r->leaf_link || r->dir_gone || load_acq(&e->t->pid_ns)) return -1;
    if (r->m->kind == LX_IG_MNT_BIND) { r->hp = r->lo; r->hn = r->lon; }
    else if (r->m->kind == LX_IG_MNT_OVERLAY && r->upn > 0 && !r->no_upper) { r->hp = r->up; r->hn = r->upn; }
    else return -1;
    const long fsuid = caller_fsuid(e, 0);
    if (fsuid < 0) return -1;
    *uid = (uint32_t)fsuid;
    *gid = p->fsgid;
    if (!load_acq(&p->ids_ok)) return -1;
    uint32_t gc = (uint32_t)r->gn;
    while (gc > 0 && r->g[gc - 1] != '/') --gc;
    if (gc == 0) return -1;
    const uint32_t gl = gc == 1 ? 1 : gc - 1;
    /* the supervisor's own files, in the root of an overlay's upper */
    if (r->m->kind == LX_IG_MNT_OVERLAY && gl == r->m->prefix_len && starts_with(r->g + gc, (uint32_t)r->gn - gc, ".linuxity", 9))
        return -1;
    int hc = r->hn;
    while (hc > 0 && r->hp[hc - 1] != '/') --hc;
    if (hc <= 1) return -1;
    /* (what the guest does to a directory shows in dir_gen or dirs_gone; what
       the host does to one it shares, within two seconds) */
    const long now = e->t->off_ops >> 28 & 1 ? -1 : lx_ig_ticks();
    const uint64_t known = lx_ig_mix(lx_ig_hash(r->g, gl) ^ LX_IG_WRITE_SALT ^ (uint64_t)load_acq(&e->t->dir_gen) << 32,
                                     (uint64_t)load_acq(&e->s->dirs_gone) << 33 ^ (uint64_t)(r->unpriv ? fsuid + 2 : 1));
    struct lx_ig_low* d = 0;
    uint32_t s = 0;
    if (now >= 0 && low_kept(e, known, gl, (uint32_t)now, 0, &d, &s) <= 0) return 0;
    char* hp = r->hp == r->up ? r->up : r->lo;
    struct kstat ds;

    hp[hc - 1] = 0;
    const long rc = sys(e, NR_newfstatat, AT_FDCWD_, (long)hp, (long)&ds, AT_SYMLINK_NOFOLLOW_);
    const int odd = leaf_exc(e, hp, (uint32_t)hc - 1);
    hp[hc - 1] = '/';
    if (rc != 0 || odd || (ds.mode & S_IFMT_) != S_IFDIR_ || (ds.mode & 02000u)) return -1;
    if (leaf_exc(e, r->g, gl)) return -1;
    guest_meta(e, r->g, gl, &ds);
    if (ds.mode & 02000u) return -1;
    if (r->unpriv) {
        if (!caller_may(e, &ds, 3, 0)) return -1;
        /* (in a sticky one it depends on whose the name is) */
        if (ds.mode & 01000u) return st && st->uid != *uid && ds.uid != *uid ? -1 : 0;
    }
    if (d) low_keep(d, s, known, gl, (uint32_t)now, 0);
    return 0;
}

/* open(O_CREAT) of a name that isn't there. The new file is the caller's;
   the supervisor is told so through names[]. */
RARE static long create(const struct env* e, struct res* r, long flags, uint32_t mode, long tg) {
    uint32_t uid, gid, idx = 0;
    /* the host's copy stays readable and writable to its user: a mode without
       that (git's 0444) goes on record, less what the umask took of it */
    const int kept = (mode & 0600u) != 0600u;
    if (mode & 07000u) return FALLBACK;
    if (may_change_dir(e, r, 0, &uid, &gid) != 0) return FALLBACK;
    const int tell = kept || uid || gid || r->m->kind == LX_IG_MNT_BIND || on_record(e, r->g, (uint32_t)r->gn);
    if (!table_unchanged(e)) return FALLBACK;
    struct evh ev;
    if (ev_reserve(e, &ev) != 0) return FALLBACK;
    struct lx_ig_name* const m = tell ? name_take(e, r, LX_IG_NAME_MADE, uid, gid, kept ? mode & 0777u : LX_IG_OWN_HOST_MODE, &idx) : 0;
    long fd = -1;
    struct kstat fs;
    if (m || !tell) fd = sys(e, NR_openat, AT_FDCWD_, (long)r->hp, flags | O_CREAT_ | O_EXCL_ | O_NOFOLLOW_, (long)((mode | 0600u) & 0777u));
    if (fd >= 0 && (fd >= (long)LX_IG_FDS || sys(e, NR_fstat, fd, (long)&fs, 0, 0) != 0 || (fs.mode & 0600u) != 0600u)) {
        sys(e, NR_unlinkat, AT_FDCWD_, (long)r->hp, 0, 0);
        sys(e, NR_close, fd, 0, 0, 0);
        fd = -1;
    }
    if (fd < 0) {
        name_done(m, idx, 0);
        ev_commit(e, &ev, tg, LX_IG_EV_NOOP, -1, 0);
        return FALLBACK;
    }
    if (kept) m->mode = mode & fs.mode & 0777u;
    name_done(m, idx, &fs);
    struct lx_ig_fd ent;
    ent.kind = LX_IG_FD_HOST;
    ent.ref = judge(e, r);
    ent.flags = r->hp == r->up ? LX_IG_FD_UPPER : 0;
    ent.len = (uint16_t)r->gn;
    ent.gen = fd_gen(e);
    ent.dev = fs.dev;
    ent.ino = fs.ino;
    move(ent.path, r->g, r->gn);
    (void)fd_write(e, fd, &ent);
    ev_commit(e, &ev, tg, LX_IG_EV_OPEN, fd, &ent);
    return fd;
}

RARE static long do_mkdir(const struct env* e, uint64_t* f, long nr) {
    const long dirfd = nr == NR_mkdir ? AT_FDCWD_ : (long)(int)ARG(f, 0);
    const uint64_t path = nr == NR_mkdir ? ARG(f, 0) : ARG(f, 1);
    const uint32_t mode = (uint32_t)(nr == NR_mkdir ? ARG(f, 1) : ARG(f, 2));
    struct res r;
    if (!owner(e) || guest_path(e, dirfd, path, 0, &r) != 0) return FALLBACK;
    r.unpriv = !may_walk(e);
    const int rs = resolve(e, &r, 0);
    if (rs < 0) return FALLBACK;
    if (rs == 0) return table_unchanged(e) ? -EEXIST_ : FALLBACK;
    if (r.dir_gone) return table_unchanged(e) ? -ENOENT_ : FALLBACK;
    if ((mode & 0700u) != 0700u || (mode & 07000u)) return FALLBACK;
    uint32_t uid, gid, idx = 0;
    if (may_change_dir(e, &r, 0, &uid, &gid) != 0) return FALLBACK;
    const int tell = uid || gid || r.m->kind == LX_IG_MNT_BIND || on_record(e, r.g, (uint32_t)r.gn);
    if (!table_unchanged(e)) return FALLBACK;
    struct lx_ig_name* const m = tell ? name_take(e, &r, LX_IG_NAME_MADE, uid, gid, LX_IG_OWN_HOST_MODE, &idx) : 0;
    int made = 0;
    struct kstat st;
    if ((m || !tell) && sys(e, NR_mkdirat, AT_FDCWD_, (long)r.hp, (long)(mode & 0777u), 0) == 0) {
        made = sys(e, NR_newfstatat, AT_FDCWD_, (long)r.hp, (long)&st, AT_SYMLINK_NOFOLLOW_) == 0 &&
               (st.mode & (S_IFMT_ | 0700u)) == (S_IFDIR_ | 0700u);
        if (!made) sys(e, NR_unlinkat, AT_FDCWD_, (long)r.hp, AT_REMOVEDIR_, 0);
    }
    name_done(m, idx, made ? &st : 0);
    return made ? 0 : FALLBACK;
}

/* Removing a file only the layer written to has: one that is in the image
   as well needs a whiteout, which is the supervisor's. */
/* Is something mounted at g[0..n) or in it? */
static int mounted_in(const struct env* e, const char* g, uint32_t n) {
    const uint32_t nm = e->t->n_mounts;
    for (uint32_t i = 0; i < nm && i < LX_IG_MAX_MOUNTS; ++i) {
        const struct lx_ig_mount* m = &e->t->mounts[i];
        uint32_t k = 0;
        while (k < n && k < m->prefix_len && m->prefix[k] == g[k]) ++k;
        if (k == n && (m->prefix_len == n || m->prefix[n] == '/')) return 1;
    }
    return 0;
}

RARE static long do_unlink(const struct env* e, uint64_t* f, long nr) {
    const uint32_t flags = nr == NR_unlinkat ? (uint32_t)ARG(f, 2) : nr == NR_rmdir ? AT_REMOVEDIR_ : 0;
    if (flags & ~(uint32_t)AT_REMOVEDIR_) return FALLBACK;
    struct res r;
    if (!owner(e) || guest_path(e, nr != NR_unlinkat ? AT_FDCWD_ : (long)(int)ARG(f, 0),
                                nr != NR_unlinkat ? ARG(f, 0) : ARG(f, 1), 0, &r) != 0 || r.dots)
        return FALLBACK;
    r.unpriv = !may_walk(e);
    const int rs = resolve(e, &r, 0);
    if (rs < 0) return FALLBACK;
    if (rs > 0) return table_unchanged(e) ? -ENOENT_ : FALLBACK;
    const uint32_t type = r.st.mode & S_IFMT_;
    if (flags ? type != S_IFDIR_ || mounted_in(e, r.g, r.gn) : type != S_IFREG_ && type != S_IFLNK_) return FALLBACK;
    const char* const at = r.hp;
    struct kstat gs = r.st, lo;
    guest_meta(e, r.g, (uint32_t)r.gn, &gs);
    uint32_t uid, gid, idx = 0;
    if (may_change_dir(e, &r, &gs, &uid, &gid) != 0 || r.hp != at) return FALLBACK;
    if (r.hp == r.up && low_leaf(e, &r, &lo) != -ENOENT_)
        return FALLBACK;
    /* a file that is mounted somewhere stays (the supervisor's keep_mounted) */
    if (exc_has(e, lx_ig_hash(r.hp, (uint32_t)r.hn) ^ LX_IG_MNT_SALT)) return FALLBACK;
    struct pend p;
    const int tell = flags || r.m->kind == LX_IG_MNT_BIND || on_record(e, r.g, (uint32_t)r.gn) || name_pending(e, &r.st, &p);
    if (!table_unchanged(e)) return FALLBACK;
    struct lx_ig_name* const m = tell ? name_take(e, &r, flags ? LX_IG_NAME_NODIR : LX_IG_NAME_GONE, 0, 0, LX_IG_OWN_HOST_MODE, &idx) : 0;
    long rc = -1;
    if (m || !tell) rc = sys(e, NR_unlinkat, AT_FDCWD_, (long)r.hp, flags, 0);
    if (flags && rc == 0) __atomic_fetch_add(&e->s->dirs_gone, 1, __ATOMIC_ACQ_REL);
    /* (a file with other names is still what it was under those) */
    if (!flags && r.st.nlink != 1) r.st.dev = r.st.ino = 0;
    name_done(m, idx, rc == 0 ? &r.st : 0);
    return rc == 0 ? 0 : FALLBACK;
}

/* Another name for a file: rename (`moves`) and link. Both names in the layer
   written to, of one mount, and the file a regular one. The supervisor hears
   of the two in two slots of names[] that follow each other; until it has,
   the file's owner and mode go by its inode as for one just made. */
RARE static long another_name(const struct env* e, long d1, uint64_t p1, long d2, uint64_t p2, uint32_t flags, int moves) {
    if (flags & ~(moves ? 1u /*NOREPLACE*/ : 0u)) return FALLBACK;
    if (!owner(e) || e->t->host_owners) return FALLBACK;
    struct res a, b;
    if (guest_path(e, d1, p1, 0, &a) != 0 || guest_path(e, d2, p2, 0, &b) != 0 || a.dots || b.dots) return FALLBACK;
    a.unpriv = b.unpriv = !may_walk(e);
    if (resolve(e, &a, 0) != 0 || (a.st.mode & S_IFMT_) != S_IFREG_) return FALLBACK;
    const int rs = resolve(e, &b, 0);
    if (rs < 0 || a.m != b.m) return FALLBACK;
    if (rs > 0 && b.dir_gone) return table_unchanged(e) ? -ENOENT_ : FALLBACK;
    if (rs == 0) {
        if (!moves || flags) return table_unchanged(e) ? -EEXIST_ : FALLBACK;
        /* (two names of one file: neither goes) */
        if ((b.st.mode & S_IFMT_) != S_IFREG_ || (a.st.dev == b.st.dev && a.st.ino == b.st.ino)) return FALLBACK;
    }
    struct kstat as = a.st, bs = b.st, lo;
    guest_meta(e, a.g, a.gn, &as);
    if (rs == 0) guest_meta(e, b.g, b.gn, &bs);
    const struct pend p = {as.uid, as.gid, (as.mode ^ a.st.mode) & 07777u ? as.mode & 07777u : LX_IG_OWN_HOST_MODE};
    const char* const at = a.hp;
    uint32_t uid, gid, w;
    if (may_change_dir(e, &b, rs == 0 ? &bs : 0, &uid, &gid) != 0) return FALLBACK;
    if (moves) {
        if (may_change_dir(e, &a, &as, &uid, &gid) != 0 || a.hp != at) return FALLBACK;
        /* one the image has as well leaves a whiteout, the supervisor's to make */
        if (a.hp == a.up && low_leaf(e, &a, &lo) != -ENOENT_)
            return FALLBACK;
    } else {
        if (a.gn >= LX_IG_FD_PATH || (a.hp != a.up && a.m->kind != LX_IG_MNT_BIND)) return FALLBACK;
        /* fs.protected_hardlinks: of a file of one's own it asks nothing */
        if (a.unpriv && as.uid != uid) return FALLBACK;
    }
    /* a file that is mounted somewhere stays */
    if (exc_has(e, lx_ig_hash(a.hp, (uint32_t)a.hn) ^ LX_IG_MNT_SALT) ||
        exc_has(e, lx_ig_hash(b.hp, (uint32_t)b.hn) ^ LX_IG_MNT_SALT)) return FALLBACK;
    if (!table_unchanged(e) || names_reserve(e, 2, &w) != 0) return FALLBACK;
    struct lx_ig_name* const m1 = name_fill(e, w, &a, moves ? LX_IG_NAME_FROM : LX_IG_NAME_OF, &p);
    struct lx_ig_name* const m2 = name_fill(e, w + 1, &b, LX_IG_NAME_TO, &p);
    /* (for the supervisor to go by, should this be killed here) */
    m2->dev = a.st.dev;
    m2->ino = a.st.ino;
    long rc;
    if (moves && !flags) rc = sys(e, NR_renameat, AT_FDCWD_, (long)a.hp, AT_FDCWD_, (long)b.hp);
    else rc = sys_flags(e, moves ? NR_renameat2 : NR_linkat, AT_FDCWD_, (long)a.hp, AT_FDCWD_, (long)b.hp, flags);
    /* the file that had the name is gone with it, unless it has another */
    if (!moves || rs != 0 || b.st.nlink != 1) b.st.dev = b.st.ino = 0;
    name_done(m2, (w + 1) << 2, rc == 0 ? &a.st : 0);
    name_done(m1, w << 2, rc == 0 ? &b.st : 0);
    if (rc != 0) return FALLBACK;
    if (moves) __atomic_fetch_add(&e->s->moved, 1, __ATOMIC_ACQ_REL);
    return 0;
}
RARE static long do_rename(const struct env* e, const uint64_t* f, long nr) {
    if (nr == NR_rename) return another_name(e, AT_FDCWD_, ARG(f, 0), AT_FDCWD_, ARG(f, 1), 0, 1);
    return another_name(e, (long)(int)ARG(f, 0), ARG(f, 1), (long)(int)ARG(f, 2), ARG(f, 3), nr == NR_renameat2 ? (uint32_t)ARG(f, 4) : 0, 1);
}
RARE static long do_link(const struct env* e, const uint64_t* f, long nr) {
    if (nr == NR_link) return another_name(e, AT_FDCWD_, ARG(f, 0), AT_FDCWD_, ARG(f, 1), 0, 0);
    return another_name(e, (long)(int)ARG(f, 0), ARG(f, 1), (long)(int)ARG(f, 2), ARG(f, 3), (uint32_t)ARG(f, 4), 0);
}

/* fchmod of a file in the layer written to, to a mode the host's copy can
   carry itself: then nothing goes on record. */
/* What asking for a file's ACL said (acl_key() in abi/syscall.hpp). Its mask
   goes with the mode: a chmod of such a file is the supervisor's to do. */
static const char acl_key[] = "user.linuxity.system.posix_acl_access";
static int has_acl(long r) { return r != -ENODATA_ && r != -ENOTSUP_; }

RARE static long do_fchmod(const struct env* e, uint64_t* f) {
    const long fd = (long)(int)ARG(f, 0);
    const uint32_t mode = (uint32_t)ARG(f, 1);
    struct lx_ig_fd ent;
    struct kstat st;
    if ((mode & 07000u) || (mode & 0600u) != 0600u) return FALLBACK;
    struct pend p;
    if (fd_host(e, fd, &ent, &st) != 0 || (ent.flags & LX_IG_FD_COPY) || (st.mode & S_IFMT_) != S_IFREG_ ||
        (st.mode & 07000u) || ent.len == 0 || ent.len >= LX_IG_FD_PATH || fd_current(e, fd, &ent, &st) != 0)
        return FALLBACK;
    if (!(ent.flags & LX_IG_FD_UPPER)) {
        const struct lx_ig_mount* m = deepest(e, ent.path, ent.len);
        if (!m || m->kind != LX_IG_MNT_BIND) return FALLBACK;
    }
    const uint64_t h = lx_ig_hash(ent.path, ent.len);
    if (exc_has(e, h) || exc_has(e, h ^ LX_IG_LEAF_SALT) || on_record(e, ent.path, ent.len) == 2) return FALLBACK;
    if (name_pending(e, &st, &p) && p.mode != LX_IG_OWN_HOST_MODE) return FALLBACK;
    if (!may_walk(e)) {
        guest_meta(e, ent.path, ent.len, &st);
        if (caller_fsuid(e, 0) != (long)st.uid) return FALLBACK;
    }
    if (has_acl(sys(e, NR_fgetxattr, fd, (long)acl_key, 0, 0)) || !table_unchanged(e)) return FALLBACK;
    return sys(e, NR_fchmod, fd, (long)(mode & 0777u), 0, 0) == 0 ? 0 : FALLBACK;
}

/* fchown to the owner the file has already, and is shown with: what tar, cp -a
   and every package manager do as root for each file they make. There is
   nothing to put on record, only a set-id bit would go. */
/* chmod of a file by name, which tar, dpkg and install do to all they unpack:
   as fchmod, once the name has led to the file. */
RARE static long do_chmod(const struct env* e, uint64_t* f, long nr) {
    const int at = nr != NR_chmod;
    const uint32_t mode = (uint32_t)ARG(f, at ? 2 : 1);
    if ((nr == NR_fchmodat2 && (uint32_t)ARG(f, 3)) || (mode & 07000u) || (mode & 0600u) != 0600u) return FALLBACK;
    struct res r;
    struct pend p;
    if (!owner(e) || guest_path(e, at ? (long)(int)ARG(f, 0) : AT_FDCWD_, ARG(f, at ? 1 : 0), 0, &r) != 0) return FALLBACK;
    r.unpriv = !may_walk(e);
    const int rs = resolve(e, &r, 1);
    if (rs > 0) return table_unchanged(e) ? -ENOENT_ : FALLBACK;
    if (rs < 0 || r.dots || (r.st.mode & S_IFMT_) != S_IFREG_ || (r.st.mode & 07000u) || r.gn >= LX_IG_FD_PATH ||
        (r.hp != r.up && r.m->kind != LX_IG_MNT_BIND)) return FALLBACK;
    if (on_record(e, r.g, r.gn) == 2 || (name_pending(e, &r.st, &p) && p.mode != LX_IG_OWN_HOST_MODE)) return FALLBACK;
    if (r.unpriv) {
        guest_meta(e, r.g, r.gn, &r.st);
        if (caller_fsuid(e, 0) != (long)r.st.uid) return FALLBACK;
    }
    if (has_acl(sys(e, NR_lgetxattr, (long)r.hp, (long)acl_key, 0, 0)) || !table_unchanged(e)) return FALLBACK;
    return sys(e, NR_fchmodat, AT_FDCWD_, (long)r.hp, (long)(mode & 0777u), 0) == 0 ? 0 : FALLBACK;
}

RARE static long do_symlink(const struct env* e, uint64_t* f, long nr) {
    const int at = nr == NR_symlinkat;
    struct res r;
    struct kstat st;
    char first;
    uint32_t uid, gid, idx = 0;
    if (lx_ig_copy(&first, (const void*)ARG(f, 0), 1) != 0 || !first) return FALLBACK;
    if (!owner(e) || guest_path(e, at ? (long)(int)ARG(f, 1) : AT_FDCWD_, ARG(f, at ? 2 : 1), 0, &r) != 0 || r.dots) return FALLBACK;
    r.unpriv = !may_walk(e);
    if (resolve(e, &r, 0) <= 0 || r.dir_gone || may_change_dir(e, &r, 0, &uid, &gid) != 0) return FALLBACK;
    const int tell = uid || gid || r.m->kind == LX_IG_MNT_BIND || on_record(e, r.g, (uint32_t)r.gn);
    if (!table_unchanged(e)) return FALLBACK;
    struct lx_ig_name* const m = tell ? name_take(e, &r, LX_IG_NAME_MADE, uid, gid, LX_IG_OWN_HOST_MODE, &idx) : 0;
    const int made = (m || !tell) && sys(e, NR_symlinkat, (long)ARG(f, 0), AT_FDCWD_, (long)r.hp, 0) == 0;
    const int seen = made && m && sys(e, NR_newfstatat, AT_FDCWD_, (long)r.hp, (long)&st, AT_SYMLINK_NOFOLLOW_) == 0;
    name_done(m, idx, seen ? &st : 0);
    return made ? 0 : FALLBACK;
}

RARE static long do_fchown(const struct env* e, uint64_t* f) {
    const long fd = (long)(int)ARG(f, 0);
    const uint32_t uid = (uint32_t)ARG(f, 1), gid = (uint32_t)ARG(f, 2);
    struct lx_ig_fd ent;
    struct kstat st;
    if (fd_host(e, fd, &ent, &st) != 0 || (ent.flags & LX_IG_FD_COPY) ||
        ((st.mode & S_IFMT_) != S_IFREG_ && (st.mode & S_IFMT_) != S_IFDIR_) ||
        ent.len == 0 || ent.len >= LX_IG_FD_PATH || fd_current(e, fd, &ent, &st) != 0)
        return FALLBACK;
    const uint64_t h = lx_ig_hash(ent.path, ent.len);
    if (exc_has(e, h) || exc_has(e, h ^ LX_IG_LEAF_SALT)) return FALLBACK;
    guest_meta(e, ent.path, ent.len, &st);
    if ((uid != ~0u && uid != st.uid) || (gid != ~0u && gid != st.gid) || (st.mode & 06000u)) return FALLBACK;
    if (caller_fsuid(e, 0) != (long)st.uid) return FALLBACK;
    const long fl = sys(e, NR_fcntl, fd, 3 /*F_GETFL*/, 0, 0);
    if (fl < 0 || (fl & O_PATH_) || !table_unchanged(e)) return FALLBACK;
    return 0;
}

/* statfs, of a name that isn't there: libselinux asks for its filesystem as
   every program linked with it starts. */
RARE static long do_statfs(const struct env* e, uint64_t* f) {
    static const char sel[] = "/sys/fs/selinux";
    struct res r;
    if (guest_path(e, AT_FDCWD_, ARG(f, 0), 0, &r) != 0) return FALLBACK;
    if (r.gn == sizeof sel - 1 && (load_acq(&e->t->host_nodes) & LX_IG_NO_SELINUX) && starts_with(r.g, r.gn, sel, r.gn))
        return table_unchanged(e) ? -ENOENT_ : FALLBACK;
    r.unpriv = !may_walk(e);
    return resolve(e, &r, 1) > 0 && table_unchanged(e) ? -ENOENT_ : FALLBACK;
}

/* The entry of an fd that is one of the host's nodes, and its stat. */
static int fd_node(const struct env* e, long fd, struct lx_ig_fd* ent, struct kstat* st) {
    if (fd_read(e, fd, ent) != 0 || ent->kind != LX_IG_FD_NAMED) return -1;
    const uint32_t node = host_node(e, ent->path, ent->len);
    if (!node || sys(e, NR_fstat, fd, (long)st, 0, 0) != 0) return -1;
    return st->dev == ent->dev && st->ino == ent->ino && is_node(node, st) ? 0 : -1;
}

/* open("/dev/null"), as every redirect to it does: the host's node. It is on
   record by its name alone, as when the supervisor opens it. */
RARE static long open_node(const struct env* e, const struct res* r, uint32_t node, long flags, long tg) {
    if (flags & (O_PATH_ | O_DIRECTORY_ | O_EXCL_)) return FALLBACK;
    uint32_t last;
    uint64_t last_h, gh;
    if (exc_walk(e, r->g, r->gn, &last, &last_h, &gh) != 0) return FALLBACK;
    struct evh ev;
    if (!table_unchanged(e) || ev_reserve(e, &ev) != 0) return FALLBACK;
    struct kstat st;
    const int listed = !node_minor[node - 1] && e->t->fs_list[0];
    if (listed && (flags & O_ACCMODE_)) return FALLBACK;
    const long fd = sys(e, NR_openat, AT_FDCWD_, listed ? (long)e->t->fs_list : (long)r->g, flags & ~(long)(O_CREAT_ | O_TRUNC_), 0);
    int ok = fd >= 0 && fd < (long)LX_IG_FDS && sys(e, NR_fstat, fd, (long)&st, 0, 0) == 0 && is_node(node, &st);
    if (ok && r->unpriv && !listed) {
        const long acc = flags & O_ACCMODE_;
        struct kstat gs = st;
        guest_meta(e, r->g, r->gn, &gs);
        ok = caller_may(e, &gs, acc == 0 ? 4 : acc == 1 ? 2 : 6, 0);
    }
    if (!ok || !table_unchanged(e)) {
        if (fd >= 0) sys(e, NR_close, fd, 0, 0, 0);
        ev_commit(e, &ev, tg, LX_IG_EV_NOOP, -1, 0);
        return FALLBACK;
    }
    struct lx_ig_fd ent;
    ent.kind = LX_IG_FD_NAMED;
    ent.ref = 0;
    ent.flags = 0;
    ent.len = (uint16_t)r->gn;
    ent.gen = fd_gen(e);
    ent.dev = st.dev;
    ent.ino = st.ino;
    move(ent.path, r->g, r->gn);
    (void)fd_write(e, fd, &ent);
    ev_commit(e, &ev, tg, LX_IG_EV_OPEN, fd, &ent);
    return fd;
}

/* -- a process's own maps ---------------------------------------------------
   The host's, as ig_guest_maps() and guest_maps() put them for the guest: a
   file by its guest path, a rewritten library as the one it was made from,
   and what linuxity mapped for itself without a name. glibc reads them for
   where the main thread's stack ends, which every Rust program asks as it
   starts. They go in a file without a name, which is then opened to read. */
struct mapout {
    const struct env* e;
    long fd;
    uint32_t n;
    int bad;
    char b[4096];
};
RARE static void out_flush(struct mapout* o) {
    if (o->n && sys(o->e, NR_write, o->fd, (long)o->b, o->n, 0) != (long)o->n) o->bad = 1;
    o->n = 0;
}
RARE static void out_put(struct mapout* o, const char* s, uint32_t n) {
    while (n) {
        uint32_t k = (uint32_t)sizeof o->b - o->n;
        if (k > n) k = n;
        move(o->b + o->n, s, k);
        o->n += k;
        s += k;
        n -= k;
        if (o->n == sizeof o->b) out_flush(o);
    }
}
/* `v` in base 10 or 16, at least `width` digits; how many there are. */
RARE static uint32_t put_number(char* to, uint64_t v, uint32_t base, uint32_t width) {
    char d[24];
    uint32_t n = 0;
    do { const uint32_t c = (uint32_t)(v % base); d[n++] = (char)(c < 10 ? '0' + c : 'a' + c - 10); v /= base; } while (v || n < width);
    for (uint32_t i = 0; i < n; ++i) to[i] = d[n - 1 - i];
    return n;
}
/* The number that starts at s[*at]; *at moves past it. */
RARE static uint64_t get_number(const char* s, uint32_t n, uint32_t* at, uint32_t base) {
    uint64_t v = 0;
    for (; *at < n; ++*at) {
        const char c = s[*at];
        const uint32_t d = c >= '0' && c <= '9' ? (uint32_t)(c - '0') : c >= 'a' && c <= 'f' ? (uint32_t)(c - 'a') + 10 : 99;
        if (d >= base) break;
        v = v * base + d;
    }
    return v;
}
RARE static int host_under(const char* p, uint32_t n, const char* dir, uint32_t dn) {
    return dn && n >= dn && (n == dn || p[dn] == '/') && p[dn - 1] == dir[dn - 1] && starts_with(p, n, dir, dn);
}
/* Host path p[0..n) as the guest calls it (FileNamespace::guest_path_of);
   one that is nowhere in its tree stays as it is. */
RARE static void out_host_path(struct mapout* o, const char* p, uint32_t n) {
    const struct lx_ig_table* t = o->e->t;
    const struct lx_ig_mount* best = 0;
    uint32_t cut = 0;
    for (uint32_t i = 0; i < t->n_mounts && i < LX_IG_MAX_MOUNTS; ++i) {
        const struct lx_ig_mount* m = &t->mounts[i];
        if (m->upper_len > cut && host_under(p, n, m->upper, m->upper_len)) { best = m; cut = m->upper_len; }
        if (m->base_len > cut && host_under(p, n, m->base, m->base_len)) { best = m; cut = m->base_len; }
    }
    if (best && !(best->prefix_len == 1 && n > cut)) out_put(o, best->prefix, best->prefix_len);
    out_put(o, p + cut, n - cut);
}
/* What the rewritten copy at p[0..n), inode number `cino`, is a copy of. */
RARE static int copy_origin(const struct env* e, uint64_t cino, const char* p, uint32_t n, struct lx_ig_subst* out) {
    const uint32_t at = lx_ig_copy_slot(cino);
    for (uint32_t k = 0; k < LX_IG_PROBES; ++k) {
        const uint32_t c = __atomic_load_n(&e->t->copies[(at + k) & (LX_IG_COPIES - 1)], __ATOMIC_ACQUIRE);
        if (c == 0 || c > LX_IG_SUBSTS) return -1;
        const struct lx_ig_subst* s = &e->t->subst[c - 1];
        const uint32_t s1 = load_acq(&s->seq);
        if ((s1 & 1) || s->cino != cino) continue;
        if (s->len != n || !s->olen || s->olen > LX_IG_SUBST_ORIG || !starts_with(p, n, s->path, n)) return -1;
        out->dev = s->dev;
        out->ino = s->ino;
        out->size = s->size;
        out->olen = s->olen;
        move(out->orig, s->orig, s->olen);
        return seq_same(&s->seq, s1) ? 0 : -1;
    }
    return -1;
}
/* One line, l[0..n) without its end: "lo-hi perms off dev ino   name". */
RARE static int out_map(struct mapout* o, const char* l, uint32_t n) {
    static const char nothing[] = "00000000 00:00 0 \n";
    static const char blanks[] = "                                                                          ";
    const struct lx_ig_table* t = o->e->t;
    const uint64_t base = (uint64_t)lx_ig_base();
    uint32_t at = 0, sub = 0, dso = 0;
    const uint64_t lo = get_number(l, n, &at, 16);
    if (at >= n || l[at++] != '-') return -1;
    const uint64_t hi = get_number(l, n, &at, 16);
    const uint32_t off_at = at + 6;
    if (off_at >= n || l[at] != ' ' || l[off_at - 1] != ' ') return -1;
    at = off_at;
    const uint64_t off = get_number(l, n, &at, 16);
    const uint32_t dev_at = at + 1;
    for (at = dev_at; at < n && l[at] != ' '; ++at) {}
    if (++at >= n) return -1;
    const uint64_t ino = get_number(l, n, &at, 10);
    while (at < n && l[at] == ' ') ++at;
    const char* const name = l + at;
    const uint32_t len = n - at;
    const int file = len && name[0] == '/';
    while (sub < sizeof t->stub && t->stub[sub]) ++sub;
    if (file && sub && starts_with(name, len, t->stub, sub)) return 0;   /* the kernel's way in */
    if (lo >= base && hi <= base + LX_IG_REGION_SIZE) {
        out_put(o, l, off_at);
        out_put(o, nothing, sizeof nothing - 1);
        return 0;
    }
    while (dso < sizeof t->dso_dir && t->dso_dir[dso]) ++dso;
    if (!file || !dso || !starts_with(name, len, t->dso_dir, dso)) {
        out_put(o, l, at);
        if (file) out_host_path(o, name, len);
        else out_put(o, name, len);
        out_put(o, "\n", 1);
        return 0;
    }
    struct lx_ig_subst s;
    if (copy_origin(o->e, ino, name, len, &s) != 0) return -1;
    if (off >= (((uint64_t)s.size + 0xfff) & ~0xfffULL)) {   /* the stubs, and their state */
        out_put(o, l, off_at);
        out_put(o, nothing, sizeof nothing - 1);
        return 0;
    }
    char id[64];
    uint32_t k = put_number(id, ((s.dev >> 8) & 0xfff) | ((s.dev >> 32) & 0xfffff000u), 16, 2);
    id[k++] = ':';
    k += put_number(id + k, (s.dev & 0xff) | ((s.dev >> 12) & 0xffffff00u), 16, 2);
    id[k++] = ' ';
    k += put_number(id + k, s.ino, 10, 1);
    id[k++] = ' ';
    out_put(o, l, dev_at);
    out_put(o, id, k);
    if (dev_at + k < 73) out_put(o, blanks, 73 - dev_at - k);
    out_host_path(o, s.orig, s.olen);
    out_put(o, "\n", 1);
    return 0;
}
/* All of them, from the host's file `in` to `to`. */
RARE static int write_maps(const struct env* e, long in, long to) {
    struct mapout o;
    char b[5120];
    uint32_t have = 0;
    o.e = e;
    o.fd = to;
    o.n = 0;
    o.bad = 0;
    for (;;) {
        const long r = sys(e, NR_read, in, (long)(b + have), (long)(sizeof b - have), 0);
        if (r < 0) return -1;
        if (r == 0) break;
        have += (uint32_t)r;
        uint32_t from = 0;
        for (uint32_t i = 0; i < have; ++i)
            if (b[i] == '\n') {
                if (out_map(&o, b + from, i - from) != 0) return -1;
                from = i + 1;
            }
        for (uint32_t i = from; i < have; ++i) *(volatile char*)&b[i - from] = b[i];
        have -= from;
        if (have == sizeof b) return -1;
    }
    out_flush(&o);
    return have || o.bad ? -1 : 0;
}
/* Is it that file? By "self" or the caller's own number. */
static int own_maps(const struct env* e, const struct res* r) {
    char me[32];
    if (r->gn < 11 || r->gn > 24 || !starts_with(r->g, (uint32_t)r->gn, "/proc/", 6) || !starts_with(r->g + r->gn - 5, 5, "/maps", 5))
        return 0;
    if (!(load_acq(&e->t->host_nodes) & LX_IG_OWN_MAPS) || load_acq(&e->t->pid_ns) || !load_acq(&e->p->ids_ok))
        return 0;
    if (r->gn == 15 && starts_with(r->g + 6, 4, "self", 4)) return 1;
    const uint32_t n = put_number(me, (uint64_t)e->p->pid, 10, 1);
    return (uint32_t)r->gn == 11 + n && starts_with(r->g + 6, n, me, n);
}
RARE static long open_maps(const struct env* e, const struct res* r, long flags, long tg) {
    static const char maps[] = "/proc/self/maps";
    if (flags & ~(long)(O_CLOEXEC_ | O_LARGEFILE_ | O_NOCTTY_ | O_NOFOLLOW_ | O_NONBLOCK_)) return FALLBACK;
    uint32_t last;
    uint64_t last_h, gh;
    if (exc_walk(e, r->g, r->gn, &last, &last_h, &gh) != 0) return FALLBACK;
    struct evh ev;
    if (!table_unchanged(e) || ev_reserve(e, &ev) != 0) return FALLBACK;
    /* The first number free is the one the guest is to get. In memory: a file
       without a name costs a third of a millisecond on a phone's storage. */
    static const char label[] = "maps";
    const long fd = sys(e, NR_memfd_create, (long)label, 3 /*MFD_CLOEXEC | MFD_ALLOW_SEALING*/, 0, 0);
    const long in = fd >= 0 ? sys(e, NR_openat, AT_FDCWD_, (long)maps, O_CLOEXEC_, 0) : -1;
    int ok = in >= 0 && fd < (long)LX_IG_FDS && write_maps(e, in, fd) == 0;
    if (in >= 0) sys(e, NR_close, in, 0, 0, 0);
    struct kstat st;
    uint32_t ref = LX_IG_REF_OWN;
    if (ok) {
        char again[32];
        move(again, "/proc/self/fd/", 14);
        again[14 + put_number(again + 14, (uint64_t)fd, 10, 1)] = 0;
        const long ro = sys(e, NR_openat, AT_FDCWD_, (long)again, (flags & (O_LARGEFILE_ | O_NONBLOCK_)) | O_CLOEXEC_, 0);
        if (ro >= 0) {
            ok = sys(e, NR_dup3, ro, fd, flags & O_CLOEXEC_, 0) == fd;
            sys(e, NR_close, ro, 0, 0, 0);
        } else {
            /* Android opens none a second time: this one then, closed to writing */
            ref = LX_IG_REF_MEM;
            ok = sys(e, NR_fcntl, fd, 1033 /*F_ADD_SEALS*/, 15 /*all four*/, 0) == 0 &&
                 sys(e, NR_lseek, fd, 0, 0, 0) == 0 &&
                 sys(e, NR_fcntl, fd, 4 /*F_SETFL*/, flags & O_NONBLOCK_, 0) == 0 &&
                 sys(e, NR_fcntl, fd, 2 /*F_SETFD*/, (flags & O_CLOEXEC_) != 0, 0) == 0;
        }
        ok = ok && sys(e, NR_fstat, fd, (long)&st, 0, 0) == 0;
    }
    if (!ok || !table_unchanged(e)) {
        if (fd >= 0) sys(e, NR_close, fd, 0, 0, 0);
        ev_commit(e, &ev, tg, LX_IG_EV_NOOP, -1, 0);
        return FALLBACK;
    }
    struct lx_ig_fd ent;
    ent.kind = LX_IG_FD_NAMED;
    ent.ref = ref;
    ent.flags = 0;
    ent.gen = fd_gen(e);
    ent.dev = st.dev;
    ent.ino = st.ino;
    move(ent.path, "/proc/", 6);
    uint32_t n = 6 + put_number(ent.path + 6, (uint64_t)e->p->pid, 10, 1);
    move(ent.path + n, "/maps", 5);
    ent.len = (uint16_t)(n + 5);
    (void)fd_write(e, fd, &ent);
    ev_commit(e, &ev, tg, LX_IG_EV_OPEN, fd, &ent);
    return fd;
}

static long do_open(const struct env* e, uint64_t* f, long nr, unsigned site) {
    long dirfd = AT_FDCWD_;
    uint64_t path_ptr;
    long flags;
    if (nr == NR_open) { path_ptr = ARG(f, 0); flags = (long)(int)ARG(f, 1); }
    else { dirfd = (long)(int)ARG(f, 0); path_ptr = ARG(f, 1); flags = (long)(int)ARG(f, 2); }
    /* opens that make nothing and touch no terminal */
    const long ok = O_NOCTTY_ | O_NONBLOCK_ | O_DIRECTORY_ | O_NOFOLLOW_ | O_LARGEFILE_ | O_CLOEXEC_ | O_PATH_;
    /* for writing, a file that is there and in a layer that is written to (the
       upper, or a mount's only one: read-only mounts are not in the table): no
       copy to make first, and nothing to put on record */
    const long acc = flags & O_ACCMODE_;
    const int wr = acc == 1 || acc == 2;
    if (wr) {
        if (flags & (~(ok | O_CREAT_ | O_EXCL_ | O_TRUNC_ | O_APPEND_ | O_ACCMODE_) | O_PATH_ | O_DIRECTORY_)) return FALLBACK;
    } else if (acc != 0 || (flags & ~ok))
        return FALLBACK;
    const long tg = owner(e);
    if (!tg) return FALLBACK;
    struct res r;
    if (guest_path(e, dirfd, path_ptr, 0, &r) != 0) return FALLBACK;
    r.unpriv = !may_walk(e);
    /* the fd is on record under the path it was opened by, links and all,
       as the supervisor keeps it */
    if (r.gn >= LX_IG_FD_PATH) return FALLBACK;
    { const uint32_t node = host_node(e, r.g, r.gn);
      if (node) return open_node(e, &r, node, flags, tg); }
    if (!wr && own_maps(e, &r)) return open_maps(e, &r, flags, tg);
    char asked[LX_IG_FD_PATH];
    const uint32_t asked_n = (uint32_t)r.gn;
    move(asked, r.g, asked_n);
    { const int rs = resolve(e, &r, !(flags & O_NOFOLLOW_)); if (rs < 0) return FALLBACK;
      /* (no directory to make it in: git asks so before it makes one) */
      if (rs > 0 && (flags & O_CREAT_) && !r.dir_gone) return create(e, &r, flags, (uint32_t)(nr == NR_open ? ARG(f, 2) : ARG(f, 3)), tg);
      if (rs > 0) return table_unchanged(e) ? -ENOENT_ : FALLBACK; }
    const uint32_t type = r.st.mode & S_IFMT_;
    if (flags & O_EXCL_) return FALLBACK;                        /* taken, or no O_CREAT */
    if (type != S_IFREG_ && type != S_IFDIR_) return FALLBACK;   /* links, fifos, devices */
    if (wr) {
        if (type != S_IFREG_ || (r.hp != r.up && r.m->kind != LX_IG_MNT_BIND)) return FALLBACK;
        /* a write takes set-id bits away, and those are kept on record */
        struct kstat gs = r.st;
        guest_meta(e, r.g, (uint32_t)r.gn, &gs);
        if ((gs.mode | r.st.mode) & 06000u) return FALLBACK;
        /* O_TRUNC can't be taken back: judge the table before as well */
        if (!table_unchanged(e)) return FALLBACK;
    }
    /* for anyone but root: only what its mode lets this caller read */
    if (r.unpriv && !(flags & O_PATH_)) {
        struct kstat gs = r.st;
        guest_meta(e, r.g, (uint32_t)r.gn, &gs);
        if (!caller_may(e, &gs, acc == 0 ? 4 : acc == 1 ? 2 : 6, 0)) return FALLBACK;
    }
    if ((flags & O_DIRECTORY_) && type != S_IFDIR_) return FALLBACK;
    /* the supervisor would first give itself rwx on such a dir */
    if (type == S_IFDIR_ && (r.st.mode & 0700u) != 0700u && !(flags & O_PATH_)) return FALLBACK;
    /* what the loader opens it maps: a library linuxity rewrote goes in as
       the rewritten copy (same code, its syscall sites calling in here) */
    const char* target = r.hp;
    uint64_t want_dev = r.st.dev, want_ino = r.st.ino;
    char copy[LX_IG_SUBST_PATH];
    if ((site & LX_IG_SITE_LOADER) && type == S_IFREG_ && !(flags & O_PATH_) && lib_name(r.g, r.gn)) {
        const int s = subst_find(e, &r.st, copy, &want_dev, &want_ino);
        if (s < 0) return FALLBACK;   /* the supervisor finds or makes it */
        if (s > 0) target = copy;
        else { want_dev = r.st.dev; want_ino = r.st.ino; }
    }
    struct evh ev;
    if (ev_reserve(e, &ev) != 0) return FALLBACK;
    /* O_NOFOLLOW: the leaf was not a link; if it became one, don't follow */
    const long fd = sys(e, NR_openat, AT_FDCWD_, (long)target, (flags & ~(long)O_CREAT_) | O_NOFOLLOW_, 0);
    if (fd < 0) { ev_commit(e, &ev, tg, LX_IG_EV_NOOP, -1, 0); return FALLBACK; }
    /* Another file under the name since? Then it goes on record as the one
       asked for, which every reader of the record finds it isn't: those are
       told by the supervisor. But what is judged here and nowhere else (who
       may read it, a library's copy) is about this very file. */
    struct kstat fs;
    if (fd >= (long)LX_IG_FDS || !table_unchanged(e) ||
        ((r.unpriv || target == copy) && (sys(e, NR_fstat, fd, (long)&fs, 0, 0) != 0 ||
                                          fs.dev != want_dev || fs.ino != want_ino))) {
        sys(e, NR_close, fd, 0, 0, 0);
        ev_commit(e, &ev, tg, LX_IG_EV_NOOP, -1, 0);
        return FALLBACK;
    }
    struct lx_ig_fd ent;
    ent.kind = LX_IG_FD_HOST;
    uint32_t k = r.gn == asked_n ? 0 : asked_n + 1;
    while (k < asked_n && r.g[k] == asked[k]) ++k;
    ent.ref = k == asked_n && target != copy ? judge(e, &r) : 0;
    ent.flags = type == S_IFDIR_ ? LX_IG_FD_DIR : 0;
    if (r.hp == r.up) ent.flags |= LX_IG_FD_UPPER;
    if (target == copy) ent.flags |= LX_IG_FD_COPY;
    /* a directory on a plain bind mount lists natively from the start */
    if (type == S_IFDIR_ && r.m->kind == LX_IG_MNT_BIND) ent.flags |= LX_IG_FD_NATIVE;
    ent.len = (uint16_t)asked_n;
    ent.gen = fd_gen(e);
    ent.dev = want_dev;
    ent.ino = want_ino;
    move(ent.path, asked, asked_n);
    (void)fd_write(e, fd, &ent);
    ev_commit(e, &ev, tg, LX_IG_EV_OPEN, fd, &ent);
    return fd;
}

/* An entry with a path on record (a host file or dir, or one the supervisor
   only has a name for) that still describes the real fd. */
static int fd_same(const struct env* e, long fd, struct lx_ig_fd* ent, struct kstat* st) {
    if (fd_read(e, fd, ent) != 0 || (ent->kind != LX_IG_FD_HOST && ent->kind != LX_IG_FD_NAMED)) return -1;
    if (sys(e, NR_fstat, fd, (long)st, 0, 0) != 0) return -1;
    if (st->dev != ent->dev || st->ino != ent->ino) return -1;
    return 0;
}

/* F_GETFL. Only a file of open_maps's that is open for more than it says is
   not the kernel's to answer. */
static long do_getfl(const struct env* e, const uint64_t* f) {
    struct lx_ig_fd ent;
    struct kstat st;
    const long fd = (long)(int)ARG(f, 0);
    const long fl = sys(e, NR_fcntl, fd, 3, 0, 0);
    if (fl < 0 || fd >= (long)LX_IG_FDS || e->fds[fd].ref != LX_IG_REF_MEM) return fl;
    return fd_same(e, fd, &ent, &st) == 0 && ent.kind == LX_IG_FD_NAMED && ent.ref == LX_IG_REF_MEM ? fl & ~(long)O_ACCMODE_ : fl;
}

static long do_close(const struct env* e, uint64_t* f) {
    const long fd = (long)(int)ARG(f, 0);
    struct lx_ig_fd ent;
    if (fd_read(e, fd, &ent) != 0) return FALLBACK;
    if (fd_plain(e, fd, &ent)) {
        /* a pipe, a socket: the supervisor keeps nothing for it */
        if (!owner(e)) return FALLBACK;
        return sys(e, NR_close, fd, 0, 0, 0);
    }
    const long tg = owner(e);
    if (!tg) return FALLBACK;
    /* (whatever the number is by now, the record goes with it) */
    if (ent.kind != LX_IG_FD_HOST && ent.kind != LX_IG_FD_NAMED) return FALLBACK;
    struct evh ev;
    if (ev_reserve(e, &ev) != 0) return FALLBACK;
    /* clear first: once the kernel frees the number, another thread's open
       may get it and its entry must not be wiped by ours */
    ev.at = fd_clear(e, fd);
    /* the slot may already be another fd's: union_alloc took it once the
       entry above was cleared */
    if ((ent.flags & LX_IG_FD_UNION) && ent.ref && ent.ref <= LX_IG_UNIONS) {
        int32_t mine = (int32_t)fd + 1;
        __atomic_compare_exchange_n(&e->u[ent.ref - 1].fd, &mine, 0, 0, __ATOMIC_RELEASE, __ATOMIC_RELAXED);
    }
    const long rc = sys(e, NR_close, fd, 0, 0, 0);
    ev_commit(e, &ev, tg, LX_IG_EV_CLOSE, fd, 0);
    return rc;
}

/* dup, dup2, dup3, fcntl(F_DUPFD*). The new fd is to the supervisor what
   the old one is: the same path on record (an OPEN event carries it), or
   nothing. Whatever the number it lands on was before is gone. */
static long do_dup(const struct env* e, uint64_t* f, long nr) {
    const long src = (long)(int)ARG(f, 0);
    long target = -1;
    if (nr == NR_fcntl) {
        const long cmd = (long)(int)ARG(f, 1);
        if (cmd != F_DUPFD_ && cmd != F_DUPFD_CLOEXEC_) return FALLBACK;
        if ((long)(int)ARG(f, 2) < 0 || (long)(int)ARG(f, 2) >= (long)LX_IG_FDS) return FALLBACK;
    } else if (nr == NR_dup2 || nr == NR_dup3) {
        target = (long)(int)ARG(f, 1);
        if (target < 0 || target >= (long)LX_IG_FDS) return FALLBACK;
    }
    struct lx_ig_fd ent;
    if (fd_read(e, src, &ent) != 0) return FALLBACK;
    const long tg = owner(e);
    if (!tg) return FALLBACK;
    struct evh ev;
    if (fd_plain(e, src, &ent)) {
        struct lx_ig_fd te;
        if (target >= 0) {
            if (fd_read(e, target, &te) != 0) return FALLBACK;
            if (fd_plain(e, target, &te)) return sys(e, nr, src, (long)ARG(f, 1), (long)ARG(f, 2), 0);
            /* the target's record goes with what it was */
            if ((te.kind != LX_IG_FD_HOST && te.kind != LX_IG_FD_NAMED) ||
                (te.flags & (LX_IG_FD_STREAM | LX_IG_FD_UNION)))
                return FALLBACK;
            if (ev_reserve(e, &ev) != 0) return FALLBACK;
            ev.at = fd_clear(e, target);
            const long rc = sys(e, nr, src, (long)ARG(f, 1), (long)ARG(f, 2), 0);
            if (rc < 0) {
                /* nothing happened (a bad src): the target is what it was */
                fd_restore(e, target, &te);
                ev_commit(e, &ev, tg, LX_IG_EV_NOOP, -1, 0);
                return rc;
            }
            ev_commit(e, &ev, tg, LX_IG_EV_CLOSE, target, 0);
            return rc;
        }
        if (ev_reserve(e, &ev) != 0) return FALLBACK;
        const long fd = sys(e, nr, src, (long)ARG(f, 1), (long)ARG(f, 2), 0);
        if (fd < 0) { ev_commit(e, &ev, tg, LX_IG_EV_NOOP, -1, 0); return fd; }
        if (fd >= (long)LX_IG_FDS) {
            sys(e, NR_close, fd, 0, 0, 0);
            ev_commit(e, &ev, tg, LX_IG_EV_NOOP, -1, 0);
            return FALLBACK;
        }
        if (fd_read(e, fd, &te) == 0 && fd_plain(e, fd, &te)) {
            ev_commit(e, &ev, tg, LX_IG_EV_NOOP, -1, 0);
            return fd;
        }
        /* the number still has a record (of an fd closed where nobody
           saw): have the supervisor drop it */
        ev.at = fd_clear(e, fd);
        ev_commit(e, &ev, tg, LX_IG_EV_CLOSE, fd, 0);
        return fd;
    }
    /* the supervisor's merged listing restarts on a dup, and the blob's is
       handed to the supervisor first: leave it the call */
    if (ent.flags & (LX_IG_FD_STREAM | LX_IG_FD_UNION)) return FALLBACK;
    struct kstat st;
    if (target == src && nr == NR_dup2)   /* no change, if it is open */
        return fd_same(e, src, &ent, &st) != 0 ? FALLBACK : src;
    if (ent.kind != LX_IG_FD_HOST && ent.kind != LX_IG_FD_NAMED) return FALLBACK;
    /* onto one that is the supervisor's to close (a file on a FUSE mount, whose
       contents go to its daemon then) */
    struct lx_ig_fd over;
    if (target >= 0 && target != src &&
        (fd_read(e, target, &over) != 0 || (over.kind == LX_IG_FD_NONE && !fd_plain(e, target, &over))))
        return FALLBACK;
    if (ev_reserve(e, &ev) != 0) return FALLBACK;
    const long fd = sys(e, nr, src, (long)ARG(f, 1), (long)ARG(f, 2), 0);
    if (fd < 0) { ev_commit(e, &ev, tg, LX_IG_EV_NOOP, -1, 0); return fd; }
    if (fd >= (long)LX_IG_FDS) {
        /* can't record it: undo, and let the supervisor do it */
        sys(e, NR_close, fd, 0, 0, 0);
        ev_commit(e, &ev, tg, LX_IG_EV_NOOP, -1, 0);
        return FALLBACK;
    }
    ent.flags &= (uint8_t)~LX_IG_FD_BYSUP;
    (void)fd_write(e, fd, &ent);
    ev_commit(e, &ev, tg, LX_IG_EV_OPEN, fd, &ent);
    return fd;
}

/* Decide how a host directory fd is listed: natively when the guest dir is
   exactly one host dir (one layer, nothing removed in it), else by the
   supervisor's merged listing. 1 native, 0 merged, -1 can't tell. */
/* Decide how a host directory fd is listed: natively when the guest dir is
   exactly one host dir (one layer, nothing removed in it); by the blob's
   own merge when it is an upper and a lower dir and the fd is the upper;
   else by the supervisor. 1 native, 2 blob merge (lower in r->lo, its
   stat in *lst), 0 supervisor, -1 can't tell. */
static int list_natively(const struct env* e, const struct lx_ig_fd* ent, const struct kstat* fst,
                         struct res* r, struct kstat* lst) {
    if (ent->gen != fd_gen(e)) return -1;
    move(r->g, ent->path, ent->len);
    r->g[ent->len] = 0;
    r->gn = ent->len;
    r->dir_check = 0;
    if (layers(e, r, 0) != 0) return -1;
    if (r->m->kind == LX_IG_MNT_BIND) return 1;
    /* the mount's root holds our journals in its upper; a dir with a
       removed name in it needs the names filtered */
    if (r->gn == r->m->prefix_len) return 0;
    if (exc_has(e, lx_ig_hash(r->g, r->gn) ^ LX_IG_WO_DIR_SALT)) return 0;
    /* its parent isn't in the upper, so nor is it: what is open is the lower
       copy, and there is no second layer */
    if (r->no_upper && !(ent->flags & LX_IG_FD_UPPER)) {
        lst->dev = lst->ino = 0;
        return table_unchanged(e) ? 2 : -1;
    }
    struct kstat us;
    const long ru = sys(e, NR_newfstatat, AT_FDCWD_, (long)r->up, (long)&us, AT_SYMLINK_NOFOLLOW_);
    const long rl = sys(e, NR_newfstatat, AT_FDCWD_, (long)r->lo, (long)lst, AT_SYMLINK_NOFOLLOW_);
    if ((ru != 0 && ru != -ENOENT_) || (rl != 0 && rl != -ENOENT_)) return -1;
    const int up_dir = ru == 0 && (us.mode & S_IFMT_) == S_IFDIR_;
    const int lo_dir = rl == 0 && (lst->mode & S_IFMT_) == S_IFDIR_;
    /* the supervisor lists every overlay dir through its union (its own
       ".", ".." and cookies), so the blob does too; the fd is the upper
       copy if there is one, else the lower and there is no second layer */
    if (up_dir) {
        if (us.dev != fst->dev || us.ino != fst->ino || r->lon >= (int)LX_IG_HOST_MAX) return 0;
        if (!lo_dir) lst->ino = 0;
        return table_unchanged(e) ? 2 : -1;
    }
    if (lo_dir) {
        if (lst->dev != fst->dev || lst->ino != fst->ino) return -1;
        lst->ino = 0;
        return table_unchanged(e) ? 2 : -1;
    }
    return -1;
}

/* -- merged listings ---------------------------------------------------------
   The same entries, order, d_ino, d_type and d_off cookies as the
   supervisor's overlay_dir_union + getdents64: "." and ".." (inodes 1 and
   2), the upper dir's names in its own order, then the lower's that the
   upper doesn't have; our journals hidden; types folded to dir, symlink
   or regular. A cookie is the byte count up to and including the entry,
   so the supervisor can take over at any of them. */

struct kdirent {   /* struct linux_dirent64 */
    uint64_t ino;
    int64_t  off;
    uint16_t reclen;
    uint8_t  type;
    char     name[];
};
#define DT_DIR_ 4
#define DT_REG_ 8
#define DT_LNK_ 10

static uint32_t reclen_of(uint32_t namelen) { return (19u + namelen + 1u + 7u) & ~7u; }

static int hidden_name(const char* n) {
    /* One flat NUL-separated table, no pointers: an array of pointers to
       the names needs a runtime relocation, and GCC on aarch64 hoisted
       exactly that into .data -- which this blob has no room for (the
       Linux/aarch64 build failed to link). */
    static const char names[] =
        ".linuxity-meta\0.linuxity-links\0.linuxity-whiteout\0.linuxity-meta.ok\0";
    for (const char* x = names; *x; ) {
        const char* y = n;
        while (*x && *x == *y) { ++x; ++y; }
        if (!*x && !*y) return 1;
        while (*x) ++x;
        ++x;                                   /* the next name */
    }
    return 0;
}
static int dot_or_dotdot(const char* n) { return n[0] == '.' && (!n[1] || (n[1] == '.' && !n[2])); }

static void bloom_bits(const char* n, uint32_t* a, uint32_t* b) {
    uint32_t len = 0;
    while (n[len]) ++len;
    const uint64_t h = lx_ig_hash(n, len);
    *a = (uint32_t)h & (LX_IG_BLOOM_BYTES * 8 - 1);
    *b = (uint32_t)(h >> 32) & (LX_IG_BLOOM_BYTES * 8 - 1);
}
static void bloom_add(struct lx_ig_union* u, const char* n) {
    uint32_t a, b;
    bloom_bits(n, &a, &b);
    u->bloom[a >> 3] |= (uint8_t)(1u << (a & 7));
    u->bloom[b >> 3] |= (uint8_t)(1u << (b & 7));
}
static int bloom_may(const struct lx_ig_union* u, const char* n) {
    uint32_t a, b;
    bloom_bits(n, &a, &b);
    return (u->bloom[a >> 3] & (1u << (a & 7))) && (u->bloom[b >> 3] & (1u << (b & 7)));
}

/* merge_dir's type rule: a host d_type of dir, symlink or regular stands;
   anything else is lstat'ed (and its inode taken from that), and folded. */
static uint8_t fold_type(const struct env* e, long dirfd, const struct kdirent* d, uint64_t* ino) {
    if (d->type == DT_DIR_ || d->type == DT_LNK_ || d->type == DT_REG_) return d->type;
    struct kstat st;
    if (sys(e, NR_newfstatat, dirfd, (long)d->name, (long)&st, AT_SYMLINK_NOFOLLOW_) != 0) return DT_REG_;
    *ino = st.ino;
    const uint32_t t = st.mode & S_IFMT_;
    return t == S_IFLNK_ ? DT_LNK_ : t == S_IFDIR_ ? DT_DIR_ : DT_REG_;
}

/* One call's worth of state, copied in from the slot and back out only if
   the whole call worked (so a failed call leaves the slot where it was). */
struct ucur {
    uint32_t phase;
    uint64_t pos, cum;
    int64_t ukoff, lkoff;
    uint64_t out;       /* bytes written to the caller this call */
    uint64_t cap;       /* 0: count only (lseek), else the buffer size */
    uint64_t target;    /* count only: stop at the first entry starting here */
    uint64_t buf;
    int full;
};

/* Hand out one entry. 1 emitted (or counted), 0 stop (buffer full or the
   target reached), -1 fault. */
static int emit(struct ucur* c, const char* name, uint64_t ino, uint8_t type) {
    uint32_t nl = 0;
    while (name[nl]) ++nl;
    const uint32_t rl = reclen_of(nl);
    if (!c->cap) {
        if (c->cum >= c->target) return 0;
    } else if (c->out + rl > c->cap) {
        c->full = 1;
        return 0;
    }
    if (c->cap) {
        struct { struct kdirent d; char n[264]; } rec;
        zero(&rec, rl);
        rec.d.ino = ino ? ino : c->pos + 1;
        rec.d.off = (int64_t)(c->cum + rl);
        rec.d.reclen = (uint16_t)rl;
        rec.d.type = type;
        move(rec.d.name, name, nl);
        if (lx_ig_copy((void*)(c->buf + c->out), &rec, rl) != 0) return -1;
        c->out += rl;
    }
    c->cum += rl;
    c->pos += 1;
    return 1;
}

/* Walk the merged listing from where c stands until the buffer is full,
   the target is reached, or the end. 0 ok, -1 fault, -2 can't (fall back). */
static int union_walk(const struct env* e, struct lx_ig_union* u, long fd, struct ucur* c) {
    char scratch[16384] __attribute__((aligned(8)));
    int stop = 0;
    while (!stop && c->phase < 4) {
        if (c->phase < 2) {
            const int k = emit(c, c->phase == 0 ? "." : "..", 0, DT_DIR_);
            if (k < 0) return -1;
            if (k == 0) break;
            c->phase++;
            continue;
        }
        /* a layer: the guest's own fd for the first, a short-lived one for
           the lower (the guest never sees it outside this call); a dir in
           one layer only has no second phase */
        if (c->phase == 3 && u->lino == 0) { c->phase = 4; break; }
        long dfd = fd;
        int64_t* koff = c->phase == 2 ? &c->ukoff : &c->lkoff;
        if (c->phase == 3) {
            dfd = sys(e, NR_openat, AT_FDCWD_, (long)u->lower, O_DIRECTORY_ | O_CLOEXEC_ | O_NOFOLLOW_, 0);
            if (dfd < 0) return -2;
            struct kstat ls;
            if (sys(e, NR_fstat, dfd, (long)&ls, 0, 0) != 0 || ls.dev != u->ldev || ls.ino != u->lino) {
                sys(e, NR_close, dfd, 0, 0, 0);
                return -2;
            }
        }
        int rc = 0;
        /* What is handed out of a block is fixed up where it is, and goes to
           the caller in one piece: scratch[run..run+run_n). */
        long run = 0, run_n = 0;
        /* (each read leaves off where the next is to go on) */
        if (sys(e, NR_lseek, dfd, *koff, 0 /*SET*/, 0) < 0) rc = -2;
        while (rc == 0) {
            /* no more than there is room for: an entry is as long there as
               here, and what doesn't fit would be read again next time */
            const uint64_t room = c->cap ? c->cap - c->out : sizeof scratch;
            const long n = sys(e, NR_getdents64, dfd, (long)scratch, (long)(room < sizeof scratch ? room : sizeof scratch), 0);
            if (n == -EINVAL_ && c->cap) {
                /* (one the upper has too needs no room: with none handed out yet that matters) */
                if (c->phase == 3 && c->out == 0) { rc = -2; break; }
                c->full = 1;
                stop = 1;
                break;
            }
            if (n < 0) { rc = -2; break; }
            if (n == 0) { c->phase++; break; }
            long at = 0;
            while (at < n) {
                struct kdirent* d = (struct kdirent*)(scratch + at);
                const long here = at;
                const uint32_t rl = d->reclen;
                const int64_t next = d->off;
                at += rl;
                int skip = d->name[0] == '.' && (dot_or_dotdot(d->name) || hidden_name(d->name));
                if (!skip && c->phase == 3 && bloom_may(u, d->name)) {
                    struct kstat st;
                    const long r2 = sys(e, NR_newfstatat, fd, (long)d->name, (long)&st, AT_SYMLINK_NOFOLLOW_);
                    if (r2 != 0 && r2 != -ENOENT_) { rc = -2; goto layer_done; }
                    skip = r2 == 0;   /* the upper has it */
                }
                if (skip) {
                    if (run_n && lx_ig_copy((void*)(c->buf + c->out), scratch + run, (unsigned long)run_n) != 0) { rc = -1; goto layer_done; }
                    c->out += (uint64_t)run_n;
                    run_n = 0;
                    *koff = next;
                    continue;
                }
                if (!c->cap) {
                    if (c->cum >= c->target) { stop = 1; goto layer_done; }
                } else {
                    uint64_t ino = d->ino;
                    d->type = fold_type(e, dfd, d, &ino);
                    d->ino = ino ? ino : c->pos + 1;
                    d->off = (int64_t)(c->cum + rl);
                    /* nothing of ours after the name */
                    char* p = scratch + here;
                    uint32_t k = rl > 27 ? rl - 8 : 19;
                    while (k < rl && p[k]) ++k;
                    while (k < rl) p[k++] = 0;
                    if (!run_n) run = here;
                    run_n += rl;
                }
                c->cum += rl;
                c->pos += 1;
                if (c->phase == 2 && u->lino) bloom_add(u, d->name);
                *koff = next;
            }
            if (run_n && lx_ig_copy((void*)(c->buf + c->out), scratch + run, (unsigned long)run_n) != 0) { rc = -1; break; }
            c->out += (uint64_t)run_n;
            run_n = 0;
        }
    layer_done:
        if (dfd != fd) {
            /* close ours, unless another thread dup2'd over the number */
            struct kstat ls;
            if (dfd != fd && sys(e, NR_fstat, dfd, (long)&ls, 0, 0) == 0 && ls.dev == u->ldev && ls.ino == u->lino)
                sys(e, NR_close, dfd, 0, 0, 0);
        }
        if (rc) return rc;
    }
    return 0;
}

/* The slot serving fd, locked; or 0. */
static struct lx_ig_union* union_lock(const struct env* e, long fd, const struct lx_ig_fd* ent) {
    if (!ent->ref || ent->ref > LX_IG_UNIONS) return 0;
    struct lx_ig_union* u = &e->u[ent->ref - 1];
    for (long spin = 0; spin < 1000000; ++spin) {
        uint32_t z = 0;
        if (__atomic_compare_exchange_n(&u->lock, &z, 1, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            if (__atomic_load_n(&u->fd, __ATOMIC_RELAXED) == (int32_t)fd + 1) return u;
            __atomic_store_n(&u->lock, 0, __ATOMIC_RELEASE);
            return 0;
        }
    }
    return 0;
}
static void union_unlock(struct lx_ig_union* u) { __atomic_store_n(&u->lock, 0, __ATOMIC_RELEASE); }

/* A free slot (or one no fd map entry refers to any more), locked. */
static struct lx_ig_union* union_alloc(const struct env* e, long fd) {
    for (uint32_t i = 0; i < LX_IG_UNIONS; ++i) {
        struct lx_ig_union* u = &e->u[i];
        uint32_t z = 0;
        if (!__atomic_compare_exchange_n(&u->lock, &z, 1, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) continue;
        const int32_t owner_fd = u->fd;
        int stale = owner_fd == 0;
        if (!stale) {
            struct lx_ig_fd o;
            stale = fd_read(e, owner_fd - 1, &o) == 0 &&
                    (!(o.flags & LX_IG_FD_UNION) || o.ref != i + 1);
        }
        if (stale) {
            u->fd = (int32_t)fd + 1;
            return u;
        }
        union_unlock(u);
    }
    return 0;
}

static void ucur_load(struct ucur* c, const struct lx_ig_union* u) {
    c->phase = u->phase; c->pos = u->pos; c->cum = u->cum;
    c->ukoff = u->ukoff; c->lkoff = u->lkoff;
    c->out = 0; c->full = 0;
}
static void ucur_store(struct lx_ig_union* u, const struct ucur* c) {
    u->phase = c->phase; u->pos = c->pos; u->cum = c->cum;
    u->ukoff = c->ukoff; u->lkoff = c->lkoff;
}
static void ucur_rewind(struct ucur* c, struct lx_ig_union* u) {
    c->phase = 0; c->pos = 0; c->cum = 0; c->ukoff = 0; c->lkoff = 0;
    if (u->lino) zero(u->bloom, sizeof u->bloom);   /* (nothing to look up in it without a second layer) */
}

static long union_getdents(const struct env* e, long fd, const struct lx_ig_fd* ent, uint64_t buf, uint64_t cap) {
    struct lx_ig_union* u = union_lock(e, fd, ent);
    if (!u) return FALLBACK;
    struct ucur c;
    ucur_load(&c, u);
    c.cap = cap; c.buf = buf; c.target = 0;
    const int rc = union_walk(e, u, fd, &c);
    long r;
    if (rc == -2) r = FALLBACK;                       /* the supervisor takes over at u->cum */
    else if (rc == -1) r = -14;                       /* EFAULT, nothing consumed */
    else if (c.out == 0 && c.full) r = -EINVAL_;      /* not even one entry fits */
    else { ucur_store(u, &c); r = (long)c.out; }
    union_unlock(u);
    return r;
}

/* lseek on a merged listing: the supervisor's rule (SET or CUR, the first
   entry starting at or after the target). */
static long union_lseek(const struct env* e, long fd, const struct lx_ig_fd* ent, int64_t off, long whence) {
    struct lx_ig_union* u = union_lock(e, fd, ent);
    if (!u) return FALLBACK;
    const int64_t target = whence == 0 ? off : whence == 1 ? (int64_t)u->cum + off : -1;
    long r;
    if (target < 0) {
        r = -EINVAL_;
    } else if ((uint64_t)target == u->cum) {
        r = (long)u->cum;
    } else {
        struct ucur c;
        ucur_load(&c, u);
        /* rewinddir reads the directory afresh, as the supervisor does */
        if ((uint64_t)target < u->cum || target == 0) ucur_rewind(&c, u);
        c.cap = 0; c.target = (uint64_t)target; c.buf = 0;
        /* counting past upper names still has to record them for the dedup */
        const int rc = union_walk(e, u, fd, &c);
        if (rc == 0) { ucur_store(u, &c); r = (long)c.cum; }
        else r = FALLBACK;
    }
    union_unlock(u);
    return r;
}

static long do_getdents(const struct env* e, uint64_t* f) {
    const long fd = (long)(int)ARG(f, 0);
    struct lx_ig_fd ent;
    struct kstat st;
    if (fd_host(e, fd, &ent, &st) != 0 || (ent.flags & LX_IG_FD_STREAM)) return FALLBACK;
    if (!(ent.flags & LX_IG_FD_DIR) || (ent.flags & LX_IG_FD_NATIVE))
        return sys(e, NR_getdents64, fd, (long)ARG(f, 1), (long)ARG(f, 2), 0);
    const long tg = owner(e);
    if (!tg) return FALLBACK;
    if (ent.flags & LX_IG_FD_UNION) return union_getdents(e, fd, &ent, ARG(f, 1), ARG(f, 2));
    /* first read: decide, and tell the supervisor if it is native */
    struct res r;
    struct kstat lst;
    (void)fd_current(e, fd, &ent, &st);   /* (list_natively asks for a current entry) */
    const int how = list_natively(e, &ent, &st, &r, &lst);
    if (how < 0) return FALLBACK;
    if (how == 2) {
        struct lx_ig_union* u = union_alloc(e, fd);
        if (u) {
            struct ucur c;
            move(u->lower, r.lo, (unsigned long)r.lon + 1);
            u->lolen = (uint32_t)r.lon;
            u->ldev = lst.dev;
            u->lino = lst.ino;
            ucur_rewind(&c, u);
            ucur_store(u, &c);
            ent.flags = (uint8_t)((ent.flags | LX_IG_FD_UNION) & ~LX_IG_FD_BYSUP);
            ent.ref = (uint32_t)(u - e->u) + 1;
            (void)fd_write(e, fd, &ent);
            union_unlock(u);
            return union_getdents(e, fd, &ent, ARG(f, 1), ARG(f, 2));
        }
    }
    if (how != 1) {
        ent.flags |= LX_IG_FD_STREAM;
        (void)fd_write(e, fd, &ent);
        return FALLBACK;
    }
    struct evh ev;
    if (ev_reserve(e, &ev) != 0) return FALLBACK;
    ent.flags = (uint8_t)((ent.flags | LX_IG_FD_NATIVE) & ~LX_IG_FD_BYSUP);
    (void)fd_write(e, fd, &ent);
    ev_commit(e, &ev, tg, LX_IG_EV_OPEN, fd, &ent);
    return sys(e, NR_getdents64, fd, (long)ARG(f, 1), (long)ARG(f, 2), 0);
}
RARE static long do_lseek(const struct env* e, uint64_t* f) {
    const long fd = (long)(int)ARG(f, 0);
    struct lx_ig_fd ent;
    struct kstat st;
    if (fd_read(e, fd, &ent) != 0) return FALLBACK;
    /* nothing of the supervisor's on it (a pipe says ESPIPE by itself) */
    if (fd_plain(e, fd, &ent)) {
        if (!owner(e)) return FALLBACK;
        return sys(e, NR_lseek, fd, (long)ARG(f, 1), (long)ARG(f, 2), 0);
    }
    if (ent.kind == LX_IG_FD_NAMED) {
        /* a file the supervisor makes up (/proc's) is made anew when it is
           rewound: that one call is its to see */
        if (ARG(f, 1) == 0 && (int)ARG(f, 2) == 0 && !host_node(e, ent.path, ent.len)) return FALLBACK;
        if (fd_same(e, fd, &ent, &st) != 0) return FALLBACK;
        return sys(e, NR_lseek, fd, (long)ARG(f, 1), (long)ARG(f, 2), 0);
    }
    /* a file's cursor is the host's, whichever file it is */
    if (ent.kind == LX_IG_FD_HOST && !(ent.flags & (LX_IG_FD_DIR | LX_IG_FD_UNION | LX_IG_FD_STREAM | LX_IG_FD_CLOSED)))
        return sys(e, NR_lseek, fd, (long)ARG(f, 1), (long)ARG(f, 2), 0);
    if (fd_host(e, fd, &ent, &st) != 0) return FALLBACK;
    if (ent.flags & LX_IG_FD_UNION) {
        if (!owner(e)) return FALLBACK;
        return union_lseek(e, fd, &ent, (int64_t)ARG(f, 1), (long)(int)ARG(f, 2));
    }
    /* a directory's cursor is the supervisor's unless it lists natively */
    if ((ent.flags & LX_IG_FD_DIR) && !(ent.flags & LX_IG_FD_NATIVE)) return FALLBACK;
    return sys(e, NR_lseek, fd, (long)ARG(f, 1), (long)ARG(f, 2), 0);
}

struct ctx { const struct env* e; uint64_t* frame; long nr; unsigned site; };

/* getcwd: the directory the supervisor has on record for this process,
   which it keeps in the table. A directory since removed has no name
   (ENOENT), a buffer too small is ERANGE: the supervisor's order. */
RARE static long do_getcwd(const struct env* e, uint64_t* f) {
    const uint64_t buf = ARG(f, 0), cap = ARG(f, 1);
    const long tg = self(e);
    if (tg <= 0) return FALLBACK;
    const struct lx_ig_cwd* const cw = cwd_slot(e, tg);
    if (!cw) return FALLBACK;
    const uint32_t s1 = load_acq(&cw->seq);
    const uint32_t cl = cw->len;
    if ((s1 & 1) || cl == 0 || cl >= LX_IG_CWD_MAX) return FALLBACK;
    char out[LX_IG_CWD_MAX];
    struct res r;
    move(out, cw->path, cl);
    out[cl] = 0;
    if (!cwd_same(cw, s1, tg)) return FALLBACK;
    if (cap < (uint64_t)cl + 1) return table_unchanged(e) ? -ERANGE_ : FALLBACK;
    move(r.g, out, (unsigned long)cl + 1);
    r.gn = cl;
    r.plain = 0;
    r.dots = 0;
    r.dir_check = 0;
    r.fd_upper = 0;
    r.fd_copy = 0;
    r.unpriv = 0;       /* a process is told where it is whoever may go there */
    const int rs = resolve(e, &r, 1);
    if (rs < 0) return FALLBACK;
    if (rs > 0 || (r.st.mode & S_IFMT_) != S_IFDIR_) return table_unchanged(e) ? -ENOENT_ : FALLBACK;
    if (!table_unchanged(e)) return FALLBACK;
    if (lx_ig_copy((void*)buf, out, (unsigned long)cl + 1) != 0) return FALLBACK;
    return (long)cl + 1;
}

/* chdir, fchdir: the process goes there on the host as well, and its slot of
   the cwd table says so. The supervisor is told to look at the slot; no path
   goes with the event, so one that is read late or twice says nothing old. */
RARE static long do_chdir(const struct env* e, uint64_t* f, long nr) {
    const long tg = owner(e);
    if (!tg) return FALLBACK;
    struct res r;
    const int by_fd = nr == NR_fchdir;
    if (guest_path(e, by_fd ? (long)(int)ARG(f, 0) : AT_FDCWD_, by_fd ? 0 : ARG(f, 0), by_fd, &r) != (by_fd ? 2 : 0) || r.fd_copy)
        return FALLBACK;
    const int root = may_walk(e);
    r.unpriv = !by_fd && !root;
    const int rs = resolve(e, &r, 1);
    if (rs < 0) return FALLBACK;
    if (rs > 0) return !by_fd && table_unchanged(e) ? -ENOENT_ : FALLBACK;
    if ((r.st.mode & S_IFMT_) != S_IFDIR_ || r.gn >= LX_IG_CWD_MAX) return FALLBACK;
    if (by_fd && (r.st.dev != r.fst.dev || r.st.ino != r.fst.ino)) return FALLBACK;
    if (!root) {
        struct kstat gs = r.st;
        guest_meta(e, r.g, r.gn, &gs);
        if (!caller_may(e, &gs, 1, 0)) return FALLBACK;
    }
    struct lx_ig_cwd* const cw = cwd_slot(e, tg);
    if (!cw || load_acq(&cw->shared)) return FALLBACK;
    struct evh ev;
    if (ev_reserve(e, &ev) != 0) return FALLBACK;
    uint32_t s = load_acq(&cw->seq);
    int went = 0;
    /* (odd: another thread is at it) */
    if (!(s & 1) && __atomic_compare_exchange_n(&cw->seq, &s, s + 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
        went = sys(e, NR_chdir, (long)r.hp, 0, 0, 0) == 0 && table_unchanged(e);
        if (went) {
            cw->len = r.gn;
            move(cw->path, r.g, r.gn);
        }
        __atomic_store_n(&cw->seq, s + 2, __ATOMIC_RELEASE);
    }
    ev_commit(e, &ev, tg, went ? LX_IG_EV_CHDIR : LX_IG_EV_NOOP, went ? 0 : -1, 0);
    return went ? 0 : FALLBACK;   /* (there on the host only: the supervisor does it over) */
}

/* pread at offset 0 is the supervisor's to see, for a file it writes anew
   each time it is read from the start (/proc's). A host file is the host's. */
RARE static long do_pread0(const struct env* e, uint64_t* f) {
    const long fd = (long)(int)ARG(f, 0);
    struct lx_ig_fd ent;
    struct kstat st;
    if (fd_host(e, fd, &ent, &st) != 0 || (st.mode & S_IFMT_) != S_IFREG_) return FALLBACK;
    return sys(e, NR_pread64, fd, (long)ARG(f, 1), (long)ARG(f, 2), 0);
}

/* A process reading a limit of its own (every libc does, for the stack's, as
   a program starts): the host's answer, unless the supervisor keeps one. */
RARE static long do_getlimit(const struct env* e, uint64_t* f) {
    const uint32_t res = (uint32_t)ARG(f, 1);
    const uint32_t own = load_acq(&e->p->own_limits);
    if (!(own & LX_IG_LIMITS_KNOWN) || res >= 16 || ((own >> res) & 1)) return FALLBACK;
    return sys(e, NR_prlimit64, 0, (long)res, 0, (long)ARG(f, 3));
}

static long do_gettid(const struct env* e);
/* Which CPUs the caller may run on (Rust's start-up asks, by its own id, and
   nproc): what the kernel has for it, of those the guest is told of. One alone
   may be the supervisor's doing (runtime/linux/colocate.hpp): then it is what
   everyone has, while nobody chose for themselves (table.cpus). */
RARE static long do_getaffinity(const struct env* e, const uint64_t* f) {
    uint64_t m[LX_IG_CPU_WORDS];
    const int32_t who = (int32_t)ARG(f, 0);
    if (who < 0 || (who != 0 && do_gettid(e) != who)) return FALLBACK;
    const uint32_t n = load_acq(&e->t->n_cpus);
    if (n == 0 || n > sizeof m * 8) return FALLBACK;
    const uint64_t bytes = (n + 63) / 64 * 8, cap = (uint32_t)ARG(f, 1);
    if (cap < bytes || cap % 8) return FALLBACK;
    zero(m, sizeof m);
    if (sys(e, NR_sched_getaffinity, 0, sizeof m, (long)m, 0) <= 0) return FALLBACK;
    uint64_t rest = 0, any = 0;
    int one = 0;
    for (uint32_t i = 0; i < LX_IG_CPU_WORDS; ++i)
        if (m[i]) { one = !rest && !(m[i] & (m[i] - 1)); rest |= m[i]; }
    for (uint32_t i = 0; i < bytes / 8; ++i) {
        if (one) m[i] = __atomic_load_n(&e->t->cpus[i], __ATOMIC_ACQUIRE);
        if (i == n / 64) m[i] &= ((uint64_t)1 << (n % 64)) - 1;
        any |= m[i];
    }
    if (!any || lx_ig_copy((void*)ARG(f, 2), m, bytes) != 0) return FALLBACK;
    return (long)bytes;
}

/* Is it a terminal, and how is it set (TCGETS, or TCGETS2: glibc 2.42's, which
   Android's rules for apps don't know, so it is always asked the older way
   and the two speeds added, as the supervisor does it: widen_termios in
   runtime/trap.hpp); how large it is; whose turn it is there. */
RARE static long tty_settings(const struct env* e, long fd, uint32_t req, uint64_t to) {
    static const uint32_t speeds[2][16] = {
        {0, 50, 75, 110, 134, 150, 200, 300, 600, 1200, 1800, 2400, 4800, 9600, 19200, 38400},
        {0, 57600, 115200, 230400, 460800, 500000, 576000, 921600, 1000000, 1152000, 1500000, 2000000, 2500000, 3000000, 3500000, 4000000}};
    uint32_t t[16];
    const uint32_t old = load_acq(&e->t->tty_req[0]);   /* TCGETS */
    if (sys(e, NR_ioctl, fd, old, (long)t, 0) != 0) return FALLBACK;
    const uint32_t code = t[2] & 0x100f;
    t[9] = t[10] = speeds[code >> 12][code & 15];
    return lx_ig_copy((void*)to, t, req == old ? 36 : 44) == 0 ? 0 : FALLBACK;
}
static long do_ioctl(const struct env* e, uint64_t* f) {
    struct lx_ig_fd ent;
    struct kstat st;
    const long fd = (long)(int)ARG(f, 0);
    const uint32_t req = (uint32_t)ARG(f, 1);
    if (req == load_acq(&e->t->winsz_req)) {
        /* bash asks after every command: any other file's to answer */
        if (sys(e, NR_fstat, fd, (long)&st, 0, 0) != 0) return FALLBACK;
        if ((st.mode & S_IFMT_) == S_IFREG_) return -ENOTTY_;
        return sys(e, NR_ioctl, fd, (long)ARG(f, 1), (long)ARG(f, 2), 0);
    }
    if (fd_node(e, fd, &ent, &st) == 0) return -ENOTTY_;
    if (sys(e, NR_fstat, fd, (long)&st, 0, 0) != 0) return FALLBACK;
    if (is_pts(&st)) return req == TIOCGPGRP_ ? FALLBACK : tty_settings(e, fd, req, ARG(f, 2));
    const uint32_t type = st.mode & S_IFMT_;
    if (type != S_IFREG_ && type != S_IFIFO_ && type != S_IFSOCK_) return FALLBACK;
    /* (one opened by its path alone is no file to ask) */
    const long fl = sys(e, NR_fcntl, fd, 3 /*F_GETFL*/, 0, 0);
    return fl < 0 || (fl & O_PATH_) ? FALLBACK : -ENOTTY_;
}

/* bash asks who is at the other end of its input, which is a socket when rshd
   started it. What isn't one says so without the supervisor. */
RARE static long do_sockname(const struct env* e, const uint64_t* f, long nr) {
    const long r = sys(e, nr, (long)(int)ARG(f, 0), 0, 0, 0);
    return r == -ENOTSOCK_ || r == -EBADF_ ? r : FALLBACK;
}

RARE static long do_uname(const struct env* e, const uint64_t* f) {
    char u[LX_IG_UTS];
    if (!e->t->uts_ok || !ARG(f, 0)) return FALLBACK;
    move(u, e->t->uts, sizeof u);
    return table_unchanged(e) && lx_ig_copy((void*)ARG(f, 0), u, sizeof u) == 0 ? 0 : FALLBACK;
}

/* getresuid and getresgid. */
RARE static long do_getres(const struct env* e, const uint64_t* f, long nr) {
    const struct lx_ig_proc* p = e->p;
    if (!load_acq(&p->ids_ok) || !owner(e)) return FALLBACK;
    const int g = nr == NR_getresgid;
    const uint32_t id[3] = {g ? p->gid : p->uid, g ? p->egid : p->euid, g ? p->sgid : p->suid};
    if (!load_acq(&p->ids_ok)) return FALLBACK;
    for (uint32_t i = 0; i < 3; ++i)
        if (!ARG(f, i) || lx_ig_copy((void*)ARG(f, i), &id[i], 4) != 0) return FALLBACK;
    return 0;
}

static int32_t pid_find(const uint64_t* m, int32_t key);
/* The parent, as the host has it: one that isn't the guest's (linuxity took
   the orphan in) is the supervisor's to name. */
RARE static long do_getppid(const struct env* e) {
    if (load_acq(&e->t->pid_ns)) return FALLBACK;
    const long h = sys(e, NR_getppid, 0, 0, 0, 0);
    const int32_t g = h > 0 ? pid_find(e->s->pids, (int32_t)h) : 0;
    return g > 0 ? g : FALLBACK;
}

/* Who the caller is, as the supervisor last said (it is the only one that
   changes it, and tells before the process runs on). Not for a process
   that shares this memory with another (owner() is 0 then). */
static long do_ident(const struct env* e, long nr) {
    const struct lx_ig_proc* p = e->p;
    if (!load_acq(&p->ids_ok)) return FALLBACK;
    const long tg = owner(e);
    if (!tg) return FALLBACK;
    long r;
    if (nr == NR_getpid) r = p->pid;
    else if (nr == NR_getuid) r = p->uid;
    else if (nr == NR_geteuid) r = p->euid;
    else if (nr == NR_getgid) r = p->gid;
    else r = p->egid;
    if (!load_acq(&p->ids_ok)) return FALLBACK;
    return r;
}

/* set_tid_address: the kernel is to know, whichever thread asks: one that is
   detached has it forget the word (0) before its stack goes, which would be
   written to when the thread is gone, whoever has that memory by then. */
static long do_set_tid(const struct env* e, const uint64_t* f) {
    const long g = do_gettid(e);
    if (g > 0) (void)sys(e, NR_set_tid_address, (long)ARG(f, 0), 0, 0, 0);
    return g > 0 ? g : FALLBACK;
}
static long work(void* arg) {
    const struct ctx* c = (const struct ctx*)arg;
    const struct env* e = c->e;
    const long nr = c->nr;
    const uint32_t off = e->t->off_ops;
    long r;
    if (nr == NR_getpgid || nr == NR_getsid) {
        /* A pid above every one the supervisor has given out is nobody's,
           in any pid namespace (a namespace's own numbers are no higher).
           A program looking for its children's groups asks about each
           number up to pid_max. */
        const uint32_t top = load_acq(&e->t->pid_top);
        const long pid = (long)(int)ARG(c->frame, 0);
        r = (off & (1u << 20)) || top == 0 || pid <= (long)top ? FALLBACK : -ESRCH_;
    } else if (nr == NR_stat || nr == NR_lstat || nr == NR_fstat || nr == NR_newfstatat || nr == NR_statx)
        r = off & 1 ? FALLBACK : do_stat(e, c->frame, nr);
    else if (nr == NR_readlink || nr == NR_readlinkat)
        r = off & 2 ? FALLBACK : do_readlink(e, c->frame, nr);
    else if (nr == NR_getxattr || nr == NR_lgetxattr || nr == NR_listxattr || nr == NR_llistxattr)
        r = off & 4 ? FALLBACK : do_xattr(e, c->frame, nr);
    else if (nr == NR_access || nr == NR_faccessat || nr == NR_faccessat2)
        r = off & 8 ? FALLBACK : do_access(e, c->frame, nr);
    else if (nr == NR_open || nr == NR_openat)
        r = off & 16 ? FALLBACK : do_open(e, c->frame, nr, c->site);
    else if (nr == NR_close)
        r = off & 32 ? FALLBACK : do_close(e, c->frame);
    else if (nr == NR_fcntl && (long)(int)ARG(c->frame, 1) == 3)
        r = do_getfl(e, c->frame);
    else if (nr == NR_dup || nr == NR_dup2 || nr == NR_dup3 || nr == NR_fcntl)
        r = off & 64 ? FALLBACK : do_dup(e, c->frame, nr);
    else if (nr == NR_getdents64)
        r = off & 128 || ((off >> 28 & 1) && load_acq(&e->p->ev_wr) % 4 == 0) ? FALLBACK : do_getdents(e, c->frame);
    else if (nr == NR_lseek)
        r = off & 256 ? FALLBACK : do_lseek(e, c->frame);
    else if (nr == NR_getpid || nr == NR_getuid || nr == NR_geteuid || nr == NR_getgid ||
             nr == NR_getegid)
        r = off & 512 ? FALLBACK : do_ident(e, nr);
    else if (nr == NR_set_tid_address)
        r = off & 512 ? FALLBACK : do_set_tid(e, c->frame);
    else if (nr == NR_getcwd)
        r = off & 1024 ? FALLBACK : do_getcwd(e, c->frame);
    else if (nr == NR_chdir || nr == NR_fchdir)
        r = off & (1u << 23) ? FALLBACK : do_chdir(e, c->frame, nr);
    else if (nr == NR_rename || nr == NR_renameat || nr == NR_renameat2)
        r = off & (1u << 26) ? FALLBACK : do_rename(e, c->frame, nr);
    else if (nr == NR_link || nr == NR_linkat)
        r = off & (1u << 26) ? FALLBACK : do_link(e, c->frame, nr);
    else if (nr == NR_ioctl)
        r = off & 2048 ? FALLBACK : do_ioctl(e, c->frame);
    else if (nr == NR_pread64)
        r = off & 4096 ? FALLBACK : do_pread0(e, c->frame);
    else if (nr == NR_prlimit64)
        r = off & 8192 ? FALLBACK : do_getlimit(e, c->frame);
    else if (nr == NR_sched_getaffinity)
        r = off >> 28 & 1 ? FALLBACK : do_getaffinity(e, c->frame);
    else if (nr == NR_mkdir || nr == NR_mkdirat)
        r = off & 32768 ? FALLBACK : do_mkdir(e, c->frame, nr);
    else if (nr == NR_unlink || nr == NR_unlinkat || nr == NR_rmdir)
        r = off & 65536 ? FALLBACK : do_unlink(e, c->frame, nr);
    else if (nr == NR_fchmod)
        r = off & 131072 ? FALLBACK : do_fchmod(e, c->frame);
    else if (nr == NR_chmod || nr == NR_fchmodat || nr == NR_fchmodat2)
        r = off & 131072 ? FALLBACK : do_chmod(e, c->frame, nr);
    else if (nr == NR_symlink || nr == NR_symlinkat)
        r = off & 32768 ? FALLBACK : do_symlink(e, c->frame, nr);
    else if (nr == NR_fchown)   /* (an immutable file: as utimensat, below) */
        r = off & (131072 | 1u << 21) ? FALLBACK : do_fchown(e, c->frame);
    else if (nr == NR_statfs)
        r = off & 1 ? FALLBACK : do_statfs(e, c->frame);
    else if (nr == NR_gettid)
        r = off & 512 ? FALLBACK : do_gettid(e);
    else if (nr == NR_getppid)
        r = off & 512 ? FALLBACK : do_getppid(e);
    else if (nr == NR_getresuid || nr == NR_getresgid)
        r = off & 512 ? FALLBACK : do_getres(e, c->frame, nr);
    else if (nr == NR_uname)
        r = off & 512 ? FALLBACK : do_uname(e, c->frame);
    else if (nr == NR_getsockname || nr == NR_getpeername)
        r = off & 2048 ? FALLBACK : do_sockname(e, c->frame, nr);
    else if (nr == NR_fgetxattr || nr == NR_flistxattr)
        r = off & 262144 ? FALLBACK : do_fxattr(e, c->frame, nr);
    else if (nr == NR_utimensat)   /* on the fd itself: the host's to judge, as the supervisor leaves it
                                      (until some file is immutable: then it is asked, bit 21) */
        r = off & (1u << 21) ? FALLBACK : sys(e, nr, (long)(int)ARG(c->frame, 0), 0, (long)ARG(c->frame, 2), (long)ARG(c->frame, 3));
    else
        r = FALLBACK;
    if (r != FALLBACK) __atomic_fetch_add(&e->s->hits, 1, __ATOMIC_RELAXED);
    return r;
}

/* What `key` is called on the other side of a pid map (stats.pids), or 0. */
static int32_t pid_find(const uint64_t* m, int32_t key) {
    for (uint32_t k = 0; k < LX_IG_PROBES; ++k) {
        const uint64_t v = load_acq64(&m[((uint32_t)key + k) % LX_IG_PIDS]);
        if (v == 0) return 0;
        if (v >> 32 == (uint32_t)key) return (int32_t)(uint32_t)v;
    }
    return 0;
}

/* gettid: a thread's number in the guest, which the supervisor puts down
   before the thread runs. */
static long do_gettid(const struct env* e) {
    if (load_acq(&e->t->pid_ns)) return FALLBACK;
    const long h = sys(e, NR_gettid, 0, 0, 0, 0);
    if (h > 0 && h == owner(e)) return do_ident(e, NR_getpid);
    const int32_t g = pid_find(e->s->pids, (int32_t)h);
    return g > 0 ? g : FALLBACK;
}

/* wait4: the kernel's own, with the pids put in the guest's terms. It may
   block for good, so it runs on the caller's stack and holds nothing: a
   signal handler can run on top of it and even leave by longjmp. */
static long do_wait4(const struct env* e, const uint64_t* f) {
    if ((e->t->off_ops >> 14) & 1) return FALLBACK;
    if (load_acq(&e->p->no_wait) || load_acq(&e->t->pid_ns)) return FALLBACK;
    int32_t who = (int32_t)ARG(f, 0);
    if (who < -1) return FALLBACK;      /* a process group */
    if (who > 0) {
        const int32_t h = pid_find(e->s->gpids, who);
        if (h <= 0 || pid_find(e->s->pids, h) != who) return FALLBACK;
        who = h;
    }
    const long r = lx_ig_wait(who, (long)ARG(f, 1), (long)ARG(f, 2), (long)ARG(f, 3), e->key, &e->p->no_wait);
    if (r == FALLBACK) return r;
    __atomic_fetch_add(&e->s->hits, 1, __ATOMIC_RELAXED);
    if (r <= 0) return r;
    int32_t g = pid_find(e->s->pids, (int32_t)r);
    if (g <= 0) {
        const uint64_t none[2] = {0, 0};
        g = (int32_t)lx_ig_gate(NR_ioctl, -1, LX_IG_PID_CMD, r, 0, none);
        if (g <= 0) return r;
    }
    const uint32_t at = __atomic_fetch_add(&e->s->waited_wr, 1, __ATOMIC_ACQ_REL);
    __atomic_store_n(&e->s->waited[at % LX_IG_WAITED], g, __ATOMIC_RELEASE);
    return g;
}

/* A process signalling itself, or one of its threads another: nobody else is
   concerned and nobody may forbid it. On the caller's stack, like wait4: the
   signal is there before the call returns. One that stops or continues the
   process, the supervisor keeps count of. */
RARE static long do_kill(const struct env* e, const uint64_t* f, long nr) {
    enum { KILL_ = 9, CONT_ = 18, STOP_ = 19 };
    if ((e->t->off_ops >> 24) & 1) return FALLBACK;
    if (load_acq(&e->t->pid_ns) || !load_acq(&e->p->ids_ok)) return FALLBACK;
    const int32_t me = e->p->pid, sig = (int32_t)ARG(f, nr == NR_tgkill ? 2 : 1);
    const long tg = owner(e);
    if (!tg || sig < 0 || sig > 64 || sig == KILL_ || sig == CONT_ || sig == STOP_) return FALLBACK;
    int32_t to = (int32_t)ARG(f, 0);
    if (nr != NR_tkill && to != me) return FALLBACK;
    long r;
    if (nr == NR_kill) {
        r = sys(e, NR_kill, tg, sig, 0, 0);
    } else {
        if (nr == NR_tgkill) to = (int32_t)ARG(f, 1);
        const int32_t h = to == me ? (int32_t)tg : pid_find(e->s->gpids, to);
        if (h <= 0 || (to != me && pid_find(e->s->pids, h) != to)) return FALLBACK;
        r = sys(e, NR_tgkill, tg, h, sig, 0);   /* (ESRCH: no thread of ours) */
    }
    if (r != 0) return FALLBACK;
    __atomic_fetch_add(&e->s->hits, 1, __ATOMIC_RELAXED);
    return 0;
}

/* mmap of memory both shared and writable: from the first one on the task
   stops as it exits (exit_stop in ptrace_trap.hpp), and the supervisor needs
   to see no more of them. The key doesn't fit in where it goes otherwise, so
   half of it is in what the kernel doesn't look at of prot and flags. */
RARE static long do_mmap(const struct env* e, const uint64_t* f) {
    if (((e->t->off_ops >> 27) & 1) || (ARG(f, 3) & 0x2000 /*MAP_LOCKED*/) || !load_acq(&e->p->exit_told)) return FALLBACK;
    const uint64_t last[2] = {ARG(f, 4), ARG(f, 5)}, k = e->key[0];
    return lx_ig_gate(NR_mmap, (long)ARG(f, 0), (long)ARG(f, 1), (long)((uint32_t)ARG(f, 2) | k << 32),
                      (long)((uint32_t)ARG(f, 3) | (k >> 32) << 32), last);
}

/* fork, and clone() where it means that. The supervisor hears of the child
   from the kernel, before either of the two goes on: by then the child's
   process page says who it is and the pid map has it, so neither has to
   stop to be told. What the kernel would write of the child's host pid (and
   arm64 takes the address for it where our key goes) is done here instead.
   On the caller's stack, like wait4: the child comes back on its copy. */
enum { VM_ = 0x00000100, VFORK_ = 0x00004000, CHILD_CLEARTID = 0x00200000, CHILD_SETTID = 0x01000000, SIGCHLD_ = 17 };
static int can_clone(const struct env* e) {
    /* RLIMIT_NPROC (6) counts the guest's processes, when it is set */
    const uint32_t own = load_acq(&e->p->own_limits);
    return load_acq(&e->t->fork_ok) && !load_acq(&e->t->pid_ns) && load_acq(&e->p->ids_ok) &&
           (own & LX_IG_LIMITS_KNOWN) && !((own >> 6) & 1) && owner(e);
}
static int can_fork(const struct env* e) { return !load_acq(&e->p->no_wait) && can_clone(e); }
/* The guest's number for the child the kernel calls h. */
static long child_pid(const struct env* e, long h) {
    const uint64_t none[2] = {0, 0};
    const int32_t g = pid_find(e->s->pids, (int32_t)h);
    return g > 0 ? g : lx_ig_gate(NR_ioctl, -1, LX_IG_PID_CMD, h, 0, none);
}
static long do_fork(const struct env* e, const uint64_t* f, long nr) {
    const uint64_t flags = nr == NR_fork ? SIGCHLD_ : ARG(f, 0);
    if ((e->t->off_ops >> 19) & 1) return FALLBACK;
    if ((flags & ~(uint64_t)(CHILD_CLEARTID | CHILD_SETTID)) != SIGCHLD_ || (nr != NR_fork && ARG(f, 1) != 0)) return FALLBACK;
    if (!can_fork(e)) return FALLBACK;
#if defined(__aarch64__)
    int* const ctid = (int*)ARG(f, 4);
#else
    int* const ctid = nr == NR_fork ? 0 : (int*)ARG(f, 3);
#endif
    const uint64_t none[2] = {0, 0};
    const long r = sys(e, NR_clone, SIGCHLD_, 0, 0, 0);
    if (r < 0) return FALLBACK;
    __atomic_fetch_add(&e->s->hits, 1, __ATOMIC_RELAXED);
    if (r > 0) return child_pid(e, r);
    if (flags & CHILD_SETTID) {
        /* asked for, where the supervisor couldn't say */
        const int me = load_acq(&e->p->ids_ok) ? e->p->pid : (int)lx_ig_gate(NR_gettid, 0, 0, 0, 0, none);
        (void)lx_ig_copy(ctid, &me, sizeof me);
    }
    if (flags & CHILD_CLEARTID) (void)sys(e, NR_set_tid_address, (long)ctid, 0, 0, 0);
    return 0;
}

/* Calls this blob has anything to say about. A patched site can be shared
   by many syscalls (glibc's cancellable wrapper serves read and write too),
   so the rest leave before any work. */
static int wanted(long nr, const uint64_t* f) {
    if (nr == NR_mmap) return (ARG(f, 3) & 1 /*MAP_SHARED*/) && (ARG(f, 2) & 2 /*PROT_WRITE*/);
    if (nr == NR_fcntl) {
        const long cmd = (long)(int)ARG(f, 1);
        return cmd == F_DUPFD_ || cmd == F_DUPFD_CLOEXEC_ || cmd == 3 /*F_GETFL*/;
    }
    if (nr == NR_pread64) return ARG(f, 3) == 0;   /* the others don't trap */
    if (nr == NR_prlimit64) return (int)ARG(f, 0) == 0 && ARG(f, 2) == 0;
    if (nr == NR_utimensat) return ARG(f, 1) == 0 && (int)ARG(f, 0) >= 0;
    if (nr == NR_getpgid || nr == NR_getsid) {
        const struct lx_ig_table* t = (const struct lx_ig_table*)(lx_ig_base() + LX_IG_TABLE_OFF);
        const uint32_t top = load_acq(&t->pid_top);
        return top != 0 && (int)ARG(f, 0) > 0 && (uint32_t)(int)ARG(f, 0) > top;
    }
    if (nr == NR_ioctl) {
        /* only "is it a terminal", by the numbers the supervisor names */
        const struct lx_ig_table* t = (const struct lx_ig_table*)(lx_ig_base() + LX_IG_TABLE_OFF);
        const uint32_t req = (uint32_t)ARG(f, 1);
        return req != 0 && (req == load_acq(&t->tty_req[0]) || req == load_acq(&t->tty_req[1]) || req == load_acq(&t->winsz_req) || req == TIOCGPGRP_);
    }
    return nr == NR_stat || nr == NR_lstat || nr == NR_fstat || nr == NR_newfstatat ||
           nr == NR_statx || nr == NR_readlink || nr == NR_readlinkat ||
           nr == NR_getxattr || nr == NR_lgetxattr || nr == NR_listxattr || nr == NR_llistxattr ||
           nr == NR_access || nr == NR_faccessat || nr == NR_faccessat2 ||
           nr == NR_open || nr == NR_openat || nr == NR_close ||
           nr == NR_dup || nr == NR_dup2 || nr == NR_dup3 ||
           nr == NR_getdents64 || nr == NR_lseek ||
           nr == NR_getpid || nr == NR_getuid || nr == NR_geteuid || nr == NR_getgid ||
           nr == NR_getegid || nr == NR_set_tid_address || nr == NR_getcwd || nr == NR_wait4 ||
           nr == NR_chdir || nr == NR_fchdir || nr == NR_rename || nr == NR_renameat || nr == NR_renameat2 || nr == NR_link || nr == NR_linkat ||
           nr == NR_kill || nr == NR_tkill || nr == NR_tgkill ||
           nr == NR_mkdir || nr == NR_mkdirat || nr == NR_unlink || nr == NR_unlinkat || nr == NR_rmdir || nr == NR_fchmod || nr == NR_fchown || nr == NR_statfs || nr == NR_gettid ||
           nr == NR_fgetxattr || nr == NR_flistxattr || nr == NR_fork ||
           nr == NR_set_robust_list || nr == NR_rseq || nr == NR_sched_getaffinity ||
           nr == NR_getppid || nr == NR_getresuid || nr == NR_getresgid || nr == NR_uname ||
           nr == NR_getsockname || nr == NR_getpeername ||
           nr == NR_chmod || nr == NR_fchmodat || nr == NR_fchmodat2 || nr == NR_symlink || nr == NR_symlinkat;
}

/* Where things are. 0: nothing is to be answered here now. */
static int find_env(struct env* e) {
    char* base = lx_ig_base();
    e->t = (const struct lx_ig_table*)(base + LX_IG_TABLE_OFF);
    e->p = (struct lx_ig_proc*)(base + LX_IG_PROC_OFF);
    e->fds = (struct lx_ig_fd*)(base + LX_IG_FDMAP_OFF);
    e->u = (struct lx_ig_union*)(base + LX_IG_UNION_OFF);
    e->s = (struct lx_ig_stats*)(base + LX_IG_STATS_OFF);
    e->key = e->t->key;
    if (e->t->magic != LX_IG_MAGIC || !load_acq(&e->t->enabled) || e->p->disabled) return 0;
    e->seq = load_acq(&e->t->seq);
    e->moved = load_acq(&e->s->moved);
    return !(e->seq & 1);
}

/* The logs the supervisor reads at its next stop are about full. */
static int logs_full(const struct env* e) {
    return load_acq(&e->s->names_wr) - load_acq(&e->s->names_rd) > LX_IG_NAMES - 3 ||
           load_acq(&e->p->ev_wr) - load_acq(&e->p->ev_rd) > LX_IG_EVENTS - 3;
}

/* One of the private stacks for the thread that was called with `frame`
   (struct lx_ig_crit), or -1. */
static int take_stack(const struct env* e, const uint64_t* frame) {
    for (int i = 0; i < (int)LX_IG_STACKS; ++i) {
        uint64_t* const at = &e->p->crit[i].frame;
        uint64_t nobody = 0;
        if (!__atomic_load_n(at, __ATOMIC_RELAXED) &&
            __atomic_compare_exchange_n(at, &nobody, (uint64_t)frame, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return i;
    }
    return -1;
}
static void give_stack(const struct env* e, struct lx_ig_crit* crit, const uint64_t* frame) {
    uint64_t mine = (uint64_t)frame;
    if (__builtin_expect(!__atomic_compare_exchange_n(&crit->frame, &mine, 0, 0, __ATOMIC_RELEASE, __ATOMIC_RELAXED), 0)) {
        /* signals wait (struct lx_ig_crit) */
        const uint64_t mask = crit->mask;
        __atomic_store_n(&crit->frame, 0, __ATOMIC_RELEASE);
        (void)sys(e, NR_rt_sigprocmask, 2 /*SETMASK*/, (long)&mask, 0, 8);
    }
}

/* vfork, and the clones that mean it (posix_spawn, system(), Python's
   subprocess): the child runs in this memory while the parent waits, on the
   parent's own stack or one it was given. What the parent goes back with (the
   frame and the return address, just below the guest's stack pointer) is what
   such a child writes over first, so that waits on one of the private stacks,
   and neither comes back through C: lx_ig_vfork (entry_*.S) has it from here.
   The offsets are written out there. */
struct kclone_args {
    uint64_t flags, pidfd, child_tid, parent_tid, exit_signal, stack, stack_size, tls, set_tid, set_tid_size, cgroup;
};
#if defined(__x86_64__)
enum { FRAME_LOW = 1, FRAME_WORDS = 10, FRAME_RESULT = 7, FRAME_SKIP = 128, N_CALLEE = 5 };   /* rbx is below the frame we are passed; the red zone */
#else
enum { FRAME_LOW = 0, FRAME_WORDS = 24, FRAME_RESULT = 0, FRAME_SKIP = 0, N_CALLEE = 11 };
#endif
struct lx_fork {
    uint64_t save[24];      /* the frame: FRAME_WORDS of it */
    uint64_t callee[12];    /* what C may have changed since the stub's call */
    uint64_t low, child;    /* where the frame is, and where the child wants it */
    uint64_t nr, a0, a1, key[2];
    struct lx_ig_crit* crit;
    uint64_t* frame;
    struct kclone_args args;
};
_Static_assert(__builtin_offsetof(struct lx_fork, callee) == 192 && __builtin_offsetof(struct lx_fork, low) == 288 &&
               __builtin_offsetof(struct lx_fork, nr) == 304 && __builtin_offsetof(struct lx_fork, key) == 328 &&
               __builtin_offsetof(struct lx_fork, crit) == 344, "entry_*.S");
_Static_assert(sizeof(struct lx_fork) <= 1024, "at the top of a stack");

/* A thread, by clone or clone3: the kernel makes it as asked, and tells the
   supervisor before either of the two goes on. That puts the thread in the
   pid map and its number where the caller wants it (CLONE_PARENT_SETTID).
   What the thread goes back to its stub with is on its own stack before it
   is there, below where that starts, and lx_ig_thread takes it off again:
   nothing is shared from there on. clone's last arguments are where our key
   goes, so that is a clone3 too. */
enum { FS_ = 0x200, FILES_ = 0x400, SIGHAND_ = 0x800, THREAD_ = 0x10000, SYSVSEM_ = 0x40000, SETTLS_ = 0x80000,
       PARENT_SETTID_ = 0x100000, DETACHED_ = 0x400000 };
RARE static long do_thread(const struct env* e, const uint64_t* frame, const uint64_t* callee, struct kclone_args* ca) {
    enum { ALL = VM_ | FS_ | FILES_ | SIGHAND_ | THREAD_, MAY = ALL | SYSVSEM_ | SETTLS_ | PARENT_SETTID_ | CHILD_CLEARTID };
    enum { KEPT = (N_CALLEE + 1) & ~1, ROOM = 4096 };
    if (((e->t->off_ops >> 25) & 1) || !load_acq(&e->t->thread_ok) || !can_clone(e)) return FALLBACK;
    const uint64_t top = ca->stack + ca->stack_size;
    if ((ca->flags & ALL) != ALL || (ca->flags & ~(uint64_t)MAY) || ca->exit_signal || !ca->stack || (top & 15) || top < 2 * ROOM)
        return FALLBACK;
    const uint64_t* const low = frame - FRAME_LOW;
    uint64_t block[KEPT + FRAME_WORDS];
    for (int k = 0; k < KEPT; ++k) block[k] = k < N_CALLEE ? callee[k] : 0;
    for (int k = 0; k < FRAME_WORDS; ++k) block[KEPT + k] = low[k];
    block[KEPT + FRAME_RESULT] = 0;
    const uint64_t at = top - FRAME_SKIP - sizeof block;
    if (lx_ig_copy((void*)at, block, sizeof block) != 0) return FALLBACK;
    ca->stack = at - ROOM;
    ca->stack_size = ROOM;
    const long r = lx_ig_thread(ca, sizeof *ca, e->key);
    if (r <= 0) return FALLBACK;
    __atomic_fetch_add(&e->s->hits, 1, __ATOMIC_RELAXED);
    return child_pid(e, r);
}

long lx_ig_fork(uint64_t* frame, unsigned nr, const uint64_t* callee) {
    struct env e;
    if (!find_env(&e)) return FALLBACK;
    struct kclone_args ca;
    uint64_t flags, stack = 0;
    if ((long)(int)nr == NR_clone3) {
        const uint64_t n = ARG(frame, 1);
        zero(&ca, sizeof ca);
        if (n < 64 || n > sizeof ca || lx_ig_copy(&ca, (const void*)ARG(frame, 0), n) != 0) return FALLBACK;
        if ((ca.flags & 0xff) || ca.exit_signal > 0xff || ca.set_tid || ca.set_tid_size || ca.cgroup ||
            (ca.stack ? ca.stack_size < 1024 : ca.stack_size != 0)) return FALLBACK;
        if (ca.flags & THREAD_) return do_thread(&e, frame, callee, &ca);
        flags = (ca.flags & ~0x100000000ULL /*CLEAR_SIGHAND*/) | ca.exit_signal;
        stack = ca.stack + ca.stack_size;
    } else if ((long)(int)nr == NR_vfork) {
        flags = VM_ | VFORK_ | SIGCHLD_;
    } else {
        flags = ARG(frame, 0);
        stack = ARG(frame, 1);
        if (flags & THREAD_) {
            zero(&ca, sizeof ca);
            ca.flags = flags & ~(uint64_t)(0xff | DETACHED_);   /* (that says nothing, and clone3 won't have it) */
            ca.exit_signal = flags & 0xff;
            ca.stack = stack - 1;
            ca.stack_size = 1;
            ca.parent_tid = ARG(frame, 2);
#if defined(__aarch64__)
            ca.tls = ARG(frame, 3);
            ca.child_tid = ARG(frame, 4);
#else
            ca.child_tid = ARG(frame, 3);
            ca.tls = ARG(frame, 4);
#endif
            return do_thread(&e, frame, callee, &ca);
        }
    }
    if (flags != (VM_ | VFORK_ | SIGCHLD_))
        return (long)(int)nr == NR_clone ? do_fork(&e, frame, NR_clone) : FALLBACK;
    if ((e.t->off_ops & (1u << 22)) || !can_fork(&e)) return FALLBACK;
    const int i = take_stack(&e, frame);
    if (i < 0) return FALLBACK;
    struct lx_fork* const v = (struct lx_fork*)(lx_ig_base() + LX_IG_STACKS_OFF + (uint64_t)(i + 1) * LX_IG_STACK_SIZE - 1024);
    const uint64_t* const low = frame - FRAME_LOW;
    const uint64_t sp = (uint64_t)(low + FRAME_WORDS) + FRAME_SKIP;   /* the guest's, at its call */
    if (stack == sp) stack = 0;   /* glibc's vfork on arm64 says so */
    for (int k = 0; k < FRAME_WORDS; ++k) v->save[k] = low[k];
    for (int k = 0; k < N_CALLEE; ++k) v->callee[k] = callee[k];
    v->low = (uint64_t)low;
    v->child = stack ? stack - (sp - (uint64_t)low) : (uint64_t)low;
    v->crit = &e.p->crit[i];
    v->frame = frame;
    v->key[0] = e.key[0];
    v->key[1] = e.key[1];
    if ((long)(int)nr == NR_clone3) {
        v->args = ca;
        v->nr = NR_clone3;
        v->a0 = (uint64_t)&v->args;
        v->a1 = ARG(frame, 1);
    } else {
        v->nr = NR_clone;
        v->a0 = flags;
        v->a1 = stack;
    }
    lx_ig_vfork(v);
}
/* Back in the parent, its stack as it was. */
long lx_ig_vforked(struct lx_fork* v, long r) {
    struct env e;
    (void)find_env(&e);
    give_stack(&e, v->crit, v->frame);
    if (r < 0) return FALLBACK;     /* (FALLBACK is, too) */
    __atomic_fetch_add(&e.s->hits, 1, __ATOMIC_RELAXED);
    return child_pid(&e, r);
}

/* Runs on the guest's stack: take a private one, work there, and let in what
   signals came meanwhile.
   `site`: what the stub knows of where the call was made (LX_IG_SITE_*). */
static long handle(uint64_t* frame, unsigned nr, unsigned site) {
    if (!wanted((long)(int)nr, frame)) return FALLBACK;
    struct env e;
    if (!find_env(&e)) return FALLBACK;
    if ((long)(int)nr == NR_wait4) return do_wait4(&e, frame);
    if ((long)(int)nr == NR_set_robust_list) return load_acq(&e.t->no_robust_list) ? -ENOSYS_ : FALLBACK;
    if ((long)(int)nr == NR_rseq) return load_acq(&e.t->no_rseq) ? -ENOSYS_ : FALLBACK;
    if ((long)(int)nr == NR_fork) return do_fork(&e, frame, NR_fork);
    if ((long)(int)nr == NR_kill || (long)(int)nr == NR_tkill || (long)(int)nr == NR_tgkill) return do_kill(&e, frame, (long)(int)nr);
    if ((long)(int)nr == NR_mmap) return do_mmap(&e, frame);
    if (__builtin_expect(logs_full(&e), 0)) {
        /* have it read them now, and nothing else: left to a call with no room
           to log what it does, that call would be the supervisor's as well */
        const uint64_t none[2] = {0, 0};
        (void)lx_ig_gate(NR_ioctl, -1, LX_IG_FLUSH_CMD, 0, 0, none);
        if (!find_env(&e)) return FALLBACK;
    }

    /* No signal masking: the supervisor keeps signals off the private stacks
       (struct lx_ig_crit). A thread that finds none free falls back. A fault
       in a guarded copy reaches the supervisor either way. */
    const int i = take_stack(&e, frame);
    if (i < 0) return FALLBACK;
    struct ctx c = {&e, frame, (long)(int)nr, site};
    const long r = lx_ig_on_stack(work, &c, lx_ig_base() + LX_IG_STACKS_OFF + (uint64_t)(i + 1) * LX_IG_STACK_SIZE);
    give_stack(&e, &e.p->crit[i], frame);
    return r;
}

long lx_ig_handle(uint64_t* frame, unsigned nr, unsigned site) {
    const long r = handle(frame, nr, site);
    /* A loader's open left to the supervisor: say whose it is (by the
       pointer it passes), so the supervisor hands it the rewritten copy
       too. Only a region that mapped itself has rewritten callers. */
    if (r == FALLBACK && (site & LX_IG_SITE_LOADER) && ((long)(int)nr == NR_open || (long)(int)nr == NR_openat)) {
        struct lx_ig_proc* p = (struct lx_ig_proc*)(lx_ig_base() + LX_IG_PROC_OFF);
        const uint64_t path = (long)(int)nr == NR_open ? ARG(frame, 0) : ARG(frame, 1);
        __atomic_store_n(&p->loader_open, (uint32_t)path | 1u, __ATOMIC_RELEASE);
    }
    return r;
}
