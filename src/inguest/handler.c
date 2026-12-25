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
#define EACCES_ 13
#define EINVAL_ 22
#define ENOTTY_ 25
#define ERANGE_ 34
#define ENODATA_ 61
#define ENOTSUP_ 95

#define S_IFMT_ 0170000u
#define S_IFLNK_ 0120000u
#define S_IFDIR_ 0040000u
#define S_IFREG_ 0100000u

#define F_DUPFD_ 0
#define F_DUPFD_CLOEXEC_ 1030

#define O_ACCMODE_ 3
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
    NR_rt_sigprocmask = 14, NR_getpid = 39,
    NR_gettid = 186, NR_getuid = 102, NR_geteuid = 107, NR_getgid = 104, NR_getegid = 108,
    NR_set_tid_address = 218, NR_getcwd = 79, NR_ioctl = 16, NR_pread64 = 17,
    NR_prlimit64 = 302,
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
    NR_rt_sigprocmask = 135, NR_getpid = 172,
    NR_gettid = 178, NR_getuid = 174, NR_geteuid = 175, NR_getgid = 176, NR_getegid = 177,
    NR_set_tid_address = 96, NR_getcwd = 17, NR_ioctl = 29, NR_pread64 = 67,
    NR_prlimit64 = 261,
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
long lx_ig_copy(void* dst, const void* src, unsigned long n);
long lx_ig_strcpy(char* dst, const char* src, unsigned long max);
long lx_ig_on_stack(long (*fn)(void*), void* arg, void* top);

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
/* The compiler may turn struct copies into these calls. */
void* memcpy(void* d, const void* s, unsigned long n) {
    volatile char* dc = (volatile char*)d;
    const volatile char* sc = (const volatile char*)s;
    while (n--) *dc++ = *sc++;
    return d;
}
void* memset(void* d, int c, unsigned long n) {
    volatile char* dc = (volatile char*)d;
    while (n--) *dc++ = (char)c;
    return d;
}

#define FNV_INIT 1469598103934665603ULL
static inline uint64_t fnv_step(uint64_t h, unsigned char c) { return (h ^ c) * 1099511628211ULL; }
static inline uint64_t fnv_finish(uint64_t h, uint32_t n) {
    h ^= (uint64_t)n << 56;
    return h ? h : 1;
}

struct env {
    const struct lx_ig_table* t;
    struct lx_ig_proc* p;
    struct lx_ig_fd* fds;
    struct lx_ig_union* u;
    struct lx_ig_dir* vd;
    struct lx_ig_stats* s;
    const uint64_t* key;
    uint32_t seq;   /* table seq at the start of the call */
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

/* 0: not known clean; 1: clean; 2: clean and not in the upper layer */
static int dir_clean(const struct env* e, uint64_t h, uint32_t len) {
    const uint32_t gen = load_acq(&e->t->dir_gen);
    const uint32_t i = (uint32_t)h & (LX_IG_DIR_SLOTS - 1);
    for (uint32_t k = 0; k < LX_IG_PROBES; ++k) {
        const struct lx_ig_dir* d = &e->t->dirs[(i + k) & (LX_IG_DIR_SLOTS - 1)];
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
    for (uint32_t i = 0; i < n; ++i) {
        if (p[i] != '/') continue;
        const char* c = p + i + 1;
        const uint32_t left = n - i - 1;
        if (left == 0 || c[0] == '/') return 0;
        if (c[0] == '.' && (left == 1 || c[1] == '/')) return 0;
        if (c[0] == '.' && left >= 2 && c[1] == '.' && (left == 2 || c[2] == '/')) return 0;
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

static int fd_write(const struct env* e, long fd, const struct lx_ig_fd* src) {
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
    return 0;
}

static void fd_clear(const struct env* e, long fd) {
    struct lx_ig_fd z;
    zero(&z, sizeof z);
    (void)fd_write(e, fd, &z);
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
   done; commit after (a NOOP when the action didn't happen). Signals are
   blocked in between, so a handler that never returns can't leave a slot
   unfinished and stall every later event. */
struct evh { long idx; uint64_t old; };
static int ev_reserve(const struct env* e, struct evh* h) {
    uint64_t block = ~0ULL;
    block &= ~((1ULL << (9 - 1)) | (1ULL << (19 - 1)) |   /* KILL, STOP */
               (1ULL << (11 - 1)) | (1ULL << (7 - 1)) |   /* SEGV, BUS */
               (1ULL << (4 - 1)) | (1ULL << (8 - 1)) |    /* ILL, FPE */
               (1ULL << (5 - 1)));                        /* TRAP */
    if (sys(e, NR_rt_sigprocmask, 2 /*SETMASK*/, (long)&block, (long)&h->old, 8) != 0) return -1;
    for (;;) {
        uint32_t w = load_acq(&e->p->ev_wr);
        const uint32_t r = load_acq(&e->p->ev_rd);
        if (w - r >= LX_IG_EVENTS) {
            (void)sys(e, NR_rt_sigprocmask, 2, (long)&h->old, 0, 8);
            return -1;
        }
        if (__atomic_compare_exchange_n(&e->p->ev_wr, &w, w + 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            h->idx = (long)w;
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
    if (now && now->len < LX_IG_FD_PATH) move(ev->path, now->path, now->len);
    __atomic_store_n(&ev->seq, (uint32_t)idx + 1, __ATOMIC_RELEASE);
    __atomic_fetch_add(&e->s->ev[(uint32_t)tg & (LX_IG_CWD_SLOTS - 1)], 1, __ATOMIC_RELEASE);
    __atomic_fetch_add(&e->s->evsum, 1, __ATOMIC_RELEASE);
    (void)sys(e, NR_rt_sigprocmask, 2, (long)&h->old, 0, 8);
}

/* The calling process, if it owns this region's fd map; else 0. */
static long owner(const struct env* e) {
    const long tg = sys(e, NR_getpid, 0, 0, 0, 0);
    if (tg <= 0 || tg != (long)__atomic_load_n(&e->p->owner, __ATOMIC_ACQUIRE)) return 0;
    return tg;
}

/* -- resolving a guest path -------------------------------------------------- */

struct res {
    uint32_t gn;
    int upn, lon, hn;
    int dir_check;      /* g's parent must be fst's inode */
    int fd_upper;       /* the dirfd is the upper copy of its directory */
    int no_upper;       /* the leaf's parent is not in the upper layer */
    int fd_copy;        /* by fd, and the fd is a rewritten copy of the file at g */
    int unpriv;         /* the caller is no root: the way there must be open to anyone */
    const struct lx_ig_mount* m;
    const char* hp;     /* the layer that holds the leaf */
    struct kstat st;    /* its lstat */
    struct kstat fst;   /* the dirfd's own stat, or the fd's for AT_EMPTY_PATH */
    char g[LX_IG_PATH_MAX];
    char up[LX_IG_HOST_MAX], lo[LX_IG_HOST_MAX];
};

static int fd_current(const struct env* e, long fd, struct lx_ig_fd* ent, const struct kstat* fst);

/* The guest path the call names, made absolute, in r->g. `by_fd` lets an
   empty path mean the fd itself (then r->fst is that fd's stat and the
   return is 2). 0 ok, -1 fall back. */
static int guest_path(const struct env* e, long dirfd, uint64_t path_ptr, int by_fd, struct res* r) {
    char* g = r->g;
    long n = 0;
    r->dir_check = 0;
    r->fd_upper = 0;
    r->fd_copy = 0;
    r->unpriv = 0;
    if (path_ptr) {
        n = lx_ig_strcpy(g, (const char*)path_ptr, LX_IG_PATH_MAX - 1);
        if (n < 0 || n >= (long)LX_IG_PATH_MAX - 1) return -1;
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
        r->dir_check = 1;
    } else if (g[0] != '/') {
        if (dirfd != AT_FDCWD_) return -1;
        const long tg = sys(e, NR_getpid, 0, 0, 0, 0);
        if (tg <= 0) return -1;
        const struct lx_ig_cwd* cw = 0;
        const uint32_t start = (uint32_t)tg & (LX_IG_CWD_SLOTS - 1);
        for (uint32_t k = 0; k < LX_IG_CWD_SLOTS; ++k) {
            const struct lx_ig_cwd* c = &e->t->cwds[(start + k) & (LX_IG_CWD_SLOTS - 1)];
            const int32_t t = __atomic_load_n(&c->tgid, __ATOMIC_ACQUIRE);
            if (t == (int32_t)tg) { cw = c; break; }
            if (t == 0) break;
        }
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
        if (!seq_same(&cw->seq, s1) || __atomic_load_n(&cw->tgid, __ATOMIC_ACQUIRE) != (int32_t)tg)
            return -1;
    }
    r->gn = (uint32_t)n;
    return 0;
}

/* This process's own cache of dirs dir_verify found clean (a direct-mapped
   table in its private memory). Valid while dir_gen hasn't moved: a write
   anywhere bumps it, as for the shared cache. */
static int vdir_get(const struct env* e, uint64_t h, uint32_t len) {
    struct lx_ig_dir* d = &e->vd[(uint32_t)h & (LX_IG_VDIRS - 1)];
    const uint32_t g1 = load_acq(&d->gen);
    if (g1 == 0 || g1 != load_acq(&e->t->dir_gen)) return 0;
    const uint64_t dh = load_acq64(&d->hash);
    const uint32_t dl = d->len, nu = d->no_upper;
    if (!seq_same(&d->gen, g1) || dh != h || dl != len) return 0;
    return nu ? 2 : 1;
}
static void vdir_put(const struct env* e, uint64_t h, uint32_t len, uint32_t gen, int no_upper) {
    struct lx_ig_dir* d = &e->vd[(uint32_t)h & (LX_IG_VDIRS - 1)];
    uint32_t g = load_acq(&d->gen);
    if (g == 0xffffffffu) return;   /* another thread is writing it */
    if (!__atomic_compare_exchange_n(&d->gen, &g, 0xffffffffu, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return;
    __atomic_store_n(&d->hash, h, __ATOMIC_RELAXED);
    d->len = (uint16_t)len;
    d->no_upper = (uint16_t)(no_upper ? 1 : 0);
    __atomic_store_n(&d->gen, gen, __ATOMIC_RELEASE);
}

/* A symlink the walk met: guest path g[0..end), at host path hp. */
struct lnk { uint32_t end; int hn; char hp[LX_IG_HOST_MAX]; };
#define IS_LINK (-2)
#define ABSENT (-3)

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
        const int dc = dir_clean(e, lx_ig_hash(g, parent), parent);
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
            rc = sys(e, NR_newfstatat, AT_FDCWD_, (long)hp, (long)&st, AT_SYMLINK_NOFOLLOW_);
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
   parent (position of the last slash, and its hash) for the dir cache.
   0 ok, -1 excepted. */
static int exc_walk(const struct env* e, const char* g, uint32_t gn, uint32_t* last, uint64_t* last_h) {
    uint64_t h = FNV_INIT;
    *last = 0;
    *last_h = 0;
    for (uint32_t i = 0; i < gn; ++i) {
        if (g[i] == '/' && i > 0) {
            const uint64_t ph = fnv_finish(h, i);
            if (exc_has(e, ph)) return -1;
            *last = i;
            *last_h = ph;
        }
        h = fnv_step(h, (unsigned char)g[i]);
    }
    const uint64_t full = fnv_finish(h, gn);
    if (exc_has(e, full) || exc_has(e, full ^ LX_IG_LEAF_SALT)) return -1;
    return 0;
}

/* layers() for the dirfd case: the same exception and mount checks,
   and the leaf's parent known (cached) to be a clean dir; the name is then
   looked up relative to the fd, the directory it really has open. 0 ok. */
static int layers_quick(const struct env* e, struct res* r) {
    const char* g = r->g;
    const uint32_t gn = r->gn;
    if (!canonical(g, gn)) return -1;
    uint32_t last;
    uint64_t last_h;
    if (exc_walk(e, g, gn, &last, &last_h) != 0) return -1;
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
    if (!canonical(g, gn)) return -1;
    uint32_t last;
    uint64_t last_h;
    if (exc_walk(e, g, gn, &last, &last_h) != 0) return -1;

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
        /* the leaf's parent, in either layer, must be the dir the fd has
           open; otherwise the name now means another directory */
        int ok = 0;
        for (int layer = 0; layer < 2 && !ok; ++layer) {
            char* p = layer ? r->lo : r->up;
            const int pn = layer ? r->lon : r->upn;
            if (pn <= 0) continue;
            int cut = pn;
            while (cut > 0 && p[cut] != '/') --cut;
            if (cut <= 0) continue;
            p[cut] = 0;
            struct kstat ds;
            if (sys(e, NR_newfstatat, AT_FDCWD_, (long)p, (long)&ds, 0) == 0 &&
                ds.dev == r->fst.dev && ds.ino == r->fst.ino)
                ok = 1;
            p[cut] = '/';
        }
        if (!ok) return -1;
    }
    return 0;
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
        rc = sys(e, NR_newfstatat, AT_FDCWD_, (long)r->lo, (long)&r->st, AT_SYMLINK_NOFOLLOW_);
        if (rc == -ENOENT_) return 1;
        if (rc != 0) return -1;
    }
    /* an emulated hardlink's placeholder */
    if (exc_has(e, lx_ig_hash(r->hp, (uint32_t)r->hn) ^ LX_IG_LEAF_SALT)) return -1;
    return 0;
}

static int table_unchanged(const struct env* e) { return seq_same(&e->t->seq, e->seq); }

/* r->g[0..end) is a symlink, at host path hp: put what it points to in its
   place, as the kernel's walk does. The directories before it are real
   ones (the walk checked each), so a ".." the target starts with is the
   parent it names; a "." or ".." further in is left to the supervisor.
   A link's text is the guest's own (do_readlink hands it out as it is).
   0 ok, -1 fall back. */
static int expand(const struct env* e, struct res* r, uint32_t end, const char* hp, int hn) {
    char* g = r->g;
    const uint32_t gn = (uint32_t)r->gn;
    if (end == 0 || end > gn) return -1;
    /* a link the supervisor keeps a record for is its to follow */
    if (exc_has(e, lx_ig_hash(g, end) ^ LX_IG_LEAF_SALT)) return -1;
    if (exc_has(e, lx_ig_hash(hp, (uint32_t)hn) ^ LX_IG_LEAF_SALT)) return -1;
    char t[256];
    const long tn = sys(e, NR_readlinkat, AT_FDCWD_, (long)hp, (long)t, (long)sizeof t);
    if (tn <= 0 || tn >= (long)sizeof t) return -1;
    /* the directory the target starts from: g[0..dl), "" for the root */
    uint32_t dl = end;
    while (dl > 0 && g[dl - 1] != '/') --dl;
    if (dl == 0) return -1;
    --dl;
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

/* In the private dir cache: "anyone may search every directory down to
   and including this one". */
#define LX_IG_OPEN_SALT 0x51a3f7c2d9b8e645ULL

/* May anyone at all search every directory on the way to guest path
   g[0..n): "/" and each directory above the name? Each must be, as the
   guest sees it, a directory with x for its owner, its group and everyone
   else, with no record of the supervisor's that says otherwise (a chmod or
   chown it keeps). A path like that gives every caller the same answer,
   whoever they are, so the blob needs to know nothing of ids or groups.
   A directory that isn't there asks nothing (the walk ends above it).
   1: yes. 0: no, or can't tell (the supervisor judges it for this caller). */
static int everyone_may_walk(const struct env* e, const char* g, uint32_t n) {
    if (n == 0 || g[0] != '/') return 0;
    uint32_t cuts[24];
    int nc = 0;
    uint32_t at = n;
    for (;;) {
        uint32_t p = at;
        while (p > 0 && g[p - 1] != '/') --p;
        if (p == 0) return 0;
        const uint32_t plen = p == 1 ? 1 : p - 1;   /* "/" or "/a/b" */
        if (vdir_get(e, lx_ig_hash(g, plen) ^ LX_IG_OPEN_SALT, plen)) break;   /* known good to here */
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
        if (exc_has(e, lx_ig_hash(hp, (uint32_t)hl) ^ LX_IG_LEAF_SALT)) return 0;
        if ((st.mode & S_IFMT_) != S_IFDIR_ || (st.mode & 0111u) != 0111u) return 0;
        vdir_put(e, ph ^ LX_IG_OPEN_SALT, plen, gen, 0);
    }
    return 1;
}

/* layers() and pick() for r->g, following the symlinks on the way as the
   kernel does, and the one it ends in if `follow`. 0: found, r->st is its
   lstat and r->g the path it was found by; 1: not there; -1: fall back.
   For a caller that is no root (r->unpriv) the answer is given only when
   everyone may walk the whole way: to each link met, and to the end. */
static int resolve(const struct env* e, struct res* r, int follow) {
    struct lnk lk;
    for (int hops = 0; hops < 8; ++hops) {
        const int la = layers(e, r, &lk);
        if (la == IS_LINK) {
            /* under a directory fd: only its own entries are answered here */
            if (r->dir_check) return -1;
            if (r->unpriv && !everyone_may_walk(e, r->g, lk.end)) return -1;
            if (expand(e, r, lk.end, lk.hp, lk.hn) != 0) return -1;
            continue;
        }
        /* a directory on the way is not there (under a directory fd its
           recorded path has not been checked yet: the supervisor's) */
        if (la == ABSENT) {
            if (r->dir_check) return -1;
            return r->unpriv && !everyone_may_walk(e, r->g, (uint32_t)r->gn) ? -1 : 1;
        }
        if (la != 0) return -1;
        const int pk = pick(e, r);
        if (pk < 0) return pk;
        if (r->unpriv && !everyone_may_walk(e, r->g, (uint32_t)r->gn)) return -1;
        if (pk > 0 || !follow || (r->st.mode & S_IFMT_) != S_IFLNK_) return pk;
        if (expand(e, r, (uint32_t)r->gn, r->hp, r->hn) != 0) return -1;
    }
    return -1;   /* a long chain (or a loop): the supervisor counts */
}

/* An fd's recorded path was right when it was written (its gen). Something
   has been written somewhere since: see that the path still leads to the
   file the fd has open, and mark the entry current. 0: it is. */
static int fd_current(const struct env* e, long fd, struct lx_ig_fd* ent, const struct kstat* fst) {
    const uint32_t gen = load_acq(&e->t->dir_gen);
    if (ent->gen == gen) return 0;
    /* a rewritten copy is another file than the one its path names */
    if ((ent->flags & LX_IG_FD_COPY) || ent->len == 0 || ent->len >= LX_IG_FD_PATH) return -1;
    struct res r;
    move(r.g, ent->path, ent->len);
    r.g[ent->len] = 0;
    r.gn = ent->len;
    r.dir_check = 0;
    r.fd_upper = 0;
    r.fd_copy = 0;
    r.unpriv = 0;       /* whose file it is, not who may reach it */
    if (resolve(e, &r, 1) != 0) return -1;
    if (r.st.dev != fst->dev || r.st.ino != fst->ino) return -1;
    if (!table_unchanged(e) || load_acq(&e->t->dir_gen) != gen) return -1;
    ent->gen = gen;
    (void)fd_write(e, fd, ent);
    return 0;
}

/* -- path queries ---------------------------------------------------------- */

/* Is the caller root, for whom no directory is closed? An ordinary user's
   path is answered here only where everyone may walk it (resolve() sees to
   that, by r->unpriv) and the file itself is open to everyone for what is
   asked; anything else depends on who the caller is, and the supervisor
   has the ids, the groups and the owners. */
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
    const int gp = guest_path(e, dirfd, path_ptr, by_fd, &r);
    if (gp < 0) return FALLBACK;
    /* (an fd's own stat asks no leave of the directories it was found by) */
    r.unpriv = gp != 2 && !may_walk(e);
    /* relative to a dirfd whose directory is the only layer the name can be
       in (a bind mount, or an overlay dir with no upper copy): stat it
       relative to the fd itself, the directory it really has open. Same
       checks on the guest path as layers(), no parent walk. */
    int quick = r.dir_check && layers_quick(e, &r) == 0;
    if (quick) {
        const char* name = (const char*)path_ptr;
        char nm[256];
        const long nl = lx_ig_strcpy(nm, name, sizeof nm - 1);
        if (nl <= 0 || nl >= (long)sizeof nm - 1) return FALLBACK;
        nm[nl] = 0;
        for (long i = 0; i < nl; ++i) if (nm[i] == '/') return FALLBACK;
        const long rc = sys(e, NR_newfstatat, dirfd, (long)nm, (long)&r.st, AT_SYMLINK_NOFOLLOW_);
        if (rc == -ENOENT_ && r.upn >= 0) {
            /* not in the upper copy: the lower decides (the supervisor's order) */
            r.hp = r.lo; r.hn = r.lon;
            const long r2 = sys(e, NR_newfstatat, AT_FDCWD_, (long)r.lo, (long)&r.st, AT_SYMLINK_NOFOLLOW_);
            if (r2 == -ENOENT_) return table_unchanged(e) ? -ENOENT_ : FALLBACK;
            if (r2 != 0) return FALLBACK;
        } else if (rc == -ENOENT_) {
            return table_unchanged(e) ? -ENOENT_ : FALLBACK;
        } else if (rc != 0) {
            return FALLBACK;
        }
        if (r.unpriv && !everyone_may_walk(e, r.g, r.gn)) return FALLBACK;
        if (follow && (r.st.mode & S_IFMT_) == S_IFLNK_) quick = 0;   /* the long way follows it */
        else if (exc_has(e, lx_ig_hash(r.hp, (uint32_t)r.hn) ^ LX_IG_LEAF_SALT)) return FALLBACK;
    }
    if (!quick && gp == 2 && !r.fd_copy) {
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
        }
        r.st = r.fst;
        r.hp = r.lo; r.hn = r.lon;
        if (r.upn >= 0 && exc_has(e, lx_ig_hash(r.up, (uint32_t)r.upn) ^ LX_IG_LEAF_SALT)) return FALLBACK;
        if (exc_has(e, lx_ig_hash(r.lo, (uint32_t)r.lon) ^ LX_IG_LEAF_SALT)) return FALLBACK;
    } else if (!quick) {
        /* by path; or by an fd that is a rewritten copy, whose stat is the
           file's it was opened as */
        const int rs = resolve(e, &r, follow || gp == 2);
        if (rs < 0) return FALLBACK;
        if (rs > 0) return gp != 2 && table_unchanged(e) ? -ENOENT_ : FALLBACK;
    }
    struct kstat st = r.st;
    if (!is_statx) {
        st.uid = 0;
        st.gid = 0;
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
    r.unpriv = !may_walk(e);
    { const int rs = resolve(e, &r, 0); if (rs < 0) return FALLBACK; if (rs > 0) return table_unchanged(e) ? -ENOENT_ : FALLBACK; }
    long rc = -EINVAL_;
    if ((r.st.mode & S_IFMT_) == S_IFLNK_)
        rc = sys(e, NR_readlinkat, AT_FDCWD_, (long)r.hp, (long)buf, (long)size);
    if (rc < 0 && rc != -EINVAL_) return FALLBACK;
    if (!table_unchanged(e)) return FALLBACK;
    return rc;
}

static long do_xattr(const struct env* e, uint64_t* f, long nr) {
    uint64_t name = 0, buf, size;
    const uint64_t path_ptr = ARG(f, 0);
    if (nr == NR_getxattr || nr == NR_lgetxattr) { name = ARG(f, 1); buf = ARG(f, 2); size = ARG(f, 3); }
    else { buf = ARG(f, 1); size = ARG(f, 2); }
    const int follow = nr == NR_getxattr || nr == NR_listxattr;
    if (!may_walk(e)) return FALLBACK;
    struct res r;
    if (guest_path(e, AT_FDCWD_, path_ptr, 0, &r) != 0) return FALLBACK;
    { const int rs = resolve(e, &r, follow); if (rs < 0) return FALLBACK; if (rs > 0) return table_unchanged(e) ? -ENOENT_ : FALLBACK; }
    if (follow && (r.st.mode & S_IFMT_) == S_IFLNK_) return FALLBACK;
    if (size > 65536) size = 65536;
    long rc;
    if (name) rc = sys(e, nr, (long)r.hp, (long)name, (long)buf, (long)size);
    else      rc = sys(e, nr, (long)r.hp, (long)buf, (long)size, 0);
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
    /* writing is the supervisor's to judge for anyone but root */
    if (r.unpriv && (mode & 2)) return FALLBACK;
    { const int rs = resolve(e, &r, 1); if (rs < 0) return FALLBACK; if (rs > 0) return table_unchanged(e) ? -ENOENT_ : FALLBACK; }
    if ((r.st.mode & S_IFMT_) == S_IFLNK_) return FALLBACK;
    if (r.unpriv) {
        /* yes only where the bit asked for is there for owner, group and
           everyone else: then it is yes whoever asks */
        const uint32_t need = ((mode & 4) ? 0444u : 0u) | ((mode & 1) ? 0111u : 0u);
        if ((r.st.mode & need) != need) return FALLBACK;
        return table_unchanged(e) ? 0 : FALLBACK;
    }
    long rc = 0;
    /* root reads and writes anything but needs an x bit to execute */
    if (mode & 1) {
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

static long do_open(const struct env* e, uint64_t* f, long nr, unsigned site) {
    long dirfd = AT_FDCWD_;
    uint64_t path_ptr;
    long flags;
    if (nr == NR_open) { path_ptr = ARG(f, 0); flags = (long)(int)ARG(f, 1); }
    else { dirfd = (long)(int)ARG(f, 0); path_ptr = ARG(f, 1); flags = (long)(int)ARG(f, 2); }
    /* read-only opens that make nothing and touch no terminal */
    const long ok = O_NOCTTY_ | O_NONBLOCK_ | O_DIRECTORY_ | O_NOFOLLOW_ | O_LARGEFILE_ | O_CLOEXEC_ | O_PATH_;
    if ((flags & O_ACCMODE_) != 0 || (flags & ~ok)) return FALLBACK;
    const long tg = owner(e);
    if (!tg) return FALLBACK;
    struct res r;
    if (guest_path(e, dirfd, path_ptr, 0, &r) != 0) return FALLBACK;
    r.unpriv = !may_walk(e);
    /* the fd is on record under the path it was opened by, links and all,
       as the supervisor keeps it */
    if (r.gn >= LX_IG_FD_PATH) return FALLBACK;
    char asked[LX_IG_FD_PATH];
    const uint32_t asked_n = (uint32_t)r.gn;
    move(asked, r.g, asked_n);
    { const int rs = resolve(e, &r, !(flags & O_NOFOLLOW_)); if (rs < 0) return FALLBACK; if (rs > 0) return table_unchanged(e) ? -ENOENT_ : FALLBACK; }
    const uint32_t type = r.st.mode & S_IFMT_;
    if (type != S_IFREG_ && type != S_IFDIR_) return FALLBACK;   /* links, fifos, devices */
    /* for anyone but root: only what everyone may read */
    if (r.unpriv && !(flags & O_PATH_) && (r.st.mode & 0444u) != 0444u) return FALLBACK;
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
    const long fd = sys(e, NR_openat, AT_FDCWD_, (long)target, flags | O_NOFOLLOW_, 0);
    if (fd < 0) { ev_commit(e, &ev, tg, LX_IG_EV_NOOP, -1, 0); return FALLBACK; }
    struct kstat fs;
    if (fd >= (long)LX_IG_FDS || sys(e, NR_fstat, fd, (long)&fs, 0, 0) != 0 ||
        fs.dev != want_dev || fs.ino != want_ino || !table_unchanged(e)) {
        sys(e, NR_close, fd, 0, 0, 0);
        ev_commit(e, &ev, tg, LX_IG_EV_NOOP, -1, 0);
        return FALLBACK;
    }
    struct lx_ig_fd ent;
    ent.kind = LX_IG_FD_HOST;
    ent.ref = 0;
    ent.flags = type == S_IFDIR_ ? LX_IG_FD_DIR : 0;
    if (r.hp == r.up) ent.flags |= LX_IG_FD_UPPER;
    if (target == copy) ent.flags |= LX_IG_FD_COPY;
    /* a directory on a plain bind mount lists natively from the start */
    if (type == S_IFDIR_ && r.m->kind == LX_IG_MNT_BIND) ent.flags |= LX_IG_FD_NATIVE;
    ent.len = (uint16_t)asked_n;
    ent.gen = load_acq(&e->t->dir_gen);
    ent.dev = fs.dev;
    ent.ino = fs.ino;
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

static long do_close(const struct env* e, uint64_t* f) {
    const long fd = (long)(int)ARG(f, 0);
    struct lx_ig_fd ent;
    struct kstat st;
    if (fd_read(e, fd, &ent) != 0) return FALLBACK;
    if (fd_plain(e, fd, &ent)) {
        /* a pipe, a socket: the supervisor keeps nothing for it */
        if (!owner(e)) return FALLBACK;
        return sys(e, NR_close, fd, 0, 0, 0);
    }
    const long tg = owner(e);
    if (!tg) return FALLBACK;
    if (fd_same(e, fd, &ent, &st) != 0) return FALLBACK;
    struct evh ev;
    if (ev_reserve(e, &ev) != 0) return FALLBACK;
    /* clear first: once the kernel frees the number, another thread's open
       may get it and its entry must not be wiped by ours */
    fd_clear(e, fd);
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
            fd_clear(e, target);
            const long rc = sys(e, nr, src, (long)ARG(f, 1), (long)ARG(f, 2), 0);
            if (rc < 0) {
                /* nothing happened (a bad src): the target is what it was */
                (void)fd_write(e, target, &te);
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
        fd_clear(e, fd);
        ev_commit(e, &ev, tg, LX_IG_EV_CLOSE, fd, 0);
        return fd;
    }
    /* the supervisor's merged listing restarts on a dup, and the blob's is
       handed to the supervisor first: leave it the call */
    if (ent.flags & (LX_IG_FD_STREAM | LX_IG_FD_UNION)) return FALLBACK;
    struct kstat st;
    if (fd_same(e, src, &ent, &st) != 0) return FALLBACK;
    if (target == src && nr == NR_dup2) return src;   /* no change */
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
    if (ent->gen != load_acq(&e->t->dir_gen)) return -1;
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
    char scratch[4096] __attribute__((aligned(8)));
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
        for (;;) {
            if (sys(e, NR_lseek, dfd, *koff, 0 /*SET*/, 0) < 0) { rc = -2; break; }
            const long n = sys(e, NR_getdents64, dfd, (long)scratch, sizeof scratch, 0);
            if (n < 0) { rc = -2; break; }
            if (n == 0) { c->phase++; break; }
            long at = 0;
            while (at < n) {
                const struct kdirent* d = (const struct kdirent*)(scratch + at);
                at += d->reclen;
                if (dot_or_dotdot(d->name) || hidden_name(d->name)) { *koff = d->off; continue; }
                if (c->phase == 3 && bloom_may(u, d->name)) {
                    struct kstat st;
                    const long r2 = sys(e, NR_newfstatat, fd, (long)d->name, (long)&st, AT_SYMLINK_NOFOLLOW_);
                    if (r2 == 0) { *koff = d->off; continue; }   /* the upper has it */
                    if (r2 != -ENOENT_) { rc = -2; goto layer_done; }
                }
                uint64_t ino = d->ino;
                const uint8_t t = fold_type(e, dfd, d, &ino);
                const int k = emit(c, d->name, ino, t);
                if (k < 0) { rc = -1; goto layer_done; }
                if (k == 0) { stop = 1; goto layer_done; }
                if (c->phase == 2) bloom_add(u, d->name);
                *koff = d->off;
            }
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
    zero(u->bloom, sizeof u->bloom);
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
    if (fd_host(e, fd, &ent, &st) != 0) return FALLBACK;
    if (ent.flags & LX_IG_FD_STREAM) return FALLBACK;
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
            ucur_rewind(&c, u);
            ucur_store(u, &c);
            move(u->lower, r.lo, (unsigned long)r.lon + 1);
            u->lolen = (uint32_t)r.lon;
            u->ldev = lst.dev;
            u->lino = lst.ino;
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
static long do_lseek(const struct env* e, uint64_t* f) {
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
        if (ARG(f, 1) == 0 && (int)ARG(f, 2) == 0) return FALLBACK;
        if (fd_same(e, fd, &ent, &st) != 0) return FALLBACK;
        return sys(e, NR_lseek, fd, (long)ARG(f, 1), (long)ARG(f, 2), 0);
    }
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
static long do_getcwd(const struct env* e, uint64_t* f) {
    const uint64_t buf = ARG(f, 0), cap = ARG(f, 1);
    const long tg = sys(e, NR_getpid, 0, 0, 0, 0);
    if (tg <= 0) return FALLBACK;
    const struct lx_ig_cwd* cw = 0;
    const uint32_t start = (uint32_t)tg & (LX_IG_CWD_SLOTS - 1);
    for (uint32_t k = 0; k < LX_IG_CWD_SLOTS; ++k) {
        const struct lx_ig_cwd* c = &e->t->cwds[(start + k) & (LX_IG_CWD_SLOTS - 1)];
        const int32_t t = __atomic_load_n(&c->tgid, __ATOMIC_ACQUIRE);
        if (t == (int32_t)tg) { cw = c; break; }
        if (t == 0) break;
    }
    if (!cw) return FALLBACK;
    const uint32_t s1 = load_acq(&cw->seq);
    const uint32_t cl = cw->len;
    if ((s1 & 1) || cl == 0 || cl >= LX_IG_CWD_MAX) return FALLBACK;
    char out[LX_IG_CWD_MAX];
    struct res r;
    move(out, cw->path, cl);
    out[cl] = 0;
    if (!seq_same(&cw->seq, s1) || __atomic_load_n(&cw->tgid, __ATOMIC_ACQUIRE) != (int32_t)tg) return FALLBACK;
    if (cap < (uint64_t)cl + 1) return table_unchanged(e) ? -ERANGE_ : FALLBACK;
    move(r.g, out, (unsigned long)cl + 1);
    r.gn = cl;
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

/* pread at offset 0 is the supervisor's to see, for a file it writes anew
   each time it is read from the start (/proc's). A host file is the host's. */
static long do_pread0(const struct env* e, uint64_t* f) {
    const long fd = (long)(int)ARG(f, 0);
    struct lx_ig_fd ent;
    struct kstat st;
    if (fd_host(e, fd, &ent, &st) != 0 || (st.mode & S_IFMT_) != S_IFREG_) return FALLBACK;
    return sys(e, NR_pread64, fd, (long)ARG(f, 1), (long)ARG(f, 2), 0);
}

/* A process reading a limit of its own (every libc does, for the stack's, as
   a program starts): the host's answer, unless the supervisor keeps one. */
static long do_getlimit(const struct env* e, uint64_t* f) {
    const uint32_t res = (uint32_t)ARG(f, 1);
    const uint32_t own = load_acq(&e->p->own_limits);
    if (!(own & LX_IG_LIMITS_KNOWN) || res >= 16 || ((own >> res) & 1)) return FALLBACK;
    return sys(e, NR_prlimit64, 0, (long)res, 0, (long)ARG(f, 3));
}

/* A terminal request (isatty's TCGETS, or TCGETS2) on a regular file: not a
   terminal, as the supervisor answers it. */
static long do_ioctl(const struct env* e, uint64_t* f) {
    struct lx_ig_fd ent;
    struct kstat st;
    if (fd_host(e, (long)(int)ARG(f, 0), &ent, &st) != 0) return FALLBACK;
    if ((st.mode & S_IFMT_) != S_IFREG_) return FALLBACK;
    return -ENOTTY_;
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
    else if (nr == NR_getegid) r = p->egid;
    else {
        /* set_tid_address: the supervisor only answers it, with the
           caller's tid; the first thread's is the pid */
        if (sys(e, NR_gettid, 0, 0, 0, 0) != tg) return FALLBACK;
        r = p->pid;
    }
    if (!load_acq(&p->ids_ok)) return FALLBACK;
    return r;
}

static long work(void* arg) {
    const struct ctx* c = (const struct ctx*)arg;
    const struct env* e = c->e;
    const long nr = c->nr;
    const uint32_t off = e->t->off_ops;
    long r;
    if (nr == NR_stat || nr == NR_lstat || nr == NR_fstat || nr == NR_newfstatat || nr == NR_statx)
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
    else if (nr == NR_dup || nr == NR_dup2 || nr == NR_dup3 || nr == NR_fcntl)
        r = off & 64 ? FALLBACK : do_dup(e, c->frame, nr);
    else if (nr == NR_getdents64)
        r = off & 128 ? FALLBACK : do_getdents(e, c->frame);
    else if (nr == NR_lseek)
        r = off & 256 ? FALLBACK : do_lseek(e, c->frame);
    else if (nr == NR_getpid || nr == NR_getuid || nr == NR_geteuid || nr == NR_getgid ||
             nr == NR_getegid || nr == NR_set_tid_address)
        r = off & 512 ? FALLBACK : do_ident(e, nr);
    else if (nr == NR_getcwd)
        r = off & 1024 ? FALLBACK : do_getcwd(e, c->frame);
    else if (nr == NR_ioctl)
        r = off & 2048 ? FALLBACK : do_ioctl(e, c->frame);
    else if (nr == NR_pread64)
        r = off & 4096 ? FALLBACK : do_pread0(e, c->frame);
    else if (nr == NR_prlimit64)
        r = off & 8192 ? FALLBACK : do_getlimit(e, c->frame);
    else
        r = FALLBACK;
    if (r != FALLBACK) __atomic_fetch_add(&e->s->hits, 1, __ATOMIC_RELAXED);
    return r;
}

/* Calls this blob has anything to say about. A patched site can be shared
   by many syscalls (glibc's cancellable wrapper serves read and write too),
   so the rest leave before any work. */
static int wanted(long nr, const uint64_t* f) {
    if (nr == NR_fcntl) {
        const long cmd = (long)(int)ARG(f, 1);
        return cmd == F_DUPFD_ || cmd == F_DUPFD_CLOEXEC_;
    }
    if (nr == NR_pread64) return ARG(f, 3) == 0;   /* the others don't trap */
    if (nr == NR_prlimit64) return (int)ARG(f, 0) == 0 && ARG(f, 2) == 0;
    if (nr == NR_ioctl) {
        /* only "is it a terminal", by the numbers the supervisor names */
        const struct lx_ig_table* t = (const struct lx_ig_table*)(lx_ig_base() + LX_IG_TABLE_OFF);
        const uint32_t req = (uint32_t)ARG(f, 1);
        return req != 0 && (req == load_acq(&t->tty_req[0]) || req == load_acq(&t->tty_req[1]));
    }
    return nr == NR_stat || nr == NR_lstat || nr == NR_fstat || nr == NR_newfstatat ||
           nr == NR_statx || nr == NR_readlink || nr == NR_readlinkat ||
           nr == NR_getxattr || nr == NR_lgetxattr || nr == NR_listxattr || nr == NR_llistxattr ||
           nr == NR_access || nr == NR_faccessat || nr == NR_faccessat2 ||
           nr == NR_open || nr == NR_openat || nr == NR_close ||
           nr == NR_dup || nr == NR_dup2 || nr == NR_dup3 ||
           nr == NR_getdents64 || nr == NR_lseek ||
           nr == NR_getpid || nr == NR_getuid || nr == NR_geteuid || nr == NR_getgid ||
           nr == NR_getegid || nr == NR_set_tid_address || nr == NR_getcwd;
}

/* Runs on the guest's stack: block signals, take a private stack, work.
   `site`: what the stub knows of where the call was made (LX_IG_SITE_*). */
static long handle(uint64_t* frame, unsigned nr, unsigned site) {
    if (!wanted((long)(int)nr, frame)) return FALLBACK;
    char* base = lx_ig_base();
    struct env e;
    e.t = (const struct lx_ig_table*)(base + LX_IG_TABLE_OFF);
    e.p = (struct lx_ig_proc*)(base + LX_IG_PROC_OFF);
    e.fds = (struct lx_ig_fd*)(base + LX_IG_FDMAP_OFF);
    e.u = (struct lx_ig_union*)(base + LX_IG_UNION_OFF);
    e.vd = (struct lx_ig_dir*)(base + LX_IG_VDIR_OFF);
    e.s = (struct lx_ig_stats*)(base + LX_IG_STATS_OFF);
    e.key = e.t->key;
    if (e.t->magic != LX_IG_MAGIC || !load_acq(&e.t->enabled) || e.p->disabled) return FALLBACK;
    e.seq = load_acq(&e.t->seq);
    if (e.seq & 1) return FALLBACK;

    /* No signal masking: a handler that interrupts this and makes a patched
       call takes another stack slot (or falls back when none is free), and
       every shared write here is a CAS or a reserved slot, so nesting is
       safe. A fault in a guarded copy reaches the supervisor either way. */
    long r = FALLBACK;
    for (uint32_t i = 0; i < LX_IG_STACKS; ++i) {
        const uint32_t bit = 1u << i;
        if (__atomic_fetch_or(&e.p->slots, bit, __ATOMIC_ACQUIRE) & bit) continue;
        struct ctx c = {&e, frame, (long)(int)nr, site};
        char* top = base + LX_IG_STACKS_OFF + (uint64_t)(i + 1) * LX_IG_STACK_SIZE;
        r = lx_ig_on_stack(work, &c, top);
        __atomic_fetch_and(&e.p->slots, ~bit, __ATOMIC_RELEASE);
        break;
    }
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
