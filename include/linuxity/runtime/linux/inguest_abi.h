/* linuxity/runtime/linux/inguest_abi.h
 *
 * The contract between the supervisor and the in-guest handler. Plain C so
 * the freestanding guest blob (src/inguest) and the C++ supervisor share one
 * layout.
 *
 * A guest process that makes enough path queries gets one private region
 * (wherever its mmap puts it): the blob's code, a per-process page, a few
 * small stacks, then the shared table (a file the supervisor keeps
 * writing). Hot libc syscall sites are patched to jump to a stub near them,
 * which calls the blob. The blob answers read-only path queries the way the
 * supervisor would, and makes the stub run the original syscall (so it traps
 * as before) whenever it can't be sure.
 *
 * The blob's own syscalls carry a 128-bit key in the 5th and 6th argument
 * (unused by every call it makes), which the seccomp filter lets through.
 * linuxity is not a sandbox; the key keeps ordinary code from ever matching.
 */
#ifndef LINUXITY_INGUEST_ABI_H
#define LINUXITY_INGUEST_ABI_H

#include <stdint.h>

#define LX_IG_MAGIC   0x4c5846505441424cULL /* "LXFPTABL" */
#define LX_IG_VERSION 2u

/* Offsets from the region base (= the blob's first byte). */
#define LX_IG_CODE_MAX    0x8000ULL    /* r-x */
#define LX_IG_PROC_OFF    0x8000ULL    /* rw, 0x5000 (the event ring); then a guard */
#define LX_IG_PROC_SIZE   0x5000ULL
#define LX_IG_FDMAP_OFF   0x10000ULL   /* rw: fd -> what it is, by fd number */
#define LX_IG_FDS         1024u
#define LX_IG_FD_PATH     224u
#define LX_IG_STACKS_OFF  0x51000ULL   /* rw; the page before it is a guard */
#define LX_IG_STACKS      4u
#define LX_IG_STACK_SIZE  0x8000ULL
#define LX_IG_UNION_OFF   0x71000ULL   /* rw: merged-directory listings in progress */
#define LX_IG_UNIONS      16u
#define LX_IG_BLOOM_BYTES 2048u
#define LX_IG_VDIR_OFF    0x80000ULL   /* rw: dirs this process verified itself */
#define LX_IG_VDIRS       1024u
#define LX_IG_TABLE_OFF   0x91000ULL   /* r--, MAP_SHARED */
#define LX_IG_TABLE_SIZE  0x140000ULL
#define LX_IG_STATS_OFF   (LX_IG_TABLE_OFF + LX_IG_TABLE_SIZE)   /* rw-, MAP_SHARED, one page */
#define LX_IG_REGION_SIZE (LX_IG_STATS_OFF + 0x1000ULL)
/* The table file: the table, the stats page, then the blob's code, so a
   process can map all three itself. */
#define LX_IG_BLOB_FILE_OFF (LX_IG_TABLE_SIZE + 0x1000ULL)

/* A library linuxity rewrote ahead of time (runtime/linux/dso_patch.hpp)
   has its syscall sites already jumping to stubs of its own, and those map
   the region themselves at the process's first call: always here, so every
   such library in the process finds the same one without asking. High in
   the part of the address space every sanitizer leaves to the program, far
   below where mmap hands out addresses. x86-64 only. */
#if defined(__x86_64__)
#define LX_IG_FIXED_BASE  0x7e9000000000ULL
#endif
/* What a rewritten library's stub calls: a jump at this offset of the blob,
   which stays put from one build to the next. ecx carries the site's flags. */
#define LX_IG_ENTRY_OFF   0x40ULL
#define LX_IG_SITE_LOADER 1u    /* the site is in the dynamic loader: what it
                                   opens, it maps, so it gets the rewritten copy */
/* ioctl(-1, LX_IG_ATTACH_CMD, base): "I mapped a region at base, fill in its
   process page". Answered by the supervisor; the host kernel says EBADF. */
#define LX_IG_ATTACH_CMD  0x6c780001u
#define LX_IG_READY       0x59444145524c584cULL /* the region is whole */
/* Bump when a stub's contract with the blob changes: rewritten copies made
   for another value are not used. */
#define LX_IG_STUB_ABI    2u

/* Stubs live in a region near the patched library (branch range). */
#define LX_IG_NEAR_SIZE  0x10000ULL
#define LX_IG_SLOT_SIZE  256u
#define LX_IG_SLOTS      (LX_IG_NEAR_SIZE / LX_IG_SLOT_SIZE)

#define LX_IG_PATH_MAX   1024u   /* longest guest path answered */
#define LX_IG_HOST_MAX   1536u   /* longest host path built */
#define LX_IG_MAX_MOUNTS 32u
#define LX_IG_DIR_SLOTS  32768u
#define LX_IG_EXC_SLOTS  65536u
#define LX_IG_PROBES     32u
#define LX_IG_EXC_BLOOM_WORDS 512u   /* 4 KB */
#define LX_IG_CWD_SLOTS  256u    /* processes whose cwd the blob knows */
#define LX_IG_CWD_MAX    256u    /* longer cwds: relative paths fall back */
#define LX_IG_EVENTS     64u     /* fd events a process can hold unapplied */
#define LX_IG_SUBSTS     512u    /* files with a rewritten copy (or known to need none) */
#define LX_IG_SUBST_PATH 160u

/* The handler's "run the real syscall" answer. */
#define LX_IG_FALLBACK   (-0x7fffffffffffffffLL - 1)

/* exc entries: a removed path blocks itself and everything under it (plain
   hash); the rest only the exact path (hash xor this). A directory holding
   a removed name is listed by the supervisor (hash xor WO_DIR). */
#define LX_IG_LEAF_SALT  0x9e3779b97f4a7c15ULL
#define LX_IG_WO_DIR_SALT 0xc2b2ae3d27d4eb4fULL

enum { LX_IG_MNT_VIRTUAL = 0, LX_IG_MNT_OVERLAY = 1, LX_IG_MNT_BIND = 2 };

struct lx_ig_mount {
    uint16_t prefix_len, base_len, upper_len;
    uint8_t  kind, pad0;
    uint32_t mnt_id;   /* statx stx_mnt_id the supervisor reports */
    char prefix[256];
    char base[512];
    char upper[512];
};

/* A guest directory whose path the supervisor walked and found free of
   symlinks. Valid while gen == table.dir_gen. */
struct lx_ig_dir {
    uint64_t hash;
    uint32_t gen;
    uint16_t len;
    uint16_t no_upper;  /* the dir isn't in the upper layer: neither is anything in it */
};

/* A process's cwd, by host tgid (the blob asks getpid with its key). The
   supervisor writes it at every trap that may change it. */
struct lx_ig_cwd {
    uint32_t seq;    /* seqlock */
    int32_t  tgid;   /* 0: free */
    uint32_t len;
    uint32_t pad;
    char path[LX_IG_CWD_MAX];
};

/* A host file the dynamic loader may open, and the rewritten copy to hand it
   instead (len 0: it needs none). Matched on the whole identity, so a file
   that changed is simply not found. */
struct lx_ig_subst {
    uint32_t seq;     /* seqlock; 0: never used */
    uint16_t len;
    uint16_t pad;
    uint64_t dev, ino;
    int64_t  size, mtime, mtime_ns;
    uint64_t cdev, cino;   /* the copy's own */
    char path[LX_IG_SUBST_PATH];
};

struct lx_ig_table {
    uint64_t magic;
    uint32_t version;
    uint32_t seq;      /* seqlock: odd while the supervisor changes things */
    uint32_t enabled;  /* 0: every call falls back */
    uint32_t dir_gen;
    uint32_t n_mounts;
    uint32_t off_ops;  /* debug: ops the blob must leave to the trap (bit per op) */
    uint64_t key[2];   /* goes in the blob's syscalls' args 4 and 5 */
    uint32_t tty_req[2]; /* the ioctl requests that ask "is this a terminal"
                            (abi/wire/fcntl.hpp names them; 0: none) */
    /* every exc hash sets bit (h & mask) and (h >> 32 & mask): a path no
       exception can match is ruled out without touching exc[] */
    uint64_t exc_bloom[LX_IG_EXC_BLOOM_WORDS];
    struct lx_ig_mount mounts[LX_IG_MAX_MOUNTS];
    struct lx_ig_cwd cwds[LX_IG_CWD_SLOTS];
    struct lx_ig_dir dirs[LX_IG_DIR_SLOTS];
    uint64_t exc[LX_IG_EXC_SLOTS];
    struct lx_ig_subst subst[LX_IG_SUBSTS];
};

/* An fd the blob changed, for the supervisor to replay into its table in
   reservation order. Carries what the fd became, so a later reuse of the
   number by another thread can't be mistaken for it. */
struct lx_ig_ev {
    uint32_t seq;   /* = index + 1 once the entry is complete */
    uint8_t  op;    /* OPEN: fd is now path; CLOSE: fd is gone */
    uint8_t  flags; /* the fd map flags it got */
    uint16_t len;
    int32_t  fd;
    uint32_t pad;
    char path[LX_IG_FD_PATH];
};
enum { LX_IG_EV_NOOP = 0, LX_IG_EV_OPEN = 1, LX_IG_EV_CLOSE = 2, LX_IG_EV_DUP = 3 };

/* Per process, at base + LX_IG_PROC_OFF. */
#define LX_IG_LIMITS_KNOWN 0x80000000u
struct lx_ig_proc {
    uint32_t disabled;
    uint32_t slots;     /* stacks in use, one bit each */
    int32_t  owner;     /* host tgid whose fd table the fd map describes; a
                           vfork child shares this memory but not the fds,
                           so only the owner may change fds in the guest */
    uint32_t slot;      /* the owner's index into stats.ev; >= CWD_SLOTS: none */
    uint32_t privileged;/* the owner may open anything it can read (root) */
    uint32_t ev_rd;     /* events the supervisor has applied */
    uint32_t ev_wr;     /* events reserved (blob) */
    uint32_t loader_open; /* the blob left a loader's open of a file it has no
                             copy on record for to the supervisor, which decides */
    uint64_t probe;     /* the supervisor writes here to tell a shared mm */
    uint64_t ready;     /* LX_IG_READY once everything is mapped */
    uint64_t boot_key[2];   /* for a self-mapped region: the key, and the */
    char     boot_table[200]; /* table file to map */
    /* What getpid and the four get*id calls answer for the owner, while
       ids_ok: kept by the supervisor, which is the only one that changes
       them (each change is a trapped call of this process). */
    uint32_t ids_ok;
    int32_t  pid;
    uint32_t uid, euid, gid, egid;
    /* While held_ok: bit fd of held[] is set when the supervisor's own
       table has anything for fd number `fd` of the owner (a path, a
       listing, ...). A number with its bit clear and no entry in the fd map
       is nothing to the supervisor: closing or duplicating it changes
       nothing there, so the blob just does it. Written by the supervisor. */
    uint32_t held_ok;
    /* Which resource limits of the owner the supervisor answers for (bit =
       resource), with LX_IG_LIMITS_KNOWN once it has said; the rest are the
       host kernel's own. Bits are only ever added in one memory: a vfork
       child shares this page and has limits of its own. */
    uint32_t own_limits;
    uint64_t held[LX_IG_FDS / 64];
    struct lx_ig_ev ev[LX_IG_EVENTS];
};

/* What an fd is, by fd number. The blob and the supervisor keep it exact
   for the fds they open, dup and close; a reader of a path still checks
   dev/ino against the real fd, so an fd changed behind both (an fd received
   over a socket) never reads as the wrong file.
   Private memory: fork copies it with the fd table, exec drops both. */
/* NAMED: an fd the supervisor has only a name on record for (a terminal, a
   pipe it inherited, a virtual file): the blob can close and duplicate it,
   keeping the record in step, and answers nothing else about it. */
enum { LX_IG_FD_NONE = 0, LX_IG_FD_HOST = 1, LX_IG_FD_NAMED = 2 };
/* flags */
#define LX_IG_FD_DIR     1u   /* a directory */
#define LX_IG_FD_NATIVE  2u   /* its listing is the host fd's own */
#define LX_IG_FD_STREAM  4u   /* the supervisor serves its listing and seeks */
#define LX_IG_FD_BYSUP   8u   /* written by the supervisor: its table agrees */
#define LX_IG_FD_CLOSED 16u   /* closed in the guest: drop it from the table */
#define LX_IG_FD_UNION  32u   /* the blob serves its merged listing (ref = slot + 1) */
#define LX_IG_FD_UPPER  64u   /* opened in the upper layer (else the lower, or a bind mount) */
#define LX_IG_FD_COPY  128u   /* the fd is linuxity's rewritten copy of the file at
                                 path (dev/ino are the copy's): its stat is the file's */
struct lx_ig_fd {
    uint32_t seq;       /* seqlock */
    uint8_t  kind;      /* HOST: a host file or dir at path. NONE: something
                           only the supervisor (or nobody) knows */
    uint8_t  flags;
    uint16_t len;
    uint32_t gen;       /* table.dir_gen when the path was last known right */
    uint32_t ref;       /* UNION: which listing slot, + 1 */
    uint64_t dev, ino;
    char path[LX_IG_FD_PATH];
};

/* A merged (upper + lower) directory listing the blob is serving, at
   base + LX_IG_UNION_OFF. It produces exactly the entries, order, inodes
   and d_off cookies the supervisor's own union would, so either side can
   take over at any cookie. */
struct lx_ig_union {
    uint32_t lock;      /* 1 while a blob call is using it */
    int32_t  fd;        /* the guest fd (its host fd is the upper dir) */
    uint32_t phase;     /* 0 ".", 1 "..", 2 upper, 3 lower, 4 done */
    uint32_t lolen;
    uint64_t pos;       /* entries handed out */
    uint64_t cum;       /* bytes handed out: the d_off cookie and lseek position */
    int64_t  ukoff, lkoff;  /* where to resume in each layer (host cookies) */
    uint64_t ldev, lino;    /* the lower dir, checked each time it is opened */
    uint8_t  bloom[LX_IG_BLOOM_BYTES];   /* upper names, for the lower dedup */
    char     lower[LX_IG_HOST_MAX];      /* the lower layer's dir */
};

/* Shared by every process, at base + LX_IG_STATS_OFF (the page after the
   table in the same file, mapped writable). */
struct lx_ig_stats {
    uint64_t hits;      /* calls answered in the guest */
    uint32_t evsum;     /* bumped with any ev[] */
    uint32_t pad;
    uint32_t ev[LX_IG_CWD_SLOTS];   /* bumped when a process (by tgid) logs an fd event */
    uint32_t gate[512];  /* debug (table.off_ops bit 31): host calls the blob made, by nr */
};

/* At offset 0 of the blob; offsets are from the blob start. */
struct lx_ig_header {
    uint64_t magic;
    uint32_t version;
    uint32_t common;       /* stub entry */
    uint32_t guard_start;  /* [guard_start, guard_end): faults resume at fault_ret */
    uint32_t guard_end;
    uint32_t fault_ret;
    uint32_t boot;         /* [boot, boot_end): the start-up code a rewritten */
    uint32_t boot_end;     /* library carries; self-contained */
    uint32_t boot_probe;   /* its one read that may fault (see ig_fixup_fault) */
};

/* static_cast under C++ so the header stays clean with -Wold-style-cast. */
#ifdef __cplusplus
#define LX_IG_CAST(T, x) static_cast<T>(x)
#else
#define LX_IG_CAST(T, x) ((T)(x))
#endif

/* FNV-1a, never 0 (0 marks an empty slot). */
static inline uint64_t lx_ig_hash(const char* s, uint32_t n) {
    uint64_t h = 1469598103934665603ULL;
    for (uint32_t i = 0; i < n; ++i) {
        h ^= LX_IG_CAST(unsigned char, s[i]);
        h *= 1099511628211ULL;
    }
    h ^= LX_IG_CAST(uint64_t, n) << 56;
    return h ? h : 1;
}

#endif
