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
#define LX_IG_VERSION 17u

/* Offsets from the region base (= the blob's first byte). */
/* every part starts on 64 KB: the kernel maps and protects whole pages, and
   those are 16 KB on newer Android phones, up to 64 KB on arm64 servers */
#define LX_IG_CODE_MAX    0x10000ULL   /* r-x */
#define LX_IG_PROC_OFF    0x10000ULL   /* rw (with the event ring) */
#define LX_IG_PROC_SIZE   0x10000ULL
#define LX_IG_FDMAP_OFF   0x20000ULL   /* rw: fd -> what it is, by fd number */
#define LX_IG_FDS         1024u
#define LX_IG_FD_PATH     224u
#define LX_IG_STACKS_OFF  0x70000ULL   /* rw; the 64 KB before it is nobody's */
#define LX_IG_STACKS      4u
#define LX_IG_STACK_SIZE  0x8000ULL
#define LX_IG_UNION_OFF   0x90000ULL   /* rw: merged-directory listings in progress */
#define LX_IG_UNIONS      16u
#define LX_IG_BLOOM_BYTES 2048u
#define LX_IG_PRIV_SIZE   0xa0000ULL   /* all of it before here is the process's own */
/* The shared parts lie so that each can be one 2 MB page, in the region as in
   the file (inguest_table.hpp, started()): what a program touches of them as
   it starts was eight page faults, a tenth of what the start cost over the
   host's. The table's busy parts are all in its first 2 MB. */
#define LX_IG_HUGE        0x200000ULL
#define LX_IG_TABLE_OFF   0x200000ULL   /* r--, MAP_SHARED */
#define LX_IG_TABLE_SIZE  0x400000ULL
#define LX_IG_STATS_OFF   (LX_IG_TABLE_OFF + LX_IG_TABLE_SIZE)   /* rw-, MAP_SHARED */
#define LX_IG_STATS_SIZE  0x200000ULL
#define LX_IG_VDIRS       4096u   /* (in the shared page) */
#define LX_IG_REGION_SIZE (LX_IG_STATS_OFF + LX_IG_STATS_SIZE)
/* The table file: the table, the stats page, then the blob's code, so a
   process can map all three itself. */
#define LX_IG_BLOB_FILE_OFF (LX_IG_TABLE_SIZE + LX_IG_STATS_SIZE)

/* A library linuxity rewrote ahead of time (runtime/linux/dso_patch.hpp)
   has its syscall sites already jumping to stubs of its own, and those map
   the region themselves at the process's first call: always here, so every
   such library in the process finds the same one without asking. High in
   the part of the address space every sanitizer leaves to the program, far
   below where mmap hands out addresses. */
#if defined(__x86_64__)
#define LX_IG_FIXED_BASE  0x7e9000000000ULL
#else
/* arm64 kernels are built for one of several address space sizes (39 bits on
   most phones, 47 or 48 on most else): dso::fixed_base() picks by the host */
#define LX_IG_FIXED_BASE_39 0x3e90000000ULL
#define LX_IG_FIXED_BASE_47 0x7e9000000000ULL
#define LX_IG_FIXED_BASE_48 0xfe9000000000ULL
#endif
/* What a rewritten library's stub calls: a jump at this offset of the blob,
   which stays put from one build to the next. ecx carries the site's flags
   on x86-64; on arm64 a loader's stub calls the next instruction instead. */
#define LX_IG_ENTRY_OFF   0x40ULL
#define LX_IG_ENTRY_LOADER_OFF 0x44ULL   /* arm64 */
#define LX_IG_SITE_LOADER 1u    /* the site is in the dynamic loader: what it
                                   opens, it maps, so it gets the rewritten copy */
/* ioctl(-1, LX_IG_ATTACH_CMD, base): "I mapped a region at base, fill in its
   process page". Answered by the supervisor; the host kernel says EBADF. */
#define LX_IG_ATTACH_CMD  0x6c780001u
/* ioctl(-1, LX_IG_PID_CMD, host pid): the guest pid of a process a wait of
   ours returned, when stats.pids has no room for it. */
#define LX_IG_PID_CMD     0x6c780002u
/* ioctl(-1, LX_IG_FLUSH_CMD): "read my logs" (the fd events, stats.names). */
#define LX_IG_FLUSH_CMD   0x6c780003u
#define LX_IG_READY       0x59444145524c584cULL /* the region is whole */
/* Bump when a stub's contract with the blob changes: rewritten copies made
   for another value are not used. */
#define LX_IG_STUB_ABI    11u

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
/* dirs[] and own[] are tried in their first few slots first: the kernel maps
   the 64 KB around a page that is touched, so while those have room a
   process's lookups cost it one page fault a table, not one each. */
#define LX_IG_NEAR_PROBES 8u
#define LX_IG_DIR_NEAR   4096u
#define LX_IG_OWN_NEAR   2048u
#define LX_IG_OWN_SLOTS  65536u  /* files with an owner or mode on record */
#define LX_IG_EXC_BLOOM_WORDS 512u   /* 4 KB */
#define LX_IG_CWD_SLOTS  256u    /* processes whose cwd the blob knows */
#define LX_IG_CWD_MAX    256u    /* longer cwds: relative paths fall back */
#define LX_IG_EVENTS     256u    /* fd events a process can hold unapplied */
#define LX_IG_SUBSTS     512u    /* files with a rewritten copy (or known to need none) */
#define LX_IG_SUBST_PATH 160u
#define LX_IG_SUBST_ORIG 256u
#define LX_IG_COPIES     1024u
#define LX_IG_UTS        390u    /* struct new_utsname */
#define LX_IG_PIDS       2048u
#define LX_IG_WAITED     64u
#define LX_IG_NAMES      64u     /* files made and removed, not yet on record */
#define LX_IG_HOST_NODES 5u
#define LX_IG_NO_SELINUX 0x100u  /* there is no /sys/fs/selinux */
#define LX_IG_OWN_MAPS   0x200u  /* /proc/self/maps is linuxity's to write */

/* The handler's "run the real syscall" answer. */
#define LX_IG_FALLBACK   (-0x7fffffffffffffffLL - 1)

/* exc entries: a removed path blocks itself and everything under it (plain
   hash); the rest only the exact path (hash xor this). A directory holding
   a removed name is listed by the supervisor (hash xor WO_DIR). A host path
   that is mounted somewhere is not to be removed (hash xor MNT). */
#define LX_IG_LEAF_SALT  0x9e3779b97f4a7c15ULL
#define LX_IG_MNT_SALT   0xa24baed4963ee407ULL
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

/* A process's cwd, by host tgid (the blob asks getpid with its key), with no
   link in it. The supervisor makes and drops the slots. The process writes its
   own at a chdir it does itself, the supervisor at one that trapped and when
   the directory is renamed; `seq` made odd is the lock between them. */
struct lx_ig_cwd {
    uint32_t seq;    /* seqlock */
    int32_t  tgid;   /* 0: free */
    uint32_t len;
    uint32_t shared; /* the cwd is another process's too (CLONE_FS): the supervisor's alone, len 0 */
    char path[LX_IG_CWD_MAX];
};

/* A host file the dynamic loader may open, and the rewritten copy to hand it
   instead (len 0: it needs none). Matched on the whole identity, so a file
   that changed is simply not found. */
struct lx_ig_subst {
    uint32_t seq;     /* seqlock; 0: never used */
    uint16_t len;
    uint16_t olen;    /* of orig; 0: too long to be here */
    uint64_t dev, ino;
    int64_t  size, mtime, mtime_ns;
    uint64_t cdev, cino;   /* the copy's own */
    char path[LX_IG_SUBST_PATH];
    char orig[LX_IG_SUBST_ORIG];   /* the file it is a copy of, by its host path */
};

/* What the supervisor has on record for a guest path (a chown, a chmod the
   host inode didn't take): the owner, and the mode where one is recorded.
   Written under table.seq. hash 0: free. A record that went away stays as
   root's with the host's mode, which is what no record means. */
#define LX_IG_OWN_HOST_MODE 0xffffffffu
struct lx_ig_own {
    uint64_t hash;
    uint32_t uid, gid;
    uint32_t mode;     /* 07777 bits, or HOST_MODE: the inode's own */
    uint32_t pad;
};

#define LX_IG_CPU_WORDS 4u
struct lx_ig_table {
    uint64_t magic;
    uint32_t version;
    uint32_t seq;      /* seqlock: odd while the supervisor changes things */
    uint32_t enabled;  /* 0: every call falls back */
    uint32_t dir_gen;
    uint32_t n_mounts;
    uint32_t off_ops;  /* debug: ops the blob must leave to the trap (bit per op) */
    uint64_t key[2];   /* goes in the blob's syscalls' args 4 and 5 */
    uint32_t host_owners;  /* a file with no owner on record is the host's, not root's */
    uint32_t pid_ns;       /* pid namespaces are about: a pid is not one number to all */
    uint32_t fork_ok; /* nothing counts processes: a fork is the host's to allow */
    /* the host forbids these two, which every program calls as it starts
       (Android's app filter does): ENOSYS, as the supervisor answers */
    uint32_t no_robust_list, no_rseq;
    uint32_t winsz_req;    /* the ioctl request for a terminal's size (0: none) */
    uint32_t tty_req[2]; /* the ioctl requests that ask "is this a terminal"
                            (abi/wire/fcntl.hpp names them; 0: none) */
    uint32_t pid_top;    /* the highest guest pid given out so far (0: not kept): a
                            higher one is nobody's */
    uint32_t host_nodes; /* bit per file of host_node()'s (handler.c), in its order:
                            the name leads to the host's own file, and an open of
                            it is just that; and LX_IG_NO_SELINUX, LX_IG_OWN_MAPS */
    uint32_t thread_ok;  /* the host has clone3 and lets anybody call it */
    uint32_t n_cpus, pad2; /* how many CPUs the guest is told of (0: ask) */
    uint64_t cpus[LX_IG_CPU_WORDS]; /* where a task held on one CPU may run by what
                            the guest is told; 0: ask (one chose for itself) */
    /* every exc hash sets bit (h & mask) and (h >> 32 & mask): a path no
       exception can match is ruled out without touching exc[] */
    uint64_t exc_bloom[LX_IG_EXC_BLOOM_WORDS];
    /* bit (length & 511) of every path that has a LEAF_SALT entry: a path as
       long as none of them needn't be hashed to know that it has none */
    uint64_t leaf_lens[8];
    struct lx_ig_mount mounts[LX_IG_MAX_MOUNTS];
    char fs_list[256];  /* the host file that is the guest's /proc/filesystems, where
                           the host's own can't be read (Android); "": it can */
    /* For a process's own /proc/self/maps, written where it is asked for: */
    char stub[256];     /* the program every guest is started with (host/exec_stub):
                           not a file the guest is to see; "": none */
    char dso_dir[256];  /* where the rewritten copies are; "": there are none */
    uint16_t copies[LX_IG_COPIES];  /* subst[] by a copy's own inode: slot + 1 */
    char uts[LX_IG_UTS];  /* what uname answers, all but in a UTS namespace */
    uint16_t uts_ok;
    char pad1[16688];   /* dirs, exc and own start on 64 KB */
    struct lx_ig_dir dirs[LX_IG_DIR_SLOTS];
    uint64_t exc[LX_IG_EXC_SLOTS];
    struct lx_ig_subst subst[LX_IG_SUBSTS];
    struct lx_ig_own own[LX_IG_OWN_SLOTS] __attribute__((aligned(0x10000)));
};

/* An fd the blob changed, for the supervisor to replay into its table in
   reservation order. Carries what the fd became, so a later reuse of the
   number by another thread can't be mistaken for it. A slot is reserved
   before the call is made, so an open that got the number a close in another
   thread had just freed may come before that close: of two about one fd the
   later is the one whose `at` is. */
struct lx_ig_ev {
    uint32_t seq;   /* = index + 1 once the entry is complete */
    uint8_t  op;    /* OPEN: fd is now path; CLOSE: fd is gone; CHDIR: see stats.cwds */
    uint8_t  flags; /* the fd map flags it got */
    uint16_t len;
    int32_t  fd;
    uint32_t at;    /* the fd map entry's seq as this left it, | 1 (0: not known) */
    char path[LX_IG_FD_PATH];
};
enum { LX_IG_EV_NOOP = 0, LX_IG_EV_OPEN = 1, LX_IG_EV_CLOSE = 2, LX_IG_EV_DUP = 3, LX_IG_EV_CHDIR = 4 };

/* One of the stacks. `frame` says whose it is: 0 nobody's, else an address on
   the taker's own stack. No signal handler runs on a thread that has one: one
   that never returns would leave the stack taken and an event half written.
   Every signal stops at the supervisor on its way in, which sees by the stack
   pointer or by `frame` that the thread has a stack, blocks the lot, leaves
   the mask the thread had in `mask`, marks `frame` with LX_IG_HELD and queues
   the signal again. The blob gives a marked stack back and then the mask. So a
   call makes no other for this, and only a signal that hits pays. */
#define LX_IG_HELD 1u
/* `frame` too: the taker is making a process in its own memory, and what it
   must find again afterwards is on the stack it took (struct lx_fork in
   handler.c). Its child runs on the taker's own stack meanwhile, so only where
   the code is (lx_ig_header.fork_start) tells the two apart. */
#define LX_IG_LENT 2u
struct lx_ig_crit {
    uint64_t frame, mask;
};

/* Per process, at base + LX_IG_PROC_OFF. */
#define LX_IG_LIMITS_KNOWN 0x80000000u
struct lx_ig_proc {
    uint32_t disabled, pad0;
    int32_t  owner;     /* host tgid whose fd table the fd map describes; a
                           vfork child shares this memory but not the fds,
                           so only the owner may change fds in the guest. 0
                           while more than one process is in this memory: a
                           caller that finds itself named here is that one */
    uint32_t slot;      /* the owner's index into stats.ev; >= CWD_SLOTS: none */
    uint32_t privileged;/* the owner may open anything it can read (root) */
    uint32_t ev_rd;     /* events the supervisor has applied */
    uint32_t ev_wr;     /* events reserved (blob) */
    uint32_t loader_open; /* the blob left a loader's open of a file it has no
                             copy on record for to the supervisor, which decides */
    uint64_t pad1;
    uint64_t ready;     /* LX_IG_READY once everything is mapped */
    uint64_t boot_key[2];   /* for a self-mapped region: the key, and the */
    char     boot_table[200]; /* table file to map */
    /* What getpid and the four get*id calls answer for the owner, while
       ids_ok: kept by the supervisor, which is the only one that changes
       them (each change is a trapped call of this process). */
    uint32_t ids_ok;
    int32_t  pid;
    uint32_t uid, euid, gid, egid;
    uint32_t fsuid, fsgid;   /* whom file permissions are judged for */
    uint32_t suid, sgid, pad3[2];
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
    /* What /proc/self/exe leads to (0 bytes: ask the supervisor). The same
       for as long as the image is, and exec drops this page with it. */
    uint32_t exe_len, pad2;
    char     exe[256];
    /* Its wait4 is the supervisor's: it has threads (glibc's cancellation
       looks at the pc a call blocks at), or traces another process. */
    uint32_t no_wait;
    uint32_t exit_told;  /* each of its tasks stops as it exits: one more shared
                            mapping changes nothing for the supervisor */
    struct lx_ig_crit crit[LX_IG_STACKS];   /* (on a page every process writes) */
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
/* of a NAMED one, in ref: made up, and a stat of it is that of an empty file
   of root's, or (OWN) of whoever has the fd */
#define LX_IG_REF_SYNTH 0x80000000u
#define LX_IG_REF_OWN   0x80000001u
#define LX_IG_REF_MEM   0x80000002u  /* OWN, and open for writing, which it isn't to say */
struct lx_ig_fd {
    uint32_t seq;       /* seqlock */
    uint8_t  kind;      /* HOST: a host file or dir at path. NONE: something
                           only the supervisor (or nobody) knows */
    uint8_t  flags;
    uint16_t len;
    uint32_t gen;       /* table.dir_gen + stats.moved when the path was last known right */
    uint32_t ref;       /* UNION: which listing slot, + 1. NAMED: REF_SYNTH,
                           if a stat of it says just that the supervisor made it
                           up (root's, no size). Else the table.seq at which
                           nothing on record made the file at path special, and no
                           link led to it (0: not known); good while that is the seq */
    uint64_t dev, ino;
    char path[LX_IG_FD_PATH];
};

/* The writable page of a rewritten library. The loader's of a new image is
   where the supervisor, stopped with the process at its exec, leaves what
   the process page is to hold: the start-up code copies it in, and needn't
   ask (LX_IG_ATTACH_CMD). `base` is written last and names the region; 0:
   nothing was left. */
#define LX_IG_MAIL_MAGIC  0x4c49414d5846584cULL
#define LX_IG_MAIL_PROC   720u     /* bytes of lx_ig_proc, all that is before crit[] */
#define LX_IG_MAIL_FDS    13u
struct lx_ig_mail {
    uint32_t state;    /* of the start-up code: 0 new, 1 there, 2 never, 3 at it */
    uint32_t pad;
    uint64_t magic;    /* the file has it: this is such a page */
    uint64_t base;
    uint32_t n_fds, pad2;
    unsigned char proc[LX_IG_MAIL_PROC];
    struct lx_ig_fd fds[LX_IG_MAIL_FDS];   /* seq: the fd number each is for */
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
/* A name the blob made or removed. The supervisor puts it on record (whose a
   new file is; that a removed one's record is gone) before it handles any
   trapped call; until then a stat finds the owner here, by inode. `state` is
   index << 2 | LX_IG_NAME_*, 0 for a slot nobody has. */
enum { LX_IG_NAME_BUSY = 1, LX_IG_NAME_DONE = 2, LX_IG_NAME_NOOP = 3 };
/* A rename is two of them, one after the other: FROM, with the old name and
   the inode of the file it replaced (0: none, or it lives on), and TO, with
   the new name. So is a link: OF, the name there was, and TO. The second is
   finished first. */
enum { LX_IG_NAME_MADE = 1, LX_IG_NAME_GONE = 2, LX_IG_NAME_FROM = 3, LX_IG_NAME_OF = 4, LX_IG_NAME_TO = 5,
       LX_IG_NAME_NODIR = 6 /* GONE, and it was a directory */ };
struct lx_ig_name {
    uint32_t state;
    uint16_t op, len;
    uint64_t dev, ino;
    uint32_t uid, gid;
    uint32_t mode, pad;    /* kept on record, or LX_IG_OWN_HOST_MODE */
    char     path[LX_IG_FD_PATH];
};
/* A directory some process found good (dir_verify() and caller_may_walk() in
   handler.c), for the next one that comes by. `what` is the generation (as in
   lx_ig_dir), the path's length << 32 and no_upper << 48; `check` the path's
   hash xor a mix of `what`. Two that write one slot at once leave a pair that
   doesn't match, which is as good as none. */
struct lx_ig_vdir {
    uint64_t check, what;
};
/* What an lstat in the lower layer of an overlay said (low_stat() in
   handler.c). Nothing the guest does changes that layer; for what the host may
   do to it, and the time of the last read, an answer is good for two seconds,
   as a network file system's are. */
#define LX_IG_LOWS     2048u
#define LX_IG_LOWS_NEAR 256u    /* used first, for the same reason as LX_IG_NEAR_PROBES: */
#define LX_IG_LOWS_TRIES 3u     /* what a program's start looks up fits in one page fault */
#define LX_IG_LOW_TTL  4096u     /* in lx_ig_ticks() */
struct lx_ig_low {
    uint32_t seq;        /* odd: being written; 0: never was */
    uint32_t when;
    uint64_t key;        /* of the guest path and the mount */
    uint32_t len, there; /* there 0: no such name */
    uint64_t st[18];
    uint64_t pad[3];
};
struct lx_ig_stats {
    uint64_t hits;      /* calls answered in the guest */
    uint32_t evsum;     /* bumped with any ev[] */
    uint32_t pad;
    uint32_t ev[LX_IG_CWD_SLOTS];   /* bumped when a process (by tgid) logs an fd event */
    uint32_t gate[512];  /* debug (table.off_ops bit 31): host calls the blob made, by nr */
    /* Guest processes by host pid (host << 32 | guest) and by guest pid
       (guest << 32 | host), at the pid's own index and on for PROBES slots.
       Written by the supervisor. One that isn't here is asked about. */
    uint64_t pids[LX_IG_PIDS], gpids[LX_IG_PIDS];
    uint32_t waited_wr;                  /* guest pids the blob's waits returned */
    uint32_t moved;                      /* files the blob has renamed */
    uint32_t dirs_gone, pad2;            /* directories it has removed */
    int32_t  waited[LX_IG_WAITED];
    uint32_t names_wr, names_rd;         /* names[]: taken (blob), on record (supervisor) */
    struct lx_ig_name names[LX_IG_NAMES];
    struct lx_ig_vdir vdirs[LX_IG_VDIRS];
    struct lx_ig_cwd cwds[LX_IG_CWD_SLOTS];
    struct lx_ig_low lows[LX_IG_LOWS] __attribute__((aligned(0x10000)));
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
    /* The blob's wait4: from wait_start until the kernel has it, a process
       told to leave its waits to the supervisor (no_wait) goes to wait_bail
       instead; wait_done is right after the syscall instruction. */
    uint32_t wait_start, wait_done, wait_bail;
    /* The blob's vfork. [fork_start, fork_done]: before the call, or it is to
       start over. From there to fork_parent: the child, if the call returned 0
       there. On to fork_end: the parent, its stack still LENT. fork_done with
       FALLBACK for a result gives the call up. The last three count from
       fork_start. */
    uint32_t fork_start;
    uint16_t fork_done, fork_parent, fork_end, pad;
};

/* static_cast under C++ so the header stays clean with -Wold-style-cast. */
#ifdef __cplusplus
#define LX_IG_CAST(T, x) static_cast<T>(x)
#else
#define LX_IG_CAST(T, x) ((T)(x))
#endif

/* The hash of a path, eight bytes at a step. A walk over a path has the hash of
   each directory on the way for a step more: lx_ig_mix() what is before the
   word the directory ends in, lx_ig_finish() with the part of that word that is
   its own. Never 0 (0 marks an empty slot). */
#define LX_IG_HASH_INIT 1469598103934665603ULL
static inline uint64_t lx_ig_mix(uint64_t h, uint64_t w) {
    h = (h ^ w) * 0x9e3779b97f4a7c15ULL;
    return h ^ h >> 32;
}
static inline uint64_t lx_ig_finish(uint64_t h, uint64_t tail, uint32_t n) {
    h = lx_ig_mix(lx_ig_mix(h, tail), n);
    return h ? h : 1;
}
/* s[0..n) as a word, n < 8 (what is after it is not looked at) */
static inline uint64_t lx_ig_tail(const char* s, uint32_t n) {
    uint64_t w = 0;
    uint32_t k = 0;
    if (n & 4) { uint32_t x; __builtin_memcpy(&x, s, 4); w = x; k = 4; }
    if (n & 2) { uint16_t x; __builtin_memcpy(&x, s + k, 2); w |= LX_IG_CAST(uint64_t, x) << (8 * k); k += 2; }
    if (n & 1) w |= LX_IG_CAST(uint64_t, LX_IG_CAST(unsigned char, s[k])) << (8 * k);
    return w;
}
static inline uint64_t lx_ig_hash(const char* s, uint32_t n) {
    uint64_t h = LX_IG_HASH_INIT;
    uint32_t i = 0;
    for (; i + 8 <= n; i += 8) {
        uint64_t w;
        __builtin_memcpy(&w, s + i, 8);
        h = lx_ig_mix(h, w);
    }
    return lx_ig_finish(h, lx_ig_tail(s + i, n - i), n);
}

/* Where in copies[] the search for the copy with inode number `cino` starts. */
static inline uint32_t lx_ig_copy_slot(uint64_t cino) {
    return LX_IG_CAST(uint32_t, cino * 0x9e3779b97f4a7c15ULL >> 40) & (LX_IG_COPIES - 1);
}

/* Where in dirs[] or own[] try number k (below NEAR_PROBES + PROBES) for hash
   h looks. */
static inline uint32_t lx_ig_slot(uint64_t h, uint32_t k, uint32_t near, uint32_t all) {
    return k < LX_IG_NEAR_PROBES ? (LX_IG_CAST(uint32_t, h) + k) & (near - 1)
                                 : (LX_IG_CAST(uint32_t, h >> 32) + k) & (all - 1);
}

#endif
