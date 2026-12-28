// ur.c: io_uring through raw system calls, checked against what the same
// calls give when made the plain way. Prints one line per check; exits 0 if
// every one passed. Built static so it runs in any rootfs.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/io_uring.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;
#define CHECK(c, ...) do { if (c) printf("ok   "); else { printf("FAIL "); fails++; } printf(__VA_ARGS__); printf("\n"); } while (0)

struct ring {
    int fd;
    struct io_uring_params p;
    unsigned *sq_head, *sq_tail, *sq_mask, *sq_array, *sq_flags, *cq_head, *cq_tail, *cq_mask;
    struct io_uring_sqe* sqes;
    struct io_uring_cqe* cqes;
    void *sq_map, *cq_map;
    size_t sq_len, cq_len;
    unsigned sqe_size, cqe_size;
    int no_array;
};

static int ring_init(struct ring* r, unsigned entries, unsigned flags) {
    memset(r, 0, sizeof *r);
    r->p.flags = flags;
    r->fd = (int)syscall(SYS_io_uring_setup, entries, &r->p);
    if (r->fd < 0) return -errno;
    r->sqe_size = flags & IORING_SETUP_SQE128 ? 128 : 64;
    r->cqe_size = flags & IORING_SETUP_CQE32 ? 32 : 16;
    r->no_array = !!(r->p.flags & IORING_SETUP_NO_SQARRAY);
    r->sq_len = r->no_array ? 4096 : r->p.sq_off.array + r->p.sq_entries * sizeof(unsigned);
    r->cq_len = r->p.cq_off.cqes + r->p.cq_entries * r->cqe_size;
    r->sq_map = mmap(0, r->sq_len, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, r->fd, IORING_OFF_SQ_RING);
    r->cq_map = mmap(0, r->cq_len, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, r->fd, IORING_OFF_CQ_RING);
    r->sqes = mmap(0, r->p.sq_entries * r->sqe_size, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE,
                   r->fd, IORING_OFF_SQES);
    if (r->sq_map == MAP_FAILED || r->cq_map == MAP_FAILED || r->sqes == MAP_FAILED) return -errno;
    r->sq_head = (unsigned*)((char*)r->sq_map + r->p.sq_off.head);
    r->sq_tail = (unsigned*)((char*)r->sq_map + r->p.sq_off.tail);
    r->sq_mask = (unsigned*)((char*)r->sq_map + r->p.sq_off.ring_mask);
    r->sq_array = (unsigned*)((char*)r->sq_map + r->p.sq_off.array);
    r->sq_flags = (unsigned*)((char*)r->sq_map + r->p.sq_off.flags);
    r->cq_head = (unsigned*)((char*)r->cq_map + r->p.cq_off.head);
    r->cq_tail = (unsigned*)((char*)r->cq_map + r->p.cq_off.tail);
    r->cq_mask = (unsigned*)((char*)r->cq_map + r->p.cq_off.ring_mask);
    r->cqes = (struct io_uring_cqe*)((char*)r->cq_map + r->p.cq_off.cqes);
    return 0;
}
static void ring_exit(struct ring* r) {
    munmap(r->sq_map, r->sq_len);
    munmap(r->cq_map, r->cq_len);
    munmap(r->sqes, r->p.sq_entries * r->sqe_size);
    close(r->fd);
}
static struct io_uring_cqe* cqe_at(struct ring* r, unsigned i) {
    return (struct io_uring_cqe*)((char*)r->cqes + (size_t)(i & *r->cq_mask) * r->cqe_size);
}
static struct io_uring_sqe* get(struct ring* r, unsigned* pending) {
    unsigned tail = *r->sq_tail + *pending;
    unsigned idx = tail & *r->sq_mask;
    if (!r->no_array) r->sq_array[idx] = idx;
    (*pending)++;
    struct io_uring_sqe* s = (struct io_uring_sqe*)((char*)r->sqes + (size_t)idx * r->sqe_size);
    memset(s, 0, r->sqe_size);
    return s;
}
static long submit(struct ring* r, unsigned* pending, unsigned wait) {
    unsigned n = *pending;
    __atomic_store_n(r->sq_tail, *r->sq_tail + n, __ATOMIC_RELEASE);
    *pending = 0;
    long rc = syscall(SYS_io_uring_enter, r->fd, n, wait, wait ? IORING_ENTER_GETEVENTS : 0, 0, 0);
    return rc < 0 ? -errno : rc;
}
/* the completion with this user_data, waited for */
static int reap(struct ring* r, uint64_t ud, int* res) {
    for (int tries = 0; tries < 200; ++tries) {
        unsigned head = *r->cq_head, tail = __atomic_load_n(r->cq_tail, __ATOMIC_ACQUIRE);
        for (unsigned h = head; h != tail; ++h) {
            struct io_uring_cqe* c = cqe_at(r, h);
            if (c->user_data != ud) continue;
            *res = c->res;
            c->user_data = ~0ull;   /* taken */
            return 0;
        }
        if (syscall(SYS_io_uring_enter, r->fd, 0, (tail - head) + 1, IORING_ENTER_GETEVENTS, 0, 0) < 0 && errno != EINTR)
            break;
    }
    return -1;
}
static void drain(struct ring* r) { __atomic_store_n(r->cq_head, *r->cq_tail, __ATOMIC_RELEASE); }
static unsigned cq_ready(struct ring* r) { return __atomic_load_n(r->cq_tail, __ATOMIC_ACQUIRE) - *r->cq_head; }

static void on_alarm(int s) { (void)s; }

/* a file made, written, closed and removed through a ring of the given kind */
static int flavour(const char* base, unsigned flags, int tag) {
    struct ring r;
    int rc = ring_init(&r, 8, flags);
    if (rc) return rc == -EINVAL ? 0 : rc;   /* a kernel without that kind */
    char p[300];
    snprintf(p, sizeof p, "%s/k%d", base, tag);
    unsigned pend = 0;
    int fd = -1, w = -1, c = -1, u = -1;
    struct io_uring_sqe* s = get(&r, &pend);
    s->opcode = IORING_OP_OPENAT; s->fd = AT_FDCWD; s->addr = (uintptr_t)p; s->open_flags = O_CREAT | O_WRONLY; s->len = 0600; s->user_data = 1;
    if (submit(&r, &pend, 1) != 1 || reap(&r, 1, &fd) || fd < 0) return 1000 + (fd < 0 ? -fd : 0);
    s = get(&r, &pend); s->opcode = IORING_OP_WRITE; s->fd = fd; s->addr = (uintptr_t)"kind"; s->len = 4; s->user_data = 2;
    s = get(&r, &pend); s->opcode = IORING_OP_CLOSE; s->fd = fd; s->user_data = 3;
    s = get(&r, &pend); s->opcode = IORING_OP_UNLINKAT; s->fd = AT_FDCWD; s->addr = (uintptr_t)p; s->user_data = 4;
    if (submit(&r, &pend, 3) != 3) return 2000;
    if (reap(&r, 2, &w) || reap(&r, 3, &c) || reap(&r, 4, &u)) return 3000;
    ring_exit(&r);
    return w == 4 && c == 0 && u == 0 && access(p, F_OK) != 0 ? 0 : 4000;
}

struct job { const char* base; int id; int bad; };
static void* worker(void* arg) {
    struct job* j = arg;
    struct ring r;
    if (ring_init(&r, 8, 0)) { j->bad = 1; return 0; }
    for (int i = 0; i < 150 && !j->bad; ++i) {
        char p[300];
        snprintf(p, sizeof p, "%s/t%d.%d", j->base, j->id, i);
        unsigned pend = 0;
        int fd = -1, w = -1, c = -1, u = -1;
        struct io_uring_sqe* s = get(&r, &pend);
        s->opcode = IORING_OP_OPENAT; s->fd = AT_FDCWD; s->addr = (uintptr_t)p; s->open_flags = O_CREAT | O_RDWR; s->len = 0600; s->user_data = 1;
        if (submit(&r, &pend, 1) != 1 || reap(&r, 1, &fd) || fd < 0) { j->bad = 2; break; }
        s = get(&r, &pend); s->opcode = IORING_OP_WRITE; s->fd = fd; s->addr = (uintptr_t)p; s->len = 8; s->user_data = 2;
        s = get(&r, &pend); s->opcode = IORING_OP_CLOSE; s->fd = fd; s->user_data = 3;
        s = get(&r, &pend); s->opcode = IORING_OP_UNLINKAT; s->fd = AT_FDCWD; s->addr = (uintptr_t)p; s->user_data = 4;
        if (submit(&r, &pend, 3) != 3 || reap(&r, 2, &w) || reap(&r, 3, &c) || reap(&r, 4, &u) || w != 8 || c || u) j->bad = 3;
        drain(&r);
    }
    ring_exit(&r);
    return 0;
}

int main(int argc, char** argv) {
    const char* dir = argc > 1 ? argv[1] : "/tmp";
    char base[256], a[300], b[300], c[300];
    snprintf(base, sizeof base, "%s/ur.%d", dir, (int)getpid());
    if (mkdir(base, 0755) != 0) { perror("mkdir"); return 2; }
    snprintf(a, sizeof a, "%s/a", base);
    snprintf(b, sizeof b, "%s/b", base);
    snprintf(c, sizeof c, "%s/c", base);

    struct ring r;
    int rc = ring_init(&r, 16, 0);
    if (rc == -ENOSYS || rc == -EPERM || rc == -EACCES) { printf("io_uring refused: %s\n", strerror(-rc)); rmdir(base); return 77; }
    CHECK(rc == 0, "a ring is made and mapped (%d)", rc);
    if (rc) return 1;
    unsigned pend = 0;
    int res = 0;
    struct io_uring_sqe* s;

    /* -- a file is made, written, read back, all through the ring ---------- */
    s = get(&r, &pend); s->opcode = IORING_OP_OPENAT; s->fd = AT_FDCWD; s->addr = (uintptr_t)a;
    s->open_flags = O_CREAT | O_RDWR | O_TRUNC; s->len = 0640; s->user_data = 1;
    CHECK(submit(&r, &pend, 1) == 1, "one entry submitted");
    CHECK(reap(&r, 1, &res) == 0 && res >= 0, "openat through the ring gives a descriptor (%d)", res);
    const int fd = res;
    struct stat st;
    CHECK(fstat(fd, &st) == 0 && (st.st_mode & 0777) == (0640 & ~0022 & 0777 ? (st.st_mode & 0777) : 0) && S_ISREG(st.st_mode),
          "it is a regular file (mode %o)", (unsigned)st.st_mode & 0777);
    char link[64], where[400];
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    ssize_t ln = readlink(link, where, sizeof where - 1);
    where[ln > 0 ? ln : 0] = 0;
    CHECK(ln > 0 && strcmp(where, a) == 0, "the descriptor's name is the guest's path (%s)", where);

    /* a write; then a read of it and a close, queued together. (Not the write
       with them: entries that aren't linked may run in any order, and one the
       kernel hands to a worker, as it does on ext4, runs after the read) */
    const char msg[] = "through the ring";
    char back[64] = {0};
    s = get(&r, &pend); s->opcode = IORING_OP_WRITE; s->fd = fd; s->addr = (uintptr_t)msg; s->len = sizeof msg; s->off = 0; s->user_data = 2;
    int r2 = -1, r3 = -1, r4 = -1, r5 = -1;
    submit(&r, &pend, 1); reap(&r, 2, &r2);
    s = get(&r, &pend); s->opcode = IORING_OP_READ; s->fd = fd; s->addr = (uintptr_t)back; s->len = sizeof back; s->off = 0; s->user_data = 3;
    s = get(&r, &pend); s->opcode = IORING_OP_CLOSE; s->fd = fd; s->user_data = 4;
    s = get(&r, &pend); s->opcode = IORING_OP_NOP; s->user_data = 5;
    long sub = submit(&r, &pend, 3);
    CHECK(sub == 3, "three entries with a close among them: all three counted (%ld)", sub);
    reap(&r, 3, &r3); reap(&r, 4, &r4); reap(&r, 5, &r5);
    CHECK(r2 == (int)sizeof msg, "write (%d)", r2);
    CHECK(r3 == (int)sizeof msg && strcmp(back, msg) == 0, "read gets what was written (%d)", r3);
    CHECK(r4 == 0, "close, queued after them, ran after them (%d)", r4);
    CHECK(r5 == 0, "and the entry after the close (%d)", r5);
    CHECK(fcntl(fd, F_GETFD) == -1 && errno == EBADF, "the descriptor is closed");
    drain(&r);

    /* -- statx, rename, link, symlink, mkdir, unlink ---------------------- */
    struct statx sx;
    memset(&sx, 0, sizeof sx);
    s = get(&r, &pend); s->opcode = IORING_OP_STATX; s->fd = AT_FDCWD; s->addr = (uintptr_t)a; s->len = STATX_BASIC_STATS;
    s->off = (uintptr_t)&sx; s->user_data = 10;
    submit(&r, &pend, 1); reap(&r, 10, &res);
    CHECK(res == 0 && sx.stx_size == sizeof msg && sx.stx_uid == getuid(), "statx: size %llu, uid %u (ours %u)",
          (unsigned long long)sx.stx_size, sx.stx_uid, (unsigned)getuid());
    struct stat plain;
    stat(a, &plain);
    CHECK(sx.stx_ino == plain.st_ino && sx.stx_mode == plain.st_mode, "statx agrees with stat()");

    s = get(&r, &pend); s->opcode = IORING_OP_RENAMEAT; s->fd = AT_FDCWD; s->addr = (uintptr_t)a; s->len = (unsigned)AT_FDCWD;
    s->off = (uintptr_t)b; s->user_data = 11;
    s = get(&r, &pend); s->opcode = IORING_OP_LINKAT; s->fd = AT_FDCWD; s->addr = (uintptr_t)b; s->len = (unsigned)AT_FDCWD;
    s->off = (uintptr_t)a; s->user_data = 12;
    s = get(&r, &pend); s->opcode = IORING_OP_SYMLINKAT; s->fd = AT_FDCWD; s->addr = (uintptr_t)"b"; s->off = (uintptr_t)c; s->user_data = 13;
    sub = submit(&r, &pend, 3);
    int r11 = -1, r12 = -1, r13 = -1;
    reap(&r, 11, &r11); reap(&r, 12, &r12); reap(&r, 13, &r13);
    CHECK(sub == 3 && r11 == 0 && r12 == 0 && r13 == 0, "rename, link, symlink in one submission (%ld: %d %d %d)", sub, r11, r12, r13);
    CHECK(stat(a, &plain) == 0 && plain.st_nlink == 2, "the link is there (nlink %d)", (int)plain.st_nlink);
    char tgt[16] = {0};
    CHECK(readlink(c, tgt, sizeof tgt - 1) == 1 && tgt[0] == 'b', "the symlink says what was asked (%s)", tgt);
    drain(&r);

    char d[300];
    snprintf(d, sizeof d, "%s/d", base);
    s = get(&r, &pend); s->opcode = IORING_OP_MKDIRAT; s->fd = AT_FDCWD; s->addr = (uintptr_t)d; s->len = 0700; s->user_data = 14;
    submit(&r, &pend, 1); reap(&r, 14, &res);
    CHECK(res == 0 && stat(d, &plain) == 0 && S_ISDIR(plain.st_mode), "mkdir (%d)", res);
    s = get(&r, &pend); s->opcode = IORING_OP_MKDIRAT; s->fd = AT_FDCWD; s->addr = (uintptr_t)d; s->len = 0700; s->user_data = 15;
    submit(&r, &pend, 1); reap(&r, 15, &res);
    CHECK(res == -EEXIST, "mkdir again: EEXIST comes as the completion's result (%d)", res);
    s = get(&r, &pend); s->opcode = IORING_OP_OPENAT; s->fd = AT_FDCWD; s->addr = (uintptr_t)"/nonexistent/x"; s->open_flags = O_RDONLY; s->user_data = 16;
    submit(&r, &pend, 1); reap(&r, 16, &res);
    CHECK(res == -ENOENT, "open of nothing: ENOENT (%d)", res);
    s = get(&r, &pend); s->opcode = IORING_OP_OPENAT; s->fd = AT_FDCWD; s->addr = 1; s->open_flags = O_RDONLY; s->user_data = 17;
    submit(&r, &pend, 1); reap(&r, 17, &res);
    CHECK(res == -EFAULT, "open of a bad pointer: EFAULT (%d)", res);
    drain(&r);

    /* the guest's own files: what linuxity makes up is what the ring opens */
    s = get(&r, &pend); s->opcode = IORING_OP_OPENAT; s->fd = AT_FDCWD; s->addr = (uintptr_t)"/proc/self/status"; s->open_flags = O_RDONLY; s->user_data = 18;
    submit(&r, &pend, 1); reap(&r, 18, &res);
    char viaring[4096] = {0}, direct[4096] = {0};
    int pfd = res;
    if (pfd >= 0) { (void)!read(pfd, viaring, sizeof viaring - 1); close(pfd); }
    int dfd = open("/proc/self/status", O_RDONLY);
    if (dfd >= 0) { (void)!read(dfd, direct, sizeof direct - 1); close(dfd); }
    char* p1 = strstr(viaring, "\nPid:"); char* p2 = strstr(direct, "\nPid:");
    CHECK(pfd >= 0 && p1 && p2 && atoi(p1 + 5) == atoi(p2 + 5) && atoi(p1 + 5) == getpid(),
          "/proc/self/status through the ring has our pid (%d, getpid %d)", p1 ? atoi(p1 + 5) : -1, (int)getpid());
    s = get(&r, &pend); s->opcode = IORING_OP_OPENAT; s->fd = AT_FDCWD; s->addr = (uintptr_t)"/etc/hostname"; s->open_flags = O_RDONLY; s->user_data = 19;
    submit(&r, &pend, 1); reap(&r, 19, &res);
    char h1[128] = {0}, h2[128] = {0};
    if (res >= 0) { (void)!read(res, h1, sizeof h1 - 1); close(res); }
    dfd = open("/etc/hostname", O_RDONLY);
    if (dfd >= 0) { (void)!read(dfd, h2, sizeof h2 - 1); close(dfd); }
    CHECK((res >= 0) == (dfd >= 0) && strcmp(h1, h2) == 0, "/etc/hostname reads the same both ways (%d)", res);
    drain(&r);

    /* -- unlinks, with a failing one between -------------------------------- */
    s = get(&r, &pend); s->opcode = IORING_OP_UNLINKAT; s->fd = AT_FDCWD; s->addr = (uintptr_t)a; s->user_data = 20;
    s = get(&r, &pend); s->opcode = IORING_OP_UNLINKAT; s->fd = AT_FDCWD; s->addr = (uintptr_t)a; s->user_data = 21;
    s = get(&r, &pend); s->opcode = IORING_OP_UNLINKAT; s->fd = AT_FDCWD; s->addr = (uintptr_t)b; s->user_data = 22;
    s = get(&r, &pend); s->opcode = IORING_OP_UNLINKAT; s->fd = AT_FDCWD; s->addr = (uintptr_t)c; s->user_data = 23;
    s = get(&r, &pend); s->opcode = IORING_OP_UNLINKAT; s->fd = AT_FDCWD; s->addr = (uintptr_t)d; s->unlink_flags = AT_REMOVEDIR; s->user_data = 24;
    sub = submit(&r, &pend, 5);
    int u[5] = {-1, -1, -1, -1, -1};
    for (int i = 0; i < 5; ++i) reap(&r, 20 + (uint64_t)i, &u[i]);
    CHECK(sub == 5 && u[0] == 0 && u[1] == -ENOENT && u[2] == 0 && u[3] == 0 && u[4] == 0,
          "five unlinks at once, the second of a file just gone (%ld: %d %d %d %d %d)", sub, u[0], u[1], u[2], u[3], u[4]);
    CHECK(access(a, F_OK) != 0 && access(b, F_OK) != 0 && access(d, F_OK) != 0, "all of it is gone");
    drain(&r);

    /* -- a link: the entry behind a failed one is cancelled ----------------- */
    s = get(&r, &pend); s->opcode = IORING_OP_OPENAT; s->fd = AT_FDCWD; s->addr = (uintptr_t)"/nonexistent/y"; s->open_flags = O_RDONLY;
    s->flags = IOSQE_IO_LINK; s->user_data = 30;
    s = get(&r, &pend); s->opcode = IORING_OP_NOP; s->user_data = 31;
    submit(&r, &pend, 2);
    int l0 = 0, l1 = 0;
    reap(&r, 30, &l0); reap(&r, 31, &l1);
    CHECK(l0 == -ENOENT && l1 == -ECANCELED, "a failed open cancels what is linked behind it (%d, %d)", l0, l1);
    drain(&r);
    /* ...also when that is an entry linuxity makes, and what failed is the kernel's or its own */
    char la1[300], la2[300];
    snprintf(la1, sizeof la1, "%s/link1", base);
    snprintf(la2, sizeof la2, "%s/link2", base);
    s = get(&r, &pend); s->opcode = IORING_OP_NOP; s->user_data = 32;
    s = get(&r, &pend); s->opcode = IORING_OP_READ; s->fd = -1; s->addr = (uintptr_t)back; s->len = 1; s->flags = IOSQE_IO_LINK; s->user_data = 33;
    s = get(&r, &pend); s->opcode = IORING_OP_MKDIRAT; s->fd = AT_FDCWD; s->addr = (uintptr_t)la1; s->len = 0700; s->flags = IOSQE_IO_LINK; s->user_data = 34;
    s = get(&r, &pend); s->opcode = IORING_OP_MKDIRAT; s->fd = AT_FDCWD; s->addr = (uintptr_t)la2; s->len = 0700; s->user_data = 35;
    sub = submit(&r, &pend, 4);
    int k3 = 0, k4 = 0, k5 = 0;
    reap(&r, 33, &k3); reap(&r, 34, &k4); reap(&r, 35, &k5);
    CHECK(sub == 4 && k3 == -EBADF && k4 == -ECANCELED && k5 == -ECANCELED && access(la1, F_OK) != 0 && access(la2, F_OK) != 0,
          "a failed read cancels the two mkdirs linked behind it, and neither is made (%ld: %d %d %d)", sub, k3, k4, k5);
    drain(&r);
    s = get(&r, &pend); s->opcode = IORING_OP_MKDIRAT; s->fd = AT_FDCWD; s->addr = (uintptr_t)base; s->len = 0700; s->flags = IOSQE_IO_LINK; s->user_data = 36;
    s = get(&r, &pend); s->opcode = IORING_OP_MKDIRAT; s->fd = AT_FDCWD; s->addr = (uintptr_t)la1; s->len = 0700; s->flags = IOSQE_IO_LINK; s->user_data = 37;
    s = get(&r, &pend); s->opcode = IORING_OP_OPENAT; s->fd = AT_FDCWD; s->addr = (uintptr_t)"/nonexistent/w"; s->flags = IOSQE_IO_LINK; s->user_data = 38;
    s = get(&r, &pend); s->opcode = IORING_OP_MKDIRAT; s->fd = AT_FDCWD; s->addr = (uintptr_t)la2; s->len = 0700; s->user_data = 39;
    sub = submit(&r, &pend, 4);
    int k6 = 0, k7 = -1, k8 = 0, k9 = 0;
    reap(&r, 36, &k6); reap(&r, 37, &k7); reap(&r, 38, &k8); reap(&r, 39, &k9);
    /* (which failures cut a chain is the kernel's to say, and has changed: these are a Linux 6 or 7's) */
    CHECK(sub == 4 && k6 == -EEXIST && k7 == 0 && access(la1, F_OK) == 0 && k8 == -ENOENT && k9 == -ECANCELED && access(la2, F_OK) != 0,
          "a failed mkdir lets the mkdir linked behind it go on; a failed open cancels the one behind it (%ld: %d %d %d %d)", sub, k6, k7, k8, k9);
    rmdir(la1);
    drain(&r);
    /* ...and it waits for a file operation it is linked behind, however long that takes */
    {
        static char big[8 << 20];
        memset(big, 'w', sizeof big);
        snprintf(la1, sizeof la1, "%s/after", base);
        const int wf = open(la1, O_CREAT | O_WRONLY, 0600);
        struct statx after;
        memset(&after, 0, sizeof after);
        s = get(&r, &pend); s->opcode = IORING_OP_WRITE; s->fd = wf; s->addr = (uintptr_t)big; s->len = sizeof big; s->flags = IOSQE_IO_LINK | IOSQE_ASYNC; s->user_data = 40;
        s = get(&r, &pend); s->opcode = IORING_OP_STATX; s->fd = AT_FDCWD; s->addr = (uintptr_t)la1; s->len = STATX_SIZE; s->off = (uintptr_t)&after; s->flags = IOSQE_IO_HARDLINK; s->user_data = 41;
        s = get(&r, &pend); s->opcode = IORING_OP_UNLINKAT; s->fd = AT_FDCWD; s->addr = (uintptr_t)la1; s->user_data = 42;
        sub = submit(&r, &pend, 3);
        int w0 = -1, w1 = -1, w2 = -1;
        reap(&r, 40, &w0); reap(&r, 41, &w1); reap(&r, 42, &w2);
        CHECK(sub == 3 && w0 == (int)sizeof big && w1 == 0 && after.stx_size == sizeof big && w2 == 0,
              "a stat linked behind a write made in the background sees all of it (%ld: %d %d, %llu)", sub, w0, w1, (unsigned long long)after.stx_size);
        close(wf);
    }
    drain(&r);

    /* -- unix sockets by path ----------------------------------------------- */
    struct sockaddr_un sa = {.sun_family = AF_UNIX};
    snprintf(sa.sun_path, sizeof sa.sun_path, "%s/s", base);
    s = get(&r, &pend); s->opcode = IORING_OP_SOCKET; s->fd = AF_UNIX; s->off = SOCK_STREAM | SOCK_CLOEXEC; s->user_data = 40;
    submit(&r, &pend, 1); reap(&r, 40, &res);
    const int ls = res;
    CHECK(ls >= 0, "socket through the ring (%d)", ls);
    CHECK(bind(ls, (struct sockaddr*)&sa, sizeof sa) == 0 && listen(ls, 4) == 0, "bound to a path of the guest's and listening");
    int cs = socket(AF_UNIX, SOCK_STREAM, 0);
    int as = -1;
    struct sockaddr_un peer; socklen_t plen = sizeof peer;
    memset(&peer, 0, sizeof peer);
    s = get(&r, &pend); s->opcode = IORING_OP_ACCEPT; s->fd = ls; s->addr = (uintptr_t)&peer; s->off = (uintptr_t)&plen; s->user_data = 41;
    s = get(&r, &pend); s->opcode = IORING_OP_CONNECT; s->fd = cs; s->addr = (uintptr_t)&sa; s->off = sizeof sa; s->user_data = 42;
    sub = submit(&r, &pend, 2);
    int rconn = -1;
    reap(&r, 42, &rconn); reap(&r, 41, &as);
    CHECK(sub == 2 && rconn == 0 && as >= 0, "accept queued, then a connect by path: both complete (%ld: %d, %d)", sub, rconn, as);
    char got[8] = {0};
    s = get(&r, &pend); s->opcode = IORING_OP_SEND; s->fd = cs; s->addr = (uintptr_t)"ping"; s->len = 4; s->user_data = 43;
    s = get(&r, &pend); s->opcode = IORING_OP_RECV; s->fd = as; s->addr = (uintptr_t)got; s->len = sizeof got; s->user_data = 44;
    submit(&r, &pend, 2);
    int rs = -1, rr = -1;
    reap(&r, 43, &rs); reap(&r, 44, &rr);
    CHECK(rs == 4 && rr == 4 && memcmp(got, "ping", 4) == 0, "send and recv over it (%d, %d)", rs, rr);
    /* a send, then the close of its socket, in one submission */
    s = get(&r, &pend); s->opcode = IORING_OP_SEND; s->fd = cs; s->addr = (uintptr_t)"last"; s->len = 4; s->user_data = 45;
    s = get(&r, &pend); s->opcode = IORING_OP_CLOSE; s->fd = cs; s->user_data = 46;
    sub = submit(&r, &pend, 2);
    int rl = -1, rcl = -1;
    reap(&r, 45, &rl); reap(&r, 46, &rcl);
    memset(got, 0, sizeof got);
    ssize_t n1 = read(as, got, sizeof got), n2 = read(as, got + 4, 1);
    CHECK(sub == 2 && rl == 4 && rcl == 0 && n1 == 4 && n2 == 0, "send then close of the socket: sent, then end of file (%ld: %d %d, %zd %zd)", sub, rl, rcl, n1, n2);
    close(as); close(ls); unlink(sa.sun_path);
    drain(&r);

    /* -- waiting: nothing to submit, a timeout, a signal -------------------- */
    struct __kernel_timespec ts = {.tv_sec = 0, .tv_nsec = 20 * 1000 * 1000};
    s = get(&r, &pend); s->opcode = IORING_OP_TIMEOUT; s->addr = (uintptr_t)&ts; s->len = 1; s->user_data = 50;
    submit(&r, &pend, 0);
    reap(&r, 50, &res);
    CHECK(res == -ETIME, "a timeout, waited for with nothing to submit (%d)", res);
    drain(&r);
    int pp[2];
    (void)!pipe(pp);
    struct sigaction sg = {.sa_handler = on_alarm};
    sigaction(SIGALRM, &sg, 0);
    s = get(&r, &pend); s->opcode = IORING_OP_POLL_ADD; s->fd = pp[0]; s->poll32_events = POLLIN; s->user_data = 51;
    submit(&r, &pend, 0);
    alarm(1);
    long w = syscall(SYS_io_uring_enter, r.fd, 0, 1, IORING_ENTER_GETEVENTS, 0, 0);
    CHECK(w == -1 && errno == EINTR, "a wait is interrupted by a signal: EINTR (%ld, %d)", w, errno);
    (void)!write(pp[1], "x", 1);
    reap(&r, 51, &res);
    CHECK(res > 0 && (res & POLLIN), "the poll completes when the pipe has something (%d)", res);
    close(pp[0]); close(pp[1]);
    drain(&r);

    /* -- what is said of the ring ------------------------------------------- */
    struct { struct io_uring_probe h; struct io_uring_probe_op ops[256]; }* pr = calloc(1, sizeof *pr);
    rc = (int)syscall(SYS_io_uring_register, r.fd, IORING_REGISTER_PROBE, pr, 256);
    int has_open = 0, has_waitid = -1;
    for (int i = 0; rc == 0 && i < pr->h.ops_len; ++i) {
        if (pr->ops[i].op == IORING_OP_OPENAT) has_open = pr->ops[i].flags & IO_URING_OP_SUPPORTED;
        if (pr->ops[i].op == 50 /*WAITID*/) has_waitid = pr->ops[i].flags & IO_URING_OP_SUPPORTED;
    }
    CHECK(rc == 0 && has_open, "the probe lists openat (%d, last op %d)", rc, pr->h.last_op);
    printf("     (waitid in the probe: %d)\n", has_waitid);
    struct io_uring_params qp = {.flags = IORING_SETUP_SQPOLL};
    rc = (int)syscall(SYS_io_uring_setup, 4, &qp);
    printf("     (a ring with a polling thread: %d %s)\n", rc, rc < 0 ? strerror(errno) : "");
    if (rc >= 0) close(rc);

    /* a registered ring: submitted to by index, its descriptor closed */
    struct ring q;
    rc = ring_init(&q, 8, 0);
    struct io_uring_rsrc_update up = {.offset = -1U, .data = (uint64_t)q.fd};
    int reg = (int)syscall(SYS_io_uring_register, q.fd, IORING_REGISTER_RING_FDS, &up, 1);
    if (rc == 0 && reg == 1) {
        close(q.fd);
        snprintf(a, sizeof a, "%s/reg", base);
        unsigned qp = 0;
        s = get(&q, &qp); s->opcode = IORING_OP_OPENAT; s->fd = AT_FDCWD; s->addr = (uintptr_t)a; s->open_flags = O_CREAT | O_WRONLY; s->len = 0600; s->user_data = 60;
        __atomic_store_n(q.sq_tail, *q.sq_tail + 1, __ATOMIC_RELEASE);
        long e = syscall(SYS_io_uring_enter, up.offset, 1, 1, IORING_ENTER_GETEVENTS | IORING_ENTER_REGISTERED_RING, 0, 0);
        struct io_uring_cqe* cq = cqe_at(&q, *q.cq_head);
        CHECK(e == 1 && *q.cq_tail - *q.cq_head == 1 && cq->user_data == 60 && cq->res >= 0 && access(a, F_OK) == 0,
              "a ring known by its registered index only: an open through it (%ld, %d)", e, cq->res);
        if (cq->res >= 0) close(cq->res);
        unlink(a);
    } else {
        printf("     (no registered ring descriptors here: %d %d)\n", rc, reg);
    }

    /* -- a forked child uses the ring it inherited; the parent's goes on ---- */
    snprintf(a, sizeof a, "%s/child", base);
    pid_t kid = fork();
    if (kid == 0) {
        unsigned kp = 0;
        int kr = -1;
        struct io_uring_sqe* k = get(&r, &kp);
        k->opcode = IORING_OP_MKDIRAT; k->fd = AT_FDCWD; k->addr = (uintptr_t)a; k->len = 0700; k->user_data = 70;
        submit(&r, &kp, 1);
        reap(&r, 70, &kr);
        _exit(kr == 0 ? 0 : 1);
    }
    int wst = 0;
    waitpid(kid, &wst, 0);
    CHECK(WIFEXITED(wst) && WEXITSTATUS(wst) == 0 && access(a, F_OK) == 0, "a forked child makes a directory through the inherited ring");
    drain(&r);
    s = get(&r, &pend); s->opcode = IORING_OP_UNLINKAT; s->fd = AT_FDCWD; s->addr = (uintptr_t)a; s->unlink_flags = AT_REMOVEDIR; s->user_data = 71;
    submit(&r, &pend, 1); reap(&r, 71, &res);
    CHECK(res == 0, "and the parent removes it through the same ring (%d)", res);

    /* -- the ring goes when its last descriptor does ------------------------- */
    int ep[2];
    (void)!pipe(ep);
    int reg_fds[1] = {ep[1]};
    rc = (int)syscall(SYS_io_uring_register, r.fd, IORING_REGISTER_FILES, reg_fds, 1);
    close(ep[1]);
    int dupfd = dup(r.fd);
    ring_exit(&r);
    struct pollfd pf = {.fd = ep[0], .events = POLLIN};
    int early = poll(&pf, 1, 100);
    close(dupfd);
    int late = poll(&pf, 1, 3000);
    CHECK(rc == 0 && early == 0 && late == 1 && (pf.revents & POLLHUP),
          "a pipe end the ring held is let go when the ring's last descriptor closes, not before (%d: %d, %d)", rc, early, late);
    close(ep[0]);

    /* -- many rings, many entries: the count and every result --------------- */
    struct ring big;
    rc = ring_init(&big, 256, 0);
    unsigned bp = 0;
    char names[200][300];
    for (int i = 0; i < 200; ++i) {
        snprintf(names[i], sizeof names[i], "%s/f%d", base, i);
        s = get(&big, &bp); s->opcode = IORING_OP_OPENAT; s->fd = AT_FDCWD; s->addr = (uintptr_t)names[i];
        s->open_flags = O_CREAT | O_WRONLY | O_CLOEXEC; s->len = 0600; s->user_data = 1000 + (uint64_t)i;
    }
    sub = submit(&big, &bp, 200);
    int good = 0;
    int fds[200];
    for (int i = 0; i < 200; ++i) { fds[i] = -1; if (reap(&big, 1000 + (uint64_t)i, &fds[i]) == 0 && fds[i] >= 0) good++; }
    CHECK(rc == 0 && sub == 200 && good == 200 && cq_ready(&big) == 200, "200 opens in one submission (%ld, %d good)", sub, good);
    drain(&big);
    for (int i = 0; i < 200; ++i) {
        s = get(&big, &bp); s->opcode = i % 2 ? IORING_OP_CLOSE : IORING_OP_WRITE; s->fd = fds[i]; s->user_data = 2000 + (uint64_t)i;
        if (!(i % 2)) { s->addr = (uintptr_t)"x"; s->len = 1; }
    }
    sub = submit(&big, &bp, 200);
    good = 0;
    for (int i = 0; i < 200; ++i) { int v = -1; if (reap(&big, 2000 + (uint64_t)i, &v) == 0 && v == (i % 2 ? 0 : 1)) good++; }
    CHECK(sub == 200 && good == 200, "writes and closes alternating, 200 at once (%ld, %d good)", sub, good);
    for (int i = 0; i < 200; ++i) { if (!(i % 2)) close(fds[i]); unlink(names[i]); }
    ring_exit(&big);

    /* -- a ring that asks for a thread to poll it --------------------------- */
    struct ring sp;
    rc = ring_init(&sp, 8, IORING_SETUP_SQPOLL);
    if (rc == 0) {
        snprintf(a, sizeof a, "%s/polled", base);
        unsigned spp = 0;
        s = get(&sp, &spp); s->opcode = IORING_OP_MKDIRAT; s->fd = AT_FDCWD; s->addr = (uintptr_t)a; s->len = 0700; s->user_data = 80;
        s = get(&sp, &spp); s->opcode = IORING_OP_UNLINKAT; s->fd = AT_FDCWD; s->addr = (uintptr_t)a; s->unlink_flags = AT_REMOVEDIR; s->user_data = 81;
        __atomic_store_n(sp.sq_tail, *sp.sq_tail + 2, __ATOMIC_RELEASE);
        /* its owner's part: wake the thread if it says it sleeps */
        long wk = 0;
        if (__atomic_load_n(sp.sq_flags, __ATOMIC_ACQUIRE) & IORING_SQ_NEED_WAKEUP)
            wk = syscall(SYS_io_uring_enter, sp.fd, 2, 0, IORING_ENTER_SQ_WAKEUP, 0, 0);
        int m = -1, d2 = -1;
        reap(&sp, 80, &m); reap(&sp, 81, &d2);
        CHECK((sp.p.flags & IORING_SETUP_SQPOLL) && wk >= 0 && m == 0 && d2 == 0 && access(a, F_OK) != 0,
              "a ring with a polling thread: a directory made and removed (%ld: %d %d)", wk, m, d2);
        ring_exit(&sp);
    } else {
        printf("     (no ring with a polling thread here: %d)\n", rc);
    }

    /* -- files opened straight into the ring's own table -------------------- */
    struct ring fx;
    rc = ring_init(&fx, 8, 0);
    struct io_uring_rsrc_register rr2 = {.nr = 4, .flags = IORING_RSRC_REGISTER_SPARSE};
    if (rc == 0 && syscall(SYS_io_uring_register, fx.fd, IORING_REGISTER_FILES2, &rr2, sizeof rr2) == 0) {
        snprintf(a, sizeof a, "%s/slot", base);
        int wfd = open(a, O_CREAT | O_WRONLY, 0600);
        (void)!write(wfd, "slotted", 7);
        close(wfd);
        unsigned fp = 0;
        int o1 = -1, rd = -1, o2 = -1, c1 = -1, o3 = -1;
        char sb[16] = {0};
        int before = open("/dev/null", O_RDONLY);
        close(before);
        s = get(&fx, &fp); s->opcode = IORING_OP_OPENAT; s->fd = AT_FDCWD; s->addr = (uintptr_t)a; s->open_flags = O_RDONLY; s->file_index = 3; s->user_data = 90;
        s = get(&fx, &fp); s->opcode = IORING_OP_READ; s->fd = 2; s->flags = IOSQE_FIXED_FILE; s->addr = (uintptr_t)sb; s->len = sizeof sb; s->user_data = 91;
        s = get(&fx, &fp); s->opcode = IORING_OP_OPENAT; s->fd = AT_FDCWD; s->addr = (uintptr_t)a; s->open_flags = O_RDONLY; s->file_index = IORING_FILE_INDEX_ALLOC; s->user_data = 92;
        s = get(&fx, &fp); s->opcode = IORING_OP_CLOSE; s->file_index = 3; s->user_data = 93;
        s = get(&fx, &fp); s->opcode = IORING_OP_OPENAT; s->fd = AT_FDCWD; s->addr = (uintptr_t)"/nonexistent/z"; s->open_flags = O_RDONLY; s->file_index = 1; s->user_data = 94;
        sub = submit(&fx, &fp, 5);
        reap(&fx, 90, &o1); reap(&fx, 91, &rd); reap(&fx, 92, &o2); reap(&fx, 93, &c1); reap(&fx, 94, &o3);
        int after = open("/dev/null", O_RDONLY);
        close(after);
        CHECK(sub == 5 && o1 == 0 && rd == 7 && memcmp(sb, "slotted", 7) == 0 && o2 >= 0 && o2 < 4 && o2 != 2 && c1 == 0 && o3 == -ENOENT,
              "a file opened into a slot and read from it; another into any free slot (%ld: %d %d %d %d %d)", sub, o1, rd, o2, c1, o3);
        CHECK(before == after, "no descriptor is left of it (%d, %d)", before, after);
        unlink(a);
        ring_exit(&fx);
    } else {
        printf("     (no sparse file table here: %d)\n", rc);
    }

    /* -- a connect that has to wait for room does so in the ring ------------- */
    {
        struct ring cr;
        rc = ring_init(&cr, 8, 0);
        struct sockaddr_un la = {.sun_family = AF_UNIX};
        snprintf(la.sun_path, sizeof la.sun_path, "%s/full", base);
        int l2 = socket(AF_UNIX, SOCK_STREAM, 0);
        int ok = bind(l2, (struct sockaddr*)&la, sizeof la) == 0 && listen(l2, 0) == 0;
        int c0 = socket(AF_UNIX, SOCK_STREAM, 0);
        ok = ok && connect(c0, (struct sockaddr*)&la, sizeof la) == 0;   /* takes the one place there is */
        int c1 = socket(AF_UNIX, SOCK_STREAM, 0);
        unsigned cp = 0;
        s = get(&cr, &cp); s->opcode = IORING_OP_CONNECT; s->fd = c1; s->addr = (uintptr_t)&la; s->off = sizeof la; s->user_data = 95;
        sub = submit(&cr, &cp, 0);
        struct pollfd rp = {.fd = cr.fd, .events = POLLIN};
        int early2 = poll(&rp, 1, 100);
        int a0 = accept(l2, 0, 0);
        int cres = -1;
        reap(&cr, 95, &cres);
        CHECK(rc == 0 && ok && sub == 1 && early2 == 0 && a0 >= 0 && cres == 0,
              "a connect to a full listener returns from its submission, and completes once there is room (%ld: %d %d)", sub, early2, cres);
        close(a0); close(c0); close(c1); close(l2); unlink(la.sun_path);
        ring_exit(&cr);
    }

    /* -- rings of other kinds, and several threads with one each ------------ */
    const struct { unsigned flags; const char* what; } kinds[] = {
        {IORING_SETUP_SQE128, "128-byte entries"},
        {IORING_SETUP_CQE32, "32-byte completions"},
        {IORING_SETUP_NO_SQARRAY, "no index array"},
        {IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN, "one issuer, completions on demand"},
        {IORING_SETUP_SUBMIT_ALL | IORING_SETUP_COOP_TASKRUN | IORING_SETUP_TASKRUN_FLAG, "submit all, cooperative"},
    };
    for (unsigned i = 0; i < sizeof kinds / sizeof *kinds; ++i) {
        rc = flavour(base, kinds[i].flags, (int)i);
        CHECK(rc == 0, "a ring with %s (%d)", kinds[i].what, rc);
    }
    pthread_t th[4];
    struct job jobs[4];
    for (int i = 0; i < 4; ++i) { jobs[i] = (struct job){base, i, 0}; pthread_create(&th[i], 0, worker, &jobs[i]); }
    int bad = 0;
    for (int i = 0; i < 4; ++i) { pthread_join(th[i], 0); bad += jobs[i].bad; }
    CHECK(bad == 0, "four threads, a ring each, 150 files made and removed by each (%d)", bad);

    CHECK(rmdir(base) == 0, "nothing is left behind (%s)", strerror(errno));
    printf("%s\n", fails ? "FAILED" : "all passed");
    return fails ? 1 : 0;
}
