// What a guest's root may do that linuxity's user may not: chattr +i and +a,
// keyrings of its own, a mount's facts by id (statmount, listmount), a packet
// socket, and a counter that runs in the kernel too.
#include "guest_harness.hpp"

#include <cstdio>

static const char* kSrc = R"(
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/perf_event.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>
#define OK(n, c) do { errno = 0; if (!(c)) { fprintf(stderr, "line %d: %s (%s)\n", __LINE__, #c, strerror(errno)); return n; } } while (0)
#define ERR(n, c, e) OK(n, (long)(c) == -1 && errno == (e))

static int flags(void) {
  mkdir("/d", 0755);
  symlink("/d/f", "/l");
  int fd = open("/d/f", O_CREAT | O_RDWR, 0644), was, v;
  if (fd < 0 || ioctl(fd, FS_IOC_GETFLAGS, &was)) return 0;   /* a filesystem with no flags */
  v = was | FS_IMMUTABLE_FL;
  OK(10, ioctl(fd, FS_IOC_SETFLAGS, &v) == 0);
  OK(10, ioctl(fd, FS_IOC_GETFLAGS, &v) == 0 && (v & FS_IMMUTABLE_FL));
  ERR(11, open("/d/f", O_WRONLY), EPERM);
  ERR(11, open("/l", O_WRONLY), EPERM);          /* by another name too */
  ERR(11, unlink("/d/f"), EPERM);
  ERR(11, rename("/d/f", "/d/g"), EPERM);
  ERR(11, chmod("/d/f", 0600), EPERM);
  OK(11, (v = open("/d/f", O_RDONLY)) >= 0 && !close(v));
  struct statx sx;
  OK(12, statx(AT_FDCWD, "/d/f", 0, STATX_BASIC_STATS, &sx) == 0 && (sx.stx_attributes & STATX_ATTR_IMMUTABLE));
  v = was | FS_APPEND_FL;
  OK(13, ioctl(fd, FS_IOC_SETFLAGS, &v) == 0);
  ERR(13, open("/d/f", O_WRONLY), EPERM);
  OK(13, (v = open("/d/f", O_WRONLY | O_APPEND)) >= 0 && write(v, "x", 1) == 1 && !close(v));
  pid_t p = fork();
  if (!p) { setuid(1000); v = was; _exit(ioctl(fd, FS_IOC_SETFLAGS, &v) == 0); }
  int st;
  OK(14, waitpid(p, &st, 0) == p && st == 0);    /* root's to take off */
  v = was;
  OK(15, ioctl(fd, FS_IOC_SETFLAGS, &v) == 0 && unlink("/d/f") == 0);
  return 0;
}

static int keys(void) {
  char b[64];
  long ses = syscall(SYS_keyctl, 1, "lxtest");
  OK(20, ses > 0);
  long k = syscall(SYS_add_key, "user", "a", "hello", 5, -3);
  OK(20, k > 0 && syscall(SYS_request_key, "user", "a", 0, 0) == k);
  pid_t p = fork();
  if (!p) _exit(syscall(SYS_keyctl, 11, k, b, sizeof b) != 5);
  int st;
  OK(21, waitpid(p, &st, 0) == p && st == 0);    /* a child has its parent's session */
  FILE* f = fopen("/proc/keys", "r");
  int seen = 0;
  while (f && fgets(b, sizeof b, f)) seen += strtol(b, 0, 16) == k;
  OK(22, seen == 1);
  return 0;
}

static int mounts(void) {
  struct { uint32_t size, spare; uint64_t id, param; } q = {24, 0, ~0ull, 0};
  uint64_t ids[64];
  static union { char c[4096]; uint32_t u[1024]; uint64_t w[512]; } m;
  mkdir("/m", 0755);
  OK(30, mount("none", "/m", "tmpfs", MS_NOEXEC, 0) == 0);
  struct statx sx;
  OK(30, statx(AT_FDCWD, "/m", 0, 0x4000, &sx) == 0);
  long n = syscall(458, &q, ids, 64, 0);
  OK(31, n > 1);
  int here = 0;
  for (long i = 0; i < n; ++i) here += ids[i] == sx.stx_mnt_id;
  OK(31, here == 1);
  q.id = sx.stx_mnt_id;
  q.param = 0x1 | 0x2 | 0x10 | 0x20;             /* superblock, mount, where, type */
  OK(32, syscall(457, &q, &m, sizeof m, 0) == 0);
  OK(32, !strcmp(m.c + 512 + m.u[27], "/m") && !strcmp(m.c + 512 + m.u[9], "tmpfs"));
  OK(32, m.w[3] == 0x01021994 && (m.w[8] & 8));
  struct statfs sf;                              /* also where the host's /tmp is on a disk */
  OK(32, statfs("/m", &sf) == 0 && sf.f_type == 0x01021994);
  int fd = open("/m", O_RDONLY | O_DIRECTORY);
  OK(32, fd >= 0 && fstatfs(fd, &sf) == 0 && sf.f_type == 0x01021994);
  close(fd);
  ERR(33, syscall(457, &q, &m, 512, 0), EOVERFLOW);
  /* a bind of a bind is a mount of its own */
  mkdir("/n", 0755);
  struct statx sy;
  OK(34, mount("/m", "/n", 0, MS_BIND, 0) == 0 && statx(AT_FDCWD, "/n", 0, 0x4000, &sy) == 0);
  OK(34, sy.stx_mnt_id != sx.stx_mnt_id);
  return 0;
}

/* A packet socket: root's. Where the host lets nobody have a network of his
   own there is none to give, and the host's refusal stands. */
static int packet(void) {
  int low = dup(0);
  close(low);
  int s = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(ETH_P_ALL));
  if (s < 0) return errno == EPERM || errno == EACCES ? 0 : 40;
  OK(41, s == low && (fcntl(s, F_GETFD) & FD_CLOEXEC));
  int v3 = TPACKET_V3;
  struct tpacket_req3 ring = {4096, 2, 4096, 2, 100, 512, 0};
  OK(42, setsockopt(s, SOL_PACKET, PACKET_VERSION, &v3, sizeof v3) == 0);
  OK(42, setsockopt(s, SOL_PACKET, PACKET_RX_RING, &ring, sizeof ring) == 0);
  close(s);
  OK(43, (s = socket(AF_PACKET, SOCK_DGRAM, 0)) == low && !(fcntl(s, F_GETFD) & FD_CLOEXEC));
  ring.tp_sizeof_priv = 3u << 30;
  OK(43, setsockopt(s, SOL_PACKET, PACKET_VERSION, &v3, sizeof v3) == 0);
  ERR(43, setsockopt(s, SOL_PACKET, PACKET_RX_RING, &ring, sizeof ring), EINVAL);
  close(s);
  ERR(44, socket(AF_PACKET, SOCK_STREAM, 0), ESOCKTNOSUPPORT);
  pid_t p = fork();
  if (!p) { setuid(1000); _exit(socket(AF_PACKET, SOCK_RAW, 0) < 0 && errno == EPERM ? 0 : 1); }
  int st;
  OK(45, waitpid(p, &st, 0) == p && st == 0);    /* and nobody else's */
  return 0;
}

/* A counter that doesn't say "not in the kernel": root may ask for one, and
   it counts. (A host with no counters for us at all refuses either way.) */
static int counter(void) {
  struct perf_event_attr pa;
  memset(&pa, 0, sizeof pa);
  pa.type = PERF_TYPE_SOFTWARE;
  pa.size = sizeof pa;
  pa.config = PERF_COUNT_SW_TASK_CLOCK;
  int fd = syscall(SYS_perf_event_open, &pa, 0, -1, -1, 0);
  if (fd < 0) return errno == EACCES || errno == EPERM || errno == ENOSYS || errno == ENOENT ? 0 : 50;
  uint64_t ran = 0;
  for (volatile int i = 0; i < 2000000; ++i) {}
  OK(51, read(fd, &ran, sizeof ran) == sizeof ran && ran > 0);
  close(fd);
  return 0;
}

/* What the host would answer differently, seeing other things than the guest
   does: a device node (a plain file there) takes no user.* attribute; a
   sysctl root may not set says so to access(2) as to open(2); the directory
   under a mount doesn't keep it busy, the one in it does; and a pipe is not
   the filesystem a file's handle is of. */
static int views(void) {
  OK(60, mknod("/node", S_IFCHR | 0600, makedev(1, 3)) == 0);
  ERR(60, setxattr("/node", "user.t", "1", 1, 0), EPERM);
  ERR(60, getxattr("/node", "user.t", 0, 0), ENODATA);
  ERR(61, access("/proc/sys/kernel/msgmni", W_OK), EACCES);
  ERR(61, open("/proc/sys/kernel/msgmni", O_WRONLY), EACCES);
  OK(61, access("/proc/sys/kernel/msgmni", R_OK) == 0 && access("/proc/sys/kernel/hostname", W_OK) == 0);
  mkdir("/u", 0755);
  OK(62, chdir("/u") == 0 && mount("none", "/u", "tmpfs", 0, 0) == 0);
  OK(62, umount("/u") == 0);
  OK(63, mount("none", "/u", "tmpfs", 0, 0) == 0 && chdir("/u") == 0);
  ERR(63, umount("/u"), EBUSY);
  OK(63, chdir("/") == 0 && umount("/u") == 0);
  struct { struct file_handle h; unsigned char bytes[128]; } fh;
  int mount_id, p[2];
  fh.h.handle_bytes = sizeof fh.bytes;
  OK(64, close(open("/hf", O_CREAT | O_WRONLY, 0600)) == 0 && pipe(p) == 0);
  OK(64, name_to_handle_at(AT_FDCWD, "/hf", &fh.h, &mount_id, 0) == 0);
  ERR(65, open_by_handle_at(p[0], &fh.h, O_RDONLY), ESTALE);
  OK(65, open_by_handle_at(AT_FDCWD, &fh.h, O_RDONLY) >= 0);
  return 0;
}

int main(void) {
  int e = keys();
  if (!e) e = mounts();
  if (!e) e = flags();
  if (!e) e = packet();
  if (!e) e = counter();
  if (!e) e = views();
  return e ? e : 77;
}
)";

int main() {
#if !defined(__linux__)
    std::puts("run_root_calls: skipped (not Linux)");
    return 0;
#else
    const auto tree = lxtest::make_tree("root_calls", /*overlay=*/true);
    if (!lxtest::compile_guest("run_root_calls", tree, kSrc)) return 0;
    const auto r = lxtest::run_guest(tree);
    lxtest::remove_tree(tree);
    if (!r) { std::puts("run_root_calls: skipped (ptrace unavailable)"); return 0; }
    if (*r == 77) { std::puts("run_root_calls: chattr flags, keyrings, mount facts, packet sockets, counters and the guest's own view of its files work, exit=77"); return 0; }
    std::printf("run_root_calls: FAILED: %s (exit=%d)\n",
                *r < 20 ? "chattr flags" : *r < 30 ? "keyrings" : *r < 40 ? "mount facts" : *r < 50 ? "packet sockets"
                : *r < 60 ? "counters" : "the guest's view (device xattrs, sysctl access, busy mounts, handles)", *r);
    return 1;
#endif
}
