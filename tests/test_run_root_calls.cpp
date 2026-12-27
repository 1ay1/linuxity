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
#include <sys/msg.h>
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
  /* on the file an fd holds, by its name in /proc (bubblewrap's way); never
     on such a name itself, which is gone with the fd */
  char by[64];
  syscall(SYS_close_range, 3, ~0u, 0);           /* (whatever the test's own runner left open) */
  OK(35, close(open("/m/a", O_CREAT | O_WRONLY, 0600)) == 0 && close(open("/m/b", O_CREAT | O_WRONLY, 0600)) == 0);
  int held = open("/m/a", O_RDONLY);
  snprintf(by, sizeof by, "/proc/self/fd/%d", held);
  int name = open(by, O_PATH | O_NOFOLLOW);
  OK(35, held >= 0 && name >= 0);
  snprintf(by, sizeof by, "/proc/self/fd/%d", name);
  ERR(36, mount("/m/b", by, 0, MS_BIND, 0), ENOENT);
  snprintf(by, sizeof by, "/proc/%d/fd/%d", getpid(), name);
  ERR(36, mount("/m/b", by, 0, MS_BIND, 0), ENOENT);
  snprintf(by, sizeof by, "/proc/self/fd/%d", held);
  OK(37, mount("/m/b", by, 0, MS_BIND, 0) == 0 && umount("/m/a") == 0);
  close(name);
  close(held);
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
  ERR(61, access("/proc/sys/kernel/shmmni", W_OK), EACCES);
  ERR(61, open("/proc/sys/kernel/shmmni", O_WRONLY), EACCES);
  OK(61, access("/proc/sys/kernel/shmmni", R_OK) == 0 && access("/proc/sys/kernel/hostname", W_OK) == 0);
  /* msgmni is root's to lower, and then holds */
  {
    int fd = open("/proc/sys/kernel/msgmni", O_WRONLY);
    OK(66, access("/proc/sys/kernel/msgmni", W_OK) == 0 && fd >= 0 && write(fd, "2\n", 2) == 2 && close(fd) == 0);
    int a = msgget(IPC_PRIVATE, 0600), b = msgget(IPC_PRIVATE, 0600);
    OK(66, a >= 0 && b >= 0);
    ERR(66, msgget(IPC_PRIVATE, 0600), ENOSPC);
    OK(66, msgctl(a, IPC_RMID, 0) == 0 && msgctl(b, IPC_RMID, 0) == 0);
    char v[16] = {0};
    fd = open("/proc/sys/kernel/msgmni", O_RDONLY);
    OK(66, fd >= 0 && read(fd, v, sizeof v - 1) == 2 && v[0] == '2' && close(fd) == 0);
  }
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
  /* security.* is root's to set (the host keeps it under another name), and
     reads back under its own: by path, in the list, and on a link */
  char xb[256];
  if (setxattr("/hf", "security.t", "12", 2, 0) != 0 && errno == ENOTSUP) return 0;   /* (a host without attributes) */
  OK(66, getxattr("/hf", "security.t", xb, sizeof xb) == 2 && !memcmp(xb, "12", 2));
  long n = listxattr("/hf", xb, sizeof xb);
  int seen = 0;
  for (long i = 0; i < n; i += (long)strlen(xb + i) + 1) seen += !strcmp(xb + i, "security.t");
  OK(66, seen == 1 && listxattr("/hf", 0, 0) == n);
  OK(67, symlink("/hf", "/hl") == 0 && lsetxattr("/hl", "security.l", "1", 1, 0) == 0);
  OK(67, lgetxattr("/hl", "security.l", xb, sizeof xb) == 1 && llistxattr("/hl", xb, sizeof xb) == 11 && !strcmp(xb, "security.l"));
  ERR(68, lgetxattr("/hl", "security.t", xb, sizeof xb), ENODATA);
  /* a POSIX ACL is kept and read back; the group bits are its mask, chmod
     writes into it, one that says no more than a mode is none, and one out
     of order is refused */
  struct { unsigned ver; struct { unsigned short tag, perm; unsigned id; } e[5]; } acl = {2,
      {{1, 6, ~0u}, {2, 7, 1234}, {4, 4, ~0u}, {0x10, 5, ~0u}, {0x20, 4, ~0u}}}, back;
  struct stat st;
  const char* an = "system.posix_acl_access";
  ERR(70, getxattr("/hf", an, &back, sizeof back), ENODATA);
  OK(70, setxattr("/hf", an, &acl, sizeof acl, 0) == 0);
  OK(71, getxattr("/hf", an, &back, sizeof back) == sizeof acl && !memcmp(&acl, &back, sizeof acl));
  OK(71, stat("/hf", &st) == 0 && (st.st_mode & 0777) == 0654);
  n = listxattr("/hf", xb, sizeof xb);
  for (seen = 0, n = n < 0 ? 0 : n; n > 0; ) { long l = (long)strlen(xb) + 1; seen += !strcmp(xb, an); memmove(xb, xb + l, (size_t)(n -= l)); }
  OK(72, seen == 1);
  OK(73, chmod("/hf", 0640) == 0 && getxattr("/hf", an, &back, sizeof back) == sizeof acl);
  OK(73, back.e[0].perm == 6 && back.e[1].perm == 7 && back.e[2].perm == 4 && back.e[3].perm == 4 && back.e[4].perm == 0);
  acl.e[1] = acl.e[2]; acl.e[2] = acl.e[4]; acl.e[0].perm = 7;
  OK(74, setxattr("/hf", an, &acl, 4 + 3 * 8, 0) == 0);
  ERR(74, getxattr("/hf", an, &back, sizeof back), ENODATA);
  OK(74, stat("/hf", &st) == 0 && (st.st_mode & 0777) == 0744);
  acl.e[0].tag = 4;
  ERR(75, setxattr("/hf", an, &acl, 4 + 3 * 8, 0), EINVAL);
  ERR(75, setxattr("/hf", "system.posix_acl_default", &acl, 4 + 3 * 8, 0), EINVAL);
  OK(76, removexattr("/hf", an) == 0);
  return 0;
}

/* fs.protected_symlinks and protected_hardlinks, between the guest's own
   users: a link another user left in a sticky directory anyone may write is
   followed by nobody but that user, root included, unless it is the
   directory owner's; and nobody makes a second name for a file that is not
   theirs and that they couldn't read and write anyway. */
static int links(void) {
  char on = '0';
  int fd = open("/proc/sys/fs/protected_symlinks", O_RDONLY);
  if (fd >= 0) { if (read(fd, &on, 1) != 1) on = '0'; close(fd); }
  if (on == '0') return 0;
  OK(80, mkdir("/st", 0755) == 0 && chmod("/st", 01777) == 0);
  OK(80, close(open("/st/f", O_CREAT | O_WRONLY, 0600)) == 0);
  OK(80, symlink("/st/f", "/st/l") == 0 && lchown("/st/l", 1000, 1000) == 0);
  ERR(81, open("/st/l", O_RDONLY), EACCES);
  struct stat st;
  ERR(81, stat("/st/l", &st), EACCES);
  OK(81, lstat("/st/l", &st) == 0 && S_ISLNK(st.st_mode));
  OK(82, lchown("/st/l", 0, 0) == 0 && (fd = open("/st/l", O_RDONLY)) >= 0 && close(fd) == 0);
  OK(82, chmod("/st", 0777) == 0 && lchown("/st/l", 1000, 1000) == 0);
  OK(82, (fd = open("/st/l", O_RDONLY)) >= 0 && close(fd) == 0);
  for (int pass = 0; pass < 2; ++pass) {
    /* first a file of root's the user can't touch, then one anyone may write */
    OK(83, chmod("/st/f", pass ? 0666 : 0600) == 0);
    pid_t p = fork();
    OK(83, p >= 0);
    if (p == 0) {
      if (setgid(1000) != 0 || setuid(1000) != 0) _exit(1);
      const int r = link("/st/f", pass ? "/st/h1" : "/st/h0");
      if (pass ? r != 0 : (r != -1 || errno != EPERM)) _exit(2);
      if (!pass) {
        const int f = open("/st/own", O_CREAT | O_WRONLY, 0600);
        if (f < 0 || close(f) != 0 || link("/st/own", "/st/own2") != 0) _exit(3);
      }
      _exit(0);
    }
    int ws = 0;
    OK(84 + pass, waitpid(p, &ws, 0) == p && WIFEXITED(ws) && WEXITSTATUS(ws) == 0);
  }
  return 0;
}

int main(void) {
  int e = keys();
  if (!e) e = mounts();
  if (!e) e = flags();
  if (!e) e = packet();
  if (!e) e = counter();
  if (!e) e = views();
  if (!e) e = links();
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
                : *r < 60 ? "counters" : "the guest's view (device xattrs, sysctl access, busy mounts, handles, security.* attributes, ACLs, protected links)", *r);
    return 1;
#endif
}
