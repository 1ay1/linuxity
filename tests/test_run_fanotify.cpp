// fanotify as guest root has it: events with fds and the pid that caused them,
// permission events that hold a call until they are answered, and nobody left
// waiting when the listener goes.
//
// The host gives an unprivileged process none of this, so linuxity makes the
// events itself (kernel/fanotify.hpp), and has to see the reads and writes it
// otherwise lets run natively, in tasks that were already running too.
#include "guest_harness.hpp"

#include <cstdio>

static const char* kSrc = R"(
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#define DIE(n) do { fprintf(stderr, "line %d errno %d\n", __LINE__, errno); _exit(n); } while (0)
static char buf[8192];
typedef struct fanotify_event_metadata ev;

static int touch(const char* p, const char* text) {
  int fd = open(p, O_CREAT | O_WRONLY | O_TRUNC, 0755);
  if (fd < 0) return -1;
  if (write(fd, text, strlen(text)) < 0) return -1;
  return close(fd);
}
static int mark(int g, unsigned f, unsigned long long m, const char* p) {
  return fanotify_mark(g, FAN_MARK_ADD | f, m, AT_FDCWD, p);
}
// everything queued, or-ed; `pid` gets the last event's
static unsigned long long drain(int g, int* pid, int* count) {
  unsigned long long all = 0;
  int n, c = 0;
  while ((n = read(g, buf, sizeof buf)) > 0)
    for (ev* m = (ev*)buf; FAN_EVENT_OK(m, n); m = FAN_EVENT_NEXT(m, n)) {
      all |= m->mask; ++c;
      if (pid) *pid = m->pid;
      if (m->fd >= 0) close(m->fd);
    }
  if (count) *count = c;
  return all;
}
static void* reader(void* a) {
  char c;
  for (;;) { if (pread(*(int*)a, &c, 1, 1) != 1) return (void*)1; usleep(200); }
}
static double since(struct timespec* a) {
  struct timespec b; clock_gettime(CLOCK_MONOTONIC, &b);
  return (b.tv_sec - a->tv_sec) + (b.tv_nsec - a->tv_nsec) / 1e9;
}

int main(int argc, char** argv) {
  if (argc > 1) return 0;                     // the program the exec test runs
  int st, pid = 0, n;
  mkdir("/d", 0755); mkdir("/m", 0755);
  if (touch("/d/f", "hello")) DIE(20);

  // -- fd events: what, which file, who
  int g = fanotify_init(FAN_CLASS_NOTIF | FAN_NONBLOCK, O_RDONLY);
  if (g < 0 || mark(g, 0, FAN_ALL_EVENTS | FAN_EVENT_ON_CHILD, "/d")) DIE(21);
  if (read(g, buf, sizeof buf) != -1 || errno != EAGAIN) DIE(21);
  pid_t c = fork();
  if (!c) { char t[8]; int fd = open("/d/f", O_RDONLY); _exit(read(fd, t, 5) != 5); }   // the exit closes it
  waitpid(c, &st, 0);
  if (st) DIE(21);
  struct pollfd pf = {g, POLLIN, 0};
  if (poll(&pf, 1, 1000) != 1) DIE(21);
  n = read(g, buf, sizeof buf);
  ev* m = (ev*)buf;
  if (n != FAN_EVENT_METADATA_LEN || m->mask != (FAN_OPEN | FAN_ACCESS | FAN_CLOSE_NOWRITE) || m->pid != c) DIE(22);
  char link[64], at[64] = {0}, text[8] = {0};
  snprintf(link, sizeof link, "/proc/self/fd/%d", m->fd);
  if (readlink(link, at, 63) < 0 || strcmp(at, "/d/f") || read(m->fd, text, 7) != 5 || strcmp(text, "hello")) DIE(23);
  close(m->fd);
  if (poll(&pf, 1, 0) != 0) DIE(24);          // using its fd made no events
  // a mark survives the file being replaced in the copy-on-write layer
  touch("/d/f", "again");
  if ((drain(g, 0, 0) & (FAN_MODIFY | FAN_CLOSE_WRITE)) != (FAN_MODIFY | FAN_CLOSE_WRITE)) DIE(25);
  // a task that was already running when the group was made
  int shared = open("/d/f", O_RDONLY);
  drain(g, 0, 0);
  close(g);
  pthread_t th; pthread_create(&th, 0, reader, &shared);
  usleep(20000);
  g = fanotify_init(FAN_CLASS_NOTIF | FAN_REPORT_TID, O_RDONLY);
  if (mark(g, 0, FAN_ACCESS, "/d/f")) DIE(26);
  n = read(g, buf, sizeof buf);               // blocks until the thread reads
  if (n < (int)FAN_EVENT_METADATA_LEN || m->mask != FAN_ACCESS || m->pid == getpid()) DIE(26);
  close(m->fd);
  close(g);
  pthread_cancel(th); pthread_join(th, 0);

  // -- marks on a mount and a filesystem, ignore masks, exec
  if (mount("none", "/m", "tmpfs", 0, 0) || touch("/m/x", "1")) DIE(30);
  g = fanotify_init(FAN_CLASS_NOTIF | FAN_NONBLOCK, O_RDONLY);
  if (mark(g, FAN_MARK_MOUNT, FAN_OPEN, "/m")) DIE(30);
  close(open("/d/f", O_RDONLY));
  if (drain(g, 0, 0)) DIE(30);
  close(open("/m/x", O_RDONLY));
  if (drain(g, 0, 0) != FAN_OPEN) DIE(31);
  if (mark(g, FAN_MARK_IGNORED_MASK | FAN_MARK_IGNORED_SURV_MODIFY, FAN_OPEN, "/m/x")) DIE(32);
  close(open("/m/x", O_RDONLY));
  if (drain(g, 0, 0)) DIE(32);
  if (fanotify_mark(g, FAN_MARK_FLUSH | FAN_MARK_MOUNT, 0, AT_FDCWD, "/") || fanotify_mark(g, FAN_MARK_FLUSH, 0, AT_FDCWD, "/")) DIE(33);
  if (mark(g, FAN_MARK_FILESYSTEM, FAN_OPEN_EXEC, "/")) DIE(33);
  if (!(c = fork())) { execl("/bin/prog", "prog", "x", (char*)0); _exit(1); }
  waitpid(c, &st, 0);
  if (st || drain(g, &pid, 0) != FAN_OPEN_EXEC || pid != c) DIE(33);
  close(g);

  // -- directory events by name; a pidfd for who
  g = fanotify_init(FAN_CLASS_NOTIF | FAN_NONBLOCK | FAN_REPORT_DFID_NAME | FAN_REPORT_PIDFD, 0);
  if (g < 0 || mark(g, 0, FAN_CREATE | FAN_DELETE | FAN_MOVE | FAN_ONDIR, "/m")) DIE(35);
  mkdir("/m/new", 0755);
  n = read(g, buf, sizeof buf);
  struct fanotify_event_info_fid* fi = (void*)(m + 1);
  struct file_handle* fh = (void*)fi->handle;
  if (n <= 0 || m->mask != (FAN_CREATE | FAN_ONDIR) || fi->hdr.info_type != FAN_EVENT_INFO_TYPE_DFID_NAME ||
      strcmp((char*)fh->f_handle + fh->handle_bytes, "new")) DIE(35);
  struct fanotify_event_info_pidfd* pi = (void*)((char*)fi + fi->hdr.len);
  if (pi->hdr.info_type != FAN_EVENT_INFO_TYPE_PIDFD || pi->pidfd < 0 || syscall(SYS_pidfd_send_signal, pi->pidfd, 0, 0, 0)) DIE(36);
  close(pi->pidfd);
  int dir = open("/m", O_RDONLY | O_DIRECTORY);
  int by = open_by_handle_at(dir, fh, O_RDONLY | O_DIRECTORY);
  if (by < 0 || faccessat(by, "new", F_OK, 0)) DIE(37);
  close(by); close(dir); close(g);

  // -- permission events: held, denied, allowed, let go
  g = fanotify_init(FAN_CLASS_CONTENT, O_RDONLY);
  if (mark(g, 0, FAN_OPEN_PERM, "/d/f") || mark(g, 0, FAN_ACCESS_PERM, "/d/f")) DIE(40);
  for (int allow = 0; allow < 2; ++allow) {
    struct timespec t0; clock_gettime(CLOCK_MONOTONIC, &t0);
    if (!(c = fork())) {
      close(g);
      int fd = open("/d/f", O_RDONLY);
      if (since(&t0) < 0.03) _exit(3);
      if (fd < 0) _exit(errno == EPERM ? 1 : 4);
      _exit(read(fd, text, 5) == 5 ? 0 : 5);
    }
    for (int asked = 0; asked < (allow ? 2 : 1); ++asked) {
      if (read(g, buf, sizeof buf) != FAN_EVENT_METADATA_LEN || m->pid != c) DIE(41);
      if (m->mask != (asked ? FAN_ACCESS_PERM : FAN_OPEN_PERM)) DIE(41);
      usleep(40000);
      struct fanotify_response r = {m->fd, allow ? FAN_ALLOW : FAN_DENY};
      if (write(g, &r, sizeof r) != sizeof r) DIE(42);
      close(m->fd);
    }
    waitpid(c, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != !allow) { fprintf(stderr, "allow %d: %x\n", allow, st); DIE(43); }
  }
  // the listener closes the group with one waiting: it goes ahead
  if (!(c = fork())) { close(g); _exit(open("/d/f", O_RDONLY) < 0); }
  if (read(g, buf, sizeof buf) <= 0) DIE(44);
  close(m->fd); close(g);
  waitpid(c, &st, 0);
  if (st) DIE(44);
  // or is killed
  int ready[2]; if (pipe(ready)) DIE(45);
  pid_t l = fork();
  if (!l) {
    g = fanotify_init(FAN_CLASS_CONTENT, O_RDONLY);
    mark(g, 0, FAN_OPEN_PERM, "/d/f");
    if (write(ready[1], "x", 1) != 1) _exit(1);
    for (;;) pause();
  }
  if (read(ready[0], text, 1) != 1) DIE(45);
  if (!(c = fork())) _exit(open("/d/f", O_RDONLY) < 0);
  usleep(20000);
  if (waitpid(c, &st, WNOHANG)) DIE(45);
  kill(l, SIGKILL); waitpid(l, &st, 0);
  waitpid(c, &st, 0);
  if (st) DIE(45);

  // -- an ordinary user gets groups that report ids, and only those
  if (!(c = fork())) {
    if (setgid(1000) || setuid(1000)) _exit(2);
    if (fanotify_init(FAN_CLASS_NOTIF, O_RDONLY) != -1 || errno != EPERM) _exit(3);
    g = fanotify_init(FAN_REPORT_FID, O_RDONLY);
    if (g < 0) _exit(4);
    if (mark(g, FAN_MARK_FILESYSTEM, FAN_OPEN, "/d") != -1 || errno != EPERM) _exit(5);
    _exit(mark(g, 0, FAN_OPEN, "/d/f") != 0);
  }
  waitpid(c, &st, 0);
  if (st) { fprintf(stderr, "user: %x\n", st); DIE(50); }

  // -- tasks asleep on a futex when a group is made stay where a requeue
  //    put them: stopped to be watched, they would wait on the first word
  //    again and the wake on the second would find nobody
  {
    enum { N = 4 };
    int* f = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    struct timespec long_enough = {20, 0};
    pid_t kid[N];
    long moved = 0;
    if (f == MAP_FAILED) DIE(60);
    for (int i = 0; i < N; ++i)
      if (!(kid[i] = fork())) _exit(syscall(SYS_futex, f, 0 /*WAIT*/, 0, &long_enough, 0, 0) != 0);
    for (int tries = 0; moved < N && tries < 5000; ++tries) {
      long n = syscall(SYS_futex, f, 4 /*CMP_REQUEUE*/, 0, (void*)(long)N, f + 1, 0);
      if (n < 0) DIE(60);
      if ((moved += n) < N) usleep(1000);
    }
    if (moved != N) DIE(61);
    g = fanotify_init(FAN_CLASS_NOTIF, O_RDONLY);
    if (g < 0) DIE(62);
    usleep(20000);
    if (syscall(SYS_futex, f + 1, 1 /*WAKE*/, N, 0, 0, 0) != N) DIE(63);
    for (int i = 0; i < N; ++i) { waitpid(kid[i], &st, 0); if (st) DIE(64); }
    close(g);
  }
  return 77;
}
)";

int main() {
#if !defined(__linux__)
    std::puts("run_fanotify: skipped (not Linux)");
    return 0;
#else
    const auto tree = lxtest::make_tree("fanotify", /*overlay=*/true);
    if (!lxtest::compile_guest("run_fanotify", tree, kSrc)) return 0;
    const auto r = lxtest::run_guest(tree);
    lxtest::remove_tree(tree);

    if (!r) { std::puts("run_fanotify: skipped (ptrace unavailable)"); return 0; }
    if (*r == 77) {
        std::puts("run_fanotify: events, marks, ids and permission events work, exit=77");
        return 0;
    }
    std::printf("run_fanotify: FAILED: %s (exit=%d)\n",
                *r < 30 ? "fd events" : *r < 35 ? "mount, filesystem or ignore marks"
                : *r < 40 ? "events by name" : *r < 50 ? "permission events" : *r < 60 ? "an ordinary user's group"
                : "sleepers on a futex when a group is made", *r);
    return 1;
#endif
}
