// bpf(2) in a guest: maps, a socket filter that counts and drops, what the
// verifier refuses, and who still holds a map after a fork.
#include "guest_harness.hpp"

#include <cstdio>

static const char* kSrc = R"lx(
#define _GNU_SOURCE
#include <errno.h>
#include <linux/bpf.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#define OK(n, c) do { errno = 0; if (!(c)) { fprintf(stderr, "line %d: %s (%s)\n", __LINE__, #c, strerror(errno)); return n; } } while (0)
#define ERR(n, c, e) OK(n, (long)(c) == -1 && errno == (e))
#ifndef SO_ATTACH_BPF
#define SO_ATTACH_BPF 50
#endif
#define I(c, d, s, o, i) {(c), (d), (s), (o), (i)}

static long bpf(int cmd, union bpf_attr *a) { return syscall(SYS_bpf, cmd, a, sizeof *a); }
static char text[4096];
static long load(struct bpf_insn *p, unsigned n) {
  union bpf_attr a;
  memset(&a, 0, sizeof a);
  a.prog_type = BPF_PROG_TYPE_SOCKET_FILTER;
  a.insns = (uintptr_t)p;
  a.insn_cnt = n;
  a.license = (uintptr_t)"GPL";
  a.log_buf = (uintptr_t)text;
  a.log_size = sizeof text;
  a.log_level = 1;
  text[0] = 0;
  return bpf(BPF_PROG_LOAD, &a);
}
static long at(int map, uint32_t key, uint64_t *val, int cmd) {
  union bpf_attr a;
  memset(&a, 0, sizeof a);
  a.map_fd = map;
  a.key = (uintptr_t)&key;
  a.value = (uintptr_t)val;
  return bpf(cmd, &a);
}

int main(void) {
  union bpf_attr a;
  uint64_t v = 0;
  memset(&a, 0, sizeof a);
  a.map_type = BPF_MAP_TYPE_ARRAY;
  a.key_size = 4;
  a.value_size = 8;
  a.max_entries = 1;
  const int map = bpf(BPF_MAP_CREATE, &a);
  OK(10, map >= 0);
  OK(10, at(map, 0, &v, BPF_MAP_LOOKUP_ELEM) == 0 && v == 0);
  ERR(10, at(map, 1, &v, BPF_MAP_LOOKUP_ELEM), ENOENT);
  ERR(10, at(0, 0, &v, BPF_MAP_LOOKUP_ELEM), EINVAL);     /* stdin is no map */
  ERR(10, at(999, 0, &v, BPF_MAP_LOOKUP_ELEM), EBADF);
  a.key_size = 8;
  ERR(10, bpf(BPF_MAP_CREATE, &a), EINVAL);               /* an array's key is an index */

  /* count every packet in map[0]; keep the ones that begin with 'A' */
  struct bpf_insn count[] = {
    I(0xbf, 6, 1, 0, 0),                          /* r6 = skb */
    I(0x18, 1, 1, 0, map), I(0, 0, 0, 0, 0),      /* r1 = the map */
    I(0xbf, 2, 10, 0, 0), I(0x07, 2, 0, 0, -4),   /* r2 = fp - 4 */
    I(0x62, 2, 0, 0, 0),                          /* *(u32 *)r2 = 0 */
    I(0x85, 0, 0, 0, 1),                          /* r0 = map_lookup_elem(r1, r2) */
    I(0x15, 0, 0, 3, 0),                          /* if (!r0) skip the count */
    I(0x79, 1, 0, 0, 0), I(0x07, 1, 0, 0, 1), I(0x7b, 0, 1, 0, 0),   /* ++*(u64 *)r0 */
    I(0x30, 0, 0, 0, 0),                          /* r0 = the packet's first byte */
    I(0x15, 0, 0, 2, 'A'),
    I(0xb7, 0, 0, 0, 0), I(0x95, 0, 0, 0, 0),     /* drop */
    I(0xb7, 0, 0, 0, -1), I(0x95, 0, 0, 0, 0),    /* keep */
  };
  const int prog = load(count, sizeof count / sizeof *count);
  OK(20, prog >= 0 && text[0]);

  /* past the end of a map value: refused, and told why */
  struct bpf_insn past[] = {
    I(0x18, 1, 1, 0, map), I(0, 0, 0, 0, 0),
    I(0xbf, 2, 10, 0, 0), I(0x07, 2, 0, 0, -4), I(0x62, 2, 0, 0, 0), I(0x85, 0, 0, 0, 1),
    I(0x15, 0, 0, 1, 0),
    I(0x7a, 0, 0, 8, 1),                          /* *(u64 *)(r0 + 8) = 1 */
    I(0xb7, 0, 0, 0, 0), I(0x95, 0, 0, 0, 0),
  };
  ERR(21, load(past, sizeof past / sizeof *past), EACCES);
  OK(21, strstr(text, "map value"));
  struct bpf_insn unset[] = {I(0x95, 0, 0, 0, 0)};        /* returns r0, never set */
  ERR(21, load(unset, 1), EACCES);

  int sk[2];
  char buf[8];
  OK(30, socketpair(AF_UNIX, SOCK_DGRAM, 0, sk) == 0);
  if (setsockopt(sk[1], SOL_SOCKET, SO_ATTACH_BPF, &prog, sizeof prog)) return errno == EOPNOTSUPP ? 77 : 30;
  OK(31, write(sk[0], "Ahoj", 4) == 4 && send(sk[0], "Nope", 4, 0) == 4 && write(sk[0], "Abc", 3) == 3);
  OK(32, recv(sk[1], buf, sizeof buf, MSG_DONTWAIT) == 4 && !memcmp(buf, "Ahoj", 4));
  OK(32, recv(sk[1], buf, sizeof buf, MSG_DONTWAIT) == 3);
  ERR(32, recv(sk[1], buf, sizeof buf, MSG_DONTWAIT), EAGAIN);
  OK(33, at(map, 0, &v, BPF_MAP_LOOKUP_ELEM) == 0 && v == 3);
  OK(34, write(sk[1], "Nope", 4) == 4 && recv(sk[0], buf, sizeof buf, MSG_DONTWAIT) == 4);   /* the other way: no filter */
  OK(35, setsockopt(sk[1], SOL_SOCKET, SO_DETACH_FILTER, &prog, sizeof prog) == 0);
  OK(35, write(sk[0], "Nope", 4) == 4 && recv(sk[1], buf, sizeof buf, MSG_DONTWAIT) == 4);
  OK(35, at(map, 0, &v, BPF_MAP_LOOKUP_ELEM) == 0 && v == 3);
  close(sk[0]);
  close(sk[1]);

  /* a child has the map too, and the map outlives the program */
  close(prog);
  const pid_t pid = fork();
  if (!pid) {
    v = 41;
    _exit(at(map, 0, &v, BPF_MAP_UPDATE_ELEM) ? 1 : 0);
  }
  int st = 0;
  OK(40, waitpid(pid, &st, 0) == pid && WIFEXITED(st) && !WEXITSTATUS(st));
  OK(40, at(map, 0, &v, BPF_MAP_LOOKUP_ELEM) == 0 && v == 41);
  close(map);
  ERR(41, at(map, 0, &v, BPF_MAP_LOOKUP_ELEM), EBADF);
  return 77;
}
)lx";

int main() {
#if !defined(__linux__)
    std::puts("run_bpf: skipped (not Linux)");
    return 0;
#else
    const auto tree = lxtest::make_tree("bpf", /*overlay=*/true);
    if (!lxtest::compile_guest("run_bpf", tree, kSrc)) return 0;
    const auto r = lxtest::run_guest(tree);
    lxtest::remove_tree(tree);
    if (!r) { std::puts("run_bpf: skipped (ptrace unavailable)"); return 0; }
    if (*r == 77) { std::puts("run_bpf: maps, the verifier and a socket filter work, exit=77"); return 0; }
    std::printf("run_bpf: FAILED: %s (exit=%d)\n", *r < 20 ? "maps" : *r < 30 ? "loading" : *r < 40 ? "the filter" : "who holds a map", *r);
    return 1;
#endif
}
