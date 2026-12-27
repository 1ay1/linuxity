# linuxity — User Manual

A practical, task-oriented guide to running real Linux userlands under
`linuxity`. If you want the *why* and the internals, read
[`ARCHITECTURE.md`](ARCHITECTURE.md); this document is the *how*.

> **What linuxity is, in one line:** it runs native Linux ELF binaries directly
> on your CPU at full speed while a userspace runtime — not a VM, not an
> emulator — services their system calls. `--root <dir>` turns an extracted
> distro rootfs into the guest `/`, unprivileged, with no chroot and no
> `/dev/kvm`.

---

## Table of contents

1. [Requirements](#1-requirements)
2. [Install & build](#2-install--build)
3. [Quick start](#3-quick-start)
4. [Getting a rootfs](#4-getting-a-rootfs)
5. [Command-line reference](#5-command-line-reference)
6. [Environment variables](#6-environment-variables)
7. [Common tasks (cookbook)](#7-common-tasks-cookbook)
8. [Resource limits](#8-resource-limits)
9. [Bind mounts](#9-bind-mounts)
10. [Networking & DNS](#10-networking--dns)
11. [Users, permissions & fake-root](#11-users-permissions--fake-root)
12. [Package managers](#12-package-managers)
13. [How it behaves — the guest's view](#13-how-it-behaves--the-guests-view)
14. [Performance](#14-performance)
15. [Troubleshooting](#15-troubleshooting)
16. [Limitations & scope](#16-limitations--scope)
17. [FAQ](#17-faq)

---

## 1. Requirements

| Requirement | Detail |
|---|---|
| **OS / kernel** | Linux. The native trap backend uses `ptrace(2)`; it also uses `seccomp` BPF filtering (`CONFIG_SECCOMP_FILTER`). Without seccomp, linuxity falls back to a slower `PTRACE_SYSCALL` mode automatically. |
| **Host CPU / ISA** | Same ISA as the guest binaries. On an **x86-64** host you run **x86-64** rootfs binaries. A foreign-arch binary is refused with a clear error (there is no cross-emulator built in). |
| **Compiler** | A C++23 toolchain (`std::expected`, concepts). Tested with **GCC 16**. |
| **Build tools** | CMake + Ninja (or Make). |
| **Privileges** | **None required.** Everything is unprivileged: no root, no chroot, no `mount(2)`. |

Optional, only for the precise resource-limit path:

- **cgroup v2** with delegated controllers, or `systemd-run --user` available
  (linuxity re-execs through it to obtain a delegated scope). Without it,
  limits fall back to `setrlimit` (coarser but still enforced).

---

## 2. Install & build

```sh
git clone <this-repo> linuxity && cd linuxity
cmake -S . -B build -G Ninja
cmake --build build

# working on the engine: less optimisation, about half the compile time
cmake -S . -B build-dev -DCMAKE_CXX_FLAGS_RELEASE="-O1 -DNDEBUG" -DCMAKE_BUILD_TYPE=Release
cmake --build build-dev --target linuxity
```

The runnable binary is `./build/linuxity`. Run the test suite (optional):

```sh
ctest --test-dir build
```

> Two tests (`run_multiproc`, `run_shebang`) can fail inside restrictive
> sandboxes that forbid nested `ptrace`. They pass on a normal Linux host.

Put it on your `PATH` if you like:

```sh
sudo install -m755 build/linuxity /usr/local/bin/linuxity   # optional
```

---

## 3. Quick start

Run a native host binary under the runtime (no rootfs — the guest shares the
host filesystem, but `/proc`, `/sys`, identity and `uname` are virtualized):

```sh
linuxity /usr/bin/uname -a
#   -> Linux linuxity 6.6.0-linuxity #1 linuxity portable Linux ABI x86_64
linuxity /usr/bin/id
#   -> uid=0(root) gid=0(root) ...          (identity is virtualized)
```

Run a whole **distro** by pointing `--root` at an extracted rootfs:

```sh
linuxity --root ./alpine-rootfs /bin/sh
linuxity --root /tmp/arch/root.x86_64 /usr/bin/bash
```

Inside that shell you have the distro's real `/bin`, `/usr`, package manager and
libraries; the guest believes it is `root` on a machine called `linuxity`, and
it cannot see or touch your host filesystem.

---

## 4. Getting a rootfs

A "rootfs" is just an extracted distro tree (the same tarballs Docker, LXC,
proot-distro and WSL use). A few easy sources:

**Alpine (tiny, musl):**

```sh
mkdir alpine-rootfs
curl -L https://dl-cdn.alpinelinux.org/alpine/v3.20/releases/x86_64/alpine-minirootfs-3.20.0-x86_64.tar.gz \
  | tar -xz -C alpine-rootfs
linuxity --root alpine-rootfs /bin/sh
```

**Arch (glibc, pacman):**

```sh
mkdir -p arch/root.x86_64
curl -L https://geo.mirror.pkgbuild.com/iso/latest/archlinux-bootstrap-x86_64.tar.zst \
  | tar --use-compress-program=unzstd -x -C arch
linuxity --root arch/root.x86_64 /usr/bin/bash
```

**From a Docker image (any distro):**

```sh
mkdir mydistro
docker create --name tmp debian:stable
docker export tmp | tar -x -C mydistro
docker rm tmp
linuxity --root mydistro /bin/bash
```

> Extract with an ISA that matches your host (x86-64 rootfs on an x86-64 host).
> A foreign-arch rootfs is detected and refused, not silently mis-run.

---

## 5. Command-line reference

```
linuxity [OPTIONS] <program> [args...]
```

`<program>` is a path **in the guest namespace** (e.g. `/bin/sh`), and
everything after it is passed to the guest verbatim. Options must come *before*
the program.

| Option | Argument | Meaning |
|---|---|---|
| `--root` | `<dir>` | Mount an extracted distro rootfs as the guest `/`. Every guest path is translated to the real host path under `<dir>`; `/proc`, `/sys`, `/dev` are synthesized. Guest **writes** go to a copy-on-write overlay — the rootfs on disk stays pristine. |
| `--bind`, `-b` | `host[:guest]` | Expose a real host directory inside the guest tree at `guest` (default: the same path). Writes land on the real host files. Repeatable. See [§9](#9-bind-mounts). |
| `--cpus` | `<N>` | Bound CPU to N cores' worth (e.g. `1.5`). See [§8](#8-resource-limits). |
| `--memory`, `-m` | `<SZ>` | Hard memory ceiling, e.g. `512M`, `2G`. |
| `--memory-swap` | `<SZ>` | Combined memory+swap ceiling. |
| `--pids` | `<N>` | Max number of tasks in the guest tree (a fork-bomb guard). |
| `--cpuset` | `<LIST>` | Pin the guest (and linuxity itself) to specific CPUs, e.g. `0-1` or `0,2,4`. On Android the default is the faster cores, since traps cost about 2x on the little ones; pass `--cpuset 0-7` for all of them. |

Size suffixes for `--memory`/`--memory-swap`: `K`, `M`, `G` (powers of 1024).

Running with **no program** (or bad flags) prints usage and exits `2`.

Examples:

```sh
linuxity --root ./fs /bin/sh
linuxity --root ./fs --memory 512M --cpus 2 /usr/bin/make -j4
linuxity --root ./fs --bind $HOME/src:/src --bind /tmp/out:/out /usr/bin/gcc ...
linuxity /usr/bin/htop            # no rootfs: host tree + virtual /proc,/sys
```

---

## 6. Environment variables

These tune the runtime (set them in the environment you launch `linuxity`
from; the guest does **not** see them as special):

| Variable | Effect |
|---|---|
| `LINUXITY_TEST_NO_SECCOMP=1` | Force the slow `PTRACE_SYSCALL` drive mode instead of the seccomp filter. Useful for debugging or on kernels without `CONFIG_SECCOMP_FILTER` (which is auto-detected anyway). |
| `LINUXITY_NO_DNS=1` | Disable the automatic host-`resolv.conf` binding (see [§10](#10-networking--dns)). The guest then sees only the rootfs's own `/etc/resolv.conf`. |
| `LINUXITY_TRACE=<path>` | Write a per-syscall dispatch log (what was virtualized / forwarded / redirected / injected, and the return value) to `<path>` if it looks like a path, else stderr. Invaluable for debugging a program that misbehaves under linuxity. |
| `LINUXITY_PROFILE=1` | At exit, print how many calls were trapped and how many the guest answered itself, with the time spent per syscall number (see [§14](#14-performance)). |
| `LINUXITY_NO_DSO_PATCH=1` | Don't use rewritten copies of the loader and libraries (see [§14](#14-performance)); syscall sites are then patched one by one as they get hot, as on hosts other than x86-64. |
| `LINUXITY_DSO_CACHE=<dir>` | Where the rewritten copies are kept. Default: `$XDG_CACHE_HOME/linuxity/dso`, else `~/.cache/linuxity/dso`. Safe to delete at any time; copies not used for a month are dropped. |
| `LINUXITY_NO_COLOCATE=1` | Leave every guest task wherever the scheduler puts it, instead of keeping the ones in a run of stops on the supervisor's CPU (see [§14](#14-performance)). |
| `LINUXITY_URING=off` | Give the guest no io_uring (`ENOSYS`), so programs fall back to plain system calls: faster for one that submits a single operation at a time, since each submission stops in linuxity (see [§16](#16-limitations--scope)). `msg` makes linuxity carry results the way it does on hosts before Linux 6.11. |
| `LINUXITY_DELEGATED=1` | **Internal.** Set automatically when linuxity re-execs itself through `systemd-run` for a delegated cgroup scope. You should not set this yourself. |

The guest **inherits your environment** (so `PATH`, `TERM`, `HOME`, `LANG`
behave), while identity/credential syscalls stay virtualized.

Trace example:

```sh
LINUXITY_TRACE=/tmp/lx.log linuxity --root ./fs /bin/ls /etc
less /tmp/lx.log
#   [lx] nr=257 -> REDIRECT /abs/host/path/etc ret=3 ...
#   [lx] nr=217 -> VIRT ret=... (getdents on a virtual dir)
```

---

## 7. Common tasks (cookbook)

**Open an interactive shell in a distro:**

```sh
linuxity --root ./fs /bin/bash        # or /bin/sh, /bin/ash
```

**Run one command and exit:**

```sh
linuxity --root ./fs /usr/bin/cat /etc/os-release
linuxity --root ./fs /bin/sh -c 'ls -la /usr/bin | head'
```

**Pipelines, loops, job control** all work — they run as a real forked process
tree inside the namespace:

```sh
linuxity --root ./fs /bin/sh -c 'seq 1 100 | grep 7 | wc -l'
linuxity --root ./fs /bin/bash -c 'sleep 30 & echo "bg pid $!"; jobs; kill %1'
```

**Build software inside the guest, sources on the host:**

```sh
linuxity --root ./fs --bind $PWD:/build /bin/sh -c 'cd /build && make'
```

**Run a process/hardware monitor** (reads linuxity's synthesized `/proc`,`/sys`):

```sh
linuxity --root ./fs /usr/bin/htop
linuxity --root ./fs /usr/bin/top -b -n1
linuxity --root ./fs /usr/bin/free -m
```

**Inspect the virtual world:**

```sh
linuxity --root ./fs /bin/cat /proc/version     # Linux version 6.6.0-linuxity ...
linuxity --root ./fs /bin/cat /proc/cpuinfo     # linuxity's machine
linuxity --root ./fs /bin/cat /proc/self/status # Pid: 1, Uid: 0
```

---

## 8. Resource limits

linuxity is an ABI translator, not a hypervisor — the guest draws memory and
CPU straight from the host's global pool at native speed. But because the guest
is an ordinary host process tree, you can **cgroup it like any other process**:

```sh
linuxity --root ./fs --memory 512M --cpus 2 --pids 256 --cpuset 0-1 /usr/bin/make -j4
```

Two numbers are kept **equal**:

- **Belief** — what the guest *reads* (`sysinfo`, `/proc/meminfo`,
  `/proc/cpuinfo`, `sched_getaffinity`), derived from the limits you set. So a
  program that sizes caches to "half of RAM" or spawns "one worker per CPU"
  shapes itself to the bound it will actually be held to. `--memory 512M`
  makes `MemTotal: 524288 kB`; `--cpus 2` makes `nproc` report `2`.
- **Enforced reality** — what the host kernel actually lets it consume.

**How enforcement is applied (best-effort, graceful fallback):**

1. **cgroup v2** — a `payload` cgroup gets `memory.max` / `cpu.max` /
   `pids.max` / `cpuset.cpus`. If your session's controllers aren't delegated
   (the common unprivileged case), linuxity re-execs itself through
   `systemd-run --user --scope` to obtain a delegated scope. This is the
   precise, kernel-enforced bound.
2. **`setrlimit`** — where no cgroup can be created, `RLIMIT_AS` bounds address
   space as a coarser memory ceiling.

With **no** limit flags the guest is fully unbounded at native speed.

> `--pids` is intentionally *not* mapped to `RLIMIT_NPROC` (which counts the
> whole login session, not just the guest tree) — it uses `pids.max` when a
> cgroup is available.

---

## 9. Bind mounts

`--bind host[:guest]` exposes a real host directory in the guest tree — like
proot's `-b` or bubblewrap's `--bind`, but riding linuxity's path-translation
namespace (no privilege, no real `mount(2)`).

```sh
# expose ~/project as /work in the guest:
linuxity --root ./fs --bind ~/project:/work /bin/bash
#   -> /work IS ~/project; writes land on the real host files (a true bind)

# same guest and host path — just drop the ":guest" part:
linuxity --root ./fs --bind /opt/toolchain /bin/bash

# multiple binds:
linuxity --root ./fs -b ~/src:/src -b /tmp/artifacts:/out /bin/sh
```

**Semantics:**

- The bound directory is host-backed and **writable in place** — the whole
  point is to share a live host directory, so writes are not copied into the
  overlay; they hit the real files.
- Binds are registered **after** the rootfs, so a deeper or explicit bind wins
  by longest-prefix and can even **shadow** a rootfs directory (e.g.
  `--bind ~/etc-override:/etc`).
- `guest` must be an absolute path.

---

## 10. Networking & DNS

Networking is **fully native**: socket, DNS, TLS and HTTP syscalls are
forwarded to the host kernel, so throughput and latency are bare-metal and the
guest uses your host's real network.

**DNS just works out of the box.** A freshly extracted rootfs frequently ships
`/etc/resolv.conf` empty, absent, or as a dangling symlink, which would break
`pacman -Sy`, `apt update`, `curl`, etc. So when `--root` is used and the
rootfs's own `/etc/resolv.conf` has no usable `nameserver` line, linuxity
**binds the host's live `/etc/resolv.conf`** over the guest path:

```
linuxity: bind /etc/resolv.conf -> host (rootfs had no DNS)
```

This means DNS tracks whatever your host actually uses (VPN, split-horizon,
corporate resolver), and the **pristine rootfs is never modified**. If the
rootfs already has a working resolv.conf, linuxity leaves it alone.

Opt out (use only the rootfs's own resolv.conf):

```sh
LINUXITY_NO_DNS=1 linuxity --root ./fs /bin/sh
```

---

## 11. Users, permissions & fake-root

The guest believes it is **root (uid 0)** on a **root-owned filesystem**, even
though the linuxity process itself is unprivileged and the rootfs on disk is
owned by whoever unpacked it.

- `id` / `whoami` report `uid=0(root)`.
- `ls -la` shows `root root` for rootfs entries.
- `chmod` / `chown` **round-trip through `stat`** — this is the fake-root
  contract most tools depend on:

```sh
linuxity --root ./fs /bin/bash -c \
  'touch /tmp/z; chmod 4755 /tmp/z; chown 1000:1000 /tmp/z; stat -c "%a %u:%g" /tmp/z'
#   -> 4755 1000:1000
```

The setuid bit and the non-root owner come back correctly even though the real
inode never changed owner and the unprivileged host would have dropped the
setuid bit. linuxity records the guest-intended `(mode, uid, gid)` in a shadow
metadata journal (`.linuxity-meta`, kept in the overlay upper layer — never
visible to the guest) and overlays it onto every `stat`/`lstat`/`statx`. The
record persists across runs and travels correctly across `rename`/`unlink`.

This is what lets `tar -p`, `install -o root -g root -m 4755`, `useradd`,
package post-install verification, and similar tools work unprivileged.

---

## 12. Package managers

Package managers work end to end — reading their installed DB through the
namespace, downloading, extracting, writing files, `chmod`/`chown`ing them, and
running post-install scriptlets — all into the copy-on-write overlay, never
touching the pristine rootfs.

**Alpine `apk`:**

```sh
linuxity --root ./alpine /sbin/apk add --no-cache curl
linuxity --root ./alpine /usr/bin/curl --version
```

**Arch `pacman` (including from the network):**

```sh
linuxity --root ./arch /usr/bin/pacman -Q            # list installed
linuxity --root ./arch /usr/bin/pacman -Qi bash      # package details
linuxity --root ./arch /usr/bin/pacman -Syu which --noconfirm  # upgrade + install (never -Sy alone)
linuxity --root ./arch /usr/bin/pacman -U ./pkg.pkg.tar.zst    # local package
```

The freshly-installed binaries then run under the same guest. Package sandboxes
(pacman 7's `DownloadUser` / Landlock / seccomp) are accepted as no-ops because
linuxity's namespace already confines the guest.

---

## 13. How it behaves — the guest's view

What the guest sees, and why it is coherent:

- **`uname`** reports `Linux linuxity 6.6.0-linuxity ... x86_64` — linuxity's
  identity, not the host kernel's.
- **`/proc`** is fully synthesized from linuxity's process table:
  `/proc/{stat,meminfo,cpuinfo,uptime,loadavg,version,cmdline,mounts,sys/...}`
  and the per-process tree `/proc/<pid>/{stat,status,cmdline,maps,task/<tid>/}`.
  init is pid 1, uid 0.
- **`/sys`** is synthesized: CPU topology, cpufreq, hwmon temperatures, a
  virtual block device, cgroup v2 stubs.
- **`/dev`** is populated: `/dev/null`, `/dev/zero`, `/dev/urandom` redirect to
  the host's real character devices (native semantics), and
  `/dev/std{in,out,err}` map to `/proc/self/fd/{0,1,2}`.
- **The process tree is real.** Forks, execs, waits, pipelines and background
  jobs all run as genuine host processes; the runtime traces the whole tree.
- **Pids are coherent and small.** `getpid`/`getppid`/`$!`/`jobs`/`wait` all
  speak linuxity's own tiny pid namespace (root = 1) — not host pids.
- **Signals reach the right task.** `kill`/`kill -9`/`kill -0` on a guest pid
  are delivered to the correct traced task; handlers actually run.
- **`/proc/self/exe`**, `cwd`, `root` resolve to guest paths, so a program that
  locates its own binary sees `/bin/foo`, not the host path.

See [`ARCHITECTURE.md`](ARCHITECTURE.md) for the mechanism behind each of these.

---

## 14. Performance

Guest **instructions run natively on the CPU** — there is no interpretation or
JIT. The only overhead is at the *syscall boundary*, and there are three ways
a call can go, from cheapest to dearest:

1. **Untouched.** A seccomp BPF filter lets every call linuxity has nothing to
   say about (`read`, `write`, `mmap`, `futex`, sockets, …) run with no
   involvement at all.
2. **Answered in the guest.** The read-only path calls (`stat`, `open` for
   reading, `access`, `readlink`, `getdents`, `getcwd`, …), `close` and
   `dup` of any descriptor, the identity calls (`getpid`, `getuid`, …) and
   `isatty` on a file are answered by a small handler mapped into the guest
   process itself, which does what the supervisor would do (following
   symlinks, saying ENOENT for a name under a directory that isn't there)
   and falls back to it whenever it can't be sure. No context switch;
   roughly 2-5x the cost of the bare call, since one call becomes a few.
   For the guest's root every path is answered there. For an ordinary guest
   user, the ones that are the same for everybody: every directory on the
   way searchable by owner, group and others (`rwxr-xr-x`, as nearly all of
   a system is), the file readable by all three for an `open`. A path
   through `/root` or a private home, or a file like `/etc/shadow`, depends
   on who is asking, and the supervisor (which has the ids, the groups and
   the owners as the guest sees them) answers it.
3. **Trapped.** Everything that changes the guest's world (creating, removing,
   renaming, `chmod`, `exec`, `fork`, `wait`, signals to guest pids, …) stops
   in the supervisor: two context switches, roughly 5-30 µs a call.

A stop is two wake-ups, the supervisor's and then the task's again, and left
to itself the scheduler puts each on an idle CPU of its own: an interrupt and
a CPU just gone idle, both ways. So a task in a run of stops (a process that
forks and its child, until they settle down to work) is **kept on the
supervisor's CPU**, where a stop is a plain switch between two tasks; that
alone took 40% off a fork+exec. A task is let go the moment it stops stopping
(it is computing, or asleep), when it has to wait for that CPU (more work
than one CPU has time for: nothing is kept there for a while then), and for
good when it makes a thread or sets an affinity of its own. The guest doesn't
see any of it: `sched_getaffinity`, `nproc` and `/proc/<pid>/status` report
the CPUs it had. Linux desktops and servers only (Android places tasks by
core size itself); `LINUXITY_NO_COLOCATE=1` turns it off.

How a call gets to the handler in (2):

- On **x86-64**, the dynamic loader and every library it maps are **rewritten
  ahead of time**: each `mov $nr,%eax; syscall` site becomes a jump to a stub
  in a segment appended to a *copy* of the file, kept in
  `~/.cache/linuxity/dso` (see `LINUXITY_DSO_CACHE`) and mapped in place of
  the original. A process is on the fast path from its first call, which is
  what makes short-lived processes (a shell script's thousand `sed`s) cheap.
  The guest never sees the copy: the file at the library's path reads, stats
  and appears in `/proc/<pid>/maps` as itself.
- Anywhere else (a static binary, a site of an unusual shape, aarch64), a
  site is patched in the running process once it has trapped a few times.

A process traced by another guest process (`strace`, `gdb`), and one that has
installed a seccomp filter of its own (a sandbox: `sshd`'s, `file`'s, a
browser's), makes every call the plain way: the tracer sees each call, and the
filter judges only the calls the program itself makes. Such a process is
started with the unmodified loader and libraries, and its children with it.

`LINUXITY_PROFILE=1` prints, at exit, how many calls went each way and what
the trapped ones cost. The handler is switched off, for every process, while
the guest holds something it can't follow (a mount the guest made, a chroot,
a Landlock domain, a fanotify watch); the profile says which, if one did.

If the host lacks `CONFIG_SECCOMP_FILTER`, linuxity automatically uses the
`PTRACE_SYSCALL` fallback (correct, just slower: every call stops). You can
force it with `LINUXITY_TEST_NO_SECCOMP=1` for debugging.

**Rule of thumb:** CPU-bound work, I/O on open files, and networking run at
bare-metal speed. Reading a tree (`ls -lR`, `grep -r`, `tar c`, an interpreter
importing modules) costs 1.1-1.8x, `find` over thousands of directories up to
3x. What stays expensive is what has to trap: starting processes (1.4x for the
first, 1.7-1.9x for a bare fork+exec+wait after it, a third of a millisecond
against a fifth) and creating or deleting many small files (2x). A compile
(`gcc -c`, or twelve at once under `make -j12`) is 1.1x in CPU time.

Two things about the host decide a good part of a process start, and linuxity
takes both out of the picture where it can: with transparent huge pages set
to `always`, the handler's own pages are marked as not for them (the kernel
otherwise cleared two megabytes at every exec for the few pages a process
touches there); and whether the host lets an unprivileged process make a
network namespace, which takes making one to find out, is remembered for ten
minutes in `~/.cache/linuxity/host-netns`.

---

## 15. Troubleshooting

**`ptrace` errors / "runtime error" / tests hang in a sandbox.**
Nested `ptrace` may be blocked inside another sandbox (some CI containers,
another `ptrace`-based tool). Run on a normal Linux host, or check
`/proc/sys/kernel/yama/ptrace_scope`.

**A program misbehaves — figure out which syscall.**

```sh
LINUXITY_TRACE=/tmp/lx.log linuxity --root ./fs /path/to/program
# then inspect /tmp/lx.log: each line is nr=<num> -> <fate> ret=<val>
```

**"foreign-architecture binary" error.**
Your rootfs (or the named binary) is built for a different ISA than the host.
linuxity runs code natively and has no cross-emulator — use a rootfs for the
host's ISA. (See [§4](#4-getting-a-rootfs).)

**Networking / package install can't resolve names.**
Ensure DNS is available. linuxity auto-binds the host resolv.conf when the
rootfs's is unusable (see [§10](#10-networking--dns)); if you set
`LINUXITY_NO_DNS=1`, provide a working `/etc/resolv.conf` in the rootfs.

**A dynamic binary fails to load libraries.**
Make sure the rootfs is a complete tree (its `ld.so` and `/lib*` present).
Extract full distro tarballs, not partial ones.

**Writes seem to "vanish" after exit.**
Guest writes go to a **copy-on-write overlay** in a per-run scratch dir
(`/tmp/linuxity-upper-<pid>`), leaving the rootfs pristine. Use `--bind` to
write to a directory you control if you need writes to persist on the host.

**Force the slow, most-compatible mode** (rules out a seccomp filter issue; for debugging only):

```sh
LINUXITY_TEST_NO_SECCOMP=1 linuxity --root ./fs /bin/sh
```

---

## 16. Limitations & scope

- **Same-ISA only.** No built-in cross-architecture emulation; a foreign-arch
  binary is refused. (Cross-ISA would plug in behind the same ABI at the ISA
  boundary but is not part of the core.)
- **Linux host only** for the native trap backend (`ptrace` + `seccomp`).
- **Interactive Ctrl-C to a foreground process group** uses a virtualized
  job-control model (the guest shell owns its tty and settles at the prompt);
  genuine terminal-driven foreground-group signal delivery is a deliberate
  non-goal for now.
- **Heavily-threaded `futex`/`epoll`-bound programs** have growing but not yet
  exhaustive coverage.
- **What only a privileged host user can switch on** is granted in the guest's
  own terms and kept by linuxity, without the effect on the hardware: a realtime
  or deadline policy reads back and is inherited, but the host schedules the task
  as before; a nice value below the host user's own (a negative one, usually)
  reads back too and gives no more of the CPU; `mlock` past the host's limit
  brings the pages in, but the host may
  still swap them; alarm timers don't wake a suspended machine. PI mutexes work
  but lend no priority.
- **Not provided** (the call fails, as in an unprivileged container): raw IP
  sockets, BPF programs other than socket filters, system-wide perf events, and
  `userfaultfd` for faults taken inside a system call.
- **BPF** (`bpf(2)`), where the host keeps it for its own root, is linuxity's:
  hash and array maps, and socket-filter programs that linuxity verifies and
  interprets. Its verifier is simpler than the kernel's and refuses some
  programs the kernel would take (loops it can't bound, calls between
  functions); every access is checked again as the program runs. A filter can
  be attached (`SO_ATTACH_BPF`) to an `AF_UNIX` socket, and runs on what is
  sent to it through a connected datagram or seqpacket socket; a send to an
  address, and other socket families, are not filtered. While a filter is
  attached every guest system call is slower, as with fanotify. Classic
  filters (`SO_ATTACH_FILTER`) are the host's and work everywhere.
- **Packet sockets** (`AF_PACKET`) for the guest's root are real, but on a
  network of their own with only a loopback device: no host traffic is seen or
  sent. They need the host to allow user namespaces; otherwise `EPERM`.
- **Network namespaces** (`unshare -n`) are the host's own, made by the
  guest's task inside a user namespace of its own, and start with a downed
  loopback device and nothing else. The task keeps the network's
  capabilities there, so `ip link set lo up`, new devices, addresses and
  routes work; they are kept by whoever runs in that namespace, also a guest
  user that isn't root. Where the host allows no user namespaces a network
  namespace exists on paper only and shows the host's network.
- **`argv[0]`** of a dynamically linked program is the one its caller gave
  (a login shell's `-bash`, `sh -c`'s `$0`) where the guest's loader takes
  `--argv0`: glibc 2.33 or newer, musl. With an older glibc the program
  sees the path it was found by instead.
- **Perf counters** that also count the kernel are given to the guest's root
  as counters of the task's own code where the host's `perf_event_paranoid`
  allows no more.
- **Mounts** are the guest's own, never the host's: tmpfs, binds, proc, sysfs,
  devpts and `/dev`, by `mount(2)` or the fd-based API (`fsopen`, `open_tree`,
  `move_mount`, `mount_setattr`), with propagation between namespaces. A
  filesystem that needs a device or a driver (ext4, overlay) is accepted and
  remembered but shows nothing. A tmpfs has no size limit of its own, and shares
  its device number with the host directory behind it.
- **`fanotify`** is linuxity's own, permission events included. While a guest
  process has a group open, every process of the guest stops at each call, so
  the whole guest runs slower. Reads and writes through `mmap`, and those of a
  process being debugged inside the guest, make no events; a process asleep in a
  wait with a timeout or on a futex when the first group is made is watched from
  when it next runs, and may have one read missed.
- **Keyrings** (`add_key`, `keyctl`) are the guest's own and end with the run;
  the host user's keys are not visible in it. The types are `keyring`, `user`,
  `logon` and `big_key`, and there is no `/sbin/request-key` helper.
- **`chattr +i` and `+a`** are kept and enforced by linuxity, on the filesystems
  that have such flags, for guest processes only. A file with one, and
  everything under a directory with one, is asked about in the supervisor;
  the rest of the guest's file calls are answered as fast as before.
- **POSIX ACLs** (`setfacl`, `getfacl`, `cp -a`, `tar --acls`) are kept beside
  the file and read back, with ids as the caller's user namespace names them;
  the file's group bits are the ACL's mask and `chmod` writes into it, as on
  Linux. They are not consulted when a file is opened, and what is made in a
  directory doesn't take the directory's default ACL. On macOS an ACL is
  accepted and forgotten.
- **`reboot(2)`** is refused (`EPERM`) for a restart, a halt or a power-off:
  `linuxity stop` ends an environment. Anything else it is asked is `EINVAL`,
  as for the root of a pid namespace.
- Some `/proc` counters are static snapshots rather than live-advancing.
- **Sysctls** under `/proc/sys` show the host's limits and linuxity's own
  facts. Every knob linuxity keeps nothing for is the host kernel's own
  value (`sysctl -a` lists them all: the network's, the memory's), which is
  what the guest's programs run under; the formats the host's kernel starts
  by itself (`fs/binfmt_misc`) are left out, they don't apply. All are
  read-only but for the few that are the guest's to set
  (`kernel/hostname`, `kernel/domainname`, `vm/drop_caches`, `kernel/msgmni`
  and the `user/max_*_namespaces` limits; `msgmni` and `max_user_namespaces`
  are enforced): the guest's root is refused the rest (`EACCES`, by `access`
  as by `open`), as root in a user namespace is. A write is taken as it
  comes: one the kernel would refuse as malformed (`EINVAL`) is not.
  `kernel/ns_last_pid` reads the last pid given out and can't be set (guest
  pids are never reused), and `msg_next_id`, `sem_next_id` and
  `shm_next_id` can't either: in the first IPC namespace the objects, and
  so their ids, are the host kernel's.
- **`io_uring`** rings are the host kernel's own, and run at its speed:
  reads, writes, accepts, polls, timeouts and waits for completions never
  stop in linuxity. What a ring is asked to do that names something of the
  guest's (open, statx, rename, unlink, mkdir, link, symlink, the xattr
  calls by path, a bind or a send to a unix socket's path, a socket of a
  family linuxity has a say in) is made as the guest's own system call when
  it is submitted, in the order it was queued, and completes with that
  call's result; a connect to a unix socket's path is the kernel's, to the
  path as the host has it. Where it differs from a kernel:
  - such an entry is done while it is submitted, not in the background (a
    send to a full unix datagram socket holds up its `io_uring_enter`).
    Linked behind another entry, it is cancelled if that one fails in a
    way that cuts a chain on the host's kernel (linuxity finds out which
    failures do, once: a failed open does, a failed mkdir doesn't on Linux 6
    and 7), and it waits for a file operation still running (a write, an
    fsync). Behind an entry that waits on someone else (an accept, a read
    of a pipe or socket, a timeout) it doesn't wait: it is made at once,
    and isn't cancelled if that entry fails later. A close is the
    kernel's, so a close at the end of any chain does wait;
  - a ring made with `IORING_SETUP_SQPOLL` has no kernel thread: it says
    its thread sleeps (`IORING_SQ_NEED_WAKEUP`, always), and the wake-up its
    owner then makes is what submits. liburing and anything else that
    follows the protocol work unchanged; `sq_thread_idle` means nothing;
  - `IORING_OP_WAITID`, BPF filters on a ring (`IORING_REGISTER_BPF_FILTER`)
    and restrictions on a whole task are refused the way a kernel without
    them does (the probe leaves waitid out); a file opened into any free
    slot gets the lowest one;
  - the kernel's own worker threads don't show in `/proc/<pid>/task`; while
    a guest's fanotify group is open, reads and writes of files through a
    ring are made as calls too, so that the group hears of them.
  It takes Linux 6.11 on the host to give every result exactly; from 5.18 a
  failed entry of ours doesn't cancel what is linked behind it and rings
  can't be registered by index; before that, and on Android, io_uring is
  `ENOSYS` and programs fall back to plain system calls. `LINUXITY_URING=off`
  says `ENOSYS` anywhere. liburing's own test suite gives the same results
  as on the kernel in 262 of its 273 programs, and none of the others is a
  wrong answer: four pass here where the unprivileged kernel run can't,
  three test the refused features, two fail on the kernel too, one times
  the polling thread's sleep and one looks for the kernel's worker threads
  in `/proc` (see `tests/run_uring_guest.c` for linuxity's own).
- **POSIX message queues** are the host's, with the host user's limits on
  how many bytes of them there may be in all (`RLIMIT_MSGQUEUE`). A queue
  larger than `/proc/sys/fs/mqueue/msg_max` and `msgsize_max` allow, which
  only the guest's root may make, is made in an IPC namespace of linuxity's
  own where the host allows user namespaces (up to the kernel's 65536
  messages of 16 MiB), and is not among the names `/dev/mqueue` lists;
  elsewhere it is `EINVAL`. The limits themselves can't be set. In the guest's first IPC namespace
  their names are the host's own, shared with it, and `/dev/mqueue` shows
  them. A namespace made later (`unshare -i`) has names of its own, and
  `mount -t mqueue` there shows those; they go when linuxity ends, not when
  the namespace does.
- **Pid namespaces** are linuxity's own numbering: a namespace's init is 1,
  adopts its orphans, is spared the signals it has no handler for (and
  `SIGKILL` from inside), and takes the namespace with it when it ends.
  The same holds for the guest's first process, the init of everything in
  it: `kill 1` from inside does nothing unless it handles the signal, as in
  any container, while Ctrl-C at the terminal and `linuxity stop` still end it.
  `kill(-1)` reaches what the caller's namespace holds, never the caller or
  init. Asking about every possible pid in turn is slow, each a trapped call.
- **Time namespaces** are the host's own, made by the guest's task inside a
  user namespace of its own (so the vDSO's clocks move too), and
  `/proc/self/timens_offsets` is the host's file. Where the host allows no
  user namespaces they exist on paper only and every clock stays the host's.
  Going back to the first time namespace enters a new one with no offsets,
  which keeps the same time; only a process's own `timens_offsets` can be
  opened.
- **Notification pipes** (`pipe2` with `O_NOTIFICATION_PIPE`) carry the
  events of the guest's keys (`KEYCTL_WATCH_KEY`), linuxity's own like the
  keyrings. A read returns one notification where the kernel may return
  several, a queue holds at most 254, and the pipe's writing end, which the
  kernel refuses a write to, accepts one here.
- **SysV message queues** work, each `msgsnd` and `msgrcv` at the cost of a
  trapped call (the owner and mode are the guest's to check), so a program
  that lives on them (`fakeroot`'s default transport) runs slower than its
  other calls would suggest.
- **`fs.protected_symlinks` and `protected_hardlinks`** read as the host has
  them and, when on, hold between the guest's users by the guest's owners
  and modes: a link another user left in a sticky directory anyone may write
  is not followed (`EACCES`, for root too), and nobody links to a file that
  isn't theirs and that they couldn't read and write anyway (`EPERM`). The
  sticky directories linuxity looks at are `/tmp`, `/var/tmp`, `/dev/shm`,
  `/run/lock`, `/var/lock`, `/var/crash` and every one the guest made so
  itself (`chmod`, `mkdir`, a new tmpfs). Not seen: one that came with the
  image under another name, and a link elsewhere whose target leads through
  such a directory.
- `/proc/config.gz` is the host kernel's, where the host shows one; there are
  no kernel modules to load.
- A System V object a guest made in the first IPC namespace is the host's
  until it is removed: linuxity removes what is left when it ends, but not
  if it is killed outright (`ipcs` on the host shows them, `ipcrm` clears
  them). The first IPC namespace is the host's own, so a key another
  program on the host uses (or a killed guest left) is taken in the guest
  too; a namespace the guest makes (`unshare -i`) starts empty.
- A run that is killed leaves its `/tmp`, its overlay and the tmpfs
  directories the guest mounted in the temporary directory (`$LINUXITY_TMPDIR`,
  `$TMPDIR`, `/tmp`). The next run to start there removes them, in the
  background.
- **`rename` of a directory that came with the image** is `EXDEV`, as on the
  kernel's overlayfs: `mv` copies it instead, and a program that calls
  `rename` itself has to be ready for that. A directory made in the guest
  renames as anywhere. Two names hard-linked in the image are two files once
  one of them is written to.

### How this is measured

linuxity is not Linux, and is not 100% of it: it is checked against two
real ones with the Linux Test Project's tests (release 20250930, x86-64,
host kernel 7.3).

- **Root of a machine** (a privileged container). Of the 1441 tests of the
  `syscalls` lists that can be run without changing the host, the reference
  passes 1079, and linuxity gives the same result on all of them but
  `nice05` (a negative nice value, which takes privilege on the host). Half
  a dozen that measure time (`fcntl14`, `msgstress01`, `sendmsg03`,
  `clock_gettime04`, `futex_cmp_requeue01`) need a quiet host to do so.
  The same holds for 188 of 188 in the pty, filesystem, container,
  capability, direct I/O and watch-queue lists.
- **Root of a user namespace** (what an unprivileged user can be on Linux
  itself, and the least the guest's root is). Over 1481 tests of the
  `syscalls` lists linuxity gave the same result on 1366, a better one on
  95 (mounts, device nodes, ownership, namespaces, keys) and a worse one on
  13, apart from the timing ones above. Eight of the 13 are fixed since and
  were checked one by one rather than by another full run (six module tests,
  `prot_hsymlinks`,
  and `msgget03`, which has to run by itself: it fills the host's message
  queue table). The five that remain want to write a sysctl that
  the namespace's root may and linuxity has no way to honour
  (`msg_next_id`, `shm_next_id`, `ns_last_pid`). Over the other 197 it is
  never worse.

What neither of them can show is what only a machine's own root has, and
the guest's root is refused like a container's: setting the clock,
loading modules, swap, raw I/O ports, poisoning memory, process
accounting, and filesystems on block devices (some 150 tests of the lists
above need a loop device to mount).

The lists beyond those: over 386 tests of the kernel misc, commands, CVE,
bind-mount, container and capability lists linuxity gives the user
namespace's result on 350, a better one on 29 and a worse one on seven. Five
of the seven are races against the clock that a traced process loses (three
fuzzy-sync CVE reproducers, a perf counter test, and `aslr01`, which starts
thousands of processes), one writes a malformed value to a sysctl and wants
it refused, and one is two tests run side by side using the same message
queue key. Mount propagation is checked against the kernel step by step:
all 94 of LTP's `fs_bind` scripts leave the same mounts, peer groups and
masters after every command as they do for the root of a user namespace
(`tests/mount_prop.sh` keeps five of them in the test suite). The image-based
`ima` tests and `read02` differ only because the guest's `/tmp` is a tmpfs.
Over the 155 tests of the memory, scheduler, NUMA and huge-page lists
linuxity is worse on three, each a race against the clock that it loses on
a busy machine (`starvation`, `thp04`, and `kallsyms`, whose 400 000 faults
each stop in the supervisor). The cgroup, network and asynchronous I/O lists
have been run in the guest but not yet compared with a reference.

LTP makes every file it tests, so it says nothing of the files an image
came with. Those are checked against the kernel's own overlayfs over the
same image (`tests/lower_ops.sh`): copied over, truncated, renamed, removed,
made again, linked to, listed, by the tools that do it (`cp`, `mv`, `rm -r`,
`sed -i`, `install`, `tar`). The first run of it found six things wrong
that no LTP run had: `cp` over a file of the image said "File exists", a
renamed file stayed under its old name too, `rmdir` removed a directory
with files in it, a renamed directory arrived empty, a renamed symbolic
link turned into a copy of its target, and a link to a removed file went on
reading it.

None of these affect the common case: running a distro shell, building
software, and using the package manager.

---

## 17. FAQ

**Is this a virtual machine?**
No. There is no VM, no `/dev/kvm`, no guest kernel. Guest instructions run on
your real CPU; linuxity is a userspace re-implementation of the *kernel/user
contract* that services syscalls.

**Is it an emulator like QEMU or iSH?**
No. Those interpret/JIT foreign instructions. linuxity runs **native** code —
it only intercepts syscalls. That's why it is fast.

**Do I need root?**
No. Everything is unprivileged — no root, no chroot, no `mount(2)`.

**Does the guest see my host files?**
With `--root`, no: the guest lives entirely in the rootfs. Without `--root`,
the guest shares the host tree (but `/proc`, `/sys`, `/dev`, identity and
`uname` are still virtualized). `--bind` selectively shares host directories.

**Can I run Docker images?**
You can run their *filesystem* (`docker export | tar -x` → `--root`). linuxity
is not a container orchestrator; it runs the userland, not the Docker engine.

**How is this different from proot / proot-distro?**
Same "ptrace + native execution, no root" model. linuxity is modern C++23 with
a copy-on-write overlay namespace, cgroup-backed resource limits, a coherent
tiny pid namespace (proot leaks host pids), a consolidated shadow-perms journal
(proot scatters per-file sidecars), and host-tracking DNS (proot-distro
hardcodes 8.8.8.8 to disk).

**How is it different from termux-exec?**
termux-exec is an `LD_PRELOAD` shim that rewrites exec in userspace. linuxity
does the equivalent rewriting *inside the kernel-substitute*, which also works
for static binaries and can't be bypassed.

---

*See also: [`README.md`](../README.md) (overview & design),
[`ARCHITECTURE.md`](ARCHITECTURE.md) (internals),
[`reference-study.md`](reference-study.md) (how techniques map from
proot/termux).*
