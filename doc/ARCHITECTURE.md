# linuxity — Architecture & Internals

How linuxity runs a native Linux userland without a VM, an emulator, or root.
This is the *why* and the *how it works*; for the *how to use it* see
[`MANUAL.md`](MANUAL.md).

---

## Table of contents

1. [The thesis](#1-the-thesis)
2. [High-level flow](#2-high-level-flow)
3. [Source layout](#3-source-layout)
4. [The type discipline](#4-the-type-discipline)
5. [The trap backend (native execution)](#5-the-trap-backend-native-execution)
5a. [The kernel-less backends (macOS, Windows)](#5a-the-kernel-less-backends-macos-windows)
5b. [macOS: where XNU isn't Linux](#5b-macos-where-xnu-isnt-linux)
6. [Syscall fates: virtualize / forward / redirect / inject / signal](#6-syscall-fates)
7. [The seccomp filter](#7-the-seccomp-filter)
8. [The filesystem namespace](#8-the-filesystem-namespace)
9. [The overlay (copy-on-write)](#9-the-overlay-copy-on-write)
10. [Shadow metadata (fake-root)](#10-shadow-metadata-fake-root)
11. [Process model & pid namespace](#11-process-model--pid-namespace)
12. [Signals](#12-signals)
13. [Synthesized /proc, /sys, /dev](#13-synthesized-proc-sys-dev)
14. [The loader & exec rewriting](#14-the-loader--exec-rewriting)
15. [Resource governance](#15-resource-governance)
16. [Extending linuxity](#16-extending-linuxity)

---

## 1. The thesis

**linuxity is a userspace re-implementation of the Linux kernel/user contract.**
A guest ELF binary executes its own instructions directly on the host CPU at
full native speed. The *only* thing linuxity intercepts is the syscall boundary:
when the guest issues a system call, control traps into linuxity, which either
services it from its own subsystems or forwards it to the host kernel acting on
the guest's behalf.

```
        Linux program (native ELF)
                  │
         Linux syscall ABI                ← abi/syscall.hpp
                  │
      ┌──────────────────────────┐
      │        Kernel            │        ← the product of subsystems
      │  VFS · Process · Memory  │        ← kernel/subsystem.hpp (concepts)
      │  /proc · /sys · /dev · … │
      └──────────────────────────┘
                  │
              PosixHost                    ← host/host.hpp (a tiny concept)
                  │
                Linux
```

Consequences of this design:

- **No VM, no `/dev/kvm`, no guest kernel.** Guest code is host code.
- **No emulation.** No interpreter, no JIT for the *common* (same-ISA) case.
- **No privilege.** Path translation replaces `chroot`; nothing needs root.
- **The ISA is decoupled from the distro.** You install the host-ISA build of a
  distro; the same ABI would sit above a binary-translation backend for a
  foreign ISA, but that is a plug-in, not the core.

---

## 2. High-level flow

`src/main.cpp` is the one entry point on every host: it parses the flags
(once, for every host), dispatches the verbs, and hands the resulting
`Options` to the host's `host_run()` (`src/run_<host>.cpp`, behind
`src/host_run.hpp`). On Linux that wires everything and starts the guest:

1. **Parse flags** (`--root`, `--bind`, resource limits) — `src/main.cpp`.
2. **Build the `MachineSpec`** — one source of truth for the virtual machine
   (CPU count, RAM, kernel release). Resource limits *derive* it, so belief ==
   enforced reality.
3. **Mount the namespace** — `mount_host("/", rootfs, upper)` for the rootfs
   with a copy-on-write overlay, plus virtual `/proc`, `/sys`, `/dev`. Then
   `--bind` mounts and DNS auto-provisioning.
4. **Resolve the exec target** — translate the guest program path to its real
   host path, refuse a foreign-arch binary, and rewrite a dynamic ELF or `#!`
   script so its interpreter is exec'd correctly (see [§14](#14-the-loader--exec-rewriting)).
5. **Launch the trap** — `PtraceTrap` forks the child, which execs the guest;
   the parent traces it.
6. **Run the loop** — `runtime::Cpu` (in `trap.hpp`) drives the guest: for each
   trapped syscall it calls the dispatcher (`abi::Syscalls::dispatch`) and
   applies the chosen fate.

---

## 3. Source layout

| Path | Role |
|---|---|
| `abi/result.hpp` | `Result<T> = std::expected<T, Errno>`, the `Errno` enum. |
| `abi/types.hpp` | Strong newtypes: `UAddr`, `Id<Tag>`, `Regs`, `Arch`. |
| `abi/sysno.hpp` | Per-arch syscall number → canonical `Sysno` decode. |
| `abi/outcome.hpp` | **The syscall fate**: a sum type, one arm per outcome, consumed by an exhaustive `match`. |
| `abi/syscall.hpp` | **The dispatcher.** Classifies every syscall into a fate. |
| `kernel/subsystem.hpp` | The `Vfs` / `Process` / `Memory` concepts; `IsKernel`. |
| `kernel/kernel.hpp` | The production `Kernel` — the product of subsystems. |
| `kernel/authority.hpp` | The host-authority boundary. |
| `kernel/file_namespace.hpp` | Mount table + cwd + fd table + realm classifier + overlay. |
| `kernel/meta_store.hpp` | Shadow perms/owner journal (fake-root). |
| `kernel/process_table.hpp` | The live guest process table `/proc` is built from. |
| `kernel/machine.hpp` | `MachineSpec` — the virtual machine's canonical spec. |
| `kernel/resources.hpp` | `ResourceSpec` — limits + derived machine. |
| `vfs/{tmpfs,hostfs,procfs,sysfs,devfs,vfs,inode}.hpp` | Filesystem backends + synthesizers. |
| `loader/{elf,loader,interp,stack}.hpp` | ELF64 reader, PT_INTERP/shebang inspection, stack/auxv. |
| `mm/address_space.hpp` | Typed guest address space. |
| `runtime/backend.hpp` | **The trap-backend contract**: core `SyscallTrap` + the named optional capabilities. |
| `runtime/trap.hpp` | The generic `Cpu` loop, written once against that contract. |
| `runtime/shared/` | Host-agnostic backend logic (the VMA interval map). |
| `runtime/linux/ptrace_trap.hpp` | The real Linux `ptrace` multi-process backend. |
| `runtime/linux/seccomp_filter.hpp` | The BPF filter (`kTrappedX86_64`, `install_trap_filter`). |
| `runtime/darwin/`, `runtime/windows/` | The kernel-less hypervisor backends. See `runtime/README.md`. |
| `runtime/resource_governor.hpp` | cgroup v2 / setrlimit enforcement. |
| `host/{host,posix_host}.hpp` | The `Host` concept and its POSIX backend. |
| `src/main.cpp` | The one entry point: flags, usage, verbs, on every host. |
| `src/guest_env.hpp` | The guest's login environment (user, PATH, locale), for every host. |
| `src/run_<host>.cpp` | Each host's `host_run()`: how a guest runs there (`src/host_run.hpp`). |

---

## 4. The type discipline

The whole runtime is written **once, generically**, over concepts — no virtual
dispatch in the hot path.

| Idea | Encoded as |
|---|---|
| A syscall is a total function `Args → Errno + Value` | `Result<T> = std::expected<T, Errno>` |
| errno can't be confused with a value/fd/pid | `enum class Errno`, `Id<Tag>` newtypes |
| read/write/open/mount is one subsystem | `concept Vfs` |
| the kernel is the product of subsystems | `concept IsKernel = Vfs && Process && Memory` |
| the host is a swappable primitive layer | `concept Host` (static polymorphism) |
| a guest pointer is never dereferenced un-validated | `UAddr` / `UserPtr<T>` |
| do-notation / `?` error propagation | `LX_TRY(expr)` |

Because subsystems and the host are concepts, the dispatcher instantiates
against the production kernel, a host-free `MockKernel` in tests, or a future
JIT-backed kernel — all with zero vtables.

---

## 5. The trap backend (native execution)

`runtime/linux/ptrace_trap.hpp` is the Linux backend. The child executes its own
instructions on the CPU; each syscall stops back into the tracer at syscall
entry, where the tracer picks a fate.

Key properties:

- **Multi-process, event-driven.** It traces every descendant
  (`PTRACE_O_TRACEFORK | VFORK | CLONE | EXEC`), waits on *any* task, and never
  blocks on one task while another can run — so a parent's blocking `wait4`
  can't deadlock its child.
- **Shared guest memory.** `PtraceTrap` is both the trap backend *and* the
  guest-memory accessor: it reads/writes the child's real pages via
  `process_vm_readv`/`writev` (with a `/proc/<pid>/mem` fallback), so `copy_in`
  / `copy_out` operate on live guest memory.
- **Entry/exit disambiguation** uses the kernel's `rax == -ENOSYS` entry
  priming, robust across the fork/exec event stops.

The generic loop lives in `runtime/trap.hpp` (`Cpu`), written against the
`SyscallTrap` concept so it is backend-agnostic.

### 5a. The kernel-less backends (macOS, Windows)

Neither macOS nor Windows has a ptrace that can intercept a *Linux* syscall.
So on those hosts the guest runs as user code inside a bare hypervisor
address space with **no guest kernel at all**, and each syscall exits the VM
directly into linuxity. Two things change, and everything else follows:

- **`forward()` has nothing to forward to.** There is no host Linux kernel, so
  what is a pass-through on Linux becomes an *emulation* against the native
  API (Darwin `pread`, Win32 `ReadFile`), and `mmap`/`brk`/`mprotect` are
  served by our own guest-physical allocator plus page-table edits.
- **Guest memory is directly addressable.** The hypervisor shares the pages,
  so `copy_in`/`copy_out` are a bounds-checked `memcpy` instead of
  `process_vm_readv` — and there is no TOCTOU window on a redirected path,
  because the guest is stopped and *we* read the path ourselves.

How the syscall is actually trapped is the per-host crux:

| host | file | mechanism |
|---|---|---|
| macOS arm64 | `runtime/darwin/trap.hpp` | `svc #0` traps to EL2; HVF hands it over. |
| Windows x86-64 | `runtime/windows/trap.hpp` | `IA32_EFER.SCE = 0` makes `syscall` raise `#UD`; WHP's `ExceptionExitBitmap` routes vector 6 to the host. |

**The Windows trick is worth dwelling on.** WHP has no "syscall exit" reason,
so the obvious design is to leave SCE enabled, point `LSTAR` at a ring-0 stub
inside the guest, and have that stub force an exit. That works but requires a
kernel GDT/IDT/TSS and an entry trampoline in the guest address space — a tiny
kernel, which is the thing this project exists to avoid. Clearing one EFER bit
gets the same interception with the guest staying wholly at **CPL 3**.

Two consequences the Windows backend must honor, both of which are easy to get
wrong silently:

1. **`#UD` is a fault, not a trap.** `RIP` points *at* the two-byte `0F 05`,
   not past it, so resuming requires advancing `RIP` by 2. (On arm64 `svc` has
   already retired and `ELR_EL1` is the next instruction.) This lives in one
   place, `GuestRegs::advance()`.
2. **A genuine bad instruction arrives through the same exit.** The backend
   checks the faulting bytes really are `0F 05`; anything else is a real
   invalid opcode and becomes SIGILL, rather than a wild syscall dispatch on
   whatever happened to be in `rax`.

The Windows backend also needs real paging, which the arm64 one does not:
64-bit long mode *requires* `CR0.PG`, so `runtime/windows/mem.hpp` carries a
GVA→GPA walker (honoring 1 GiB/2 MiB leaves) and stitches buffers that straddle
non-contiguous pages. The vCPU is placed directly into long mode at CPL 3 by
setting `CR0`/`CR3`/`CR4`/`EFER` and the segment registers — a hypervisor lets
us assert the architectural state a boot sequence would have reached, so there
is no real-mode bootstrap.

Finally, `WinHvPlatform.dll` is resolved with `LoadLibrary` at runtime
(`runtime/windows/api.hpp`) rather than linked. WHP is an optional Windows feature;
linking it would make the binary fail in the loader with `0xC0000135` on a
machine where it is off, instead of printing a diagnostic. `linuxity --check`
reports exactly which prerequisite is missing, and on a capable machine proves
the whole path by trapping a real syscall out of natively-executed guest code.

### 5b. macOS: where XNU isn't Linux

On macOS every guest process is its own host process (its own linuxity, its
own HVF VM), and most syscalls end up as Darwin calls. The hard part is where
Darwin answers differently from Linux. Each difference below once broke a
real program, and most have a check in `tests/oracle.py` so they stay fixed.
The darwin backend lives in `runtime/darwin/`.

| XNU does | Linux does | linuxity |
|---|---|---|
| makes a session leader's exit wait, with no timeout, until its tty's output is read (`proc_exit` → `ttywait`) | exits at once and leaves the output for the master | `end_process` marks the exit *final* in the shared pid table and wakes the parent; `wait4` reaps it from the table (pexpect, harnesses) |
| refuses `EVFILT_PROC` on a zombie *and on a process still exiting* (`ESRCH`) | opens a pidfd on either, readable at once | `make_pidfd` sees the zombie with `waitid(WNOWAIT)`, or the exit already posted in the pid table, and hands back a pidfd that is readable at once (asyncio's child watcher) |
| can't pass a kqueue across fork | a pidfd is an ordinary fd | a pidfd is one end of a socketpair; one watcher thread per process closes the other end on `NOTE_EXIT`. With a kqueue, every fork while asyncio held a pidfd failed with `EAGAIN` |
| keeps each guest process's facts in a separate host process | `/proc/<pid>` of any process tells whose it is, its threads and its memory | each process publishes its ids, thread count and size in the shared pid table, and answers its resident set over its memory socket; `/proc/<pid>` is owned by the process's euid (ps's USER) |
| never reports a FIFO's last writer closing to `poll` or kqueue (`select` does) | `POLLHUP` | `signal_aware_poll` switches to `select` for FIFOs; epoll waits on them the same way |
| reports a pipe writer with no reader as `POLLHUP` | `POLLERR` | translated when revents are copied back |
| drops a process's POSIX locks when it closes *any* fd on the file | the same rule, but only the program's own closes count | linuxity's own work never closes guest files in the parent (fork used to, and lost the parent's locks) |
| refuses `setpgid` on a child that has exec'd (`EACCES`), and every HVF child has | allows it until the child execs *as a guest* | the parent's request goes through the shared pid table; the child applies it |
| never raises `SIGXCPU` for a thread spinning in `hv_vcpu_run` | enforces `RLIMIT_CPU` | emulated in `timer.hpp` |
| refuses `task_for_pid` without the debugger entitlement | `/proc/<pid>/mem`, `process_vm_readv` | each linuxity serves its own guest RAM on a socket (`memsvc.hpp`) |
| has no POSIX message queues | `mq_*` | queue files in the env's shared shm directory, under `flock` (`mqueue.hpp`) |
| has no `NETLINK_ROUTE` and no `/proc/net` | `ip addr`, `getifaddrs`, Go's `net.Interfaces` | answered from the host's `getifaddrs()` (`rtnetlink.hpp`, `vfs/procnet_synth.hpp`) |
| counts linuxity's own timer/service threads and memory in the task | a process's threads and RSS are the program's | `/proc/<pid>/stat`, `status`, `statm` and `task/` count guest threads and guest pages only (Python warns on `fork()` otherwise; ps showed RSS = VSZ) |
| allows 128 Hypervisor.framework VMs on the whole Mac at once | no such limit | warm zygotes (pre-forked spares) are budgeted across the tree by `PidSpace`, keeping headroom for real forks |
| has a case-insensitive disk by default | names are bytes | environments live on a case-sensitive APFS sparsebundle |

State that has to cross a fork (fd table, credentials, signal dispositions)
goes through `Kernel::export_fork`/`import_fork`. Facts every process of the
tree must agree on (pids, pgids, exit statuses, trace stops, scheduler
settings) live in `PidSpace`'s shared table (`runtime/darwin/proc.hpp`), never
in per-process copies: two copies of a pgid once raced into a job that spun
forever.

---

## 6. Syscall fates

`abi::Syscalls::dispatch(Regs)` returns an `Outcome` that is exactly one of:

| Fate | Meaning | Examples |
|---|---|---|
| **virtualize** | linuxity answers directly; no real syscall runs. | `getpid`, `uname`, `getdents64` on a virtual dir, job-control `ioctl`. |
| **forward** | Let the host kernel run it in the child unchanged. | `mmap`, `brk`, `mprotect`, `read`/`write` on a real fd, `rt_sigaction`. |
| **redirect** | Rewrite a path-argument register to the translated host path, then forward. | `openat`, `newfstatat`, `execve` of a static native ELF, the mutation family. |
| **inject** | Materialize synthesized bytes into a real fd (temp file / memfd) so the child gets a readable **and** mmappable fd. | opening a virtual file like `/proc/cpuinfo`. |
| **signal** | Deliver a signal to a guest pid, translated to the real host tid. | `kill`, `tgkill`, `tkill`. |
| **exec-interp** | Rewrite a dynamic-ELF/`#!` exec to run its interpreter. | dynamic distro binaries, shebang scripts. |

The dispatcher is arch-neutral: `sysno.hpp` decodes the raw per-arch number to a
canonical `Sysno`, and the switch is on that identity.

---

## 7. the seccomp filter

Trapping *every* syscall via `PTRACE_SYSCALL` is slow. Instead
(`runtime/linux/seccomp_filter.hpp`), linuxity installs a classic-BPF seccomp filter
in the guest that returns:

- `SECCOMP_RET_TRACE` **only** for the ~90 syscall numbers in `kTrappedX86_64`
  (path-carrying, identity, exec, wait, ioctl, uname, mutation, …), and
- `SECCOMP_RET_ALLOW` for everything else.

The tracer arms `PTRACE_O_TRACESECCOMP` and drives tasks with `PTRACE_CONT`, so
non-intercepted syscalls (`read`, `write`, `mmap`, `futex`, `lseek`, and any
pure-CPU code between them) run with **zero** ptrace overhead. Result: **~140×**
on a 2M-syscall microbenchmark (0.35 s vs 50 s).

**Bootstrap subtlety.** `execve`/`execveat`/`gettid`/`tgkill`/`tkill`/`close`
are deliberately **left native** (not in `kTrappedX86_64`): a trapped syscall in
the window between the child installing the filter and the tracer arming
`TRACESECCOMP` would `ENOSYS`-fail and abort the launch. Exec is still observed
via `PTRACE_EVENT_EXEC`, and guest binaries load through the (filtered,
path-translated) `openat`.

**Correctness.** The `run_seccomp` test proves running under the filter is byte-for-byte
equivalent to the `PTRACE_SYSCALL` fallback. `LINUXITY_TEST_NO_SECCOMP=1` forces the
fallback (also auto-selected when the host lacks `CONFIG_SECCOMP_FILTER`).

> **Maintenance rule:** keep `kTrappedX86_64` in lock-step with the non-default
> cases of `dispatch()`. A *missing* number silently runs raw (a bug — an
> untranslated path could hit the host's `/usr`); an *extra* one only costs a
> needless stop. When in doubt, include it — except the six bootstrap-fragile
> ones above.

### 7a. io_uring

A ring's work never passes through a system call a tracer could rewrite: the
kernel reads entries from memory it shares with the program. Refusing io_uring
was the answer for a long time. Now (`runtime/linux/uring.inc`) the rings are
the host's own, and only `io_uring_enter` *with something to submit* stops (the
filter looks at `to_submit`; a wait for completions runs free). At that stop
linuxity, which holds the ring too (a descriptor taken with `pidfd_getfd`, the
submission side mapped), looks through what is about to go in:

- what names only descriptors (read, write, accept, recv, poll, timeout...) is
  left as it is, for the kernel;
- what stands for a call the dispatcher serves (openat, statx, renameat,
  unlinkat, a bind to a unix path...) is **made by the task as that call**, from
  the same instruction: registers changed at the stop, the usual dispatch, and
  then the entry rewritten into a no-op that completes with exactly the call's
  result (`IORING_NOP_INJECT_RESULT`). The task is put back on its
  `io_uring_enter`, which submits the no-op with the rest. Entries queued ahead
  of such a one are submitted first, by an `io_uring_enter` of their own, so
  everything starts in the order it was queued;
- a close is the kernel's, with the descriptor's notes dropped as it goes in;
  a connect to a unix path is the kernel's too, its address replaced by the one
  the dispatcher would give the call.

`IORING_SETUP_SQPOLL` would have a kernel thread take entries with no stop at
all, so such a ring is made without one and reads as a ring whose thread is
asleep: its owner's wake-up call is the submission. The whole of it costs a
program that uses no ring nothing, and one that does a stop per submitting
`io_uring_enter`.

---

## 8. The filesystem namespace

`kernel/file_namespace.hpp` resolves every path-taking syscall (`openat`,
`newfstatat`, `statx`, `access`, `readlinkat`, `chdir`, `getcwd`, the mutation
family, …) through a **mount table + guest cwd + guest-fd table**, classifying
each path into one realm:

- **host-backed** (a rootfs or bind mount): the guest path is translated to the
  real host path under the mount base; the syscall is **redirected**. Because
  the child ends up with a real host fd, native `ld.so` can `mmap` the actual
  library file — this is what carries a dynamic distro binary to `main()`.
- **virtual** (`/proc`, `/sys`, `/dev`, overlays): bytes are synthesized and
  either written straight into guest memory (`read`/`stat`) or **injected** into
  a real fd. A virtual directory is backed by a real empty temp dir (so
  `O_DIRECTORY` opens succeed) and its `getdents64` is fully virtualized.
- **absent**: yields the appropriate errno.

**Mounts** are longest-prefix (like the real mount table). Rootfs **symlinks**
(absolute, like Alpine's `/bin/sh -> /bin/busybox`, or `/lib -> /usr/lib`) are
chased and re-rooted inside the mount; **cross-mount** links (e.g.
`/etc/mtab -> /proc/self/mounts`) re-classify through the whole namespace so a
virtual target correctly lands in the virtual realm.

---

## 9. The overlay (copy-on-write)

When `--root` is given, the rootfs is mounted with a writable **upper** layer
(`/tmp/linuxity-upper-<pid>`) stacked over the read-only rootfs **lower** —
exactly the overlayfs model:

- A **write-intent** open (`O_WRONLY`/`O_RDWR`/`O_CREAT`/`O_TRUNC`) or any
  mutation resolves to the upper layer, copying the file up from the lower on
  first write.
- Directories that exist only in the lower are **mirrored up** on first
  child-write, so a create in the upper doesn't `ENOENT` on a missing parent.
- Reads of not-yet-copied files fall through to the lower.
- `getdents64` on an overlay directory returns the **union** of both layers
  (upper wins on name collision), so `ls /` shows the rootfs even though the
  upper starts empty.

The pristine on-disk rootfs is **never mutated**.

The full **mutation family** — `mkdir`, `rmdir`, `unlink`, `rename`, `link`,
`symlink`, `chmod`, `chown`, `truncate`, `utimensat`, `mknod`, and their `*at`
forms — all resolve to the upper layer. Two-path ops (`rename`/`link`) rewrite
*both* operands; a `symlink`'s literal target is preserved as a guest path
(resolved later through the namespace, not the host).

---

## 10. Shadow metadata (fake-root)

The linuxity process is unprivileged, so it can't really `chown`, and a
host-backed `stat` would leak the host inode's owner/mode. `kernel/meta_store.hpp`
closes this:

- `chmod`/`fchmodat`/`fchmod`/`chown`/`lchown`/`fchown`/`fchownat` **record** the
  guest-intended `(mode, uid, gid)` in a per-path store.
- `stat`/`lstat`/`statx`/`newfstatat` **overlay** the recorded values onto the
  host result in the same stopped syscall-exit window (a post-redirect hook,
  before the guest can read the buffer): uid/gid default to root (0/0) but honor
  a recorded owner, and mode keeps the host file-type bits while taking the
  guest-intended permission+special bits (07777).

So `chmod 4755` + `chown 1000:1000` then `stat` returns `4755 1000:1000` — the
setuid bit and non-root owner survive even though the real inode never changed.

The store persists as one consolidated `.linuxity-meta` **journal** in the
overlay upper layer (never guest-visible — filtered from directory listings),
append-only with tombstones so `unlink`/`rename` stay accurate, and it replays
across runs. This is strictly better than proot's per-file `.proot-meta-file.*`
sidecars, which pollute the guest tree.

---

## 11. Process model & pid namespace

The `ptrace` backend observes every fork/vfork/exec/exit in the guest tree and
emits neutral lifecycle events; the loop folds them into the kernel's
`process_table`. Crucially, host tids are mapped into linuxity's **own tiny pid
space** (root = pid 1, ppid 0):

- `getpid`/`gettid`/`getppid`/`getpgid`/`getsid`/`setsid` answer from the trap's
  live task map, so a forked child sees its *own* pid with its parent's pid.
- `fork`/`clone`/`wait4` return values are translated host↔guest, and `wait4`'s
  pid argument is translated guest→host, so `$!`, `jobs`, and `wait` are
  coherent. (proot leaks host pids here — linuxity does not.)
- The pid-to-tid map is retained past child exit so `wait4` can still translate
  a reaped pid.

The live tree feeds `/proc`, so `htop`/`top`/`ps` show linuxity's real processes
with their real command lines.

---

## 12. Signals

A guest `kill`/`tgkill`/`tkill` names a pid in *linuxity's* namespace — the raw
number is never forwarded (it would hit an unrelated host task). The runtime
translates the target to the traced task's real host tid and delivers there:

- `kill`/`kill -9` work; `kill -0` probes liveness; an unknown pid returns
  `ESRCH`.
- Signal **dispositions and masks** (`rt_sigaction`/`rt_sigprocmask`) are
  forwarded to the real task, so a guest `SIGTERM` handler actually **runs**
  instead of the process being killed.

---

## 13. Synthesized /proc, /sys, /dev

- **`/proc`** (`vfs/procfs.hpp`): `/proc/{stat,meminfo,cpuinfo,uptime,loadavg,
  version,cmdline,filesystems,mounts,sys/...}` plus the per-process tree
  `/proc/<pid>/{stat,statm,status,cmdline,comm,io,maps,task/<tid>/...}`, all
  generated from the process table + `MachineSpec`. `/proc/self/exe`, `cwd`,
  `root` are synthesized against the namespace, so a program that locates its
  own binary reads the guest path.
- **`/sys`** (`vfs/sysfs.hpp`): CPU topology (`devices/system/cpu`,
  `cpufreq/policyN/...`), hwmon temperatures, a virtual block device, cgroup v2
  stubs — a hardware monitor discovers linuxity's machine.
- **`/dev`** (`vfs/devfs.hpp`): `/dev/null`, `/dev/zero`, `/dev/urandom`
  **redirect** to the host's real character devices (native `read`/`write`/`mmap`
  semantics), and `/dev/std{in,out,err}` map to `/proc/self/fd/{0,1,2}`.

All three read the **same** `MachineSpec` instance the resource limits derive,
so they can never disagree with `sysinfo`/`sched_getaffinity`.

---

## 14. The loader & exec rewriting

The host kernel resolves an exec target's `PT_INTERP` (the dynamic linker)
against the *host* root, where a guest rootfs's `/lib/ld-musl-*.so.1` doesn't
exist. `loader/interp.hpp` solves this without chroot:

- **`inspect_file_header()`** reads the first 256 bytes once and classifies the
  file: static ELF, dynamic ELF (with its `PT_INTERP`), foreign-arch ELF,
  shebang script (with its single optional arg), or non-executable. (This is
  termux-exec's `inspectFileHeader`, modernized into one pass.)
- **Foreign-arch refusal:** `read_elf_machine()` compares `e_machine` to the
  host ISA; a wrong-ISA target is refused with a clean `ENOEXEC` (in-guest) or a
  clear diagnostic (CLI) rather than a cryptic loader crash.
- **Dynamic ELF:** exec the interpreter directly with the program as its
  argument; the loader then opens the program and its libraries via ordinary
  (redirected) `openat` inside the rootfs.
- **`#!` script:** resolve the shebang ourselves and exec the interpreter with
  the script as a **guest** path (its own `openat` redirects), chaining the
  interpreter's own `ld.so` when the interpreter is itself dynamic — avoiding
  the double-rooting the host kernel would otherwise cause.

`loader/{elf,loader,stack}.hpp` also provide a full ELF64 loader (PT_LOAD,
`.bss` zero-fill) into a typed address space with SysV AMD64 stack/auxv init,
used by the non-ptrace paths and tests.

---

## 15. Resource governance

`kernel/resources.hpp` + `runtime/resource_governor.hpp` keep the guest's
**belief** (what it reads) equal to the **enforced reality** (what the host lets
it use):

- One `ResourceSpec` both writes the host-side bound and **derives** the
  `MachineSpec` (`--memory 512M` → `MemTotal: 524288 kB`; `--cpus 2` → `nproc`
  2), so a program sizes itself to the bound it will be held to.
- **cgroup v2** is preferred (`memory.max` / `cpu.max` / `pids.max` /
  `cpuset.cpus`). If controllers aren't delegated, linuxity re-execs itself
  through `systemd-run --user --scope` to obtain a delegated scope.
- **`setrlimit`** (`RLIMIT_AS`) is the fallback where no cgroup can be created.

The child adopts the enforcement via a pre-exec hook, so every descendant
inherits it.

---

## 16. Extending linuxity

**Add a virtualized syscall:**

1. Add a `case Sysno::foo:` in `abi/syscall.hpp::dispatch()` returning the
   appropriate `Outcome`.
2. If `foo` needs interception, add its number to `kTrappedX86_64` in
   `runtime/linux/seccomp_filter.hpp` (and confirm the `sysno.hpp` decode).
3. Add a regression test under `tests/` and wire it into `tests/CMakeLists.txt`.

**Add a virtual file/dir:** extend the relevant producer in `vfs/procfs.hpp`,
`vfs/sysfs.hpp`, or `vfs/devfs.hpp` — they return synthesized bytes/entries the
namespace injects.

**Add a new host backend:** implement the `Host` concept
(`host/host.hpp`); the whole runtime instantiates against it with no other
changes. A non-`ptrace` platform would supply a different `SyscallTrap`
(`runtime/trap.hpp`) instead of `PtraceTrap`.

**Testing philosophy:** subsystems and the host are concepts, so most logic is
tested host-free (type algebra, VFS, loader, file namespace, meta store). The
`run_*` tests drive real static/dynamic binaries through the actual `ptrace`
backend end to end.

---

*See also: [`MANUAL.md`](MANUAL.md) (user guide),
[`README.md`](../README.md) (overview),
[`reference-study.md`](reference-study.md) (technique provenance from
proot/termux).*
