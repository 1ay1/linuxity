// linuxity/host/win_posix.hpp
//
// The POSIX-shaped corners the Win32 CRT does not have.
//
// The core (abi/, kernel/, vfs/, loader/) is host-agnostic by design, but
// "host-agnostic" was established against two POSIX kernels. Windows is the
// first host that is not POSIX, and the core reaches for a few dozen POSIX
// calls the UCRT simply does not declare (pread, fstatat, link, kill,
// fcntl, sysconf, ...).
//
// Rather than sprinkle #ifdef _WIN32 through the core -- which is how a
// portable core stops being readable, and then stops being portable -- every
// gap is closed HERE, once, with the semantics spelled out. Each entry is one
// of three kinds, and says which:
//
//   EXACT     Same contract as POSIX, implemented on Win32 (pread through an
//             OVERLAPPED offset, link through CreateHardLinkA, ...).
//   HONEST    The Win32 host genuinely lacks the concept, so the answer is
//             the one POSIX itself gives for a host without it -- e.g.
//             symlink() fails EPERM, exactly as on a filesystem that cannot
//             hold symlinks. The core already handles every such answer,
//             because Linux hosts give them too (FAT, NFS, Android SELinux).
//   NO-OP     A flag with no Win32 meaning, defined as 0 so it composes with
//             `|`, with the reason the no-op is correct.
//
// What this file deliberately is NOT: a POSIX emulation layer. Nothing here
// pretends Win32 has POSIX symlinks, uids or signals. The guest's view of
// those lives in the kernel model (meta store, credential model, signal
// queue); this is only the HOST surface underneath it.
//
// Declarations only: the Win32 implementations live in src/host/win_posix.cpp
// (the static library linuxity_win_host, linked into linuxity_core on
// Windows). Keeping <windows.h> out of this header matters -- it is included
// by every portable header, and windows.h defines `near`, `far`, `interface`
// and friends as macros that would silently rewrite core identifiers.
//
// Path strings are passed to the ANSI ("A") Win32 entry points, the same
// code page the CRT's narrow open()/stat() use, so a path that opens also
// links, stats and resolves.
//
// This header is a NO-OP on every non-Windows host.
#pragma once

#if defined(_WIN32)

#include <direct.h>
#include <io.h>
#include <process.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <fcntl.h>
#include <signal.h>
#include <cerrno>
#include <cstddef>
#include <cstdint>

// ===========================================================================
// Types
// ===========================================================================

// HONEST. Win32 has SIDs, not numeric ids. The CRT's stat() reports
// st_uid = st_gid = 0 for every file, so the host identity must be 0 too:
// "is this file mine?" (st_uid == getuid()) then answers yes for every file
// the host user can stat, which is the truth on a single-user Windows host.
// The GUEST's identity is the credential model's (abi/creds.hpp), never this.
// Typed as the CRT's st_uid/st_gid (short), so that comparison is like with
// like.
using uid_t = short;
using gid_t = short;
#if !defined(_SSIZE_T_DEFINED)
using ssize_t = std::intptr_t;
#endif

// ===========================================================================
// Constants
// ===========================================================================

// -- dirent d_type -----------------------------------------------------------
// MinGW's struct dirent carries no d_type. DT_UNKNOWN is the POSIX-blessed
// "ask with stat instead" value; host/dirent_type.hpp reports it on Windows
// and resolves it with an lstat, the path XFS/NFS take on Linux.
#ifndef DT_UNKNOWN
#define DT_UNKNOWN 0
#define DT_FIFO    1
#define DT_CHR     2
#define DT_DIR     4
#define DT_BLK     6
#define DT_REG     8
#define DT_LNK    10
#define DT_SOCK   12
#endif

// -- stat type macros --------------------------------------------------------
// The CRT defines _S_IFDIR/_S_IFREG/_S_IFCHR but no link type and not all of
// the S_IS* predicates.
#ifndef S_IFLNK
#define S_IFLNK 0xa000
#endif
#ifndef S_ISLNK
// HONEST: the CRT's stat never reports a symlink (see lstat below).
#define S_ISLNK(m) (0)
#endif
#ifndef S_ISDIR
#define S_ISDIR(m) (((m) & _S_IFMT) == _S_IFDIR)
#endif
#ifndef S_ISREG
#define S_ISREG(m) (((m) & _S_IFMT) == _S_IFREG)
#endif
#ifndef S_ISCHR
#define S_ISCHR(m) (((m) & _S_IFMT) == _S_IFCHR)
#endif
#ifndef S_ISFIFO
#define S_ISFIFO(m) (0)
#endif
#ifndef S_ISBLK
#define S_ISBLK(m) (0)
#endif
#ifndef S_ISSOCK
#define S_ISSOCK(m) (0)
#endif

// -- open flags --------------------------------------------------------------
// NO-OP: flags the CRT's open() cannot express, each with why 0 is right.
#ifndef O_CLOEXEC
// Win32 handles are non-inheritable by default -- already O_CLOEXEC's effect.
#define O_CLOEXEC 0
#endif
#ifndef O_DIRECTORY
// The CRT cannot open a directory at all; the WHP backend uses CreateFileW
// with FILE_FLAG_BACKUP_SEMANTICS instead (runtime/windows/win32.hpp).
#define O_DIRECTORY 0
#endif
#ifndef O_NOFOLLOW
// Nothing to follow: the CRT never sees a POSIX symlink.
#define O_NOFOLLOW 0
#endif
#ifndef O_PATH
#define O_PATH 0
#endif
#ifndef O_NONBLOCK
// Win32 file handles are synchronous unless opened OVERLAPPED; the fd layer
// emulates non-blocking semantics above this line.
#define O_NONBLOCK 0
#endif
#ifndef O_NOCTTY
// No controlling terminals to acquire.
#define O_NOCTTY 0
#endif
#ifndef O_LARGEFILE
#define O_LARGEFILE 0
#endif
#ifndef O_ACCMODE
#define O_ACCMODE (O_RDONLY | O_WRONLY | O_RDWR)
#endif

// -- *at() flags -------------------------------------------------------------
// Linux's values, so a trace of host calls reads the same on both.
#ifndef AT_FDCWD
#define AT_FDCWD            (-100)
#define AT_SYMLINK_NOFOLLOW 0x100
#define AT_REMOVEDIR        0x200
#define AT_SYMLINK_FOLLOW   0x400
#define AT_EMPTY_PATH       0x1000
#endif

// -- fcntl commands ----------------------------------------------------------
#ifndef F_GETFL
#define F_DUPFD          0
#define F_GETFD          1
#define F_SETFD          2
#define F_GETFL          3
#define F_DUPFD_CLOEXEC  1030
#define FD_CLOEXEC       1
#endif

// -- sysconf names -----------------------------------------------------------
#ifndef _SC_NPROCESSORS_ONLN
#define _SC_PAGESIZE          30
#define _SC_PAGE_SIZE         _SC_PAGESIZE
#define _SC_NPROCESSORS_CONF  83
#define _SC_NPROCESSORS_ONLN  84
#endif

// -- host signals ------------------------------------------------------------
// The CRT's <signal.h> has only the C-standard signals. SIGKILL is added for
// kill(2)'s sake (see kill below); the GUEST's signal numbers are never these
// -- they come from abi/wire/signal.hpp on every host.
#ifndef SIGKILL
#define SIGKILL 9
#endif

// -- permission bits ---------------------------------------------------------
// The CRT has _S_IREAD/_S_IWRITE only. The guest's mode_t is carried in the
// meta store rather than on the host inode, so these exist to let mode
// arithmetic in the core compile; fchmod maps the one bit Win32 can hold.
#ifndef S_IRWXU
#define S_IRWXU 0700
#define S_IRUSR 0400
#define S_IWUSR 0200
#define S_IXUSR 0100
#endif
#ifndef S_IRWXG
#define S_IRWXG 0070
#define S_IRGRP 0040
#define S_IWGRP 0020
#define S_IXGRP 0010
#endif
#ifndef S_IRWXO
#define S_IRWXO 0007
#define S_IROTH 0004
#define S_IWOTH 0002
#define S_IXOTH 0001
#endif
#ifndef S_ISUID
#define S_ISUID 04000
#define S_ISGID 02000
#define S_ISVTX 01000
#endif

// ===========================================================================
// Functions
//
// Real overloads in the GLOBAL namespace rather than macros, so that both
// `f(...)` and `::f(...)` resolve -- a function-like macro mangles the
// qualified form. Every one sets errno and returns -1 on failure, as POSIX.
// ===========================================================================

// -- inline: no Win32 API needed ---------------------------------------------

// EXACT, minus the mode. The CRT's mkdir takes no mode; Windows has no POSIX
// permission bits to apply it to (permissions are ACLs, inherited from the
// parent), so the mode is accepted and deliberately DISCARDED -- an honest
// no-op rather than a silently wrong chmod. The CRT's 1-argument ::mkdir
// keeps working alongside it by overload resolution.
inline int mkdir(const char* path, unsigned /*mode*/) noexcept {
    return ::_mkdir(path);
}

// HONEST. The CRT never reports a symlink, so lstat and stat agree.
inline int lstat(const char* path, struct ::stat* st) noexcept {
    return ::stat(path, st);
}

// HONEST. No POSIX symlinks, so nothing is ever a link: EINVAL is exactly
// what readlink(2) returns for an EXISTING non-symlink. A missing path is
// still ENOENT -- the overlay's layer probe (FileNamespace::probe_link)
// reads EINVAL as "present here", so an unconditional EINVAL made an empty
// upper layer shadow every file of the lower.
inline ssize_t readlink(const char* path, char* /*buf*/, std::size_t /*n*/) noexcept {
    struct ::stat st{};
    if (::stat(path, &st) != 0) return -1;   // errno from stat: ENOENT, ENOTDIR...
    errno = EINVAL;
    return -1;
}

// HONEST. EPERM is POSIX's "the filesystem does not support symlinks" --
// what FAT on Linux answers, and what the core's link emulation (meta
// store) already takes over from.
inline int symlink(const char* /*target*/, const char* /*linkpath*/) noexcept {
    errno = EPERM;
    return -1;
}

// HONEST: see uid_t above.
inline uid_t getuid() noexcept { return 0; }
inline uid_t geteuid() noexcept { return 0; }
inline gid_t getgid() noexcept { return 0; }
inline gid_t getegid() noexcept { return 0; }

// HONEST. Win32 consoles have no sessions or controlling terminals.
inline pid_t tcgetsid(int /*fd*/) noexcept {
    errno = ENOTTY;
    return -1;
}
// Returns an error NUMBER, as POSIX's ttyname_r does: no tty device names.
inline int ttyname_r(int /*fd*/, char* /*buf*/, std::size_t /*n*/) noexcept {
    return ENOTTY;
}

// -- out of line: src/host/win_posix.cpp --------------------------------------

// EXACT. Positional I/O that leaves the fd's offset where it was. Offsets are
// 64-bit (MinGW's off_t is 32), so a file past 2 GiB copies correctly.
ssize_t pread(int fd, void* buf, std::size_t n, std::int64_t off) noexcept;
ssize_t pwrite(int fd, const void* buf, std::size_t n, std::int64_t off) noexcept;

// EXACT for AT_FDCWD and absolute paths; HONEST otherwise. The CRT cannot
// open a directory, so no CRT fd is ever a directory: a relative path
// against any other dirfd fails ENOTDIR, as POSIX says for a non-directory
// dirfd. AT_EMPTY_PATH with "" stats the fd itself.
int fstatat(int dirfd, const char* path, struct ::stat* st, int flags) noexcept;
ssize_t readlinkat(int dirfd, const char* path, char* buf, std::size_t n) noexcept;

// EXACT. The absolute, normalized path of an EXISTING file (ENOENT if not).
// `resolved` may be null (the result is malloc'd, as POSIX.1-2008), or a
// buffer of PATH_MAX bytes.
char* realpath(const char* path, char* resolved) noexcept;

// EXACT for the parts Win32 has. Signal 0 probes for a live process;
// SIGKILL and SIGTERM terminate it (exit code 128 + sig, the shell's
// convention). Other signals fail EINVAL ("unsupported signal"), and pid <= 0
// fails ESRCH: Win32 has no process groups, so none can be found.
int kill(pid_t pid, int sig) noexcept;

// EXACT for the one bit Win32 holds: owner-write absent sets
// FILE_ATTRIBUTE_READONLY, present clears it -- what the CRT's chmod() does
// for a path.
int fchmod(int fd, unsigned mode) noexcept;

// EXACT for F_GETFD/F_SETFD (the handle's inherit flag), F_GETFL (the
// handle's granted access, read back from the kernel), F_DUPFD and
// F_DUPFD_CLOEXEC (lowest fd >= arg). Anything else fails EINVAL.
int fcntl(int fd, int cmd, ...) noexcept;

// EXACT. An NTFS hard link (CreateHardLinkA). EPERM for a directory or a
// filesystem without hard links (FAT), EXDEV across volumes -- the errnos
// link(2) gives, which host_links_work() already turns into emulation.
int link(const char* target, const char* linkpath) noexcept;

// EXACT for _SC_NPROCESSORS_ONLN/_CONF (across all processor groups -- a
// >64-core host has several) and _SC_PAGESIZE. Anything else fails EINVAL.
long sysconf(int name) noexcept;

// -- process-wide: binary file I/O -------------------------------------------
// The CRT opens files in TEXT mode by default, translating "\n" <-> "\r\n"
// and stopping reads at ^Z. Every byte the core writes is a Linux file's
// byte -- a copied-up ELF, a meta-store record, an fsnotify log -- so text
// mode corrupts it silently. This flips the process default to binary
// (_set_fmode(_O_BINARY)) once, before main, in every program that includes
// this header: a header-scope inline variable runs its initializer in every
// such program, so no main() can forget it.
namespace lx::host::win {
bool use_binary_file_io() noexcept;
inline const bool kBinaryFileIo = use_binary_file_io();
}  // namespace lx::host::win

#endif // _WIN32
