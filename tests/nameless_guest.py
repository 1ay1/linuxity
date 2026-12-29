#!/usr/bin/python3
# In a guest, as root: a file made without a name (O_TMPFILE) has an owner and
# a mode like any other, and takes them along when it is given a name. Flatpak writes every file of its repository so. The ctest
# `nameless`; on Linux, as root: python3 THIS
import ctypes, os, shutil, sys, tempfile

libc = ctypes.CDLL(None, use_errno=True)
bad = 0


def check(what, got, want):
    global bad
    if got != want:
        bad += 1
        print(f"FAIL {what}: {got!r}, not {want!r}")


def said(f, *a):
    try:
        return f(*a)
    except OSError as e:
        return e.strerror


def look(x):
    s = os.stat(x)
    return s.st_uid, s.st_gid, oct(s.st_mode & 0o7777)


def name(fd, p):
    if libc.linkat(-100, f"/proc/self/fd/{fd}".encode(), -100, p.encode(), 0x400) != 0:  # AT_SYMLINK_FOLLOW
        raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
    return look(p)


def tmpfile(mode=0o600):
    return os.open(".", os.O_TMPFILE | os.O_RDWR, mode)


def user(where):
    os.chdir(where)
    fd = tmpfile()
    check("whose it is", look(fd), (1000, 1000, "0o600"))
    check("to oneself", said(os.fchown, fd, 1000, 1000), None)
    check("nothing asked", said(os.fchown, fd, -1, -1), None)
    check("to another group of one's", said(os.fchown, fd, -1, 2000), None)
    check("to root", said(os.fchown, fd, 0, 0), "Operation not permitted")
    check("to a group that isn't", said(os.fchown, fd, -1, 3000), "Operation not permitted")
    os.fchmod(fd, 0o640)
    check("afterwards", look(fd), (1000, 2000, "0o640"))
    os.write(fd, b"x")
    check("with a name", said(name, fd, "named"), (1000, 2000, "0o640"))
    check("the name's file", look(fd), (1000, 2000, "0o640"))
    os.unlink("named")
    os.close(fd)


def root(where):
    os.chdir(where)
    fd, other = tmpfile(), tmpfile()
    check("root's", look(fd), (0, 0, "0o600"))
    os.fchown(fd, 1000, 1001), os.fchmod(fd, 0o644)
    check("given away", look(fd), (1000, 1001, "0o644"))
    check("another is not it", look(other), (0, 0, "0o600"))
    again = os.dup(fd)
    os.close(fd)
    check("by another number", look(again), (1000, 1001, "0o644"))
    check("with a name", said(name, again, "named"), (1000, 1001, "0o644"))
    os.unlink("named") if os.path.exists("named") else None
    os.close(again), os.close(other)
    # a number and an inode that come round again are a new file's
    for _ in range(40):
        fd = tmpfile()
        os.fchown(fd, 7, 7)
        os.close(fd)
        fd = tmpfile()
        check("a new file", look(fd), (0, 0, "0o600"))
        os.close(fd)


for base in "/var/tmp", "/tmp":
    d = tempfile.mkdtemp(prefix="nameless-", dir=base)
    os.chmod(d, 0o777)
    root(d)
    pid = os.fork()
    if pid == 0:
        os.setgroups([1000, 2000]), os.setgid(1000), os.setuid(1000)
        user(d)
        sys.stdout.flush()
        os._exit(bad)
    bad = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    os.chdir("/")
    shutil.rmtree(d)
print("nameless: all good" if not bad else f"nameless: {bad} wrong")
sys.exit(bad != 0)
