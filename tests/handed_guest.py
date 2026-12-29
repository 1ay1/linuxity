"""A file descriptor one process hands to another keeps its name and its owner."""
import os, socket, sys

bad = 0


def check(ok, what):
    global bad
    if not ok:
        bad += 1
        print("BAD ", what, flush=True)


base = "/var/tmp/handed-%d" % os.getpid()
os.makedirs(base + "/dir")
with open(base + "/dir/file", "w") as f:
    f.write("text")
os.chown(base + "/dir/file", 1234, 1235)
for name, flags in ((base + "/dir/file", os.O_RDWR), (base + "/dir/file", os.O_PATH), (base + "/dir", os.O_RDONLY),
                    ("/usr/bin", os.O_RDONLY)):
    a, b = socket.socketpair()
    pid = os.fork()
    if pid == 0:
        socket.send_fds(b, [b"x"], [os.open(name, flags)])
        os._exit(0)
    fd = socket.recv_fds(a, 1, 1)[1][0]
    os.waitpid(pid, 0)
    a.close()
    b.close()
    real = os.path.realpath(name)
    check(os.readlink("/proc/self/fd/%d" % fd) == real, "%s is called %s" % (real, os.readlink("/proc/self/fd/%d" % fd)))
    s, t = os.fstat(fd), os.stat(name)
    check((s.st_dev, s.st_ino, s.st_uid, s.st_gid, s.st_mode) == (t.st_dev, t.st_ino, t.st_uid, t.st_gid, t.st_mode), "fstat of " + name)
    if name.endswith("/dir"):
        check(os.stat("file", dir_fd=fd).st_uid == 1234, "a name in a directory handed over")
        check(open(os.open("file", os.O_RDONLY, dir_fd=fd)).read() == "text", "a file in it opened")
    os.close(fd)
# opened again by its fd: it is the same file, whatever fd of linuxity's own has that number
hold = [os.open(base + "/dir/file", os.O_PATH | os.O_NOFOLLOW) for _ in range(60)]
for fd in hold:
    for flags in (os.O_RDONLY, os.O_WRONLY, os.O_RDWR | os.O_APPEND):
        try:
            again = os.open("/proc/self/fd/%d" % fd, flags)
        except OSError as e:
            check(False, "fd %d opened again: %s" % (fd, e))
            continue
        name = os.readlink("/proc/self/fd/%d" % again)
        check(name == base + "/dir/file" and os.fstat(again).st_ino == os.fstat(fd).st_ino, "fd %d opened again is %s" % (fd, name))
        os.close(again)
    check(os.access("/proc/self/fd/%d" % fd, os.R_OK | os.W_OK), "access by fd %d" % fd)
    os.close(fd)
r, w = os.pipe()
check(os.readlink("/proc/self/fd/%d" % r).startswith("pipe:["), "a pipe")
os.unlink(base + "/dir/file")
os.rmdir(base + "/dir")
os.rmdir(base)
print("bad: %d" % bad if bad else "all good")
sys.exit(bad != 0)
