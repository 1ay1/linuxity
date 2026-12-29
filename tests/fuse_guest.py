"""FUSE: a small filesystem served by a process of the guest's, and used by another."""
import ctypes, errno, os, stat, struct, subprocess, sys, time

libc = ctypes.CDLL(None, use_errno=True)
bad = 0


def check(ok, what):
    global bad
    if not ok:
        bad += 1
        print("BAD ", what, flush=True)


# -- the daemon: files in memory, spoken to in the kernel's own protocol ------

LOOKUP, FORGET, GETATTR, SETATTR, READLINK, SYMLINK, MKNOD, MKDIR, UNLINK, RMDIR, RENAME, LINK, OPEN, READ, WRITE = \
    1, 2, 3, 4, 5, 6, 8, 9, 10, 11, 12, 13, 14, 15, 16
RELEASE, FLUSH, INIT, OPENDIR, READDIR, RELEASEDIR, CREATE = 18, 25, 26, 27, 28, 29, 35


class Node:
    def __init__(self, mode, data=b""):
        self.mode, self.data, self.kids, self.uid, self.gid, self.mtime = mode, bytearray(data), {}, 0, 0, 1000000000


def serve(fd, log):
    nodes = {1: Node(stat.S_IFDIR | 0o755)}
    nodes[1].uid = nodes[1].gid = 0

    def add(parent, name, node):
        n = max(nodes) + 1
        nodes[n] = node
        nodes[parent].kids[name] = n
        return n

    add(1, b"hello", Node(stat.S_IFREG | 0o644, b"hello from the daemon\n"))
    add(1, b"big", Node(stat.S_IFREG | 0o600, bytes(range(256)) * 4096 + b"end"))
    add(1, b"link", Node(stat.S_IFLNK | 0o777, b"dir/inner"))
    d = add(1, b"dir", Node(stat.S_IFDIR | 0o755))
    add(d, b"inner", Node(stat.S_IFREG | 0o640, b"inside"))
    add(1, b"run", Node(stat.S_IFREG | 0o755, b"#!/bin/sh\necho ran $1\n"))
    add(1, b"../../escape", Node(stat.S_IFREG | 0o644, b"x"))
    add(1, b"denied", Node(stat.S_IFREG | 0o644, b"x"))
    p = add(1, b"private", Node(stat.S_IFDIR | 0o700))
    nodes[p].uid = nodes[p].gid = 1234
    nodes[add(p, b"own", Node(stat.S_IFREG | 0o600, b"mine"))].uid = 1234
    slow = add(d, b"slow", Node(stat.S_IFREG | 0o644, bytes(range(256)) * 1024))

    def attr(n):
        x = nodes[n]
        return struct.pack("<6Q10I", n, len(x.data), 0, x.mtime, x.mtime, x.mtime, 0, 0, 0, x.mode, 1, x.uid, x.gid, 0, 4096, 0)

    def entry(n):
        return struct.pack("<4Q2I", n, 0, 0, 0, 0, 0) + attr(n)

    while True:
        m = os.read(fd, 1 << 20)
        if not m:
            return
        _, op, uniq, node, uid, gid, _, _ = struct.unpack_from("<IIQQIIII", m)
        b = m[40:]
        out, err = b"", 0
        if op in (MKDIR, UNLINK, RMDIR, RENAME, CREATE, SYMLINK, LINK, SETATTR):
            log.write("%d\n" % op)
            log.flush()
        kids = nodes[node].kids if node in nodes else {}
        if op == INIT:
            out = struct.pack("<4I2HI", 7, 31, 65536, 0, 0, 0, 65536)
        elif op == LOOKUP:
            n = kids.get(b[:-1])
            out, err = (entry(n), 0) if n else (b"", errno.ENOENT)
        elif op == GETATTR:
            out = struct.pack("<QII", 0, 0, 0) + attr(node)
        elif op == SETATTR:
            valid, _, fh, size, _, at, mt, ct, _, _, _, mode, _, u, g, _ = struct.unpack_from("<IIQQQQQQIIIIIIII", b)
            x = nodes[node]
            if valid & 1: x.mode = mode
            if valid & 2: x.uid = u
            if valid & 4: x.gid = g
            if valid & 8:
                del x.data[size:]
                x.data.extend(bytes(size - len(x.data)))
            if valid & 32: x.mtime = mt
            out = struct.pack("<QII", 0, 0, 0) + attr(node)
        elif op == READLINK:
            out = bytes(nodes[node].data)
        elif op == SYMLINK:
            name, target = b.split(b"\0")[:2]
            out = entry(add(node, name, Node(stat.S_IFLNK | 0o777, target)))
        elif op == MKDIR:
            x = Node(stat.S_IFDIR | struct.unpack_from("<I", b)[0])
            x.uid, x.gid = uid, gid
            out = entry(add(node, b[8:-1], x))
        elif op in (UNLINK, RMDIR):
            n = kids.get(b[:-1])
            if not n: err = errno.ENOENT
            elif op == RMDIR and nodes[n].kids: err = errno.ENOTEMPTY
            else: del kids[b[:-1]]
        elif op == RENAME:
            to = struct.unpack_from("<Q", b)[0]
            a, z = b[8:].split(b"\0")[:2]
            if a in kids: nodes[to].kids[z] = kids.pop(a)
            else: err = errno.ENOENT
        elif op == CREATE:
            x = Node(struct.unpack_from("<4I", b)[1])
            x.uid, x.gid = uid, gid
            out = entry(add(node, b[16:-1], x)) + struct.pack("<QII", 7, 0, 0)
        elif op in (OPEN, OPENDIR):
            if kids is not None and nodes[1].kids.get(b"denied") == node: err = errno.EPERM
            out = struct.pack("<QII", 7, 0, 0)
        elif op == READ:
            _, off, size = struct.unpack_from("<QQI", b)
            if node == slow: time.sleep(0.001)
            out = bytes(nodes[node].data[off:off + size])
        elif op == WRITE:
            if node == slow:
                log.write("slow-written\n")
                log.flush()
            _, off, size = struct.unpack_from("<QQI", b)
            x = nodes[node]
            x.data.extend(bytes(max(0, off - len(x.data))))
            x.data[off:off + size] = b[40:40 + size]
            x.mtime += 1
            out = struct.pack("<II", size, 0)
        elif op == READDIR:
            _, off, size = struct.unpack_from("<QQI", b)
            for i, (name, n) in enumerate(sorted(kids.items())):
                rec = struct.pack("<QQII", n, i + 1, len(name), nodes[n].mode >> 12) + name
                rec += bytes(-len(rec) % 8)
                if i < off: continue
                if len(out) + len(rec) > size: break
                out += rec
        elif op == FORGET or op == RELEASE and uniq == 0:
            continue
        elif op not in (RELEASE, RELEASEDIR, FLUSH):
            err = errno.ENOSYS
        os.write(fd, struct.pack("<IiQ", 16 + (0 if err else len(out)), -err, uniq) + (b"" if err else out))


def failed(f, *a):
    try:
        f(*a)
    except OSError as e:
        return e.errno
    return 0


def read(p):
    with open(p, "rb") as f:
        return f.read()


base = "/tmp/fuse-test-%d" % os.getpid()
os.mkdir(base)
at, seen = base + "/m", base + "/log"
os.mkdir(at)
fd = os.open("/dev/fuse", os.O_RDWR | os.O_CLOEXEC)
check(failed(os.read, os.open("/dev/fuse", os.O_RDWR | os.O_NONBLOCK), 100) == errno.EAGAIN, "nothing to read from a device that isn't mounted")
opts = "fd=%d,rootmode=40000,user_id=%d,group_id=%d,allow_other" % (fd, os.getuid(), os.getgid())
check(libc.mount(b"x", at.encode(), b"fuse", 0, b"fd=0,rootmode=40000,user_id=0,group_id=0") == -1, "a mount without a device")
if libc.mount(b"mem", at.encode(), b"fuse.mem", 0, opts.encode()) != 0:
    sys.exit("BAD  mount: " + os.strerror(ctypes.get_errno()))
daemon = os.fork()
if daemon == 0:
    with open(seen, "w") as log:
        try:
            serve(fd, log)
        except BaseException as e:
            print("daemon:", repr(e), flush=True)
    os._exit(0)
os.close(fd)

check(any(l.split()[1:3] == [at, "fuse.mem"] for l in open("/proc/mounts")), "in /proc/mounts")
check(read(at + "/hello") == b"hello from the daemon\n", "a file is read")
check(sorted(os.listdir(at)) == ["big", "denied", "dir", "hello", "link", "private", "run"], "a listing, without the name that leads out of it: %s" % os.listdir(at))
check(read(at + "/big") == bytes(range(256)) * 4096 + b"end", "a large file")
check(read(at + "/dir/slow") == bytes(range(256)) * 1024 and "slow-written" not in open(seen).read(), "a file that comes in slowly, and isn't sent back half read")
s = os.stat(at + "/big")
check((s.st_size, stat.S_IMODE(s.st_mode), int(s.st_mtime)) == (1048579, 0o600, 1000000000), "its size, mode and time")
with open(at + "/big", "rb") as f:
    t = os.fstat(f.fileno())
root = os.stat(at)
dev = "%d:%d" % (os.major(s.st_dev), os.minor(s.st_dev))
check((s.st_dev, s.st_ino) == (t.st_dev, t.st_ino) and s.st_ino == 3 and s.st_dev == root.st_dev != os.stat(base).st_dev, "a device of its own, the daemon's inode numbers")
check(any(l.split()[2] == dev and l.split()[4] == at for l in open("/proc/self/mountinfo")), "the same device in mountinfo")
check(os.readlink(at + "/link") == "dir/inner" and read(at + "/link") == b"inside", "a symlink is followed")
check(failed(os.stat, at + "/none") == errno.ENOENT and failed(os.stat, at + "/none/x") == errno.ENOENT, "a name that isn't there")
check(failed(read, at + "/denied") == errno.EPERM, "the daemon's refusal is the answer")
check(subprocess.run([at + "/run", "it"], capture_output=True).stdout == b"ran it\n", "a program is run from it")

with open(at + "/new", "wb") as f:
    f.write(b"abc" * 100000)
check(read(at + "/new") == b"abc" * 100000, "a new file")
with open(at + "/new", "ab") as f:
    f.write(b"tail")
check(subprocess.run(["tail", "-c", "7", at + "/new"], capture_output=True).stdout == b"abctail", "added to")
with open(at + "/hello", "r+b") as f:
    f.write(b"HELLO")
    os.fsync(f.fileno())
    os.stat(at + "/hello")
    f.seek(0, 2)
    f.write(b"more\n")
check(read(at + "/hello") == b"HELLO from the daemon\nmore\n", "written to, looked at and written to again")
with open(at + "/hello", "wb") as f:
    f.write(b"short")
check(read(at + "/hello") == b"short", "written anew")
check(failed(os.open, at + "/hello", os.O_CREAT | os.O_EXCL | os.O_WRONLY) == errno.EEXIST, "O_EXCL on what is there")

os.mkdir(at + "/d2")
check(failed(os.mkdir, at + "/d2") == errno.EEXIST, "a directory that is there")
os.rename(at + "/new", at + "/d2/moved")
check(os.listdir(at + "/d2") == ["moved"] and os.path.getsize(at + "/d2/moved") == 300004 and not os.path.exists(at + "/new"), "a rename")
check(failed(os.rmdir, at + "/d2") == errno.ENOTEMPTY, "a directory with something in it")
os.unlink(at + "/d2/moved")
os.rmdir(at + "/d2")
check(not os.path.exists(at + "/d2"), "removed")
os.symlink("hello", at + "/l2")
check(read(at + "/l2") == b"short", "a symlink is made")
os.chmod(at + "/hello", 0o600)
os.truncate(at + "/hello", 2)
os.utime(at + "/hello", (5, 1234))
s = os.stat(at + "/hello")
check((stat.S_IMODE(s.st_mode), s.st_size, int(s.st_mtime)) == (0o600, 2, 1234), "chmod, truncate, utime: %s" % (s,))
log = open(seen).read().split()
check([log.count(str(o)) for o in (MKDIR, RENAME, RMDIR, SYMLINK)] == [1, 1, 2, 1], "everything was asked once: %s" % log)

# a shell's >> ends in a dup2 onto the file's fd, with stdout a file, a device and a pipe
for out in (base + "/out", "/dev/null", None):
    with (open(out, "w") if out else open(os.devnull)) as f:
        subprocess.run(["sh", "-c", "echo one > $1; echo two >> $1; echo done", "sh", at + "/sh"], stdout=f if out else subprocess.PIPE)
    os.stat(at + "/dir")
    check(read(at + "/sh") == b"one\ntwo\n", "a shell's redirections (stdout %s)" % out)
os.unlink(at + "/sh")
os.unlink(base + "/out")
os.symlink(at, base + "/way")
check(stat.S_ISDIR(os.lstat(base + "/way/dir/..").st_mode), ".. of a directory reached through a link")
os.unlink(base + "/way")

# from a sandbox with a root of its own (as bubblewrap makes one), whose user is the first to look
pid = os.fork()
if pid == 0:
    CLONE_NEWNS, MS_BIND, MS_REC, MS_PRIVATE = 0x20000, 0x1000, 0x4000, 0x40000
    top = base + "/top"
    os.mkdir(top)
    ok = libc.unshare(CLONE_NEWNS) == 0 and libc.mount(b"none", b"/", None, MS_REC | MS_PRIVATE, None) == 0
    ok = ok and libc.mount(b"tmpfs", top.encode(), b"tmpfs", 0, None) == 0
    os.chmod(top, 0o755)
    os.makedirs(top + "/a/doc")
    ok = ok and libc.mount((at + "/private").encode(), (top + "/a/doc").encode(), None, MS_BIND, None) == 0
    os.chroot(top)
    os.chdir("/")
    os.setgid(1234)
    os.setuid(1234)
    try:
        ok = ok and os.listdir("/a/doc") == ["own"] and read("/a/doc/own") == b"mine"
        with open("/a/doc/own", "ab") as f:
            f.write(b" too")
    except OSError as e:
        print("in the sandbox:", e, flush=True)
        ok = False
    os._exit(0 if ok else 1)
check(os.waitpid(pid, 0)[1] == 0 and read(at + "/private/own") == b"mine too", "a part of it bound into a sandbox")
os.rmdir(base + "/top")

# many at a time
kids = []
for i in range(8):
    p = os.fork()
    if p == 0:
        ok = True
        for k in range(10):
            n = "%s/p%d-%d" % (at, i, k)
            with open(n, "w") as f: f.write(n)
            ok &= read(n) == n.encode()
            os.unlink(n)
        os._exit(0 if ok else 1)
    kids.append(p)
check(all(os.waitpid(p, 0)[1] == 0 for p in kids), "eight processes at once")

os.kill(daemon, 9)
os.waitpid(daemon, 0)
check(failed(os.stat, at + "/dir") == errno.ENOTCONN, "a daemon that died")
check(libc.umount2(at.encode(), 2) == 0 and os.listdir(at) == [], "unmounted")
os.unlink(seen)
os.rmdir(at)
os.rmdir(base)
print("bad: %d" % bad if bad else "all good")
sys.exit(bad != 0)
