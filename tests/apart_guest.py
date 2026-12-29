#!/usr/bin/python3
# In a guest: a process that goes into a chroot or a namespace sees its files
# and its pids from then on, however much it asked before, and those that
# didn't go along see theirs. (A process with none of these is answered
# without a stop, by a handler that knows only what everybody else sees:
# runtime/linux/inguest.inc, ig_barred.) The ctest `apart`; on Linux, as root:
# python3 THIS
import ctypes, os, shutil, signal, subprocess, sys, tempfile

libc = ctypes.CDLL(None, use_errno=True)
NEWNS, NEWPID, VM, VFORK = 0x20000, 0x20000000, 0x100, 0x4000
bad = 0


def check(what, got, want):
    global bad
    if got != want:
        bad += 1
        print(f"FAIL {what}: {got!r}, not {want!r}")


def call(name, *args):
    if getattr(libc, name)(*args) != 0:
        raise OSError(ctypes.get_errno(), name)


def read(p):
    try:
        fd = os.open(p, os.O_RDONLY)
    except OSError as e:
        return e.strerror
    try:
        return os.read(fd, 100).decode()
    finally:
        os.close(fd)


def warm(p):  # enough for the calls to be answered without a stop
    for _ in range(200):
        os.stat(p)
        read(p)
        os.getpid()
        os.access(p, os.R_OK)


class Helper:
    """A child that does what it is told, one word at a time."""

    def __init__(self, do):
        r, self.to = os.pipe()
        self.back, w = os.pipe()
        self.pid = os.fork()
        if self.pid == 0:
            os.close(self.to), os.close(self.back)
            try:
                while x := os.read(r, 100):
                    os.write(w, (str(do(x.decode())) + "\n").encode())
            except BaseException as e:
                os.write(w, f"{e!r}\n".encode())
            os._exit(0)
        os.close(r), os.close(w)

    def ask(self, x):
        os.write(self.to, x.encode())
        return os.read(self.back, 1000).decode()[:-1]

    def end(self):
        os.close(self.to), os.close(self.back)
        os.waitpid(self.pid, 0)


d = os.path.realpath(tempfile.mkdtemp(prefix="apart-", dir="/var/tmp"))
os.chdir(d)
for n, text in {"f": "out", "jail/f": "in", "jail" + d + "/f": "deep", "one/f": "one", "two/f": "two"}.items():
    os.makedirs(os.path.dirname(n) or ".", exist_ok=True)
    with open(n, "w") as o:
        o.write(text)
os.mkdir("at")
warm(d + "/f")


# a chroot
def jailed(x):
    if x == "go":
        warm(d + "/f")
        os.chroot(d + "/jail")
        os.chdir("/")
    pid = os.fork()  # (and its children)
    if pid == 0:
        os._exit(0 if (read("/f"), read(d + "/f"), read("f")) == ("in", "deep", "in") else 1)
    return f"{read('/f')} {read(d + '/f')} {read('f')} {os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])}"


h = Helper(jailed)
for i, x in enumerate(["go", "on", "on"]):
    check(f"in the chroot, time {i}", h.ask(x), "in deep in 0")
    check(f"out of it, time {i}", (read("/f"), read(d + "/f"), read("f")), ("No such file or directory", "out", "out"))
with open("jail/new", "w") as o:
    o.write("fresh")
os.rename("jail/f", "jail/g")
check("what was made from outside", h.ask("on"), "No such file or directory deep No such file or directory 1")
os.rename("jail/g", "jail/f")
check("and put back", h.ask("on"), "in deep in 0")
h.end()


# mounts of its own
def mounts(x):
    if x == "go":
        warm(d + "/one/f")
        call("unshare", NEWNS)
        call("mount", b"none", b"/", None, 0x44000, None)  # MS_REC | MS_PRIVATE
        call("mount", b"two", b"one", None, 0x1000, None)  # MS_BIND
        call("mount", b"two/f", b"at/f", None, 0x1000, None)
    if x == "write":
        with open("one/made", "w") as o:
            o.write("there")
        os.unlink("one/gone")
    return f"{read(d + '/one/f')} {read('one/f')} {read('at/f')}"


for n in "at/f", "two/gone", "one/gone":
    open(n, "w").close()
h = Helper(mounts)
for i, x in enumerate(["go", "on", "on"]):
    check(f"beside mounts, time {i}", h.ask(x), "two two two")
    check(f"without them, time {i}", (read("one/f"), read(d + "/two/f"), read("at/f")), ("one", "two", ""))
h.ask("write")
check("made there", (read("two/made"), read("one/made")), ("there", "No such file or directory"))
check("removed there", (os.path.exists("two/gone"), os.path.exists("one/gone")), (False, True))
h.end()


# A mount is of the file, whatever becomes of its name, from here or there.
def shown(x):
    if x == "go":
        call("unshare", NEWNS)
        call("mount", b"none", b"/", None, 0x44000, None)
    elif x.startswith("mount "):
        for a, b in ("f", "f"), ("in", "dir"):
            call("mount", f"{x[6:]}/{a}".encode(), f"at/{b}".encode(), None, 0x1000, None)
    elif x == "umount":
        call("umount2", b"at/f", 0), call("umount2", b"at/dir", 0)
    elif x == "write":
        with open("at/f", "a") as o:
            o.write("+")
    elif x != "look":
        change(x)
    return f"{read('at/f')} {read('at/dir/g')} {oct(os.stat('at/f').st_mode & 0o777)} {os.stat('at/f').st_uid}"


def change(x):
    how, d = x.split(" ")
    if how == "remove":
        os.unlink(d + "/f")
    elif how == "rename":
        os.rename(d + "/f", d + "/g"), os.rename(d + "/in", d + "/on")
    elif how == "replace":
        os.rename(d + "/new", d + "/f")
    elif how == "swap":
        libc.renameat2(-100, f"{d}/f".encode(), -100, f"{d}/new".encode(), 2)
    elif how == "refuse":
        libc.renameat2(-100, f"{d}/new".encode(), -100, f"{d}/f".encode(), 1)
    elif how == "above":
        os.rename(d, d + ".moved")


os.makedirs("at/dir")
h = Helper(shown)
h.ask("go")
names = 0
for base in d, tempfile.mkdtemp(prefix="apart-", dir="/tmp"):
    for how in "remove", "rename", "replace", "swap", "refuse", "above":
        for there in False, True:
            names += 1
            n = f"{base}/m{names}"
            os.makedirs(n + "/in")
            for f in "f", "new", "in/g":
                with open(f"{n}/{f}", "w") as o:
                    o.write(f)
            os.chmod(n + "/f", 0o640), os.chown(n + "/f", 1, 1)
            warm(n + "/f")
            what = f"{how}, {'there' if there else 'here'}, in {base[:5]}"
            check(f"mounted ({what})", h.ask("mount " + n), "f in/g 0o640 1")
            h.ask(f"{how} {n}") if there else change(f"{how} {n}")
            check(f"what a mount shows ({what})", h.ask("look"), "f in/g 0o640 1")
            h.ask("write")
            now = {"rename": n + "/g", "swap": n + "/new", "refuse": n + "/f", "above": n + ".moved/f"}.get(how)
            check(f"written through it ({what})", (h.ask("look"), read(now) if now else "f+"), ("f+ in/g 0o640 1", "f+"))
            want = {"replace": "new", "swap": "new", "refuse": "f+"}.get(how, "No such file or directory")
            check(f"what has its name ({what})", read(n + "/f"), want)
            h.ask("umount")
shutil.rmtree(base)
h.end()


# A tree that is unmounted while one is in it stays, for who is in it, and is
# nothing to anybody else.
def left(x):
    if x == "go":
        warm(d + "/one/f")
        call("mount", b"tmpfs", b"at/dir", b"tmpfs", 0, b"mode=755")
        os.mkdir("at/dir/in")
        for p in "at/dir/f", "at/dir/in/f":
            with open(p, "w") as o:
                o.write("kept " + p[-4:])
        left.fd = os.open("at/dir/in", os.O_RDONLY)
        os.chdir("at/dir")
        os.chown("f", 5, 6)
        warm("f")
        call("umount2", b".", 2)  # MNT_DETACH
    s = os.stat("f")
    with open("f", "a") as o:
        o.write("+")
    os.close(os.open("f", os.O_RDONLY, dir_fd=left.fd))
    return f"{read('f')} {s.st_uid} {s.st_gid} {sorted(os.listdir('.'))} {os.fstat(left.fd).st_nlink > 0} {read(d + '/one/f')} {os.path.exists(d + '/at/dir/f')}"


h = Helper(left)
for i, x in enumerate(["go", "on", "on"]):
    check(f"in what was unmounted, time {i}", h.ask(x), f"kept ir/f{'+' * (i + 1)} 5 6 ['f', 'in'] True one False")
    check(f"outside of it, time {i}", (os.listdir("at/dir"), read("one/f")), ([], "one"))
warm(d + "/one/f")
h.end()


# A namespace's file can be opened and mounted, whichever kind and whatever
# the host's kernel has of them (what Flatpak does with the user namespace).
def spaces(x):
    call("unshare", NEWNS)
    call("mount", b"none", b"/", None, 0x44000, None)
    out = []
    for kind in "user", "pid", "ipc", "net", "uts":
        name = f"/proc/self/ns/{kind}"
        fd = os.open(name, os.O_RDONLY)
        call("mount", name.encode(), b"at/f", None, 0x1000, None)
        there = os.open("at/f", os.O_PATH)
        same = {os.stat(name).st_ino, os.fstat(fd).st_ino, os.stat("at/f").st_ino, os.fstat(there).st_ino}
        out.append(kind if len(same) == 1 and os.readlink(name) == f"{kind}:[{same.pop()}]" else f"NOT {kind}")
        os.close(fd), os.close(there)
        call("umount2", b"at/f", 0)
    return " ".join(out)


h = Helper(spaces)
check("the files of namespaces", h.ask("go"), "user pid ipc net uts")
h.end()


# pids of its own, while others come and go here
def pids(x):
    if x == "go":
        warm(d + "/f")
        call("unshare", NEWPID)
    out = []
    for _ in range(3):
        r, w = os.pipe()
        if (pid := os.fork()) == 0:
            os.write(w, f"{os.getpid()} {os.getppid()}".encode())
            signal.pause() if x == "go" and not out else os._exit(0)
        out.append(os.read(r, 100).decode())
        os.close(r), os.close(w)
        if x != "go" or len(out) > 1:
            os.waitpid(pid, 0)
        else:
            first = pid
    if x == "go":
        os.kill(first, signal.SIGKILL), os.waitpid(first, 0)
    return ", ".join(out)


h = Helper(pids)
check("its first children", h.ask("go"), "1 0, 2 0, 3 0")
seen = set()
for _ in range(100):
    if (pid := os.fork()) == 0:
        os._exit(0 if os.getppid() == int(sys.argv[1] if len(sys.argv) > 1 else os.getppid()) else 1)
    seen.add(pid)
    check("a child here", os.waitpid(pid, 0), (pid, 0))
check("a hundred children", len(seen), 100)
h.end()

# a child in our memory goes into a chroot (as Go's exec.Cmd does), and we carry on
stack = ctypes.create_string_buffer(65536)
top = ctypes.c_void_p((ctypes.addressof(stack) + 65536) & ~15)
saw = []


@ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p)
def child(_):
    os.chroot(d + "/jail")
    saw.append(read("/f"))
    return 0


for i in range(3):
    pid = libc.clone(child, top, VM | VFORK | signal.SIGCHLD, None)
    check("the clone", pid > 0, True)
    check("and its end", os.waitpid(pid, 0), (pid, 0))
    check("the parent's root", (read("/f"), read(d + "/f")), ("No such file or directory", "out"))
check("the child's root", saw, ["in"] * 3)

os.chdir("/")
shutil.rmtree(d)
print("apart: all good" if not bad else f"apart: {bad} wrong")
sys.exit(bad != 0)
