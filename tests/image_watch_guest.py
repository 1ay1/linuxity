#!/usr/bin/python3
# In a guest, as root: a watch on a directory of the image sees what is made in
# it later, by whomever: dbus-daemon learns so of the services of a package put
# on while it runs. The ctest `image_watch`; on Linux: python3 THIS DIRECTORY...
import ctypes, os, select, struct, subprocess, sys

libc = ctypes.CDLL(None, use_errno=True)
IN_MODIFY, IN_CLOSE_WRITE, IN_MOVED_FROM, IN_MOVED_TO, IN_CREATE, IN_DELETE = 2, 8, 0x40, 0x80, 0x100, 0x200
NAMES = {2: "modify", 8: "close_write", 0x40: "moved_from", 0x80: "moved_to", 0x100: "create", 0x200: "delete"}
bad = 0


def check(what, got, want):
    global bad
    if got != want:
        bad += 1
        print(f"FAIL {what}: {got}, not {want}")


class Watch:
    def __init__(self, d):
        self.fd = libc.inotify_init1(0o2000000)
        if libc.inotify_add_watch(self.fd, d.encode(), IN_MODIFY | IN_CLOSE_WRITE | IN_MOVED_FROM | IN_MOVED_TO | IN_CREATE | IN_DELETE) < 0:
            raise OSError(ctypes.get_errno(), d)

    def seen(self):
        out = []
        while select.select([self.fd], [], [], 0.3)[0]:
            b, at = os.read(self.fd, 65536), 0
            while at < len(b):
                _, mask, _, n = struct.unpack_from("iIII", b, at)
                name = b[at + 16 : at + 16 + n].split(b"\0")[0].decode()
                out.append(f"{NAMES.get(mask & 0xffff, hex(mask))} {name}")
                at += 16 + n
        return out


# directories the image is sure to have and nothing here has written to
for d in sys.argv[1:] or ["/usr/share/doc", "/usr/lib/os-release.d", "/usr/share/zoneinfo", "/usr/share/misc", "/srv", "/usr/share/man"]:
    if not os.path.isdir(d):
        continue
    was = os.stat(d).st_mtime_ns
    w = Watch(d)
    check(f"{d} is as it was", os.stat(d).st_mtime_ns, was)
    f = d + "/watched-file"
    if subprocess.call(["/bin/sh", "-c", f"echo x >{f}"]):
        continue
    check(f"made in {d}", w.seen(), ["create watched-file", "modify watched-file", "close_write watched-file"])
    w2 = Watch(d)
    subprocess.call(["mv", f, f + "2"])
    want = ["moved_from watched-file", "moved_to watched-file2"]
    check(f"renamed in {d}", w.seen(), want)
    check(f"the same, for a later watch of {d}", w2.seen(), want)
    subprocess.call(["rm", f + "2"])
    check(f"removed in {d}", w.seen(), ["delete watched-file2"])
    os.close(w.fd), os.close(w2.fd)
print("image_watch: all good" if not bad else f"image_watch: {bad} wrong")
sys.exit(bad != 0)
