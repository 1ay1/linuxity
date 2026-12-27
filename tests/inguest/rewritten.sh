#!/bin/bash
# rewritten.sh LINUXITY ROOT UPPER: what a guest sees of the shortcuts taken
# for it.
#
# The loader and the libraries it maps are linuxity's rewritten copies
# (runtime/linux/dso_patch.hpp), paths with symlinks in them are followed in
# the guest, and a process is told its own ids without asking. None of it
# may show: a library is the file at the path the guest gave, by name, size
# and inode; a path through a link is the file the link leads to; and a
# process, its children and what /proc says of them agree on who they are.
# Each line of the guest's output is one fact; "ok" is the whole of it.
set -u
L=$1; R=$2; u=$3
d=$(mktemp -d)
cat > "$d/t.sh" <<'EOF'
fail() { echo "FAIL $*"; bad=1; }
bad=0
libc=$(sed -n 's/.* \(\/[^ ]*libc\.so[^ ]*\)$/\1/p' /proc/self/maps | head -1)
case $libc in
    /usr/lib/*|/lib/*) ;;
    *) fail "libc is mapped from '$libc'" ;;
esac
# no mapping names a file outside the guest's tree
if grep -q '/dso/\|linuxity' /proc/self/maps; then fail "a mapping names linuxity's own files: $(grep '/dso/\|linuxity' /proc/self/maps | head -1)"; fi
# the file at that path reads as itself, whoever opens it
[ -n "$libc" ] && [ "$(head -c 4 "$libc" | od -An -c | tr -d ' ')" = '177ELF' ] || fail "libc does not read as an ELF file"
if command -v python3 >/dev/null 2>&1; then
    got=$(python3 - "$libc" <<'PY'
import ctypes, os, sys
p = sys.argv[1]
st = os.stat(p)
bad = []
# what the loader had open is the file the path names
with open('/proc/self/maps') as f:
    inos = {l.split()[4] for l in f if l.rstrip().endswith(p)}
if inos != {str(st.st_ino)}: bad.append('maps inode %s, stat says %s' % (sorted(inos), st.st_ino))
with open(p, 'rb') as f:
    fs = os.fstat(f.fileno())
    if (fs.st_ino, fs.st_size) != (st.st_ino, st.st_size): bad.append('fstat differs from stat')
    data = f.read()
if len(data) != st.st_size: bad.append('read %d bytes of %d' % (len(data), st.st_size))
# loading it again by another name finds the one already there
a = ctypes.CDLL(p)
b = ctypes.CDLL(os.path.realpath(p))
if a._handle != b._handle: bad.append('the same library loaded twice')
# ids: the process, its libc and /proc agree
with open('/proc/self/stat') as f: pid = int(f.read().split()[0])
if not (os.getpid() == pid == ctypes.CDLL(None).getpid()): bad.append('getpid %d, /proc says %d' % (os.getpid(), pid))
with open('/proc/self/status') as f:
    ids = {l.split(':')[0]: l.split()[1:] for l in f if l.startswith(('Uid', 'Gid'))}
if [os.getuid(), os.geteuid()] != [int(x) for x in ids['Uid'][:2]]: bad.append('uids differ from /proc')
if [os.getgid(), os.getegid()] != [int(x) for x in ids['Gid'][:2]]: bad.append('gids differ from /proc')
r, w = os.pipe()
c = os.fork()
if c == 0:
    os.write(w, b'%d %d' % (os.getpid(), os.getppid()))
    os._exit(0)
os.waitpid(c, 0)
cp, cpp = map(int, os.read(r, 64).split())
if cp != c or cpp != pid: bad.append('a child says it is %d of %d, not %d of %d' % (cp, cpp, c, pid))
# an id changed is an id seen
c = os.fork()
if c == 0:
    os.setgid(7); os.setuid(5)
    ok = (os.getuid(), os.geteuid(), os.getgid(), os.getegid()) == (5, 5, 7, 7)
    os._exit(0 if ok else 9)
if os.waitpid(c, 0)[1] != 0: bad.append('ids after setuid/setgid are stale')
# a name under a directory that is not there is not there; under a file, it
# is not a directory's (asked often enough for any shortcut to be in use)
import errno
def err(f, *a):
    try: f(*a); return 0
    except OSError as e: return e.errno
for i in range(40):
    got = (err(os.stat, '/usr/nonesuch/x/y'), err(os.open, '/usr/nonesuch/x', os.O_RDONLY),
           err(os.readlink, '/usr/lib/nonesuch/x'), err(os.stat, '/etc/passwd/x'), err(os.stat, '/etc/passwd'))
    if got != (errno.ENOENT, errno.ENOENT, errno.ENOENT, errno.ENOTDIR, 0):
        bad.append('errors for names that are not there: %r' % (got,)); break
# the working directory has its name while it is there
d = '/tmp/rwcwd/a'
os.makedirs(d); os.chdir(d)
for i in range(40):
    if os.getcwd() != d: bad.append('getcwd says %r in %r' % (os.getcwd(), d)); break
os.rmdir(d)
if err(os.getcwd) != errno.ENOENT: bad.append('a removed directory still has a name')
os.chdir('/'); os.rmdir('/tmp/rwcwd')
if os.getcwd() != '/': bad.append('getcwd after chdir / says %r' % os.getcwd())
# a file is no terminal
with open('/etc/passwd') as f:
    for i in range(40):
        if f.isatty() or err(os.ttyname, f.fileno()) != errno.ENOTTY: bad.append('a file is a terminal'); break
# descriptors duplicated and closed are still what they were
import shutil
def name(fd): return os.readlink('/proc/self/fd/%d' % fd)
r, w = os.pipe()
for i in range(40):
    a = os.dup(w); b = os.dup(a); os.close(a)
    if name(b) != name(w) or not name(b).startswith('pipe:'): bad.append('a copy of a pipe is named %r' % name(b)); break
    os.close(b)
f = os.open('/etc/passwd', os.O_RDONLY)
for i in range(40):
    a = os.dup(f)
    os.dup2(w, a)                     # the file's number becomes the pipe
    if not name(a).startswith('pipe:'): bad.append('a file number given a pipe is named %r' % name(a)); break
    os.dup2(f, a)                     # and the file again
    if name(a) != '/etc/passwd' or os.fstat(a).st_ino != os.fstat(f).st_ino: bad.append('a pipe number given a file is named %r' % name(a)); break
    os.close(a)
    if err(os.fstat, a) != errno.EBADF: bad.append('a closed descriptor is open'); break
d = os.open('/etc', os.O_RDONLY | os.O_DIRECTORY)
for i in range(40):
    n = os.dup(w)
    os.dup2(d, n)                     # a pipe's number is a directory now
    if os.stat('passwd', dir_fd=n).st_ino != os.stat('/etc/passwd').st_ino: bad.append('a name under a copied directory is another file'); break
    os.dup2(w, n)                     # and a pipe again: nothing to look under
    if err(lambda: os.stat('passwd', dir_fd=n)) != errno.ENOTDIR: bad.append('a pipe is a directory'); break
    os.close(n)
    if err(lambda: os.stat('passwd', dir_fd=n)) != errno.EBADF: bad.append('a closed directory is open'); break
t = os.open('/proc/self/status', os.O_RDONLY)   # a file the guest's /proc makes up
for i in range(40):
    a = os.dup(t); os.dup2(a, 60); os.close(a)
    if name(60) != name(t) or b'Pid:' not in os.pread(60, 4096, 0): bad.append('a copy of a /proc file is named %r' % name(60)); break
    os.close(60)
for x in (r, w, f, d, t): os.close(x)
# the name of an open file is where the file is, not what it was opened by
os.makedirs('/tmp/rwname/d')
for i in range(40):
    a = '/tmp/rwname/a%d' % i; b = '/tmp/rwname/d/b%d' % i; l = '/tmp/rwname/l%d' % i
    f = os.open(a, os.O_RDWR | os.O_CREAT, 0o600); os.symlink(a, l)
    g = os.open(l, os.O_RDONLY); p = os.open(l, os.O_PATH | os.O_NOFOLLOW)
    seen = [name(f), name(g), name(p)]
    os.rename(a, b); seen.append(name(f))
    n = os.open(a, os.O_RDWR | os.O_CREAT, 0o600); seen += [name(n), name(f)]   # another file by the old name
    os.unlink(b); seen.append(name(f))
    for x in (f, g, p, n): os.close(x)
    if seen != [a, a, l, b, a, b, b + ' (deleted)']: bad.append('names of open files: %r' % seen); break
    if err(os.readlink, '/proc/self/fd/%d' % f) != errno.ENOENT: bad.append('a closed descriptor has a name'); break
shutil.rmtree('/tmp/rwname')
# a file opened for writing: over, at the end, through links, by those who may
def put(p, fl, s, mode=0o666):
    f = os.open(p, fl, mode); os.write(f, s); n = name(f); os.close(f); return n
def body(p):
    with open(p, 'rb') as fh: return fh.read()
W, C, T, A, X = os.O_WRONLY, os.O_CREAT, os.O_TRUNC, os.O_APPEND, os.O_EXCL
for D in ('/tmp/rwput', '/var/rwput'):      # a mount of one layer, and the image's two
    os.makedirs(D); os.chmod(D, 0o777)
    put(D + '/f', W | C, b'first'); os.symlink('f', D + '/l'); os.link(D + '/f', D + '/h')
    for who, m in (('mine', 0o644), ('closed', 0o600), ('open', 0o666), ('setid', 0o4777)):
        put(D + '/' + who, W | C, b'x'); os.chmod(D + '/' + who, m)
    os.mkfifo(D + '/fifo')
    def writes():
        for i in range(40):
            got = [put(D + '/f', W | C | T, b'abcdef'), body(D + '/f'), put(D + '/l', W | C, b'XY'), body(D + '/f'),
                   put(D + '/h', W | A, b'!'), body(D + '/l'), put(D + '/f', os.O_RDWR | T, b''), os.stat(D + '/h').st_size,
                   err(os.open, D + '/f', W | C | X), err(os.open, D, W), err(os.open, D + '/l', W | os.O_NOFOLLOW),
                   err(os.open, D + '/none', W), err(os.open, D + '/fifo', W | os.O_NONBLOCK)]
            want = [D + '/f', b'abcdef', D + '/f', b'XYcdef', D + '/h', b'XYcdef!', D + '/f', 0,
                    errno.EEXIST, errno.EISDIR, errno.ELOOP, errno.ENOENT, errno.ENXIO]
            if got != want: return 'writing files: %r' % got
    if (w := writes()): bad.append(w)
    old = body('/etc/passwd')
    put('/etc/passwd', W | A, b''); put('/etc/passwd', W | A, b'#x\n')      # the image's own file, then the copy
    if body('/etc/passwd') != old + b'#x\n': bad.append('the end of an image file is elsewhere')
    put('/etc/passwd', W | T, old)
    c = os.fork()
    if c == 0:
        try: os.setgroups([]); os.setgid(1000); os.setuid(1000)
        except OSError: os._exit(0)
        for i in range(40):
            if err(os.open, D + '/mine', W) != errno.EACCES or err(os.open, D + '/mine', os.O_RDWR | T) != errno.EACCES: os._exit(9)
            if err(os.open, D + '/closed', W | C | T) != errno.EACCES or body(D + '/mine') != b'x': os._exit(10)
            put(D + '/open', W | T, b'y')
        put(D + '/setid', W, b'y')
        os._exit(0)
    st = os.waitpid(c, 0)[1]
    if st != 0: bad.append('a user writing files: check %d' % (st >> 8))
    if os.stat(D + '/setid').st_mode & 0o7777 not in (0o777, 0o4777) or body(D + '/closed') != b'x': bad.append('a file a user wrote to')
    if os.stat(D + '/setid').st_mode & 0o4000 and body(D + '/setid') == b'y': bad.append('a set-user-ID file kept the bit when written')
    shutil.rmtree(D)
# A filter of the process's own judges the calls the program makes, and only
# those: this one kills for three the lines after it never make (and a
# shortcut taken on the program's behalf might).
import struct
c = os.fork()
if c == 0:
    libc = ctypes.CDLL(None)
    f = os.open('/etc/passwd', os.O_RDONLY)
    def ins(code, jt, jf, k): return struct.pack('HBBI', code, jt, jf, k)
    kill, allow = ins(0x06, 0, 0, 0x80000000), ins(0x06, 0, 0, 0x7fff0000)
    prog = ins(0x20, 0, 0, 0)                                  # the call's number
    for nr in (39, 14, 267):                                   # getpid, rt_sigprocmask, readlinkat
        prog += ins(0x15, 0, 1, nr) + kill
    prog += allow
    code = ctypes.create_string_buffer(prog, len(prog))
    fprog = ctypes.create_string_buffer(struct.pack('HxxxxxxP', len(prog) // 8, ctypes.addressof(code)), 16)
    libc.prctl(38, 1, 0, 0, 0)                                 # PR_SET_NO_NEW_PRIVS
    if libc.prctl(22, 2, fprog, 0, 0) != 0: os._exit(8)        # PR_SET_SECCOMP, a filter
    for i in range(60):
        d = os.dup(f); os.fstat(d); os.close(d)
        if not os.path.exists('/etc/passwd') or os.path.exists('/etc/nonesuch'): os._exit(9)
    os._exit(0)
st = os.waitpid(c, 0)[1]
if st != 0: bad.append('a process with a seccomp filter of its own ended with status %#x' % st)
# An ordinary user: what is open to everyone is there for it too, and what is
# closed is closed, however the path leads there.
import shutil
os.makedirs('/tmp/rwperm/open/sub'); os.makedirs('/tmp/rwperm/closed/sub')
for p in ('/tmp/rwperm/open/sub/f', '/tmp/rwperm/closed/sub/f', '/tmp/rwperm/open/secret'):
    with open(p, 'w') as fh: fh.write('x')
os.chmod('/tmp/rwperm/open/secret', 0o600)
os.symlink('/tmp/rwperm/closed/sub/f', '/tmp/rwperm/open/way-in')
os.symlink('sub/f', '/tmp/rwperm/open/near')
os.chmod('/tmp/rwperm/closed', 0o700)
c = os.fork()
if c == 0:
    try: os.setgroups([]); os.setgid(1000); os.setuid(1000)
    except OSError: os._exit(0)          # no other user to be, here
    E = errno
    def rd(p): os.close(os.open(p, os.O_RDONLY))
    want = [(os.stat, '/tmp/rwperm/open/sub/f', 0), (os.stat, '/tmp/rwperm/closed/sub/f', E.EACCES),
            (os.stat, '/tmp/rwperm/closed/none', E.EACCES), (os.stat, '/tmp/rwperm/open/none', E.ENOENT),
            (os.stat, '/tmp/rwperm/open/none/deeper', E.ENOENT), (os.stat, '/tmp/rwperm/closed', 0),
            (os.stat, '/tmp/rwperm/open/way-in', E.EACCES), (os.lstat, '/tmp/rwperm/open/way-in', 0),
            (os.stat, '/tmp/rwperm/open/near', 0), (os.readlink, '/tmp/rwperm/open/way-in', 0),
            (os.readlink, '/tmp/rwperm/closed/sub/f', E.EACCES),
            (rd, '/tmp/rwperm/open/sub/f', 0), (rd, '/tmp/rwperm/open/near', 0), (rd, '/tmp/rwperm/open/secret', E.EACCES),
            (rd, '/tmp/rwperm/closed/sub/f', E.EACCES), (rd, '/tmp/rwperm/open/way-in', E.EACCES), (rd, '/etc/passwd', 0),
            (os.listdir, '/tmp/rwperm/closed', E.EACCES), (os.listdir, '/tmp/rwperm/open', 0),
            (lambda p: os.stat('f', dir_fd=os.open(p, os.O_RDONLY)), '/tmp/rwperm/open/sub', 0)]
    yes = [('/tmp/rwperm/open/sub/f', os.R_OK), ('/tmp/rwperm/open/sub', os.X_OK), ('/tmp/rwperm/closed', os.F_OK), ('/etc/passwd', os.R_OK)]
    no = [('/tmp/rwperm/open/secret', os.R_OK), ('/tmp/rwperm/closed/sub/f', os.F_OK), ('/tmp/rwperm/closed', os.X_OK),
          ('/etc/passwd', os.W_OK), ('/tmp/rwperm/open/sub/f', os.W_OK), ('/tmp/rwperm/open/sub/f', os.X_OK)]
    for i in range(40):                  # often enough for any shortcut to be in use
        for k, (fn, p, exp) in enumerate(want):
            if err(fn, p) != exp: os._exit(10 + k)
        for k, (p, m) in enumerate(yes):
            if not os.access(p, m): os._exit(40 + k)
        for k, (p, m) in enumerate(no):
            if os.access(p, m): os._exit(50 + k)
    os._exit(0)
st = os.waitpid(c, 0)[1]
if st != 0: bad.append('as an ordinary user, check %d gave another answer' % (st >> 8))
shutil.rmtree('/tmp/rwperm')
print('; '.join(bad) if bad else 'fine')
PY
)
    [ "$got" = fine ] || fail "python: $got"
fi
# a path through links is the file they lead to
mkdir -p /tmp/rw/real/sub && echo data > /tmp/rw/real/sub/f && ln -s real /tmp/rw/l1 && ln -s ../real/sub /tmp/rw/real/l2 &&
    ln -s f /tmp/rw/real/sub/g && ln -s /tmp/rw/l1/l2/g /tmp/rw/abs && ln -s nowhere /tmp/rw/dangling && ln -s loop /tmp/rw/loop
i=0
while [ $i -lt 40 ]; do   # often enough for any shortcut to be in use
    for p in /tmp/rw/l1/sub/f /tmp/rw/l1/l2/f /tmp/rw/l1/l2/g /tmp/rw/abs /tmp/rw/real/l2/../sub/g; do
        [ "$(cat $p 2>&1)" = data ] || { fail "cat $p: $(cat $p 2>&1)"; break 2; }
        [ -f $p ] || { fail "$p is not a file"; break 2; }
    done
    [ -L /tmp/rw/abs ] && [ ! -e /tmp/rw/dangling ] && [ -L /tmp/rw/dangling ] && [ ! -e /tmp/rw/loop ] || { fail "link tests"; break; }
    [ ! -e /tmp/rw/l1/none ] && [ ! -e /tmp/rw/l1/sub/f/x ] || { fail "a name that is not there is"; break; }
    i=$((i + 1))
done
[ "$(readlink /tmp/rw/abs)" = /tmp/rw/l1/l2/g ] || fail "readlink of a link gives '$(readlink /tmp/rw/abs)'"
[ "$(stat -c %i /tmp/rw/abs)" != "$(stat -L -c %i /tmp/rw/abs)" ] || fail "stat of a link is the stat of its file"
[ "$(stat -L -c %i /tmp/rw/abs)" = "$(stat -c %i /tmp/rw/real/sub/f)" ] || fail "stat through links is another file's"
# a link changed is a link followed anew
ln -sfn real/sub /tmp/rw/l1
[ "$(cat /tmp/rw/l1/f 2>&1)" = data ] && [ ! -e /tmp/rw/l1/sub ] || fail "a link pointed elsewhere still leads to the old place"
rm -rf /tmp/rw
# what the shell does with descriptors for every redirection and pipe
i=0
while [ $i -lt 30 ]; do
    echo data > /tmp/rwfd.$i || { fail "writing a file"; break; }
    got=$(cat < /tmp/rwfd.$i | cat | tr a-z A-Z)
    [ "$got" = DATA ] || { fail "a pipeline gave '$got'"; break; }
    rm /tmp/rwfd.$i
    i=$((i + 1))
done
got=$(sh -c 'exec 5</etc/passwd 6<&5 5<&-; readlink /proc/self/fd/6; exec 7<&6 6<&-; readlink /proc/$$/fd/7; [ -e /proc/$$/fd/5 ] || [ -e /proc/$$/fd/6 ] || echo gone' | tr '\n' ' ')
[ "$got" = "/etc/passwd /etc/passwd gone " ] || fail "descriptors moved about are '$got'"
got=$(echo x | readlink /proc/self/fd/0)
case $got in pipe:*) ;; *) fail "a pipe on stdin is named '$got'" ;; esac
# a program started many times over is the same program each time
i=0; n=0
while [ $i -lt 30 ]; do [ "$(sh -c 'echo $$; exec sh -c "echo \$\$"' | uniq | wc -l)" = 1 ] && n=$((n + 1)); i=$((i + 1)); done
[ $n = 30 ] || fail "a pid changed across exec ($n of 30 kept it)"
# a limit reads back as it was set, by the shell and by what it starts
got=$(ulimit -Sn 100; ulimit -Sn; sh -c 'ulimit -Sn; ulimit -Sn 90; ulimit -Sn'; ulimit -Sn)
[ "$got" = "$(printf '100\n100\n90\n100')" ] || fail "open-file limits read '$got'"
if [ "$(id -u)" = 0 ]; then   # root may raise a hard one, whatever the host allows
    got=$(ulimit -Sc 0; ulimit -Hc 10; ulimit -Hc 20; ulimit -Hc; sh -c 'ulimit -Hc; exec sh -c "ulimit -Hc"')
    [ "$got" = "$(printf '20\n20\n20')" ] || fail "a raised hard limit reads '$got'"
fi
[ $bad = 0 ] && echo ok
EOF
out=$("$L" --quiet --root "$R" --persist "$u" --bind "$d:/fpc" /bin/sh /fpc/t.sh 2>&1)
rm -rf "$d"
[ "$out" = ok ] && exit 0
echo "$out"
exit 1
