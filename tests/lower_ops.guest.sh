#!/bin/sh
# lower_ops.guest.sh: what the files and directories of the image look like
# after the things programs do to them. Run by lower_ops.sh in the guest and
# on a kernel overlayfs over the same image; the two outputs must be the same.
# (LTP makes every file it tests, so it never touches one of the image.)
set -u
umask 022
E=/usr/share/zoneinfo/Etc
say() { printf '%s\n' "$*"; }
st() {
    for f in "$@"; do
        if [ -d "$f" ] && [ ! -L "$f" ]; then say "$f: $(stat -c '%F %a %U:%G' "$f")"
        elif [ -e "$f" ] || [ -L "$f" ]; then say "$f: $(stat -c '%F %a %U:%G %s links=%h' "$f")"
        else say "$f: absent"; fi
    done
}
sum() { for f in "$@"; do say "$f: sum $(cksum < "$f" 2>&1)"; done; }
ls1() { say "$1: [$(ls -A "$1" 2>&1 | sort | tr '\n' ' ')]"; }
rc() { "$@" >/dev/null 2>&1; say "rc=$? $*"; }
py() { python3 -c "$1" 2>&1 | tail -n 1; }

say "== a copy over a file"
rc cp /usr/bin/false /usr/bin/yes; st /usr/bin/yes; sum /usr/bin/yes; rc /usr/bin/yes
say "== a redirect over a file"
echo hi > /usr/bin/who; st /usr/bin/who; sum /usr/bin/who
say "== O_TRUNC with and without O_CREAT, O_EXCL"
py 'import os; fd=os.open("/usr/bin/users", os.O_WRONLY|os.O_TRUNC); os.write(fd,b"ab"); os.close(fd); print("ok")'
st /usr/bin/users
py 'import os; fd=os.open("/usr/bin/uniq", os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o600); os.close(fd); print("ok")'
st /usr/bin/uniq
py 'import os
try: os.open("/usr/bin/tty", os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600); print("made")
except OSError as e: print("errno", e.errno)'
st /usr/bin/tty
say "== append, write in the middle, a mapped write"
echo tail >> /etc/services; sum /etc/services; st /etc/services
py 'import os; fd=os.open("/etc/protocols", os.O_RDWR); os.pwrite(fd,b"XYZ",10); os.close(fd); print("ok")'
sum /etc/protocols
py 'import mmap,os; fd=os.open("/etc/rpc", os.O_RDWR); m=mmap.mmap(fd,0); m[0:3]=b"MAP"; m.flush(); m.close(); os.close(fd); print("ok")'
sum /etc/rpc
say "== truncate"
rc truncate -s 5 /etc/ethertypes; sum /etc/ethertypes; st /etc/ethertypes
rc truncate -s 0 /etc/networks; st /etc/networks
say "== chmod, then written to"
rc chmod 600 /usr/bin/sum; st /usr/bin/sum
rc cp /usr/bin/false /usr/bin/sum; st /usr/bin/sum
rc chmod 4755 /usr/bin/tac; st /usr/bin/tac
# (written to after that, a user namespace's root loses the bit and root keeps it)
say "== times"
rc touch -d @1000000000 /usr/bin/tail; say "mtime $(stat -c %Y /usr/bin/tail)"; sum /usr/bin/tail | cut -c1-20
say "== remove, and make again"
rc rm /usr/bin/tee; st /usr/bin/tee
py 'import os
try: fd=os.open("/usr/bin/tee", os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o640); os.write(fd,b"new"); os.close(fd); print("made")
except OSError as e: print("errno", e.errno)'
st /usr/bin/tee; sum /usr/bin/tee
rc rm /usr/bin/test; echo again >> /usr/bin/test; sum /usr/bin/test; st /usr/bin/test
say "== removed while open"
py 'import os; f=open("/usr/bin/touch","rb"); os.unlink("/usr/bin/touch"); print(len(f.read()), os.fstat(f.fileno()).st_nlink, os.path.exists("/usr/bin/touch"))'
say "== rename"
rc mv /usr/bin/tr /usr/bin/tr2; st /usr/bin/tr /usr/bin/tr2; rc /usr/bin/tr2 --version
rc mv /usr/bin/truncate /usr/local/bin/trunc2; st /usr/bin/truncate /usr/local/bin/trunc2
rc mv /usr/bin/tsort /usr/bin/unexpand; st /usr/bin/tsort /usr/bin/unexpand
rc mv /usr/bin/tr2 /usr/bin/tr; st /usr/bin/tr /usr/bin/tr2
py 'import os
for a, b in (("/usr/bin/uptime", "/usr/share/zoneinfo/Asia"), ("/usr/share/zoneinfo/Asia", "/usr/bin/uptime"), ("/usr/share/zoneinfo/Europe", "/usr/share/zoneinfo/E2"), ("/usr/bin/nosuch", "/usr/bin/x")):
    try: os.rename(a, b); print("renamed", a, end="; ")
    except OSError as e: print("errno", e.errno, end="; ")
print()'
st /usr/bin/uptime /usr/share/zoneinfo/E2
rc mkdir /usr/local/newdir; py 'import os
try: os.rename("/usr/local/newdir", "/usr/share/zoneinfo/Pacific"); print("renamed")
except OSError as e: print("errno", e.errno)'
rc mkdir /usr/local/nd2; rc mv /usr/local/nd2 /usr/local/nd3; st /usr/local/nd2 /usr/local/nd3
rc mv /usr/bin/pager /usr/bin/pager2; say "pager2 -> $(readlink /usr/bin/pager2)"; st /usr/bin/pager
say "python3 -> $(readlink /usr/bin/python3)"
rc mv /usr/bin/python3 /usr/bin/py3x; say "py3x -> $(readlink /usr/bin/py3x)"; st /usr/bin/python3 /usr/bin/py3x
rc mv /usr/bin/py3x /usr/bin/python3; st /usr/bin/python3 /usr/bin/py3x
rc ln /usr/bin/python3 /usr/bin/py3l; st /usr/bin/py3l; say "py3l -> $(readlink /usr/bin/py3l)"
py 'import os
for f, a in ((os.unlink, "/usr/share/zoneinfo/Africa"), (os.rmdir, "/usr/bin/vdir"), (os.rmdir, "/usr/share/zoneinfo/Africa"), (os.unlink, "/usr/bin/nosuch")):
    try: f(a); print("gone", a, end="; ")
    except OSError as e: print("errno", e.errno, end="; ")
print()'
st /usr/share/zoneinfo/Africa /usr/bin/vdir
say "== hard links"
rc ln /usr/bin/sort /usr/bin/sort2; st /usr/bin/sort /usr/bin/sort2
# (overlayfs gives the two names two inode numbers; they are one file all the same)
echo more >> /usr/bin/sort2; sum /usr/bin/sort | cut -c1-40; st /usr/bin/sort
rc rm /usr/bin/sort; st /usr/bin/sort /usr/bin/sort2
say "== symbolic links"
st /usr/bin/awk; say "awk -> $(readlink /usr/bin/awk)"
rc ln -sfn /usr/bin/true /usr/bin/awk; say "awk -> $(readlink /usr/bin/awk)"; rc /usr/bin/awk
rc rm /usr/bin/awk; st /usr/bin/awk /usr/bin/true
rc touch /bin/through-link; st /usr/bin/through-link
: > /bin/sleep; st /usr/bin/sleep
say "== in a directory of the image"
ls1 $E | cut -c1-120
rc rm $E/GMT $E/UTC; rc touch $E/NEW; rc mkdir $E/sub; echo f > $E/sub/f
ls1 $E | cut -c1-120; say "entries $(ls -A $E | wc -l) files $(find $E -type f | wc -l)"
py 'import os; d=os.listdir("/usr/share/zoneinfo/Etc"); print(len(d), len(set(d)), "GMT" in d, "NEW" in d, "." in d)'
py 'import os; fd=os.open("/usr/share/zoneinfo/Etc", os.O_RDONLY); a=sorted(os.listdir(fd)); open("/usr/share/zoneinfo/Etc/LATE","w").close(); os.lseek(fd,0,0); b=sorted(os.listdir(fd)); print(len(a), len(b), "LATE" in b)'
rc chmod 700 $E; st $E; say "entries $(ls -A $E | wc -l)"
say "== a directory removed and made again is empty"
rc rmdir /usr/share/zoneinfo/Arctic; st /usr/share/zoneinfo/Arctic
rc rm -r /usr/share/zoneinfo/Arctic; st /usr/share/zoneinfo/Arctic
rc mkdir /usr/share/zoneinfo/Arctic; ls1 /usr/share/zoneinfo/Arctic; st /usr/share/zoneinfo/Arctic
rc rm -r /usr/share/zoneinfo/Chile; echo file > /usr/share/zoneinfo/Chile; st /usr/share/zoneinfo/Chile
rc rm /usr/share/zoneinfo/Zulu; rc mkdir /usr/share/zoneinfo/Zulu; st /usr/share/zoneinfo/Zulu
rc rm /usr/share/zoneinfo/Antarctica/Troll /usr/share/zoneinfo/Antarctica/Vostok; say "left $(ls -A /usr/share/zoneinfo/Antarctica | wc -l)"
rm /usr/share/zoneinfo/Antarctica/*; rc rmdir /usr/share/zoneinfo/Antarctica; st /usr/share/zoneinfo/Antarctica
rc mkdir /usr/share/zoneinfo/Antarctica; ls1 /usr/share/zoneinfo/Antarctica
say "== a directory moved"
n=$(find /usr/share/zoneinfo/Indian | wc -l)
rc mv /usr/share/zoneinfo/Indian /usr/share/zoneinfo/Indian2
st /usr/share/zoneinfo/Indian; say "moved all: $([ "$(find /usr/share/zoneinfo/Indian2 | wc -l)" = "$n" ] && echo yes || echo no)"
rc mv /usr/share/zoneinfo/Indian2 /usr/local/Indian3; st /usr/share/zoneinfo/Indian2; say "entries $(ls -A /usr/local/Indian3 | wc -l)"
rc mkdir /usr/share/zoneinfo/Indian; ls1 /usr/share/zoneinfo/Indian
say "== made through directories of the image, and removed"
rc mkdir -p /usr/share/zoneinfo/Etc/a/b/c; rc rmdir /usr/share/zoneinfo/Etc/a/b/c; st /usr/share/zoneinfo/Etc/a/b
rc rmdir /usr/share/zoneinfo/Etc; rc rmdir /usr/share/zoneinfo/Etc/a/b /usr/share/zoneinfo/Etc/a
say "== what tools do"
rc sed -i s/tcp/TCP/ /etc/protocols; sum /etc/protocols; st /etc/protocols
rc install -m 700 /usr/bin/true /usr/bin/zdump; st /usr/bin/zdump; rc /usr/bin/zdump
rc cp -a /usr/share/zoneinfo/Europe /usr/local/eu; say "copied $(find /usr/local/eu | wc -l) of $(find /usr/share/zoneinfo/Europe | wc -l)"; rc diff -r /usr/share/zoneinfo/Europe /usr/local/eu
n=$(find /usr/share/zoneinfo/Asia | wc -l); rc tar -C /usr/share/zoneinfo -cf /tmp/z.tar Asia
rc rm -rf /usr/share/zoneinfo/Asia; st /usr/share/zoneinfo/Asia
rc tar -C /usr/share/zoneinfo -xf /tmp/z.tar; say "back: $([ "$(find /usr/share/zoneinfo/Asia | wc -l)" = "$n" ] && echo all || echo "$(find /usr/share/zoneinfo/Asia | wc -l) of $n")"
rc tar -C /usr/share/zoneinfo -xf /tmp/z.tar; say "again: $(find /usr/share/zoneinfo/Asia | wc -l)"
rc rm -rf /usr/share/zoneinfo/America; rc mkdir /usr/share/zoneinfo/America; ls1 /usr/share/zoneinfo/America
rc mv /usr/bin/whoami /tmp/whoami; st /usr/bin/whoami; rc /tmp/whoami; rc mv /tmp/whoami /usr/bin/whoami; st /usr/bin/whoami; rc /usr/bin/whoami
rc mv /usr/bin/yes /usr/bin/wc; rc rm /usr/bin/wc; st /usr/bin/yes /usr/bin/wc
rc ln -s GMT0 $E/lnk; say "lnk -> $(readlink $E/lnk)"; rc cat $E/lnk
say "== links of the image to files that changed or went"
echo changed > $E/GMT+1; sum $E/GMT+1; rc ln -s GMT+1 $E/to1; sum $E/to1
say "GMT-0 -> $(readlink $E/GMT-0)"; rc cat $E/GMT-0; st $E/GMT-0
py 'import os; E="/usr/share/zoneinfo/Etc/"; print(os.path.exists(E+"GMT-0"), os.path.lexists(E+"GMT-0"), os.path.exists(E+"GMT"))'
echo back > $E/GMT-0; st $E/GMT; sum $E/GMT $E/GMT0
rc rm -rf /usr/share/zoneinfo/Australia; rc ln -s Australia/Perth /usr/share/zoneinfo/perth; rc cat /usr/share/zoneinfo/perth
py 'import os
try:
    os.setxattr("/etc/magic", "user.t", b"v"); print(os.getxattr("/etc/magic", "user.t"), sorted(os.listxattr("/etc/magic")))
except OSError as e: print("errno", e.errno)'
st /etc/magic
py 'import os; os.chdir("/usr/share/zoneinfo/Australia"); os.rename("Sydney", "Syd"); print(os.path.exists("Sydney"), os.path.exists("Syd"), len(os.listdir(".")))'
py 'import os; d=os.open("/usr/share/zoneinfo/Atlantic", os.O_RDONLY); os.unlink("Azores", dir_fd=d); os.rename("Bermuda", "B2", src_dir_fd=d, dst_dir_fd=d); print(sorted(os.listdir(d))[:4], os.access("Azores", os.F_OK, dir_fd=d))'
say "== a program that is running"
py 'import os
for fl in (os.O_WRONLY, os.O_RDWR|os.O_TRUNC, os.O_WRONLY|os.O_APPEND, os.O_RDONLY):
    for p in ("/usr/bin/dash", "/bin/sh"):
        try: os.close(os.open(p, fl)); print("opened", end="; ")
        except OSError as e: print("errno", e.errno, end="; ")
print()'
rc cp /usr/bin/true /usr/bin/dash; st /usr/bin/dash
say "== what is left"
say "zoneinfo entries $(ls -A /usr/share/zoneinfo | wc -l)"; say "bin entries $(ls -A /usr/bin | wc -l)"
rc /usr/bin/true
