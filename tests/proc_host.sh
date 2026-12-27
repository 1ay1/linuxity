#!/bin/bash
# proc_host.sh LINUXITY ROOT: the parts of /proc that are the host kernel's
# to tell are there for the guest to read: the settings linuxity keeps none
# of (is IPv6 off? who may ping?), what the machine is, and what the kernel
# alone knows of a task. A program that finds no file takes a default that
# is nobody's.
set -u
L=$(readlink -f "$1"); R=$2
d=$(mktemp -d "${TMPDIR:-/tmp}/lx-proc.XXXXXX")
trap 'rm -rf "$d"' EXIT
fail() { echo "FAIL $*"; exit 1; }
out=$("$L" --quiet --root "$R" --persist "$d/up" /bin/sh -c '
    umask 027
    for f in net/ipv4/ping_group_range net/ipv4/ip_forward net/core/rmem_max fs/file-nr fs/suid_dumpable net/ipv6/conf/all/disable_ipv6; do
        [ -r /proc/sys/$f ] && echo "$f=$(cat /proc/sys/$f | tr "\t" " ")" || echo "$f=-"
    done
    echo "names=$(ls /proc/sys/net | tr "\n" " ")"
    echo "hostname=$(cat /proc/sys/kernel/hostname)"
    ( echo 1 > /proc/sys/net/ipv4/ip_forward ) 2>/dev/null && echo "write=yes" || echo "write=no"
    [ -e /proc/sys/fs/binfmt_misc ] && echo "binfmt=there" || echo "binfmt=none"
    echo "umask=$(sed -n "s/^Umask:[ \t]*//p" /proc/self/status)"
    echo "keys=$(sed -n "s/^\([A-Za-z_]*\):.*/\1/p" /proc/self/status | tr "\n" " ")"
    echo "thread-self=$(readlink /proc/thread-self)"
    echo "crypto=$(grep -c "^name" /proc/crypto 2>/dev/null)"
    echo "locks=$(wc -c < /proc/locks)"
    echo "numa=$(grep -c . /proc/self/numa_maps 2>/dev/null)"
    echo "ls=$(ls /proc | grep -c -x -e crypto -e locks -e zoneinfo -e buddyinfo -e thread-self)"
' 2>&1)
get() { echo "$out" | sed -n "s|^$1=||p"; }
host() { [ -r "/proc/sys/$1" ] && tr '\t' ' ' < "/proc/sys/$1" || echo -; }
for f in net/ipv4/ping_group_range net/ipv4/ip_forward net/core/rmem_max fs/suid_dumpable net/ipv6/conf/all/disable_ipv6; do
    [ "$(get $f)" = "$(host $f)" ] || fail "$f is '$(get $f)' in the guest and '$(host $f)' on the host"
done
[ "$(get fs/file-nr)" != - ] || fail "no fs.file-nr"
[ -d /proc/sys/net/ipv6 ] && { get names | grep -qw ipv6 || fail "net lists '$(get names)'"; }
get names | grep -qw core || fail "net lists '$(get names)'"
[ "$(get hostname)" != "$(cat /proc/sys/kernel/hostname)" ] || [ "$(get hostname)" = linuxity ] || fail "the host's name shows"
[ "$(get write)" = no ] || fail "a setting of the host's was written"
[ "$(get binfmt)" = none ] || fail "the host's binfmt_misc shows"
[ "$(get umask)" = 0027 ] || fail "Umask is '$(get umask)'"
for k in Name Umask State Tgid Ngid Pid PPid TracerPid Uid Gid FDSize Groups NStgid Kthread VmRSS Threads SigQ CapEff NoNewPrivs Seccomp Cpus_allowed voluntary_ctxt_switches; do
    get keys | grep -qw "$k" || fail "status has no $k"
done
get thread-self | grep -qE '^[0-9]+/task/[0-9]+$' || fail "thread-self is '$(get thread-self)'"
[ -r /proc/crypto ] && { [ "$(get crypto)" -gt 0 ] || fail "no ciphers"; }
[ "$(get locks)" = 0 ] || fail "locks of the host show"
[ -r /proc/self/numa_maps ] && { [ "$(get numa)" -gt 0 ] || fail "no numa_maps"; }
[ "$(get ls)" = 5 ] || fail "/proc lists $(get ls) of 5"
echo "ok"
