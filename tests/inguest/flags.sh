#!/bin/bash
# flags.sh LINUXITY ROOT UPPER: immutable and append-only files and
# directories refuse what the kernel refuses, with calls answered in the guest
# all along (one such flag anywhere used to switch that off for good).
set -u
L=$(readlink -f "$1"); R=$2; U=$3
[ -x "$R/usr/bin/chattr" ] && [ -x "$R/usr/bin/python3" ] || { echo "SKIP: the rootfs has no chattr or python3"; exit 77; }
out=$(LINUXITY_PROFILE=1 "$L" --quiet --root "$R" --persist "$U" /bin/sh -c '
    fail() { echo "FAIL $*"; exit 1; }
    no() { "$@" 2>/dev/null && fail "allowed: $*"; return 0; }
    yes() { "$@" || fail "refused: $*"; }
    mkdir /root/fl && cd /root/fl || fail setup
    # warm up, so that the calls below are the handler s
    i=0; while [ $i -lt 20 ]; do : > w$i; rm w$i; i=$((i+1)); done
    echo one > f; mkdir dir; echo in > dir/a
    yes chattr +i f
    no sh -c "echo two > f"
    no sh -c "echo two >> f"
    no rm f
    no mv f g
    no chmod 600 f
    no touch f
    no python3 -c "import os; fd=os.open(\"f\", os.O_RDONLY); os.utime(fd, (1, 1))"
    no ln f h
    [ "$(cat f)" = one ] || fail "immutable file changed"
    yes chattr -i f
    yes sh -c "echo two > f"
    yes python3 -c "import os; fd=os.open(\"f\", os.O_RDONLY); os.utime(fd, (1, 1))"
    yes chattr +a f
    no sh -c "echo three > f"
    yes sh -c "echo three >> f"
    no rm f
    yes chattr -a f
    yes rm f
    yes chattr +i dir
    no sh -c ": > dir/new"
    no mkdir dir/sub
    no rm dir/a
    yes sh -c "echo again > dir/a"
    [ "$(cat dir/a)" = again ] || fail "file in an immutable dir"
    yes chattr -i dir
    yes mkdir dir/sub
    yes rm -r dir
    # and the rest goes on in the guest, with a flag still set somewhere
    echo kept > keep; yes chattr +i keep
    i=0; while [ $i -lt 300 ]; do : > w$i; rm w$i; i=$((i+1)); done
    yes chattr -i keep; rm keep
    cd / && rmdir /root/fl || fail "left over"
    echo OK' 2>&1)
echo "$out" | grep -q '^OK$' || { echo "$out" | tail -n 5; exit 1; }
n=$(echo "$out" | sed -n 's/^linuxity in-guest: \([0-9]*\) calls answered.*/\1/p')
[ "${n:-0}" -gt 12000 ] || { echo "FAIL: only ${n:-0} calls answered in the guest"; echo "$out" | grep "in-guest"; exit 1; }
echo "$out" | grep -q 'in-guest: .*off because' && { echo "FAIL: $(echo "$out" | grep 'off because')"; exit 1; }
echo "ok ($n calls in the guest)"
