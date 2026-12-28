#!/bin/bash
# pid_reuse.sh LINUXITY ROOT: the host's process numbers come round again (on a
# phone after 32768 of them). A new process with the number of a session that
# has ended is a new process: it runs, and its parent hears of its end.
set -u
if [ -z "${LX_INNER:-}" ]; then
    LX_INNER=1 unshare -Urpf --mount-proc sh -c 'echo 100 > /proc/sys/kernel/ns_last_pid' 2>/dev/null ||
        { echo "SKIP: no pid namespace whose numbers are ours to set"; exit 77; }
    LX_INNER=1 exec unshare -Urpf --kill-child --mount-proc bash "$0" "$@"
fi
L=$(readlink -f "$1")
d=$(mktemp -d)
export LINUXITY_HOME=$d/h LINUXITY_TMPDIR=$d/t LINUXITY_DISPLAY_SOCKET=$d/none
mkdir -p "$d/h" "$d/t"
"$L" new "$2" box >"$d/new.log" 2>&1 || { echo "cannot make an environment: $(tail -n 3 "$d/new.log")"; exit 2; }
rc=0
timeout 20 "$L" lx @box -T /bin/true || rc=1
for round in 1 2 3; do
    from=$(cat /proc/sys/kernel/ns_last_pid)
    for i in 1 2 3 4 5; do timeout 20 "$L" lx @box -T /bin/true || rc=1; done
    to=$(cat /proc/sys/kernel/ns_last_pid)
    echo "$from" > /proc/sys/kernel/ns_last_pid
    n=$((to - from + 20))
    # (to a file: a pipe would be waited on for as long as what hangs has it)
    timeout -k 2 30 "$L" lx @box -T /bin/sh -c "i=0; while [ \$i -lt $n ]; do /bin/true || echo bad; i=\$((i+1)); done; echo \$i" >"$d/out" 2>&1 </dev/null
    out=$(cat "$d/out")
    [ "$out" = "$n" ] || { echo "FAIL: round $round, numbers $from to $to again: '$out', not $n"; rc=1; break; }
done
timeout -k 1 10 "$L" stop box >/dev/null 2>&1
rm -rf "$d"
[ $rc = 0 ] && echo "pid_reuse: all good"
exit $rc
