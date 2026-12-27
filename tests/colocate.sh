#!/bin/bash
# colocate.sh LINUXITY ROOT: linuxity keeps a task in a run of stops on the
# supervisor's CPU for a while (runtime/linux/colocate.hpp). What must hold:
# the guest never sees it, a task that settles down to work has every CPU
# again, threads are never kept, and a mask the guest chose is the guest's.
set -u
L=$(readlink -f "$1"); R=$2
here=$(dirname "$(readlink -f "$0")")
full=$(grep Cpus_allowed_list /proc/self/status | cut -f2)
case $full in *[-,]*) ;; *) echo "one CPU to run on"; exit 77 ;; esac
first=${full%%[-,]*}
d=$(mktemp -d); trap 'kill $sup 2>/dev/null; rm -rf "$d"' EXIT
sup=
mkdir "$d/u" "$d/m"
fail=0
say() { echo "FAIL $*"; fail=1; }
run() { timeout 30 "$L" --quiet --root "$R" --persist "$d/u" --bind "$d/m:/mnt" "$@"; }
burst='i=0; while [ $i -lt 80 ]; do /bin/true; i=$((i+1)); done'
see='grep Cpus_allowed /proc/self/status; /bin/sh -c "grep Cpus_allowed_list /proc/self/status"; nproc 2>/dev/null'

# 1. the guest's view, in the middle of a run of forks, is what it is without
a=$(run /bin/sh -c "$burst; $see")
b=$(LINUXITY_NO_COLOCATE=1 run /bin/sh -c "$burst; $see")
[ -n "$a" ] && [ "$a" = "$b" ] || say "the guest's view differs: [$a] / [$b]"

# The masks the host has for every task below the supervisor.
kids() { local p; for p in $(pgrep -P "$1"); do echo "$p"; kids "$p"; done; }
masks() {
    local p t
    for p in $(kids "$1"); do
        for t in /proc/$p/task/*; do grep -s Cpus_allowed_list "$t/status" | cut -f2; done
    done | sort -u | tr '\n' ' '
}
# Start a guest that prints "burn" and then computes; give back what the host
# has for its tasks once it does.
burning() {
    : > "$d/out"
    "$L" --quiet --root "$R" --persist "$d/u" --bind "$d/m:/mnt" "$@" > "$d/out" 2>&1 &
    sup=$!
    local n
    for n in $(seq 200); do grep -q burn "$d/out" && break; sleep 0.02; done
    grep -q burn "$d/out" || { say "the guest never got to work: $(head -c 300 "$d/out")"; return; }
    sleep 0.1
    masks "$sup"
    kill "$sup" 2>/dev/null; wait "$sup" 2>/dev/null; sup=
}
spin='i=0; while [ $i -lt 100000000 ]; do i=$((i+1)); done'

# 2. kept on one CPU while it forks (said, not required: a busy machine
#    keeps nothing), and back on all of them once it computes
: > "$d/out"
"$L" --quiet --root "$R" --persist "$d/u" /bin/sh -c 'i=0; while [ $i -lt 3000 ]; do /bin/true; i=$((i+1)); done' > /dev/null 2>&1 &
sup=$!
held=no
for n in $(seq 100); do
    m=$(masks "$sup")
    case " $m" in *" $full "*) ;; "" | " ") ;; *) held=yes; break ;; esac
    kill -0 "$sup" 2>/dev/null || break
done
kill "$sup" 2>/dev/null; wait "$sup" 2>/dev/null; sup=
echo "kept beside the supervisor while forking: $held"
m=$(burning /bin/sh -c "$burst; echo burn; $spin")
[ "$m" = "$full " ] || say "a task at work is not on every CPU: [$m] (all: $full)"

# 3. a mask the guest chose stays, for the task and what it starts
if [ -x "$R/usr/bin/taskset" ]; then
    a=$(run /usr/bin/taskset -c "$first" /bin/sh -c "$burst; grep Cpus_allowed_list /proc/self/status | cut -f2; /bin/sh -c 'grep Cpus_allowed_list /proc/self/status | cut -f2'" | tr '\n' ' ')
    [ "$a" = "$first $first " ] || say "the guest's own mask: [$a], wanted $first twice"
    m=$(burning /usr/bin/taskset -c "$first" /bin/sh -c "$burst; echo burn; $spin")
    [ "$m" = "$first " ] || say "the guest's own mask, on the host: [$m], wanted $first"
fi

# 4. a process that forks and then makes threads: none of them is kept
if cc -O1 -static -pthread "$here/colocate.c" -o "$d/m/threads" 2>/dev/null; then
    m=$(burning /mnt/threads)
    [ "$m" = "$full " ] || say "threads are not on every CPU: [$m] (all: $full)"
else
    echo "no static cc: threads not tried"
fi
[ $fail = 0 ] && echo ok
exit $fail
