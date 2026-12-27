#!/bin/bash
# noexec.sh LINUXITY ROOT: a host that lets nobody execve() a guest's files,
# as Android does to an app's data. Programs, scripts and what they start run
# all the same, through linuxity-exec (host/exec_stub.hpp).
set -u
L=$(readlink -f "$1"); R=$2
here=$(dirname "$(readlink -f "$0")")
stub=$(dirname "$L")/exec-stub/liblinuxity_exec.so
[ -x "$stub" ] || { echo "no exec stub built"; exit 77; }
d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
cc -O1 "$here/noexec.c" -o "$d/noexec" || exit 77
interp=$(readelf -lW "$L" | sed -n 's/.*interpreter: \(.*\)]/\1/p')
jail() { timeout 30 "$d/noexec" "$(dirname "$L")" ${interp:+"$interp"} -- "$@"; }
jail "$L" --version > /dev/null 2>&1; [ $? = 77 ] && { echo "no landlock here"; exit 77; }
# the rule holds: without the stub nothing starts
if LINUXITY_EXEC_STUB= jail "$L" --root "$R" /bin/true > /dev/null 2>&1; then echo "FAIL the host still execs"; exit 1; fi
script='cd /root 2>/dev/null || cd /tmp
printf "echo plain \$0 \$1\n" > ns; printf "#!/bin/sh -e\necho bang \$1\n" > bang; chmod +x ns bang
./ns a; ./bang b; sh -c "echo \$0 \$#" name 1 2; ls -d /usr | cat; rm ns bang
readlink /proc/self/exe; tr "\0" " " < /proc/self/cmdline; echo; cat /proc/self/comm
grep -c linuxity /proc/self/maps
/nonexist; echo $?; /etc; echo $?; /etc/passwd; echo $?
for i in 1 2 3 4 5 6 7 8; do /bin/true & done; wait; echo done'
want=$("$L" --root "$R" /bin/sh -c "$script" 2>/dev/null)
[ "${want##*$'\n'}" = done ] || { echo "FAIL the script itself: $want"; exit 1; }
for mode in A=1 LINUXITY_NO_DSO_PATCH=1 LINUXITY_TEST_NO_SECCOMP=1; do
    got=$(export "$mode" LINUXITY_EXEC_STUB="$stub"; jail "$L" --root "$R" /bin/sh -c "$script" 2>/dev/null)
    [ "$got" = "$want" ] || { echo "FAIL with $mode:"; diff <(echo "$want") <(echo "$got"); exit 1; }
done
echo "noexec: all the same"
