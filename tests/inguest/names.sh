#!/bin/bash
# names.sh LINUXITY ROOT UPPER: what a dynamically linked program is told
# about itself, and what the guest's root may do on a network of its own.
#
# linuxity starts a dynamic program through its loader, by the path it found
# it at. The program must still see the argv[0] its caller chose (a login
# shell is one whose name starts with "-"; `sh -c` prints it as $0), while
# comm and /proc/<pid>/exe name the file that runs. And in a network
# namespace of its own the guest's root administers it: loopback comes up.
# Each line of the guest's output is one fact; "ok" is the whole of it.
set -u
L=$1; R=$2; u=$3
d=$(mktemp -d)
cat > "$d/t.sh" <<'EOF'
fail() { echo "FAIL $*"; bad=1; }
bad=0
got=$(sh -c 'echo $0')
[ "$got" = sh ] || fail "sh -c \$0 is '$got', not 'sh'"
if command -v bash >/dev/null 2>&1; then
    got=$(bash -c 'exec -a -bash bash -c "shopt -q login_shell && echo login || echo plain; echo \$0"' | tr '\n' ' ')
    [ "$got" = "login -bash " ] || fail "a shell run as -bash says '$got'"
    got=$(bash -c 'exec -a other sleep 3 & p=$!; while [ "$(cat /proc/$p/comm)" = bash ]; do :; done
                   echo "$(cat /proc/$p/comm) $(tr "\0" " " < /proc/$p/cmdline)$(readlink /proc/$p/exe)"; kill $p')
    case $got in
        "sleep other 3 "*/sleep) ;;
        *) fail "a sleep run as 'other' reads '$got'" ;;
    esac
fi
# a script is named by its path, its interpreter by the #! line's
printf '#!/bin/sh\necho "$0"\n' > /tmp/names.script && chmod +x /tmp/names.script
got=$(/tmp/names.script)
[ "$got" = /tmp/names.script ] || fail "a script's \$0 is '$got'"
# (only where the host lets its users make namespaces: /fpc/netns says so)
if [ -e /fpc/netns ] && command -v unshare >/dev/null 2>&1 && command -v ip >/dev/null 2>&1; then
    got=$(unshare -n sh -c 'ip link set lo up 2>&1 && ip -o link show lo | grep -c LOWER_UP')
    [ "$got" = 1 ] || fail "loopback in a new network namespace: '$got'"
fi
[ $bad = 0 ] && echo ok
EOF
unshare -Un true 2>/dev/null && : > "$d/netns"
out=$("$L" --quiet --root "$R" --persist "$u" --bind "$d:/fpc" /bin/sh /fpc/t.sh 2>&1)
rm -rf "$d"
[ "$out" = ok ] && exit 0
echo "$out"
exit 1
