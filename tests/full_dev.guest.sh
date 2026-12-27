#!/bin/sh
# In the guest: /dev/full as Linux has it, whether the host gives its own or not.
fail=0
ok() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got '$2', want '$3'"; fail=1; fi; }

ok "the node" "$(stat -c '%F %t:%T %a' /dev/full 2>&1)" "character special file 1:7 666"
ok "listed" "$(ls /dev | grep -cx full)" "1"
ok "reads zeros" "$(head -c 5000 /dev/full | od -An -tx1 | tr -d ' \n' | sed 's/0//g' | wc -c)" "1"
ok "reads all that was asked" "$(head -c 300000 /dev/full | wc -c)" "300000"
# (a shell's own words for a failed write differ: its status doesn't)
noroom() { ( "$@" ) 2>/dev/null; echo $?; }
w_full() { echo x > /dev/full; }
w_9() { echo x >&9; }
ok "a write has no room" "$(noroom w_full)" "1"
ok "dd through it" "$(dd if=/dev/zero of=/dev/full bs=1k count=1 2>&1 | grep -c 'No space left on device')" "1"
ok "open for both" "$(dd if=/dev/full of=/dev/null bs=4k count=3 iflag=fullblock 2>&1 | grep -c '^3+0 records out')" "1"
# a file next to it is still a file while the device is open
exec 9> /dev/full
echo kept > /tmp/full_dev.$$
ok "other writes go where they should" "$(cat /tmp/full_dev.$$)" "kept"
ok "the open one still has no room" "$(noroom w_9)" "1"
exec 9>&-
rm -f /tmp/full_dev.$$
ok "and again after it was closed" "$(noroom w_full)" "1"
# a node of mknod's with its numbers is the device too
if mknod /tmp/full_node.$$ c 1 7 2>/dev/null; then
    w_node() { echo x > /tmp/full_node.$$; }
    ok "mknod's twin" "$(noroom w_node)" "1"
    ok "mknod's twin, by dd" "$(dd if=/dev/zero of=/tmp/full_node.$$ bs=1k count=1 2>&1 | grep -c 'No space left on device')" "1"
    rm -f /tmp/full_node.$$
fi
# what a sandbox does with it: bwrap --dev binds the node into a /dev of its own
if command -v bwrap >/dev/null 2>&1; then
    ok "bwrap --dev" "$(bwrap --ro-bind / / --dev /dev sh -c 'stat -c %t:%T /dev/full; dd if=/dev/zero of=/dev/full bs=1k count=1 2>&1 | grep -c "No space"' 2>&1 | tr '\n' ' ')" "1:7 1 "
fi
exit $fail
