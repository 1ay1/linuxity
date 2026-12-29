#!/bin/sh
# In a guest: a SIGTRAP somebody sent is a signal like any other, not one of
# ptrace's own stops. (Sent by a program to itself, it was lost.)
n=0
trap 'n=$((n+1))' TRAP
kill -TRAP $$
(kill -TRAP $$)
[ $n = 2 ] || { echo "FAIL caught $n of 2"; exit 1; }
trap - TRAP
ulimit -c 0
sh -c 'kill -TRAP $$; echo "FAIL it lives"'
r=$?
[ $r = 133 ] || { echo "FAIL ended with $r, not 133"; exit 1; }
echo "sigtrap: all good"
