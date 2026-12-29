#!/bin/sh
# In a guest: a name is what it is in the mount namespace of whoever asks,
# however often it was asked before and by whom (file_namespace.hpp keeps
# answers per namespace). The ctest mount_names; on Linux: unshare -Urm sh THIS
fail() { echo "FAIL $*"; exit 1; }
is() { [ "$2" = "$3" ] || fail "$1: '$2', not '$3'"; }
d=$(mktemp -d); cd "$d" || exit 1
mkdir a b at one two; echo one >one/f; echo two >two/f
ln -s ../one a/l; ln -s ../two b/l
mkfifo go back
# another namespace, where at is b, that says what it sees each time it is asked
unshare -m sh -c 'mount --bind b at || exit 1
  while read -r x <go; do [ "$x" = end ] && exit; echo "$(cat at/l/f) $(readlink at/l) $(cd at/l && pwd -P | sed "s|.*/||")" >back; done' &
ask() { echo x >go; read -r r <back; echo "$r"; }
mount --bind a at 2>/dev/null || fail "no mount"
for i in 1 2 3; do
  is "here, time $i" "$(cat at/l/f) $(readlink at/l)" "one ../one"
  is "there, time $i" "$(ask)" "two ../two two"
done
# the link is another
ln -sfn ../two a/l; is "a link that changed" "$(cat at/l/f)" two
ln -sfn ../one b/l; is "there too" "$(ask)" "one ../one one"
# a directory where the link was, and a link again
rm a/l; mkdir a/l; echo dir >a/l/f; is "a directory now" "$(cat at/l/f)" dir
rm -r a/l; mv b/l a/l; is "a link moved here" "$(cat at/l/f)" one
[ ! -e b/l ] || fail "it is still there"
# mounts come and go over it
mount --bind b at; is "covered" "$(ls at | wc -l | tr -d ' ')" 0
umount at; is "uncovered" "$(cat at/l/f)" one
mount -t tmpfs t at; mkdir at/l; echo new >at/l/f; is "a tmpfs" "$(cat at/l/f)" new
umount at; is "and gone" "$(cat at/l/f)" one
echo end >go; wait
cd /; umount "$d/at"; rm -r "$d"
echo "names: all good"
