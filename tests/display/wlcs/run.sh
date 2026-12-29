#!/bin/sh
# The compositor core under WLCS, the Wayland conformance suite: fetches it,
# patches it (wlcs.patch, see below), builds it and module.cpp, runs all of it,
# and compares what fails with `known`. Not part of ctest: it takes minutes to
# build and needs a network, GoogleTest, Boost's headers and libwayland-client.
#
#   sh tests/display/wlcs/run.sh [DIR]      (DIR: where to build, default build/wlcs)
#
# wlcs.patch changes the suite, not what it asks for: its helpers attached
# buffers to windows that had not been configured yet, which xdg-shell and
# layer-shell call an error (and which another of its tests wants refused); and
# two subsurface tests had the comparison of the surface on top the wrong way round.
set -e
here=$(cd "$(dirname "$0")" && pwd); top=$(cd "$here/../../.." && pwd)
dir=${1:-$top/build/wlcs}; commit=1f6863933c60de45c299422d56a51d8cfd5d11e0
mkdir -p "$dir/log"; cd "$dir"
if [ ! -d src ]; then
  git init -q src
  git -C src fetch -q --depth 1 https://github.com/canonical/wlcs "$commit"
  git -C src checkout -q FETCH_HEAD
  git -C src apply "$here/wlcs.patch"
fi
cmake -S src -B suite -DCMAKE_BUILD_TYPE=Release -DWLCS_BUILD_ASAN=OFF -DWLCS_BUILD_TSAN=OFF -DWLCS_BUILD_UBSAN=OFF \
  -DCMAKE_CXX_FLAGS="-Wno-error -include unistd.h -include cstring" ${BOOST:+-DBoost_INCLUDE_DIR="$BOOST"} >/dev/null
cmake --build suite --target wlcs --parallel
${CXX:-c++} -std=c++23 -O1 -g -fPIC -fno-rtti -shared -pthread -I"$top/src/display" -Isrc/include \
  "$here/module.cpp" "$top"/src/display/core/*.cpp "$top/src/display/protocol/protocol.cpp" -lwayland-client -o module.so
unset WAYLAND_DISPLAY DISPLAY
export XDG_RUNTIME_DIR=$dir/log
rm -f log/*
./suite/wlcs ./module.so --gtest_list_tests 2>/dev/null | sed 's/ *#.*//' | grep '^[^ ].*\.$' | sort -u |
  while read -r s; do timeout 120 ./suite/wlcs ./module.so --gtest_filter="$s*" >"log/$(echo "$s" | tr / _)log" 2>&1 || true; done
cat log/*log | sed -n 's/^\[ RUN      \] \([^ ]*\).*/\1/p' | sort -u >ran
cat log/*log | sed -n 's/^\[       OK \] \([^ ]*\).*/\1/p' | sort -u >ok
cat log/*log | sed -n 's/^\[  SKIPPED \] \([^ ]*\).*/\1/p' | sort -u >skipped
sort -u ok skipped | comm -23 ran - >failed
echo "passed $(wc -l <ok), failed $(wc -l <failed), not for us (no such protocol here) $(wc -l <skipped)"
sed 's/ *#.*//; /^$/d' "$here/known" | sort -u | comm -13 - failed >new
[ ! -s new ] || { echo "not known to fail:"; cat new; exit 1; }
