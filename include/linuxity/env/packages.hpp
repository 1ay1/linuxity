// linuxity/env/packages.hpp
//
// The one place that knows how to touch packages inside an image. Every
// script linuxity runs in a guest that installs or refreshes anything (the
// catalog's first-time setup, `user add`'s sudo) is prefixed with this
// library and calls it, so each distro's rules live here once.
//
// The rule that matters: an image is a snapshot, its repositories move on.
// On a rolling distro (Arch, Arch Linux ARM) a refreshed database is only
// consistent with a fully upgraded system, so "sync, then install one
// package" -- `pacman -Sy pkg` -- is a partial upgrade. It works until the
// repos bump a soname the image still links against (openssl 3 -> 4), and
// then the transaction refuses to break every installed package that needs
// the old one. lx_pkg_install on pacman therefore never installs without
// lx_pkg_sync, and lx_pkg_sync is the full upgrade, keyring first.
//
// POSIX sh: bash, dash and busybox. Nothing here exits; every function
// returns a status for the caller to decide on.
#pragma once

#include <string>
#include <string_view>

namespace lx::env {

inline constexpr std::string_view kPackageLib = R"SH(
# Nothing was booted here: package hooks that tell systemd to restart or
# reload something are told so, instead of failing on a bus that isn't there.
export SYSTEMD_OFFLINE=1
lx_say() { printf 'linuxity: %s\n' "$*" >&2; }
lx_offline() { lx_say "its packages could not be brought up to date (no network, or what is above); run \`$1\` to try again"; }

# The package manager can reach its repositories and trust what they sign.
lx_pkg_ready() {
  if command -v pacman >/dev/null 2>&1; then
    # the x86-64 bootstrap ships every mirror commented out; the geo mirror
    # serves x86-64 only, so an ARM image keeps its own list
    if [ "$(uname -m)" = x86_64 ] && ! grep -q '^Server' /etc/pacman.d/mirrorlist 2>/dev/null; then
      printf 'Server = https://geo.mirror.pkgbuild.com/$repo/os/$arch\n' >> /etc/pacman.d/mirrorlist
    fi
    # no keyring at all in a fresh image; --populate loads every keyring
    # package installed (archlinux, and archlinuxarm on ARM)
    if [ ! -s /etc/pacman.d/gnupg/pubring.gpg ] && [ ! -s /etc/pacman.d/gnupg/pubring.kbx ]; then
      lx_say "making the keyring packages are checked against (once)"
      pacman-key --init >/dev/null 2>&1 && pacman-key --populate >/dev/null 2>&1
    fi
    # several packages at a time, where the image still fetches one by one
    grep -q '^ParallelDownloads' /etc/pacman.conf 2>/dev/null ||
      sed -i 's/^#[[:space:]]*ParallelDownloads.*/ParallelDownloads = 8/' /etc/pacman.conf 2>/dev/null || true
  fi
  # Oracle's image knows its base repository alone, and that has next to
  # nothing anybody installs: no editor with a window, no xterm, no git
  if [ "$(sed -n 's/^ID=//p' /etc/os-release 2>/dev/null | tr -d '"')" = ol ] && [ ! -e /etc/yum.repos.d/linuxity-appstream.repo ] &&
      ! dnf -q repolist 2>/dev/null | grep -qi appstream; then
    v=$(sed -n 's/^VERSION_ID=//p' /etc/os-release | tr -d '"'); v=${v%%.*}
    printf '[ol%s_appstream]\nname=Oracle Linux %s Application Stream\nbaseurl=https://yum.oracle.com/repo/OracleLinux/OL%s/appstream/$basearch/\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-oracle\ngpgcheck=1\nenabled=1\n' \
      "$v" "$v" "$v" > /etc/yum.repos.d/linuxity-appstream.repo
  fi
  return 0
}

# Bring the image level with its repositories.
lx_pkg_sync() {
  lx_pkg_ready
  if command -v pacman >/dev/null 2>&1; then
    lx_say "bringing the image up to date with its repositories (pacman -Syu)"
    # keyring first: packages signed by keys newer than the image's keyring
    # would otherwise fail verification mid-upgrade. It depends on pacman
    # alone, so updating it ahead of the rest is the one safe partial step.
    k=$(pacman -Qq archlinux-keyring archlinuxarm-keyring 2>/dev/null) || true
    # $k unquoted on purpose: zero, one or two package names
    pacman -Sy --noconfirm --needed $k && pacman -Su --noconfirm
  elif command -v apk >/dev/null 2>&1; then lx_say "fetching the package index (apk update)"; apk update
  elif command -v apt-get >/dev/null 2>&1; then
    lx_say "fetching the package index (apt update)"
    # (descriptions in other languages are fetched when somebody asks apt to)
    apt-get update -o Acquire::Languages=none
  elif command -v dnf >/dev/null 2>&1; then dnf makecache -q
  elif command -v microdnf >/dev/null 2>&1; then microdnf makecache
  elif command -v zypper >/dev/null 2>&1; then zypper -n -q refresh
  elif command -v xbps-install >/dev/null 2>&1; then
    # Void rolls: the image is a snapshot of it, and its repositories only
    # promise that what is installed together is what they hold today. xbps
    # itself first (it installs nothing else while a newer one is out).
    lx_say "bringing the image up to date with its repositories (xbps-install -Su)"
    xbps-install -Suy xbps && xbps-install -Suy
  else lx_say "no package manager linuxity knows is in this image"; return 1
  fi
}

# Install packages the way this distro supports.
lx_pkg_install() {
  if command -v pacman >/dev/null 2>&1; then
    lx_pkg_sync && pacman -S --noconfirm --needed "$@"
  elif command -v apk >/dev/null 2>&1; then apk add --no-cache "$@"
  elif command -v apt-get >/dev/null 2>&1; then
    # a stable release resolves against any index; refresh only if the
    # image's is missing or names versions the mirror has dropped
    DEBIAN_FRONTEND=noninteractive apt-get install -y "$@" ||
      { apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y "$@"; }
  elif command -v dnf >/dev/null 2>&1; then lx_pkg_ready; dnf install -y "$@"
  elif command -v microdnf >/dev/null 2>&1; then microdnf install -y "$@"
  elif command -v zypper >/dev/null 2>&1; then zypper -n install "$@"
  elif command -v xbps-install >/dev/null 2>&1; then
    # (as on Arch: never against a database newer than what is installed)
    need=
    for p in "$@"; do xbps-query "$p" >/dev/null 2>&1 || need="$need $p"; done
    [ -n "$need" ] || return 0
    # $need unquoted on purpose: the names of what is missing
    xbps-install -y $need 2>/dev/null || { lx_pkg_sync && xbps-install -y $need; }
  elif command -v emerge >/dev/null 2>&1; then
    # built from source, from a tree of recipes the image comes without
    # (fetching it is 50 MB, and building anything minutes: asked for, not done unasked)
    [ -d /var/db/repos/gentoo/profiles ] || { lx_say "Gentoo's recipes are not here yet: \`emerge-webrsync\`, then \`emerge $*\`"; return 1; }
    emerge --quiet --noreplace "$@"
  else lx_say "no package manager linuxity knows is in this image"; return 1
  fi
}
)SH";

// Prefix a guest script with the library, so it can call lx_pkg_*.
[[nodiscard]] inline std::string with_package_lib(std::string_view script) {
    std::string s{kPackageLib};
    s += script;
    return s;
}

}  // namespace lx::env
