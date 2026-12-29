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

# What an installation that was cut off (the app ended, the machine off) left
# behind: dpkg installs nothing more until told to go on, pacman's lock is a
# file that stays. (The others' go with them.)
lx_pkg_mend() {
  if command -v dpkg >/dev/null 2>&1 && [ -n "$(ls -A /var/lib/dpkg/updates 2>/dev/null)" ]; then
    lx_say "finishing an installation that was cut off"
    DEBIAN_FRONTEND=noninteractive dpkg --force-confdef --force-confold --configure -a >&2 </dev/null
    DEBIAN_FRONTEND=noninteractive apt-get -y -f install >&2 </dev/null
  elif [ -e /var/lib/pacman/db.lck ] && ! cat /proc/[0-9]*/comm 2>/dev/null | grep -qx pacman; then
    rm -f /var/lib/pacman/db.lck
  fi
  return 0
}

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
  lx_pkg_mend
  lx_pkg_ready
  if command -v pacman >/dev/null 2>&1; then
    lx_say "bringing the image up to date with its repositories (pacman -Syu)"
    # keyring first: packages signed by keys newer than the image's keyring
    # would otherwise fail verification mid-upgrade. It depends on pacman
    # alone, so updating it ahead of the rest is the one safe partial step.
    k=$(pacman -Qq archlinux-keyring archlinuxarm-keyring 2>/dev/null) || true
    # $k unquoted on purpose: zero, one or two package names
    pacman -Sy --noconfirm --needed $k && pacman -Su --noconfirm
  elif command -v apk >/dev/null 2>&1; then
    lx_say "fetching the package index (apk update)"; apk update || return 1
    # Chimera and Alpine's edge roll like the two around this: a program built
    # with a newer C++ library than the image has starts nowhere (Inkscape)
    if grep -qs '^ID=.*chimera' /etc/os-release || grep -qs '/edge/' /etc/apk/repositories; then
      lx_say "bringing the image up to date with its repositories (apk upgrade)"; apk upgrade
    fi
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
  lx_pkg_mend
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

# Ubuntu's firefox and thunderbird are only pointers to a snap, and there is no
# snapd to run one here. `apt install firefox` is to get the program: Mozilla's
# own repository, and for Thunderbird the Mozilla team's at Ubuntu. Their keys
# (35BA A0B3 ... DC63 15A3, 738B EB93 ... 9BE2 1867) are here and not fetched.
# Fails where there was nothing to do.
lx_no_snaps() {
  grep -q '^ID=ubuntu' /etc/os-release 2>/dev/null || return 1
  d=/etc/apt; k=$d/keyrings; c=$(sed -n 's/^VERSION_CODENAME=//p' /etc/os-release); new=1
  mkdir -p $k $d/sources.list.d $d/preferences.d
  if ! grep -rqs 'packages\.mozilla\.org' $d/sources.list $d/sources.list.d; then
    cat > $k/packages.mozilla.org.asc <<'KEY'
-----BEGIN PGP PUBLIC KEY BLOCK-----

xsBNBGCRt7MBCADkYJHHQQoL6tKrW/LbmfR9ljz7ib2aWno4JO3VKQvLwjyUMPpq
/SXXMOnx8jXwgWizpPxQYDRJ0SQXS9ULJ1hXRL/OgMnZAYvYDeV2jBnKsAIEdiG/
e1qm8P4W9qpWJc+hNq7FOT13RzGWRx57SdLWSXo0KeY38r9lvjjOmT/cuOcmjwlD
T9XYf/RSO+yJ/AsyMdAr+ZbDeQUd9HYJiPdI04lGaGM02MjDMnx+monc+y54t+Z+
ry1WtQdzoQt9dHlIPlV1tR+xV5DHHsejCZxu9TWzzSlL5wfBBeEz7R/OIzivGJpW
QdJzd+2QDXSRg9q2XYWP5ZVtSgjVVJjNlb6ZABEBAAHNVEFydGlmYWN0IFJlZ2lz
dHJ5IFJlcG9zaXRvcnkgU2lnbmVyIDxhcnRpZmFjdC1yZWdpc3RyeS1yZXBvc2l0
b3J5LXNpZ25lckBnb29nbGUuY29tPsLAjgQTAQoAOBYhBDW6oLM+nrOW9ZyoOMC6
XObcYxWjBQJgkbezAhsDBQsJCAcCBhUKCQgLAgQWAgMBAh4BAheAAAoJEMC6XObc
YxWj+igIAMFh6DrAYMeq9sbZ1ZG6oAMrinUheGQbEqe76nIDQNsZnhDwZ2wWqgVC
7DgOMqlhQmOmzm7M6Nzmq2dvPwq3xC2OeI9fQyzjT72deBTzLP7PJok9PJFOMdLf
ILSsUnmMsheQt4DUO0jYAX2KUuWOIXXJaZ319QyoRNBPYa5qz7qXS7wHLOY89IDq
fHt6Aud8ER5zhyOyhytcYMeaGC1g1IKWmgewnhEq02FantMJGlmmFi2eA0EPD02G
C3742QGqRxLwjWsm5/TpyuU24EYKRGCRm7QdVIo3ugFSetKrn0byOxWGBvtu4fH8
XWvZkRT+u+yzH1s5yFYBqc2JTrrJvRU=
=QnvN
-----END PGP PUBLIC KEY BLOCK-----
KEY
    echo "deb [signed-by=$k/packages.mozilla.org.asc] https://packages.mozilla.org/apt mozilla main" > $d/sources.list.d/mozilla.list
    printf 'Package: firefox*\nPin: origin packages.mozilla.org\nPin-Priority: 1001\n' > $d/preferences.d/mozilla
    new=0
  fi
  if [ "$c" != jammy ] && ! grep -rqs 'mozillateam' $d/sources.list $d/sources.list.d; then
    cat > $k/mozillateam.asc <<'KEY'
-----BEGIN PGP PUBLIC KEY BLOCK-----
Version: Hockeypuck 2.2
Comment: Hostname:

xsFNBGYov84BEADSrLhiWvqL3JJ3fTxjCGD4+viIUBS4eLSc7+Q7SyHm/wWfYNwT
EqEvMMM9brWQyC7xyE2JBlVk5/yYHkAQz3f8rbkv6ge3J8Z7G4ZwHziI45xJKJ0M
9SgJH24WlGxmbbFfK4SGFNlg9x1Z0m5liU3dUSfhvTQdmBNqwRCAjJLZSiS03IA0
56V9r3ACejwpNiXzOnTsALZC2viszGiI854kqhUhFIJ/cnWKSbAcg6cy3ZAsne6K
vxJVPsdEl12gxU6zENZ/4a4DV1HkxIHtpbh1qub1lhpGR41ZBXv+SQhwuMLFSNeu
UjAAClC/g1pJ0gzI0ko1vcQFv+Q486jYY/kv+k4szzcB++nLILmYmgzOH0NEqT57
XtdiBWhlb6oNfF/nYZAaToBU/QjtWXq3YImG2NiCUrCj9zAKHdGUsBU0FxN7HkVB
B8aF0VYwB0I2LRO4Af6Ry1cqMyCQnw3FVh0xw7Vz4gQ57acUYeAJpT68q8E2XcUx
riEP65/MBPoFlANLVMSrnsePEXmVzdysmXKnFVefeQ4E3dIDufXUIhrfmL1pMdTG
anhmDEjY7I3pQQQIaLpnNhhSDZKDSk9C/Ax/8gEUgnnmd6BwZxh8Q7oDXcm2tyeu
n2m9wCZI/eJI9P9G8ON8AkKvG4xFR+eqhowwzu7TLDr3feliG+UN+mJ8jwARAQAB
zR5MYXVuY2hwYWQgUFBBIGZvciBNb3ppbGxhIFRlYW3CwY4EEwEKADgWIQRzi+uT
IdGq7BPqk5GuvfSBm+IYZwUCZii/zgIbAwULCQgHAgYVCgkICwIEFgIDAQIeAQIX
gAAKCRCuvfSBm+IYZ38/D/46eEIyG7Gb65sxt3QnlIN0+90kUjz83QpCnIyALZDc
H2wPYBCMbyJFMG+rqVE8Yoh6WF0Rqy76LG+Y/xzO9eKIJGxVcSU75ifoq/M7pI1p
aiqA9T8QcFBmo83FFoPvnid67aqg/tFsHl+YF9rUxMZndGRE9Hk96lkH1Y2wHMEs
mAa582RELVEDDD2ellOPmQr69fRPa5IdJHkXjqGtoNQy5hAp49ofMLmeQ82d2OA+
kpzgiuSw8Nh1VrMZludcUArSQDCHoXuiPG/7Wn9Vy6fvKkTQK3mCW8i5HgCa0qxe
vOKlDMz4virEEADMBs79iIyM6w1xm8JOD4734sgii2MPcQgmAlbu5LyBM5FfuO0u
rTMvZM0btSWQX3nIsxQ3far9MJvUT4nebhTo59cED+1EjkD14mReTHwtWt1aye/b
I8Rvor15RFiB8Ku6c41YmNKarSCzJDs4VEfsos4oMieEqA98J4ZOX67IT++ortcB
uXmDJgvzGWEeyVOMoc/4oDJHNQjJg9XRGy8b/J3AVhk2BE/CD4lKhX3hWGbufrQz
E8ENWuT4m3igQnBmOsrGlBPYIOKZvczQxri01vcKY95dKXb1jtnR9yR+JKgEP388
1B/8dEohynhMnzEqR9TIMEEy9Y8RKZ+Jiy+/Lg2XGrChiLsouUetfMQww6BTK+++
pw==
=vDm6
-----END PGP PUBLIC KEY BLOCK-----
KEY
    echo "deb [signed-by=$k/mozillateam.asc] http://ppa.launchpadcontent.net/mozillateam/ppa/ubuntu $c main" > $d/sources.list.d/mozillateam.list
    # (nothing else from there)
    printf 'Package: *\nPin: release o=LP-PPA-mozillateam\nPin-Priority: -1\n\nPackage: thunderbird*\nPin: release o=LP-PPA-mozillateam\nPin-Priority: 1001\n' > $d/preferences.d/mozillateam
    new=0
  fi
  [ -s /etc/ssl/certs/ca-certificates.crt ] ||
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates >/dev/null 2>&1 ||
    { apt-get update >/dev/null 2>&1; DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates; }
  return $new
}
)SH";

// Prefix a guest script with the library, so it can call lx_pkg_*.
[[nodiscard]] inline std::string with_package_lib(std::string_view script) {
    std::string s{kPackageLib};
    s += script;
    return s;
}

}  // namespace lx::env
