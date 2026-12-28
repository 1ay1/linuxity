// linuxity/env/gui.hpp
//
// What programs with windows need, by distro: the one place that knows.
//
// An image is made to be small. What a desktop's installer puts there long
// before the first program with a window is missing from it, and what is
// missing differs: no D-Bus daemon on Fedora and its kin (theirs is systemd's
// to start), no OpenGL ES library on RHEL 10 (GTK 4 ends without a word), no
// font, no Xwayland anywhere, on Oracle not even the repository with any of
// it. So an instance has this script as /run/linuxity/bin/linuxity-gui:
//
//   linuxity-gui ready           what is missing for any of them, installed;
//                                nothing to do is the common case, and quick
//   linuxity-gui xwayland        the X server, for linuxity-x11
//   linuxity-gui install NAME... programs, by the name most know them by
//
// Written on kPackageLib, and POSIX sh like it: bash, dash, busybox, BSD's.
#pragma once

#include "linuxity/env/packages.hpp"

#include <string>
#include <string_view>

namespace lx::env {

inline constexpr std::string_view kGuiScript = R"SH(
PATH=$PATH:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
has() { command -v "$1" >/dev/null 2>&1; }
os() { sed -n "s/^$1=//p" /etc/os-release /usr/lib/os-release 2>/dev/null | head -n 1 | tr -d '"'; }

if [ "$(id -u)" != 0 ]; then
  if has sudo; then exec sudo "$0" "$@"; elif has doas; then exec doas "$0" "$@"; fi
  lx_say "this installs packages, and there is no sudo or doas here: run it as root (lx -u root linuxity-gui $*)"
  exit 1
fi

# One package, whatever it is called here: the first name that installs. On a
# rolling distro first without bringing all of it up to date.
one() {
  for p in "$@"; do
    case $PM in
      pacman) i=0; while [ -e /var/lib/pacman/db.lck ] && [ $i -lt 180 ]; do sleep 1; i=$((i+1)); done
              pacman -S --noconfirm --needed "$p" 2>/dev/null && return 0 ;;
      apk) apk add --wait 180 "$p" && return 0 ;;
      apt) DEBIAN_FRONTEND=noninteractive apt-get -y -o DPkg::Lock::Timeout=180 install "$p" && return 0 ;;
      xbps) xbps-install -y "$p" 2>/dev/null && return 0 ;;
      emerge) emerge_one "$p" && return 0 ;;
      *) lx_pkg_install "$p" && return 0 ;;
    esac
  done
  [ -z "$fresh" ] || return 1
  # none: is what is known of the repositories too old, or are there more?
  fresh=1
  more_repos
  case $PM in emerge|dnf|zypper) ;; *) lx_pkg_sync || return 1 ;; esac
  one "$@"
}
fresh=
for m in pacman:pacman apk:apk apt-get:apt dnf:dnf microdnf:dnf zypper:zypper xbps-install:xbps emerge:emerge none:none; do
  PM=${m#*:}; has "${m%%:*}" && break
done

# RHEL's kin keep most programs with a window in EPEL.
more_repos() {
  [ "$PM" = dnf ] && ! ls /etc/yum.repos.d/*epel* >/dev/null 2>&1 || return 0
  case $(os ID) in
    ol) v=$(os VERSION_ID); lx_pkg_install "oracle-epel-release-el${v%%.*}" ;;
    rocky|almalinux|centos) lx_pkg_install epel-release ;;
    *) return 0 ;;
  esac >/dev/null 2>&1
  has crb && crb enable >/dev/null 2>&1
  return 0
}

# Gentoo: its own builds of what it can, the recipes fetched once.
emerge_one() {
  if [ ! -d /var/db/repos/gentoo/profiles ]; then
    lx_say "fetching Gentoo's recipes (once, about 50 MB)"
    emerge-webrsync -q || return 1
  fi
  [ -d /etc/portage/gnupg ] || getuto >/dev/null 2>&1
  # Its ready-built packages with windows are built for the desktop profile.
  # With the image's plain one hardly any fits, and what was built here
  # instead went on to 32-bit copies of every library.
  prof=$(readlink -f /etc/portage/make.profile)
  case $prof in */desktop*) ;; *) [ ! -d "$prof/desktop" ] || ln -sfn "$prof/desktop" /etc/portage/make.profile ;; esac
  FEATURES="-sandbox -usersandbox -ipc-sandbox -network-sandbox -pid-sandbox -mount-sandbox -userpriv binpkg-request-signature" \
    emerge --quiet --noreplace --getbinpkg --autounmask=y --autounmask-write=y --autounmask-continue=y --binpkg-respect-use=y --with-bdeps=n "$1"
}

lib() { ls /usr/lib/"$1" /usr/lib64/"$1" /usr/lib/*/"$1" /lib/"$1" >/dev/null 2>&1; }

ready() {
  # the session's bus: settings, single windows, file managers' volumes
  has dbus-daemon || one dbus-daemon dbus-1-daemon dbus sys-apps/dbus || bad="$bad dbus"
  # GTK 4 draws with OpenGL ES, and asks no package manager for it
  if lib 'libgtk-4.so.1' && ! lib 'libGLESv2.so.2'; then
    one libglvnd-gles libgles2 Mesa-libGLESv2-devel mesa-gles libglvnd media-libs/libglvnd || bad="$bad gles"
  fi
  # what keys mean: a program reads it here itself
  [ -d /usr/share/X11/xkb ] || one xkeyboard-config xkb-data x11-misc/xkeyboard-config || bad="$bad keyboards"
  [ -n "$(find /usr/share/fonts /usr/local/share/fonts -name '*.[to]tf' 2>/dev/null | head -n 1)" ] ||
    one fonts-dejavu-core font-dejavu ttf-dejavu dejavu-sans-fonts dejavu-fonts dejavu-fonts-ttf fonts-dejavu-ttf dejavu-fonts media-fonts/dejavu || bad="$bad fonts"
  [ -e /usr/share/icons/Adwaita/index.theme ] || one adwaita-icon-theme x11-themes/adwaita-icon-theme || bad="$bad icons"
  [ -z "$bad" ] || { lx_say "could not install:$bad"; return 1; }
}
bad=

xwayland() {
  has Xwayland && return 0
  case $PM in
    dnf) one xorg-x11-server-Xwayland ;;
    pacman) one xorg-xwayland ;;
    xbps) one xorg-server-xwayland ;;
    # (xdg-desktop-portal, which it brings, is built here, needs glib-mkenums
    # for that, and its recipe doesn't say so)
    emerge) one dev-util/glib-utils; one x11-base/xwayland ;;
    apk) one xwayland && one xkeyboard-config ;;
    *) one xwayland ;;
  esac
  has Xwayland
}

# Ubuntu's firefox is only a pointer to a snap, and there is no snapd to run
# one here. Mozilla has a repository of its own.
mozilla() {
  f=/etc/apt/keyrings/packages.mozilla.org.asc
  has gpg || one gpg gnupg
  mkdir -p /etc/apt/keyrings
  lx_say "Ubuntu has Firefox as a snap only: adding Mozilla's own repository"
  for get in "curl -fsSL -o $f" "wget -qO $f"; do
    has "${get%% *}" || { one ca-certificates; one "${get%% *}"; }
    $get https://packages.mozilla.org/apt/repo-signing-key.gpg && [ -s $f ] && break
  done
  [ -s $f ] || { rm -f $f; lx_say "could not fetch Mozilla's key: is there a network?"; return 1; }
  want=35BAA0B33E9EB396F59CA838C0BA5CE6DC6315A3
  # (gpg 2.4 looks at no key without a home to keep it in)
  g=$(mktemp -d) && GNUPGHOME=$g gpg -n -q --import --import-options import-show $f 2>/dev/null | grep -q "$want"; ok=$?
  rm -rf "$g"
  [ $ok = 0 ] ||
    { rm -f $f; lx_say "what came is not signed with Mozilla's key"; return 1; }
  echo "deb [signed-by=$f] https://packages.mozilla.org/apt mozilla main" > /etc/apt/sources.list.d/mozilla.list
  printf 'Package: firefox*\nPin: origin packages.mozilla.org\nPin-Priority: 1000\n' > /etc/apt/preferences.d/mozilla
  apt-get update && one firefox
}

install() {
  no=
  for n in "$@"; do
    case $n in
      firefox) case $(os ID) in
          ubuntu) mozilla ;;
          gentoo) one www-client/firefox-bin ;;
          *) one firefox firefox-esr MozillaFirefox ;;
        esac ;;
      libreoffice) one libreoffice libreoffice-fresh app-office/libreoffice-bin ;;
      pcmanfm) one pcmanfm thunar Thunar nautilus x11-misc/pcmanfm ;;
      geany) one geany dev-util/geany gnome-text-editor ;;
      gimp) one gimp media-gfx/gimp ;;
      inkscape) one inkscape media-gfx/inkscape ;;
      *) one "$n" ;;
    esac || no="$no $n"
    fresh=
  done
  ready
  [ -z "$no" ] || { lx_say "not to be had for $(os PRETTY_NAME):$no"; return 1; }
}

[ "$PM" != none ] || { lx_say "no package manager linuxity knows is in this image"; exit 3; }
exec </dev/null
case $1 in
  ready) ready ;;
  xwayland) xwayland ;;
  install) shift; install "$@" ;;
  *) echo "usage: linuxity-gui ready | xwayland | install NAME..." >&2; exit 2 ;;
esac
)SH";

[[nodiscard]] inline std::string gui_script() {
    std::string s{"#!/bin/sh\n"};
    s += kPackageLib;
    s += kGuiScript;
    return s;
}

}  // namespace lx::env
