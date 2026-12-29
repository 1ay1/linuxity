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
os() { sed -n "s/^$1=//p" /etc/os-release /usr/lib/os-release 2>/dev/null | head -n 1 | tr -d "\"'"; }     # (Gentoo's are in single quotes)

if [ "$(id -u)" != 0 ]; then
  if has sudo; then exec sudo "$0" "$@"; elif has doas; then exec doas "$0" "$@"; fi
  lx_say "this installs packages, and there is no sudo or doas here: run it as root (lx -u root linuxity-gui $*)"
  exit 1
fi

# One package, whatever it is called here: the first name that installs. On a
# rolling distro first without bringing all of it up to date.
one() {
  for p in "$@"; do
    # (a name with a / is Gentoo's)
    case $PM:$p in emerge:*) ;; */*) continue ;; esac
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
  # (so that the user's own `apt install firefox` finds one)
  [ "$PM" != apt ] || ! lx_no_snaps || apt-get update || bad="$bad package-lists"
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

# (what an environment made before this was known has instead is an "upgrade"
# to a lower number)
no_snap() {
  ! lx_no_snaps || apt-get update || return 1
  DEBIAN_FRONTEND=noninteractive apt-get -y -o DPkg::Lock::Timeout=180 --allow-downgrades install "$1" || return 1
  case $(dpkg-query -W -f '${Version}' "$1") in *snap*) lx_say "only the snap of $1 is to be had"; return 1 ;; esac
}

# What a distro hasn't got (RHEL 10 and its kin have no GIMP, Inkscape or
# LibreOffice at all) Flathub has, for every one that has flatpak. It is
# started by its name like any other. $1: its id there, $2: that name.
flathub() {
  has flatpak || one flatpak sys-apps/flatpak || return 1
  lx_say "$(os PRETTY_NAME) has no $2: installing Flathub's"
  flatpak remote-add --system --if-not-exists flathub https://dl.flathub.org/repo/flathub.flatpakrepo &&
    flatpak install --system -y --noninteractive flathub "$1" || return 1
  # (openEuler's flatpak refuses the runtimes Flathub has now)
  if ! said=$(flatpak run --command=true "$1" 2>&1); then
    lx_say "Flathub's $2 can't be run by this distro's flatpak: $(printf '%s\n' "$said" | tail -n 1)"
    flatpak uninstall --system -y --noninteractive "$1" >/dev/null 2>&1
    return 1
  fi
  mkdir -p /usr/local/bin
  printf '#!/bin/sh\nexec flatpak run %s "$@"\n' "$1" > "/usr/local/bin/$2" && chmod 755 "/usr/local/bin/$2"
}

install() {
  no=
  for n in "$@"; do
    case $n in
      firefox) case $(os ID) in
          ubuntu) no_snap firefox ;;
          gentoo) one www-client/firefox-bin ;;
          *) one firefox firefox-esr MozillaFirefox ;;
        esac ;;
      thunderbird) case $(os ID)-$(os VERSION_CODENAME) in
          ubuntu-jammy) one thunderbird ;;
          ubuntu-*) no_snap thunderbird ;;
          gentoo*) one mail-client/thunderbird-bin ;;
          *) one thunderbird MozillaThunderbird ;;
        esac ;;
      libreoffice)
        { one libreoffice libreoffice-fresh app-office/libreoffice-bin || flathub org.libreoffice.LibreOffice libreoffice; } &&
          case $PM in zypper) for part in writer calc impress draw; do one "libreoffice-$part"; done ;; esac ;;   # (its own is the start window alone)
      pcmanfm) one pcmanfm thunar Thunar nautilus x11-misc/pcmanfm ;;
      geany) one geany dev-util/geany gnome-text-editor ;;
      gimp) one gimp media-gfx/gimp || flathub org.gimp.GIMP gimp ;;
      inkscape) one inkscape media-gfx/inkscape || flathub org.inkscape.Inkscape inkscape ;;
      *) one "$n" ;;
    esac || no="$no $n"
    fresh=
  done
  ready
  # (now, not when the first X11 program is opened: that one stood still for
  # as long as this takes, and did not open at all without a network)
  xwayland || lx_say "no Xwayland: programs that only know X11 will not open"
  [ -z "$no" ] || { lx_say "not to be had for $(os PRETTY_NAME):$no"; return 1; }
}

[ "$PM" != none ] || { lx_say "no package manager linuxity knows is in this image"; exit 3; }
exec </dev/null
lx_pkg_mend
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
