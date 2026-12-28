// linuxity/env/catalog.hpp
//
// The images `linuxity new` knows. A release is pinned, with the checksum its
// publisher lists, so that it is reproducible and verified: bump the entries
// to move on. What has no release to pin (a rolling distribution, an image
// its publisher rebuilds every day) is taken as it is today, and checked
// against the checksum published beside it.
//
// Where a distribution publishes a root filesystem itself, that is the
// image (Alpine, Ubuntu, Arch, Fedora, openSUSE, Kali, Void, Chimera, Gentoo).
// The others (Debian, Rocky, AlmaLinux, CentOS Stream, Oracle, Devuan,
// openEuler, openSUSE Leap, Alpine's edge) publish none that unpacks as it
// is (a disk image, or a container image in layers): theirs are the builds
// of images.linuxcontainers.org, made from the distributions' own packages
// every day.
// Anything else comes in with `linuxity new ROOTFS.tar.gz|DIR NAME`.
#pragma once

#include "linuxity/env/json.hpp"

#include <cctype>
#include <string>
#include <string_view>
#include <vector>

namespace lx::env {

struct Image {
    std::string_view distro;        // what you type: "ubuntu"
    std::string_view version;       // "24.04"
    std::string_view arch;          // "aarch64" | "x86_64"
    std::string_view title;         // "Ubuntu 24.04 LTS"
    std::string_view url;
    std::string_view algo;          // "sha256" | "md5"
    std::string_view checksum;      // hex; empty = fetch checksum_url
    std::string_view checksum_url;  // a "<hex>  <file>" file next to the image
    std::string_view strip;         // top directory inside the tarball
    std::string_view setup;         // sh run as root once it's unpacked
    int size_mb;                    // download size, roughly
    std::string_view note;
    // An image whose address changes with every build (a rolling one, or one
    // rebuilt daily): `index` is a text file its publisher keeps, and the
    // line of it with `pick` in it names the build. That name is put where
    // `url` and `checksum_url` say "{}" (see pick_build).
    std::string_view index{};
    std::string_view pick{};
};

#if defined(__aarch64__)
inline constexpr std::string_view kHostArch = "aarch64";
#else
inline constexpr std::string_view kHostArch = "x86_64";
#endif

// Each setup runs with env/packages.hpp's library in front of it
// (with_package_lib), and ends with lx_pkg_sync: the minimal images ship
// WITHOUT a package index, so the first thing anyone types -- `apk add git`,
// `apt install git`, `pacman -S git` -- answered "no such package" / "Unable
// to locate package" / "database file does not exist". Sync while setting up;
// offline, say how to do it later instead of failing the whole `new`.
// Nothing is silenced: this is the long part of making an environment, and
// what the package manager says is how far along it is. $LX_WITH: packages
// the rest of the making wants (sudo, for a user), in the same transaction
// rather than a second run of the package manager.
inline constexpr std::string_view kAlpineSetup =
    "lx_pkg_sync || lx_offline 'apk update'\n"
    "[ -z \"$LX_WITH\" ] || apk add $LX_WITH || true";
inline constexpr std::string_view kUbuntuSetup =
    // debconf's default Dialog frontend isn't in the base image (nor is
    // Readline's perl module), so every install printed "unable to
    // initialize frontend" twice before falling back to Teletype; and
    // without apt-utils every install noted it was "delaying package
    // configuration". Pick the frontend that exists, install the helper.
    // man-db would rebuild its index of every page after every install, the
    // slowest step of each: off, as container images have it (`man` reads the
    // pages themselves; `mandb` builds the index for apropos on request).
    "printf '%s\\n' 'debconf debconf/frontend select Teletype' 'man-db man-db/auto-update boolean false' | debconf-set-selections 2>/dev/null; "
    // ubuntu-base is "minimized": dpkg skips /usr/share/man and doc, and
    // /usr/bin/man is a stub that only says so. Every package install then
    // warns "skip creation of /usr/share/man/..." and `man` doesn't work.
    // An environment is for people: keep the pages, restore the real man.
    "rm -f /etc/dpkg/dpkg.cfg.d/excludes; "
    "if dpkg-divert --list /usr/bin/man | grep -q .; then rm -f /usr/bin/man; "
    "dpkg-divert --quiet --local --rename --remove /usr/bin/man; fi; "
    // (no fsync per unpacked file while setting up: cut short, the setup is
    // run again, and that is a third of an install's time on a phone)
    "{ lx_pkg_sync && lx_say 'installing apt-utils and man-db' && "
    "DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "
    "-o Dpkg::Options::=--force-unsafe-io -o Dpkg::Use-Pty=0 apt-utils man-db ca-certificates $LX_WITH && "
    "{ ! lx_no_snaps || lx_pkg_sync; }; } || "
    "lx_offline 'apt update'";

// Arch (and Arch Linux ARM): lx_pkg_sync sets the mirror and keyring, then
// upgrades the whole image -- a rolling distro's synced database is only
// valid against an upgraded system. pacman's output stays visible: it can
// be a sizeable download. First out go the kernel, its firmware and the
// initramfs tools of the ARM image, which is made for a board that boots:
// most of that download, and minutes of building an initramfs nobody loads.
inline constexpr std::string_view kPacmanSetup =
    "k=$(pacman -Qq 2>/dev/null | grep -E '^(linux-(aarch64|firmware.*)|mkinitcpio.*)$') || true\n"
    "[ -z \"$k\" ] || { lx_say 'removing the kernel and firmware of the image (nothing boots here)'; pacman -Rns --noconfirm $k >/dev/null 2>&1 || true; }\n"
    "{ lx_pkg_sync && { [ -z \"$LX_WITH\" ] || pacman -S --noconfirm --needed $LX_WITH; }; } || lx_offline 'pacman -Syu'";

// Chimera: Alpine's package manager, but no sudo anywhere in its
// repositories (it has doas), and the smallest image has no useradd.
inline constexpr std::string_view kChimeraSetup =
    "lx_pkg_sync || lx_offline 'apk update'\n"
    "[ -z \"$LX_WITH\" ] || apk add opendoas shadow || true";
// dnf and zypper fetch what they need to know when first asked to install
// something: no index to fetch ahead (Fedora's is 80 MB), only what the rest
// of the making wants.
inline constexpr std::string_view kOnDemandSetup =
    "[ -z \"$LX_WITH\" ] || lx_pkg_install $LX_WITH || lx_offline \"install $LX_WITH\"\n"
    // (Fedora and RHEL have a session bus only systemd can start, and RHEL 10
    // a GTK that ends without this library: small, and no program says so)
    "command -v dnf >/dev/null 2>&1 || exit 0\n"
    "command -v dbus-daemon >/dev/null 2>&1 || lx_pkg_install dbus-daemon || true\n"
    "ls /usr/lib64/libGLESv2.so.2 >/dev/null 2>&1 || lx_pkg_install libglvnd-gles || true";
// Void: an index to fetch, and xbps itself first when the repository has a
// newer one (it refuses to install anything else before that).
inline constexpr std::string_view kVoidSetup =
    "{ lx_pkg_sync && { [ -z \"$LX_WITH\" ] || lx_pkg_install $LX_WITH; }; } || lx_offline 'xbps-install -S'";
// Gentoo: its packages are built from a tree of recipes that is not in the
// image, and fetching it is 100 MB and minutes: said, not done.
inline constexpr std::string_view kGentooSetup =
    "lx_say 'Gentoo builds its packages from source: fetch the recipes with `emerge-webrsync` (about 50 MB) before the first `emerge`'";

inline constexpr Image kImages[] = {
    // ---- Alpine ----
    {"alpine", "3.24", "aarch64", "Alpine Linux 3.24",
     "https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/aarch64/alpine-minirootfs-3.24.4-aarch64.tar.gz",
     "sha256", "4b14c18f7e90a063b61462ea1462a5732c154bf6adad594974fe6487cd98a8de", "", "", kAlpineSetup, 4,
     "tiny and fast; musl, apk"},
    {"alpine", "3.24", "x86_64", "Alpine Linux 3.24",
     "https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/x86_64/alpine-minirootfs-3.24.4-x86_64.tar.gz",
     "sha256", "cdaa38cb8de3537967ee5b6c9b6cd00cc962da2b018e6eea48696bb274923012", "", "", kAlpineSetup, 4,
     "tiny and fast; musl, apk"},
    {"alpine", "edge", "aarch64", "Alpine Linux edge",
     "https://images.linuxcontainers.org{}rootfs.tar.xz", "sha256", "", "https://images.linuxcontainers.org{}SHA256SUMS", "", kAlpineSetup, 3,
     "Alpine's rolling branch: the newest of everything", "https://images.linuxcontainers.org/meta/1.0/index-system", "alpine;edge;arm64;default;"},
    {"alpine", "edge", "x86_64", "Alpine Linux edge",
     "https://images.linuxcontainers.org{}rootfs.tar.xz", "sha256", "", "https://images.linuxcontainers.org{}SHA256SUMS", "", kAlpineSetup, 3,
     "Alpine's rolling branch: the newest of everything", "https://images.linuxcontainers.org/meta/1.0/index-system", "alpine;edge;amd64;default;"},
    // ---- Ubuntu ----
    {"ubuntu", "24.04", "aarch64", "Ubuntu 24.04 LTS",
     "https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/ubuntu-base-24.04.5-base-arm64.tar.gz",
     "sha256", "a91d5a93010193712d346d761372b7c9db6dfcf093893161c64ca107f05914f2", "", "", kUbuntuSetup, 30,
     "the familiar one; glibc, apt"},
    {"ubuntu", "24.04", "x86_64", "Ubuntu 24.04 LTS",
     "https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/ubuntu-base-24.04.5-base-amd64.tar.gz",
     "sha256", "e77b6f10c2590cef872b33ee9f635a0e3fd1f57fb074c0e52b5c7f56147a0c86", "", "", kUbuntuSetup, 30,
     "the familiar one; glibc, apt"},
    {"ubuntu", "26.04", "aarch64", "Ubuntu 26.04 LTS",
     "https://cdimage.ubuntu.com/ubuntu-base/releases/26.04/release/ubuntu-base-26.04.1-base-arm64.tar.gz",
     "sha256", "5a1906794ced63a71a8119c3f211ef5f0bbe0a243001b4bbd41fdf80c5b219fd", "", "", kUbuntuSetup, 33,
     "the newest long-term release"},
    {"ubuntu", "26.04", "x86_64", "Ubuntu 26.04 LTS",
     "https://cdimage.ubuntu.com/ubuntu-base/releases/26.04/release/ubuntu-base-26.04.1-base-amd64.tar.gz",
     "sha256", "a496a960472ce474a59590b8987d3a1135d3cbef1991f3b1abe8cacfea8bf85a", "", "", kUbuntuSetup, 33,
     "the newest long-term release"},
    {"ubuntu", "22.04", "aarch64", "Ubuntu 22.04 LTS",
     "https://cdimage.ubuntu.com/ubuntu-base/releases/22.04/release/ubuntu-base-22.04.5-base-arm64.tar.gz",
     "sha256", "075d4abd2817a5023ab0a82f5cb314c5ec0aa64a9c0b40fd3154ca3bfdae979f", "", "", kUbuntuSetup, 26,
     "for software that wants the older one"},
    {"ubuntu", "22.04", "x86_64", "Ubuntu 22.04 LTS",
     "https://cdimage.ubuntu.com/ubuntu-base/releases/22.04/release/ubuntu-base-22.04.5-base-amd64.tar.gz",
     "sha256", "242cd8898b33ea806ef5f13b1076ed7c76f9f989d18384452f7166692438ff1a", "", "", kUbuntuSetup, 28,
     "for software that wants the older one"},
    // ---- Debian and its kin ----
    {"debian", "13", "aarch64", "Debian 13 (trixie)",
     "https://images.linuxcontainers.org{}rootfs.tar.xz", "sha256", "", "https://images.linuxcontainers.org{}SHA256SUMS", "", kUbuntuSetup, 86,
     "the stable one; glibc, apt", "https://images.linuxcontainers.org/meta/1.0/index-system", "debian;trixie;arm64;default;"},
    {"debian", "13", "x86_64", "Debian 13 (trixie)",
     "https://images.linuxcontainers.org{}rootfs.tar.xz", "sha256", "", "https://images.linuxcontainers.org{}SHA256SUMS", "", kUbuntuSetup, 88,
     "the stable one; glibc, apt", "https://images.linuxcontainers.org/meta/1.0/index-system", "debian;trixie;amd64;default;"},
    {"debian", "12", "aarch64", "Debian 12 (bookworm)",
     "https://images.linuxcontainers.org{}rootfs.tar.xz", "sha256", "", "https://images.linuxcontainers.org{}SHA256SUMS", "", kUbuntuSetup, 90,
     "the stable before it", "https://images.linuxcontainers.org/meta/1.0/index-system", "debian;bookworm;arm64;default;"},
    {"debian", "12", "x86_64", "Debian 12 (bookworm)",
     "https://images.linuxcontainers.org{}rootfs.tar.xz", "sha256", "", "https://images.linuxcontainers.org{}SHA256SUMS", "", kUbuntuSetup, 94,
     "the stable before it", "https://images.linuxcontainers.org/meta/1.0/index-system", "debian;bookworm;amd64;default;"},
    {"devuan", "6", "aarch64", "Devuan 6 (excalibur)",
     "https://images.linuxcontainers.org{}rootfs.tar.xz", "sha256", "", "https://images.linuxcontainers.org{}SHA256SUMS", "", kUbuntuSetup, 78,
     "Debian without systemd; apt", "https://images.linuxcontainers.org/meta/1.0/index-system", "devuan;excalibur;arm64;default;"},
    {"devuan", "6", "x86_64", "Devuan 6 (excalibur)",
     "https://images.linuxcontainers.org{}rootfs.tar.xz", "sha256", "", "https://images.linuxcontainers.org{}SHA256SUMS", "", kUbuntuSetup, 80,
     "Debian without systemd; apt", "https://images.linuxcontainers.org/meta/1.0/index-system", "devuan;excalibur;amd64;default;"},
    // ---- Arch ----
    {"arch", "latest", "aarch64", "Arch Linux ARM",
     "https://fl.us.mirror.archlinuxarm.org/os/ArchLinuxARM-aarch64-latest.tar.gz",
     "md5", "", "https://fl.us.mirror.archlinuxarm.org/os/ArchLinuxARM-aarch64-latest.tar.gz.md5",
     "", kPacmanSetup, 830, "rolling release; pacman. A large download"},
    {"arch", "2026.11.01", "x86_64", "Arch Linux",
     "https://archive.archlinux.org/iso/2026.11.01/archlinux-bootstrap-2026.11.01-x86_64.tar.zst",
     "sha256", "655bc99849b80859173fa39338a6c910185e952173f6a1a61526cfa34ab8339c", "", "root.x86_64",
     kPacmanSetup, 150, "rolling release; pacman. Needs zstd to unpack"},
    // ---- Fedora and the Enterprise Linux family ----
    {"fedora", "45", "aarch64", "Fedora 45",
     "https://dl.fedoraproject.org/pub/fedora/linux/releases/45/Container/aarch64/images/Fedora-WSL-Base-45-1.4.aarch64.wsl",
     "sha256", "9a25779562113c10ce8f480857217d52f6a386cee2301752d2a34a320e8fd35c", "", "", kOnDemandSetup, 149,
     "new software, half-yearly; dnf"},
    {"fedora", "45", "x86_64", "Fedora 45",
     "https://dl.fedoraproject.org/pub/fedora/linux/releases/45/Container/x86_64/images/Fedora-WSL-Base-45-1.4.x86_64.wsl",
     "sha256", "d20e476140d4cb121b85b1ad2b8fd6bf9fc2750140a7212ad4051ae3c6bd1e23", "", "", kOnDemandSetup, 163,
     "new software, half-yearly; dnf"},
    {"rocky", "10", "aarch64", "Rocky Linux 10",
     "https://images.linuxcontainers.org{}rootfs.tar.xz", "sha256", "", "https://images.linuxcontainers.org{}SHA256SUMS", "", kOnDemandSetup, 80,
     "Enterprise Linux, rebuilt; dnf", "https://images.linuxcontainers.org/meta/1.0/index-system", "rockylinux;10;arm64;default;"},
    {"rocky", "10", "x86_64", "Rocky Linux 10",
     "https://images.linuxcontainers.org{}rootfs.tar.xz", "sha256", "", "https://images.linuxcontainers.org{}SHA256SUMS", "", kOnDemandSetup, 84,
     "Enterprise Linux, rebuilt; dnf", "https://images.linuxcontainers.org/meta/1.0/index-system", "rockylinux;10;amd64;default;"},
    {"rocky", "9", "aarch64", "Rocky Linux 9",
     "https://images.linuxcontainers.org{}rootfs.tar.xz", "sha256", "", "https://images.linuxcontainers.org{}SHA256SUMS", "", kOnDemandSetup, 98,
     "the Enterprise Linux before it", "https://images.linuxcontainers.org/meta/1.0/index-system", "rockylinux;9;arm64;default;"},
    {"rocky", "9", "x86_64", "Rocky Linux 9",
     "https://images.linuxcontainers.org{}rootfs.tar.xz", "sha256", "", "https://images.linuxcontainers.org{}SHA256SUMS", "", kOnDemandSetup, 101,
     "the Enterprise Linux before it", "https://images.linuxcontainers.org/meta/1.0/index-system", "rockylinux;9;amd64;default;"},
    {"almalinux", "10", "aarch64", "AlmaLinux 10",
     "https://images.linuxcontainers.org{}rootfs.tar.xz", "sha256", "", "https://images.linuxcontainers.org{}SHA256SUMS", "", kOnDemandSetup, 77,
     "Enterprise Linux, rebuilt; dnf", "https://images.linuxcontainers.org/meta/1.0/index-system", "almalinux;10;arm64;default;"},
    {"almalinux", "10", "x86_64", "AlmaLinux 10",
     "https://images.linuxcontainers.org{}rootfs.tar.xz", "sha256", "", "https://images.linuxcontainers.org{}SHA256SUMS", "", kOnDemandSetup, 81,
     "Enterprise Linux, rebuilt; dnf", "https://images.linuxcontainers.org/meta/1.0/index-system", "almalinux;10;amd64;default;"},
    {"almalinux", "9", "aarch64", "AlmaLinux 9",
     "https://images.linuxcontainers.org{}rootfs.tar.xz", "sha256", "", "https://images.linuxcontainers.org{}SHA256SUMS", "", kOnDemandSetup, 99,
     "the Enterprise Linux before it", "https://images.linuxcontainers.org/meta/1.0/index-system", "almalinux;9;arm64;default;"},
    {"almalinux", "9", "x86_64", "AlmaLinux 9",
     "https://images.linuxcontainers.org{}rootfs.tar.xz", "sha256", "", "https://images.linuxcontainers.org{}SHA256SUMS", "", kOnDemandSetup, 102,
     "the Enterprise Linux before it", "https://images.linuxcontainers.org/meta/1.0/index-system", "almalinux;9;amd64;default;"},
    {"centos", "10", "aarch64", "CentOS Stream 10",
     "https://images.linuxcontainers.org{}rootfs.tar.xz", "sha256", "", "https://images.linuxcontainers.org{}SHA256SUMS", "", kOnDemandSetup, 76,
     "what the next Enterprise Linux is made from; dnf", "https://images.linuxcontainers.org/meta/1.0/index-system", "centos;10-Stream;arm64;default;"},
    {"centos", "10", "x86_64", "CentOS Stream 10",
     "https://images.linuxcontainers.org{}rootfs.tar.xz", "sha256", "", "https://images.linuxcontainers.org{}SHA256SUMS", "", kOnDemandSetup, 84,
     "what the next Enterprise Linux is made from; dnf", "https://images.linuxcontainers.org/meta/1.0/index-system", "centos;10-Stream;amd64;default;"},
    {"oracle", "10", "aarch64", "Oracle Linux 10",
     "https://images.linuxcontainers.org{}rootfs.tar.xz", "sha256", "", "https://images.linuxcontainers.org{}SHA256SUMS", "", kOnDemandSetup, 77,
     "Oracle's Enterprise Linux; dnf", "https://images.linuxcontainers.org/meta/1.0/index-system", "oracle;10;arm64;default;"},
    {"oracle", "10", "x86_64", "Oracle Linux 10",
     "https://images.linuxcontainers.org{}rootfs.tar.xz", "sha256", "", "https://images.linuxcontainers.org{}SHA256SUMS", "", kOnDemandSetup, 81,
     "Oracle's Enterprise Linux; dnf", "https://images.linuxcontainers.org/meta/1.0/index-system", "oracle;10;amd64;default;"},
    {"openeuler", "24.03", "aarch64", "openEuler 24.03 LTS",
     "https://images.linuxcontainers.org{}rootfs.tar.xz", "sha256", "", "https://images.linuxcontainers.org{}SHA256SUMS", "", kOnDemandSetup, 116,
     "Huawei's server distribution; dnf", "https://images.linuxcontainers.org/meta/1.0/index-system", "openeuler;24.03;arm64;default;"},
    {"openeuler", "24.03", "x86_64", "openEuler 24.03 LTS",
     "https://images.linuxcontainers.org{}rootfs.tar.xz", "sha256", "", "https://images.linuxcontainers.org{}SHA256SUMS", "", kOnDemandSetup, 122,
     "Huawei's server distribution; dnf", "https://images.linuxcontainers.org/meta/1.0/index-system", "openeuler;24.03;amd64;default;"},
    // ---- openSUSE ----
    {"opensuse", "tumbleweed", "aarch64", "openSUSE Tumbleweed",
     "https://download.opensuse.org/ports/aarch64/tumbleweed/appliances/opensuse-tumbleweed-image.aarch64-lxc.tar.xz",
     "sha256", "", "https://download.opensuse.org/ports/aarch64/tumbleweed/appliances/opensuse-tumbleweed-image.aarch64-lxc.tar.xz.sha256", "", kOnDemandSetup, 33,
     "rolling release; zypper"},
    {"opensuse", "tumbleweed", "x86_64", "openSUSE Tumbleweed",
     "https://download.opensuse.org/tumbleweed/appliances/opensuse-tumbleweed-image.x86_64-lxc.tar.xz",
     "sha256", "", "https://download.opensuse.org/tumbleweed/appliances/opensuse-tumbleweed-image.x86_64-lxc.tar.xz.sha256", "", kOnDemandSetup, 36,
     "rolling release; zypper"},
    {"opensuse", "16.0", "aarch64", "openSUSE Leap 16.0",
     "https://images.linuxcontainers.org{}rootfs.tar.xz", "sha256", "", "https://images.linuxcontainers.org{}SHA256SUMS", "", kOnDemandSetup, 37,
     "the release with fixed versions; zypper", "https://images.linuxcontainers.org/meta/1.0/index-system", "opensuse;16.0;arm64;default;"},
    {"opensuse", "16.0", "x86_64", "openSUSE Leap 16.0",
     "https://images.linuxcontainers.org{}rootfs.tar.xz", "sha256", "", "https://images.linuxcontainers.org{}SHA256SUMS", "", kOnDemandSetup, 42,
     "the release with fixed versions; zypper", "https://images.linuxcontainers.org/meta/1.0/index-system", "opensuse;16.0;amd64;default;"},
    // ---- the independent ones ----
    {"kali", "rolling", "aarch64", "Kali Linux",
     "https://kali.download/nethunter-images/current/rootfs/kali-nethunter-rootfs-minimal-arm64.tar.xz",
     "sha256", "", "https://kali.download/nethunter-images/current/rootfs/SHA256SUMS", "kali-arm64", kUbuntuSetup, 120,
     "security tools, rolling; apt. The minimal image: add tools with apt"},
    {"kali", "rolling", "x86_64", "Kali Linux",
     "https://kali.download/nethunter-images/current/rootfs/kali-nethunter-rootfs-minimal-amd64.tar.xz",
     "sha256", "", "https://kali.download/nethunter-images/current/rootfs/SHA256SUMS", "kali-amd64", kUbuntuSetup, 127,
     "security tools, rolling; apt. The minimal image: add tools with apt"},
    {"void", "glibc", "aarch64", "Void Linux",
     "https://repo-default.voidlinux.org/live/20250202/void-aarch64-ROOTFS-20250202.tar.xz",
     "sha256", "01a30f17ae06d4d5b322cd579ca971bc479e02cc284ec1e5a4255bea6bac3ce6", "", "", kVoidSetup, 43,
     "rolling, lean, no systemd; xbps"},
    {"void", "glibc", "x86_64", "Void Linux",
     "https://repo-default.voidlinux.org/live/20250202/void-x86_64-ROOTFS-20250202.tar.xz",
     "sha256", "3f48e6673ac5907a897d913c97eb96edbfb230162731b4016562c51b3b8f1876", "", "", kVoidSetup, 47,
     "rolling, lean, no systemd; xbps"},
    {"void", "musl", "aarch64", "Void Linux (musl)",
     "https://repo-default.voidlinux.org/live/20250202/void-aarch64-musl-ROOTFS-20250202.tar.xz",
     "sha256", "8f66e05401a953d151b3e82d132437840e0b24a51edff27f13202c9010dfa27d", "", "", kVoidSetup, 34,
     "Void on musl instead of glibc"},
    {"void", "musl", "x86_64", "Void Linux (musl)",
     "https://repo-default.voidlinux.org/live/20250202/void-x86_64-musl-ROOTFS-20250202.tar.xz",
     "sha256", "27b2945ea7e2ca2a6ab123ce6f284b255adea2182820da25483d700ffe16e7c2", "", "", kVoidSetup, 34,
     "Void on musl instead of glibc"},
    {"chimera", "latest", "aarch64", "Chimera Linux",
     "https://repo.chimera-linux.org/live/latest/{}", "sha256", "", "https://repo.chimera-linux.org/live/latest/sha256sums.txt",
     "", kChimeraSetup, 7,
     "musl, LLVM and BSD tools; apk. doas, not sudo", "https://repo.chimera-linux.org/live/latest/sha256sums.txt", "chimera-linux-aarch64-ROOTFS-"},
    {"chimera", "latest", "x86_64", "Chimera Linux",
     "https://repo.chimera-linux.org/live/latest/{}", "sha256", "", "https://repo.chimera-linux.org/live/latest/sha256sums.txt",
     "", kChimeraSetup, 8,
     "musl, LLVM and BSD tools; apk. doas, not sudo", "https://repo.chimera-linux.org/live/latest/sha256sums.txt", "chimera-linux-x86_64-ROOTFS-"},
    {"gentoo", "latest", "aarch64", "Gentoo",
     "https://distfiles.gentoo.org/releases/arm64/autobuilds/{}", "sha256", "",
     "https://distfiles.gentoo.org/releases/arm64/autobuilds/{}.sha256", "", kGentooSetup, 236,
     "built from source, to your choices; emerge. A large download",
     "https://distfiles.gentoo.org/releases/arm64/autobuilds/latest-stage3-arm64-openrc.txt", "stage3-arm64-openrc-"},
    {"gentoo", "latest", "x86_64", "Gentoo",
     "https://distfiles.gentoo.org/releases/amd64/autobuilds/{}", "sha256", "",
     "https://distfiles.gentoo.org/releases/amd64/autobuilds/{}.sha256", "", kGentooSetup, 266,
     "built from source, to your choices; emerge. A large download",
     "https://distfiles.gentoo.org/releases/amd64/autobuilds/latest-stage3-amd64-openrc.txt", "stage3-amd64-openrc-"},
};

// The image for `ref` ("ubuntu", "ubuntu:24.04") on this machine.
[[nodiscard]] inline const Image* find_image(std::string_view ref) {
    const auto colon = ref.find(':');
    const std::string_view d = ref.substr(0, colon);
    const std::string_view v = colon == std::string_view::npos ? std::string_view{} : ref.substr(colon + 1);
    for (const auto& i : kImages)
        if (i.distro == d && i.arch == kHostArch && (v.empty() || v == i.version || v == "latest")) return &i;
    return nullptr;
}

// The name of today's build in an image's index: of the first line with
// `pick` in it, the last word that is a path (has a '/'), else the last word
// with `pick` in it. Words are parted by blanks and ';'. Empty: not there.
//   images.linuxcontainers.org   debian;trixie;arm64;default;20261225_05:24;/images/debian/.../20261225_05:24/
//   Gentoo                       20261220T234601Z/stage3-arm64-openrc-20261220T234601Z.tar.xz 247971820
//   a list of checksums          2a8f...  chimera-linux-aarch64-ROOTFS-20261103-bootstrap.tar.gz
[[nodiscard]] inline std::string pick_build(std::string_view index, std::string_view pick) {
    while (!index.empty()) {
        const auto nl = index.find('\n');
        const std::string_view line = index.substr(0, nl);
        index.remove_prefix(nl == std::string_view::npos ? index.size() : nl + 1);
        if (line.empty() || line.front() == '#' || line.find(pick) == std::string_view::npos) continue;
        std::string_view path, named, rest = line;
        while (!rest.empty()) {
            const auto e = rest.find_first_of("; \t\r");
            const std::string_view w = rest.substr(0, e);
            rest.remove_prefix(e == std::string_view::npos ? rest.size() : e + 1);
            if (w.find('/') != std::string_view::npos) path = w;
            if (w.find(pick) != std::string_view::npos) named = w;
        }
        const std::string_view got = !path.empty() ? path : named;
        // (it becomes part of an address: nothing that could lead elsewhere)
        if (got.empty() || got.find("..") != std::string_view::npos || got.find("//") != std::string_view::npos) return {};
        for (const char c : got)
            if (!std::isalnum(static_cast<unsigned char>(c)) && std::string_view{"/._:-+"}.find(c) == std::string_view::npos) return {};
        return std::string{got};
    }
    return {};
}

// `s` with the build's name where it says "{}".
[[nodiscard]] inline std::string with_build(std::string_view s, std::string_view build) {
    std::string out{s};
    if (const auto at = out.find("{}"); at != std::string::npos) out.replace(at, 2, build);
    return out;
}

// The checksum of `file` in what a publisher lists them in, lower case; empty
// if it isn't there. The forms there are:
//   <hex>                         the file's own .md5 / .sha256
//   <hex>  <file>, <hex> *<file>  sha256sum's, one file a line (Ubuntu, Kali, Gentoo's signed one)
//   SHA256 (<file>) = <hex>       BSD's (Fedora, Rocky, Void)
[[nodiscard]] inline std::string checksum_in(std::string_view text, std::string_view file) {
    const auto hex = [](std::string_view w) {
        if (w.size() != 32 && w.size() != 40 && w.size() != 64 && w.size() != 128) return false;
        for (const char c : w) if (!std::isxdigit(static_cast<unsigned char>(c))) return false;
        return true;
    };
    const auto lower = [](std::string_view w) {
        std::string o{w};
        for (auto& c : o) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        return o;
    };
    std::string only;      // a digest on a line of its own
    int lines = 0;
    while (!text.empty()) {
        const auto nl = text.find('\n');
        std::string_view line = text.substr(0, nl);
        text.remove_prefix(nl == std::string_view::npos ? text.size() : nl + 1);
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.remove_suffix(1);
        if (line.empty() || line.front() == '#' || line.front() == '-') continue;
        ++lines;
        if (const auto eq = line.rfind(" = "); eq != std::string_view::npos && line.find('(') != std::string_view::npos) {
            const auto open = line.find('('), close = line.rfind(')', eq);
            if (close != std::string_view::npos && close > open && line.substr(open + 1, close - open - 1) == file && hex(line.substr(eq + 3)))
                return lower(line.substr(eq + 3));
            continue;
        }
        const auto sp = line.find_first_of(" \t");
        const std::string_view first = line.substr(0, sp);
        if (!hex(first)) continue;
        if (sp == std::string_view::npos) { if (only.empty()) only = lower(first); continue; }
        std::string_view name = line.substr(sp);
        while (!name.empty() && (name.front() == ' ' || name.front() == '\t' || name.front() == '*')) name.remove_prefix(1);
        if (const auto slash = name.rfind('/'); slash != std::string_view::npos) name.remove_prefix(slash + 1);
        if (name == file) return lower(first);
        if (only.empty() && lines == 1) only = lower(first);     // a one-line file may name it otherwise
    }
    return lines == 1 ? only : std::string{};
}

// What the image is called on its server (the name its checksum is listed under).
[[nodiscard]] inline std::string url_file_name(std::string_view url) {
    const auto s = url.rfind('/');
    return std::string{url.substr(s == std::string_view::npos ? 0 : s + 1)};
}

// What it is kept as while it is unpacked. Its own name, or, where every
// build is "rootfs.tar.xz" at an address of its own, one that tells them apart.
[[nodiscard]] inline std::string image_file_name(const Image& i) {
    if (i.index.empty()) return url_file_name(i.url);
    return std::string{i.distro} + "-" + std::string{i.version} + "-" + std::string{i.arch} + ".img";
}

[[nodiscard]] inline std::string images_json() {
    Json j;
    j.obj().kv("arch", kHostArch).key("images").arr();
    for (const auto& i : kImages) {
        if (i.arch != kHostArch) continue;
        j.obj().kv("distro", i.distro).kv("version", i.version).kv("title", i.title)
            .kv("url", i.url).kv("file", image_file_name(i)).kv("algo", i.algo)
            .kv("checksum", i.checksum).kv("checksum_url", i.checksum_url)
            .kv("size_mb", i.size_mb).kv("note", i.note)
            .kv("index", i.index).kv("pick", i.pick).end();
    }
    return j.end().end().take();
}

}  // namespace lx::env
