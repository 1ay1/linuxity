// linuxity/vfs/devfs.hpp
//
// A synthesized /dev — the devtmpfs the guest expects to find populated.
//
// Every real distro program assumes /dev/null, /dev/zero, /dev/urandom and
// friends exist and behave: a shell redirects to /dev/null, a package manager
// seeds a PRNG from /dev/urandom, a build tool writes to /dev/stderr. A bare
// extracted rootfs ships an EMPTY /dev (the real nodes are created at boot by
// the kernel's devtmpfs), so under linuxity those opens ENOENT and programs
// die early ("can't open '/dev/null'").
//
// The faithful, zero-emulation fix that matches linuxity's whole thesis:
// the character devices are REAL on the host, with exactly the semantics the
// guest wants (an endless sink, an endless zero source, a CSPRNG). So we don't
// re-implement them — we REDIRECT the guest's /dev/null to the host's real
// /dev/null (via VirtualFile::redirect_host). The guest gets a genuine host
// device fd: read()/write()/mmap() all work at native speed with true device
// behaviour, and the owner-scrub already presents it as root-owned.
//
// The pseudo-symlinks (/dev/stdin -> /proc/self/fd/0, /dev/fd -> /proc/self/fd)
// point back into OUR synthesized /proc, so they resolve inside the guest
// world. The directory listing unions the redirected nodes + the symlinks so
// `ls /dev` and getdents see a populated devtmpfs.
#pragma once

#include "linuxity/host/dev_full.hpp"
#include "linuxity/host/dirent_type.hpp"
#include "linuxity/host/win_posix.hpp"   // realpath on Win32
#include "linuxity/kernel/file_namespace.hpp"
#include "linuxity/vfs/mqueuefs.hpp"
#include "linuxity/vfs/pty_names.hpp"

#include <array>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace lx::vfs {

// Build a /dev producer. Character devices redirect to the host's real nodes;
// stdio/fd links resolve into the guest's /proc. The set is exactly what real
// userspace (busybox, musl/glibc, package managers, build tools) reaches for.
//
// `ctty` answers "which pty slave is the calling guest's controlling
// terminal" (-1 = none). /dev/tty MUST go through it rather than redirecting
// to the host's /dev/tty: the host's controlling terminal is linuxity's, not
// the guest's, and under adb or any daemon the host has none at all -- so the
// redirect answered ENXIO for a guest that was sitting on a perfectly good
// pty. Left null, /dev/tty falls back to the host node, which is right for
// the simple case where the guest inherited the host's own terminal.
[[nodiscard]] inline kernel::FileNamespace::Producer make_devfs(
    std::function<int()> ctty = nullptr,
    std::string shm_dir = "/dev/shm",
    bool host_hw = false) {
    // What of the host's /dev the guest is shown. A lookup of any name under
    // /dev that isn't there asks for the directory, so the host is looked at
    // once a second and not each time.
    struct HostNodes {
        std::mutex lock;
        std::chrono::steady_clock::time_point at{};
        bool known{false};
        std::vector<kernel::VirtualDirent> nodes;
    };
    return [ctty = std::move(ctty), shm = std::move(shm_dir), host_hw, seen = std::make_shared<HostNodes>()]
           (std::string_view abs) -> Result<kernel::VirtualFile> {
        // The character devices we pass straight through to the host. Each is
        // a genuine host device node with the exact semantics the guest wants.
        static constexpr std::array<std::string_view, 7> kChar = {
            "null", "zero", "full", "random", "urandom", "tty", "ptmx",
        };
        // Devices that exist only on some hosts: present when the host has
        // them (whether a guest may open one is the host's call).
        static constexpr std::array<std::string_view, 6> kHostDev = {
            "kvm", "fuse", "vhost-net", "vhost-vsock", "rtc0", "hwrng",
        };
        auto host_dev_ok = [](std::string_view n) {
            struct ::stat st{};
            return ::stat((std::string{"/dev/"} + std::string{n}).c_str(), &st) == 0 &&
                   (S_ISCHR(st.st_mode) || S_ISBLK(st.st_mode));
        };
        auto tun_path = [] {
            struct ::stat st{};
            for (const char* p : {"/dev/net/tun", "/dev/tun"})
                if (::stat(p, &st) == 0 && S_ISCHR(st.st_mode)) {
                    // the node itself, not a host symlink to it
                    char real[4096];
                    if (::realpath(p, real)) return std::string{real};
                    return std::string{p};
                }
            return std::string{};
        };
        // GPU and disk nodes, when the guest is shown the host's hardware:
        // nvidia-smi needs /dev/nvidia*, a GPU app /dev/dri, a SMART tool the
        // disk. Opening one is still the host's call.
        auto hw_node = [host_hw](std::string_view rel) {
            if (!host_hw || rel.empty()) return false;
            const std::string_view top = rel.substr(0, rel.find('/'));
            static constexpr std::string_view kPre[] = {
                "nvidia", "dri", "kfd", "nvme", "sd", "mmcblk", "vd", "bus"};
            bool hit = false;
            for (const auto p : kPre) hit |= top.starts_with(p);
            if (!hit || rel.find("..") != std::string_view::npos) return false;
            struct ::stat st{};
            if (::stat(("/dev/" + std::string{rel}).c_str(), &st) != 0) return false;
            return S_ISCHR(st.st_mode) || S_ISBLK(st.st_mode) ||
                   (S_ISDIR(st.st_mode) && (top == "dri" || top == "bus" || top.starts_with("nvidia")));
        };
        // The pseudo-symlinks a POSIX /dev provides, pointing into /proc. All
        // four are real symlinks (lstat says S_IFLNK, readlink gives the
        // /proc path); opening one follows the link to the guest's own fd,
        // which /proc/self/fd/N resolves to the task's real descriptor.
        struct Node { std::string_view name, target; bool is_link; };
        static constexpr std::array<Node, 4> kLinks = {{
            {"stdin",  "/proc/self/fd/0", true},
            {"stdout", "/proc/self/fd/1", true},
            {"stderr", "/proc/self/fd/2", true},
            {"fd",     "/proc/self/fd",   true},
        }};

        // /dev itself: the union of redirected nodes + symlinks.
        if (abs == "/dev") {
            kernel::VirtualFile vf;
            vf.is_dir = true;
            for (auto n : kChar) vf.entries.push_back({std::string{n}, false});
            for (auto& l : kLinks) vf.entries.push_back({std::string{l.name}, false});
            {
                const std::lock_guard held{seen->lock};
                const auto now = std::chrono::steady_clock::now();
                if (!seen->known || now - seen->at > std::chrono::seconds{1}) {
                    seen->nodes.clear();
                    for (auto n : kHostDev)
                        if (host_dev_ok(n)) seen->nodes.push_back({std::string{n}, false});
                    if (host_hw)
                        if (DIR* d = ::opendir("/dev")) {
                            while (const dirent* de = ::readdir(d)) {
                                const std::string_view n{de->d_name};
                                if (n.find('/') == std::string_view::npos && hw_node(n))
                                    seen->nodes.push_back({std::string{n}, host::dirent_type_in("/dev", de) == DT_DIR});
                            }
                            ::closedir(d);
                        }
                    seen->at = now;
                    seen->known = true;
                }
                vf.entries.insert(vf.entries.end(), seen->nodes.begin(), seen->nodes.end());
            }
            // Common subdirs programs probe; empty is fine (getdents enumerates
            // nothing, but the dir exists so opendir/stat succeed).
            vf.entries.push_back({"shm", true});
#if defined(__linux__)
            if (struct ::stat mq{}; ::stat("/dev/mqueue", &mq) == 0 && S_ISDIR(mq.st_mode))
                vf.entries.push_back({"mqueue", true});
#endif
            vf.entries.push_back({"pts", true});
            vf.entries.push_back({"net", true});
            vf.entries.push_back({"kmsg", false});
            return ok(std::move(vf));
        }
        // /dev/net/tun: the host's tun device, under whichever name it uses
        if (abs == "/dev/net") {
            kernel::VirtualFile vf;
            vf.is_dir = true;
            if (!tun_path().empty()) vf.entries.push_back({"tun", false});
            return ok(std::move(vf));
        }
        if (abs == "/dev/net/tun") {
            if (tun_path().empty()) return err<kernel::VirtualFile>(Errno::enoent);
            kernel::VirtualFile vf;
            vf.redirect_host = tun_path();
            return ok(std::move(vf));
        }
        // /dev/kmsg is the guest's own ring buffer (syscall.hpp serves the
        // opens); stat shows the host's real device node when there is one
        if (abs == "/dev/kmsg") {
            kernel::VirtualFile vf;
            struct ::stat st{};
            if (::stat("/dev/kmsg", &st) == 0 && S_ISCHR(st.st_mode)) vf.redirect_host = "/dev/kmsg";
            return ok(std::move(vf));
        }

        // /dev/fd/N (bash process substitution `<(...)` opens /dev/fd/63):
        // /dev/fd is a symlink to /proc/self/fd, but a path WITH a trailing
        // component (/dev/fd/63) arrives here whole rather than being resolved
        // through the symlink. Redirect the descriptor path straight to the
        // guest's real host fd via /proc/self/fd/N.
        if (abs.starts_with("/dev/fd/")) {
            kernel::VirtualFile vf;
            vf.redirect_host =
                std::string{"/proc/self/fd/"} +
                std::string{abs.substr(std::string_view{"/dev/fd/"}.size())};
            return ok(std::move(vf));
        }

        std::string_view leaf = abs;
        leaf.remove_prefix(std::string_view{"/dev/"}.size());

        // /dev/tty -- "my controlling terminal", by name.
        //
        // Resolve it to the slave the guest actually claimed, because the
        // host's /dev/tty is a DIFFERENT terminal (linuxity's) or none at
        // all. With no ctty the node still exists (char 5,0) and only an
        // open fails, with ENXIO. The host's own /dev/tty gives exactly that:
        // stat works, and opening it fails for a task with no terminal.
        if (leaf == "tty" && ctty) {
            const int n = ctty();
            kernel::VirtualFile vf;
            vf.redirect_host = n < 0 ? std::string{"/dev/tty"} : pty_slave_path(n);
            return ok(std::move(vf));
        }

        // A redirected character device: hand back the real host node so the
        // guest opens the TRUE device (native sink/source/CSPRNG semantics).
        for (auto n : kChar) {
            if (leaf == n) {
                kernel::VirtualFile vf;
                // ...except /dev/full where the host has none for us
                // (host/dev_full.hpp): the node is ours then, char 1:7
                if (n == "full" && !host::has_dev_full()) {
                    vf.chr = 0x107;
                    return ok(std::move(vf));
                }
                vf.redirect_host = std::string{"/dev/"} + std::string{n};
                return ok(std::move(vf));
            }
        }
        // Host devices the guest may really use, when this host has them.
        for (auto n : kHostDev) {
            if (abs.substr(5) == n && host_dev_ok(n)) {
                kernel::VirtualFile vf;
                vf.redirect_host = std::string{"/dev/"} + std::string{n};
                return ok(std::move(vf));
            }
        }
#if defined(__linux__)
        // (FUSE is linuxity's own, kernel/fuse.hpp: Android hides the node)
        if (leaf == "fuse") {
            kernel::VirtualFile vf;
            vf.chr = 10u << 8 | 229u;
            return ok(std::move(vf));
        }
#endif
        if (hw_node(abs.substr(5))) {
            kernel::VirtualFile vf;
            vf.redirect_host = std::string{abs};
            return ok(std::move(vf));
        }

        // A pseudo-symlink / redirect into /proc.
        for (auto& l : kLinks) {
            if (leaf == l.name) {
                kernel::VirtualFile vf;
                if (l.is_link) vf.symlink_target = std::string{l.target};
                else           vf.redirect_host  = std::string{l.target};
                return ok(std::move(vf));
            }
        }

        // /dev/pts/N -> the host's name for that slave, which is NOT
        // universal (vfs/pty_names.hpp: identity on Linux/Android,
        // /dev/ttysNNN on Darwin). Every guest-created pty -- tmux, script,
        // expect, python pty, ssh -- opens its slave here, and so does a
        // guest that simply INHERITED the terminal it was launched from.
        if (abs.starts_with("/dev/pts/")) {
            const std::string_view n = abs.substr(std::string_view{"/dev/pts/"}.size());
            if (n.empty() || n.find_first_not_of("0123456789") != std::string_view::npos)
                return err<kernel::VirtualFile>(Errno::enoent);
            kernel::VirtualFile vf;
            vf.redirect_host = pty_slave_path(std::atoi(std::string{n}.c_str()));
            return ok(std::move(vf));
        }

#if defined(__linux__)
        // /dev/mqueue: the first IPC namespace's queues, the host's own names
        // (vfs/mqueuefs.hpp). Whoever looks, as on Linux: the filesystem is
        // the namespace's that mounted it.
        if (abs == "/dev/mqueue" || abs.starts_with("/dev/mqueue/")) {
            if (struct ::stat mq{}; ::stat("/dev/mqueue", &mq) != 0 || !S_ISDIR(mq.st_mode))
                return err<kernel::VirtualFile>(Errno::enoent);
            return mqueue_node(abs, "/dev/mqueue", {}, [](std::string_view n) { return std::string{n}; });
        }
#endif

        // /dev/shm/NAME -> the same name on the host's tmpfs. The producer is
        // called with the FULL path, so children need their own arm (as
        // /dev/pts/N does above): redirecting only the directory let stat see
        // the right mode while every create still failed ENOENT.
        if (abs.starts_with("/dev/shm/")) {
            const std::string_view n = abs.substr(std::string_view{"/dev/shm/"}.size());
            // No traversal out of the directory, and no nested paths: POSIX
            // shm names are a single component by definition.
            if (n.empty() || n.find('/') != std::string_view::npos ||
                n == "." || n == "..")
                return err<kernel::VirtualFile>(Errno::enoent);
            kernel::VirtualFile vf;
            vf.redirect_host = shm + "/" + std::string{n};
            return ok(std::move(vf));
        }

        // /dev/shm must be WRITABLE: it is the backing store for POSIX shared
        // memory (shm_open), which glibc, LTP and anything using sem_open or
        // shm_open depends on. It used to be a synthesized empty directory
        // with no storage behind it, so every create in it failed ENOENT --
        // LTP's whole suite TBROK'd on open(/dev/shm/...) before running a
        // single assertion.
        //
        // The host's own /dev/shm when it has one. Android does NOT -- it
        // uses ashmem/memfd and ships no shm tmpfs at all -- so main.cpp
        // hands us a directory it made instead. Without that,
        // multiprocessing.Queue and every ProcessPoolExecutor died with
        // FileNotFoundError from sem_open.
        if (leaf == "shm") {
            kernel::VirtualFile vf;
            vf.is_dir = true;
            vf.redirect_host = shm;
            return ok(std::move(vf));
        }

        // /dev/pts stays synthesized: a pty allocation goes through ptmx,
        // which is handled above, and handing the guest the host's pts tree
        // would let it reach terminals outside its namespace.
        if (leaf == "pts") {
            kernel::VirtualFile vf; vf.is_dir = true;
            return ok(std::move(vf));
        }

        return err<kernel::VirtualFile>(Errno::enoent);
    };
}

} // namespace lx::vfs
