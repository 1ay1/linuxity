// mount_rows.hpp -- a guest mount namespace as /proc/<pid>/mountinfo rows.
#pragma once

#include "engine/linux.hpp"

#include <sys/stat.h>
#include <sys/sysmacros.h>

#include <string>
#include <vector>

namespace lx::cli {

[[nodiscard]] inline std::string mount_opts(std::uint32_t attrs) {
    namespace a = kernel::mnt_attr;
    std::string s = attrs & a::kRdonly ? "ro" : "rw";
    if (attrs & a::kNosuid) s += ",nosuid";
    if (attrs & a::kNodev) s += ",nodev";
    if (attrs & a::kNoexec) s += ",noexec";
    if ((attrs & a::kAtime) == a::kNoatime) s += ",noatime";
    if (attrs & a::kNodiratime) s += ",nodiratime";
    if ((attrs & a::kAtime) == 0) s += ",relatime";
    if (attrs & a::kNosymfollow) s += ",nosymfollow";
    return s;
}

// What part of its filesystem a mount shows: "/sys" for a bind of /proc/sys.
template <class Mount>
[[nodiscard]] std::string mount_root(const Mount& m) {
    const auto below = [](const std::string& p, std::string_view top) {
        return p.size() > top.size() && p.starts_with(top) ? p.substr(top.size()) : std::string{"/"};
    };
    if (m.producer) {
        const std::string& at = m.origin.empty() ? m.prefix : m.origin;
        return m.fstype == "proc" ? below(at, "/proc") : m.fstype == "sysfs" ? below(at, "/sys")
             : m.fstype == "devtmpfs" ? below(at, "/dev") : m.fstype == "devpts" ? below(at, "/dev/pts") : "/";
    }
    const auto dir = m.host_base.find("/linuxity-tmp");
    if (dir == std::string::npos) return "/";
    const auto end = m.host_base.find('/', dir + 1);
    return end == std::string::npos ? "/" : m.host_base.substr(end);
}

[[nodiscard]] inline std::vector<kernel::ProcessTable::MountRow> mount_rows(LinuxKernel& k, std::int32_t pid) {
    const auto ns = pid > 0 ? k.procs().ns_of(pid)[kernel::NsKind::mnt] : k.files().current_mnt_ns();
    std::vector<kernel::ProcessTable::MountRow> rows;
    k.files().for_each_mount(ns, [&](const auto& m, const std::string& at) {
        kernel::ProcessTable::MountRow r;
        r.id = m.id;
        r.parent = m.parent ? m.parent : 1;
        r.at = at;
        r.fs = m.fstype;
        r.source = m.source.empty() ? m.fstype : m.source;
        r.host = m.host_base;
        r.root = mount_root(m);
        r.ours = !m.guest;
        r.opts = mount_opts(m.attrs);
        r.super = m.options;
        if (m.minor) r.dev = "0:" + std::to_string(m.minor);
        // the flags every distribution mounts these with
        if (r.ours && m.attrs == 0)
            r.opts = m.fstype == "proc" || m.fstype == "sysfs" ? "rw,nosuid,nodev,noexec,relatime"
                   : m.fstype == "devtmpfs" ? "rw,nosuid,relatime" : m.fstype == "devpts" ? "rw,nosuid,noexec,relatime"
                   : m.fstype == "tmpfs" ? "rw,nosuid,nodev,relatime" : r.opts;
        if (m.shared) r.group += "shared:" + std::to_string(m.shared) + " ";
        if (m.master) r.group += "master:" + std::to_string(m.master) + " ";
        if (m.unbindable) r.group += "unbindable ";
        struct ::stat st{};
        for (const std::string& dir : {m.upper, m.host_base})
            if (r.dev.empty() && !dir.empty() && ::stat(dir.c_str(), &st) == 0)
                r.dev = std::to_string(major(st.st_dev)) + ":" + std::to_string(minor(st.st_dev));
        rows.push_back(std::move(r));
    });
    return rows;
}

// What the process table and the mount table have to know of each other.
inline void wire_mounts(LinuxKernel& k) {
    // a new mount namespace starts as a copy of its parent's
    k.procs().set_on_new_mnt_ns([&k](std::uint64_t parent, std::uint64_t child) { k.files().clone_mnt_ns(parent, child); });
    k.files().set_mnt_ns_probe([&k](std::uint64_t ns) { return k.procs().ns_in_use(kernel::NsKind::mnt, ns); });
    k.procs().set_mount_rows([&k](std::int32_t pid) { return mount_rows(k, pid); });
    k.procs().set_fd_mounts([&k](std::int32_t pid, int fd) -> std::uint64_t {
        const std::string_view at = k.files().path_of_fd_in(pid, fd);
        return at.empty() || at.front() != '/' ? 0 : k.files().mount_of(at).id;
    });
}

}  // namespace lx::cli
