// linuxity/vfs/mqueuefs.hpp -- the mqueue filesystem of one IPC namespace.
//
// POSIX message queues are the host kernel's, and the files that show them
// are the host's /dev/mqueue: each queue is a file there, made by mq_open or
// by creat, removed by mq_unlink or by unlink. The guest's first IPC
// namespace uses the host's names as they are. Every other one keeps its
// queues under a prefix of its own (abi/syscall.hpp, mq_host_name), so its
// filesystem is the host directory seen through that prefix: the names with
// it, shown without it, and every name looked up, made or removed with it.
#pragma once

#include <functional>
#include <string>
#include <string_view>

#if defined(__linux__)
#include <dirent.h>
#include <unistd.h>
#endif

#include "linuxity/kernel/file_namespace.hpp"

namespace lx::vfs {

// What marks the queues of the namespaces that aren't the first.
inline constexpr std::string_view kMqueueOthers = "linuxity.";

// The node at `abs` of a mqueue filesystem rooted at `root`. `prefix` is what
// this namespace's queues carry on the host (none for the first), and
// `host_name` the host's name for one of them.
//
// `ended`: no process is in the namespace any more. The filesystem outlives
// it while mounted, with the queues it has, but takes no new one (EACCES).
[[nodiscard]] inline Result<kernel::VirtualFile> mqueue_node(
        std::string_view abs, std::string_view root, std::string_view prefix,
        const std::function<std::string(std::string_view)>& host_name, bool ended = false) {
    kernel::VirtualFile vf;
    if (abs == root) {
        vf.is_dir = true;
#if defined(__linux__)
        if (DIR* d = ::opendir("/dev/mqueue")) {
            while (const ::dirent* e = ::readdir(d)) {
                const std::string_view n{e->d_name};
                if (n == "." || n == "..") continue;
                if (prefix.empty()) {
                    if (!n.starts_with(kMqueueOthers)) vf.entries.push_back({std::string{n}, false});
                } else if (n.starts_with(prefix) && n.size() > prefix.size()) {
                    vf.entries.push_back({std::string{n.substr(prefix.size())}, false});
                }
            }
            ::closedir(d);
        }
#endif
        return ok(std::move(vf));
    }
    if (!abs.starts_with(root) || abs.size() < root.size() + 2 || abs[root.size()] != '/')
        return err<kernel::VirtualFile>(Errno::enoent);
    const std::string_view name = abs.substr(root.size() + 1);
    // one flat directory, and nothing in it that another namespace owns
    if (name.find('/') != std::string_view::npos || name == "." || name == ".." ||
        (prefix.empty() && name.starts_with(kMqueueOthers)))
        return err<kernel::VirtualFile>(Errno::enoent);
    vf.redirect_host = "/dev/mqueue/" + host_name(name);
#if defined(__linux__)
    // A name that isn't there stays absent, and making it is refused: what
    // the host says of a name in a directory nobody may write to.
    if (ended && ::access(vf.redirect_host.c_str(), F_OK) != 0)
        vf.redirect_host = "/sys/.ended." + std::string{name};
#endif
    return ok(std::move(vf));
}

}  // namespace lx::vfs
