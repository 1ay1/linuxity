// tests/guest_harness.cpp
//
// The live tests' way into the engine, which is compiled once, in src/engine/.
// It is header-only, so a test that included it compiled all of it: a minute
// or more each, for forty tests that differ only in their guest program. They
// link this instead, and guest_harness.hpp names nothing of the engine's --
// keep it that way.
#include "guest_harness.hpp"

#include "engine/linux.hpp"
#include "mount_rows.hpp"
#include "linuxity/vfs/devfs.hpp"
#include "linuxity/vfs/procfs.hpp"

namespace lxtest {

namespace {

using TestKernel = lx::LinuxKernel;

std::optional<int> run(TestKernel& k, const std::string& host_exec,
                       const std::vector<std::string>& argv,
                       const std::vector<std::string>& env) {
    lx::runtime::PtraceTrap trap{host_exec, argv, env, {}};
    lx::cli::wire_mounts(k);
    lx::wire_pid_view(trap, k);
    auto r = lx::run_engine(trap, k, lx::abi::Arch::x86_64);
    if (!r) return std::nullopt;
    return *r;
}

}  // namespace

std::optional<int> run_guest(const GuestTree& g, const GuestSetup& setup,
                             std::vector<std::string> argv,
                             std::vector<std::string> env) {
    lx::host::PosixHost hw;
    TestKernel k{hw};
    k.machine().root_host = g.root;
    if (g.upper.empty()) k.files().mount_host("/", g.root);
    else                 k.files().mount_host("/", g.root, g.upper);
    if (g.with_procfs)
        k.files().mount_virtual("/proc",
                                lx::vfs::make_procfs(k.procs(), k.machine()));

    for (const auto& [host, guest] : setup.binds) k.files().mount_host(guest, host);
    if (setup.dev == GuestSetup::Dev::with_ctty)
        k.files().mount_virtual("/dev", lx::vfs::make_devfs(
            [&k] { return k.procs().ctty_of(k.files().current_pid()); }));
    else if (setup.dev == GuestSetup::Dev::plain)
        k.files().mount_virtual("/dev", lx::vfs::make_devfs());
    for (const auto& [path, content] : setup.files)
        k.files().mount_virtual(path, [content](std::string_view) -> lx::Result<lx::kernel::VirtualFile> {
            lx::kernel::VirtualFile vf;
            const auto* p = reinterpret_cast<const std::byte*>(content.data());
            vf.bytes.assign(p, p + content.size());
            return vf;
        });
    if (!setup.init_cmdline.empty()) {
        lx::kernel::ProcInfo init;
        init.pid = 1;
        if (!setup.init_comm.empty()) init.comm = setup.init_comm;
        init.cmdline = setup.init_cmdline;
        k.procs().upsert(init);
    }

    if (argv.empty()) argv.push_back(g.exec);
    return run(k, g.root + g.exec, argv, env);
}

std::optional<int> run_bare(const std::string& host_exec) {
    lx::host::PosixHost hw;
    TestKernel k{hw};
    return run(k, host_exec, {host_exec}, {});
}

}  // namespace lxtest
