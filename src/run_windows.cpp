// src/run_windows.cpp -- the Windows host's host_run() (WHP).
//
// linuxity on Windows: run a Linux x86-64 distro's programs natively, with no
// VM kernel, no WSL, no Docker, and no administrator rights. The command line
// is src/main.cpp's, shared with every host (see host_run.hpp).
//
//     linuxity --root C:\arch /usr/bin/bash
//
// HOW THIS WORKS, AND WHY IT IS NOT WSL
// -------------------------------------
// WSL1 put a Linux syscall layer inside the NT kernel (a driver, picoprocesses
// -- and it needed Microsoft to ship it). WSL2 boots a real Linux kernel in a
// VM. linuxity does neither: the guest's instructions execute BARE on the host
// CPU inside a kernel-less WHP partition at CPL 3, and every syscall traps back
// into this process, where the SAME portable core (kernel/, vfs/, abi/) that
// the Linux ptrace build and the macOS HVF build use services it.
//
// The interception is the interesting part. There is no ptrace on Windows that
// can catch a Linux `syscall`, and WHP has no syscall-exit reason. But on
// x86-64 the `syscall` instruction is only legal when IA32_EFER.SCE is set --
// with that one bit CLEAR it raises #UD, and WHP can route a chosen exception
// vector to the host as a VM exit. So:
//
//     EFER.SCE = 0  +  ExceptionExitBitmap |= (1 << 6)
//         => every guest syscall becomes a VM exit, delivered here, with the
//            guest stopped on the instruction and no guest kernel in sight.
//
// See runtime/windows/vm.hpp for the mechanism and runtime/windows/trap.hpp for the
// trap loop.
//
// STATUS
// ------
// A guest here is a real process tree: fork, vfork/posix_spawn, execve (with
// #! scripts and PT_INTERP), wait, pipes, signals with handlers, a terminal
// with a line discipline, and symbolic links (stored in the Cygwin/MSYS2
// format, which needs no privilege). See runtime/windows/proc.hpp for the
// process model and runtime/windows/sys.hpp for the file layer. Threads,
// sockets (Winsock, runtime/windows/net.hpp) and the host's DNS servers too:
// `pacman -Syu` runs. Not yet: epoll, and a copy-on-write --persist layer --
// writes land in --root itself.
#include "linuxity/abi/wire/signal.hpp"
#include "linuxity/host/dns_servers.hpp"
#include "linuxity/host/win_posix.hpp"
#include "linuxity/kernel/kernel.hpp"
#include "linuxity/kernel/resolver.hpp"
#include "linuxity/runtime/windows/api.hpp"
#include "linuxity/runtime/windows/load.hpp"
#include "linuxity/runtime/windows/proc.hpp"
#include "linuxity/runtime/windows/sys.hpp"
#include "linuxity/runtime/windows/trap.hpp"
#include "linuxity/runtime/windows/vm.hpp"
#include "linuxity/runtime/windows/win32.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

#include "guest_env.hpp"
#include "host_run.hpp"
#include "options.hpp"

using namespace lx;
using namespace lx::runtime;
using lx::cli::Options;

namespace {

// Report what this machine can actually do. Worth its own flag: every
// failure mode here is an environment problem with a specific fix, and a
// user staring at "cannot create partition" deserves to be told which.
int check() {
    std::printf("linuxity WHP backend check\n");

    std::printf("  WinHvPlatform.dll : %s\n",
                whp().ok() ? "loaded" : whp().why);
    if (!whp().ok()) {
        std::printf("\n  Fix: enable the Windows Hypervisor Platform feature:\n"
                    "    dism /online /Enable-Feature "
                    "/FeatureName:HypervisorPlatform /All\n");
        return 1;
    }

    const bool hv = hypervisor_present();
    std::printf("  hypervisor running: %s\n", hv ? "yes" : "no");
    if (!hv) {
        std::printf("\n  Fix: enable virtualization (VT-x/AMD-V) in firmware,\n"
                    "       and ensure Hyper-V/WHP is enabled in Windows.\n");
        return 1;
    }

    const bool exc = exception_exit_supported();
    std::printf("  exception VM exits: %s%s\n", exc ? "yes" : "no",
                exc ? "  (the #UD syscall trap is available)" : "");
    if (!exc) {
        std::printf("\n  This hypervisor cannot deliver exception exits, which\n"
                    "  the syscall trap requires. Windows 10 1803 or newer is\n"
                    "  needed.\n");
        return 1;
    }

    // Prove it rather than asserting it: build a real partition, enter long
    // mode, and trap one syscall out of natively-executed guest code.
    WhpMachine m;
    if (auto st = m.create(16 << 20, 1); !st) {
        std::printf("  partition         : FAILED to create\n");
        return 1;
    }
    std::printf("  partition         : created (16 MiB guest RAM)\n");

    WhpCpu cpu;
    if (auto st = cpu.create(m, 0); !st) {
        std::printf("  vcpu              : FAILED to create\n");
        return 1;
    }

    // mov eax, 60 (__NR_exit); mov edi, 42; syscall
    const unsigned char prog[]{0xb8, 0x3c, 0x00, 0x00, 0x00,
                               0xbf, 0x2a, 0x00, 0x00, 0x00,
                               0x0f, 0x05};
    const std::uint64_t code = 0x40'0000;
    const std::uint64_t stack = 0x80'0000;
    // The partition starts with nothing mapped, so ask for these two pages.
    if (!m.map_pages(code, 4096, true, true) ||
        !m.map_pages(stack - 4096, 4096, true, false)) {
        std::printf("  page tables       : FAILED to map\n");
        return 1;
    }
    auto dst = m.ram().at(code, sizeof(prog));
    if (dst.empty()) {
        std::printf("  guest RAM         : FAILED to address\n");
        return 1;
    }
    std::memcpy(dst.data(), prog, sizeof(prog));

    WhpTrap trap{m, cpu};
    if (auto st = trap.start(UAddr(code), UAddr(stack)); !st) {
        std::printf("  long mode         : FAILED to enter\n");
        return 1;
    }
    std::printf("  long mode         : entered at CPL 3\n");

    TrapFrame f{};
    auto got = trap.next(f);
    if (!got || !*got) {
        std::printf("  syscall trap      : FAILED (stop reason %d)\n",
                    int(trap.stop_reason()));
        return 1;
    }
    std::printf("  syscall trap      : nr=%llu arg0=%llu  "
                "(guest ran natively, #UD routed here)\n",
                (unsigned long long)f.regs.nr,
                (unsigned long long)f.regs.arg[0]);

    std::printf("\n  This machine can host the WHP backend.\n");
    return 0;
}

} // namespace

const char* lx::cli::host_name() noexcept { return "windows (WHP)"; }
bool lx::cli::host_runs_instances() noexcept { return false; }

// --check: report whether this machine can host the backend.
int lx::cli::host_internal(const Options&, int, char** argv, int i) {
    return std::string_view{argv[i]} == "--check" ? check() : -1;
}

int lx::cli::host_run(Options& o, int, char**) {
    // The requirements, which on Windows are the part people get wrong.
    if (o.argv.empty()) {
        std::fputs("Requirements:\n"
                   "  * 64-bit x86 with virtualization enabled in firmware\n"
                   "  * the \"Windows Hypervisor Platform\" optional feature:\n"
                   "      dism /online /Enable-Feature /FeatureName:HypervisorPlatform /All\n"
                   "  linuxity --check reports what this machine supports.\n", stderr);
        return 2;
    }
    if (const char* why = whp_unavailable_reason(); std::strcmp(why, "ok") != 0) {
        std::fprintf(stderr, "linuxity: %s\n", why);
        std::fprintf(stderr, "linuxity: run 'linuxity --check' for details.\n");
        return 1;
    }
    if (o.root.empty()) {
        std::fputs("linuxity: Windows has no Linux filesystem to run from; give one with --root\n", stderr);
        return 2;
    }
    if (!o.persist.empty())
        std::fputs("linuxity: --persist has no copy-on-write layer on Windows yet; "
                   "changes go straight into --root\n", stderr);

    // The guest's environment is the SAME policy as every host's
    // (src/guest_env.hpp): its /etc/passwd identity, its PATH, a locale its
    // libc can load, -e last. Windows' own variables (Path, ProgramFiles,
    // APPDATA...) describe the host, so only what a terminal session would
    // carry is passed through.
    if (!o.clean_env) {
        o.clean_env = true;
        for (const char* k : {"TERM", "COLORTERM", "LANG", "LC_ALL", "TZ"}) o.pass_env.emplace_back(k);
    }
    if (std::getenv("TERM") == nullptr &&
        std::none_of(o.env.begin(), o.env.end(), [](const auto& kv) { return kv.first == "TERM"; }))
        o.env.emplace_back("TERM", "xterm-256color");   // the console speaks VT
    auto ge = cli::guest_env(o);
    if (!ge.error.empty()) {
        std::fprintf(stderr, "linuxity: %s\n", ge.error.c_str());
        return 1;
    }
    if (!ge.notice.empty()) std::fprintf(stderr, "linuxity: %s\n", ge.notice.c_str());

    const std::uint64_t ram = o.res.mem_max.value_or(std::uint64_t{2048} << 20);
    if (ram < WhpLayout::min_ram) {
        std::fprintf(stderr, "linuxity: --memory %llu MiB is below the %llu MiB a guest process needs\n",
                     static_cast<unsigned long long>(ram >> 20),
                     static_cast<unsigned long long>(WhpLayout::min_ram >> 20));
        return 2;
    }

    auto cfg = std::make_shared<WhpSysConfig>();
    cfg->root = o.root;
    for (auto& c : cfg->root) if (c == '\\') c = '/';
    cfg->machine.nodename = o.hostname;
    if (!o.release.empty()) cfg->machine.release = o.release;
    // DNS through the one policy every host runs (kernel/resolver.hpp), with
    // Windows' per-adapter servers as the host's source -- the same choice
    // guest_files.hpp makes on the POSIX hosts.
    if (o.manage_dns && !std::getenv("LINUXITY_NO_DNS")) {
        std::string dns_spec;
        for (const auto& s : o.dns) dns_spec += (dns_spec.empty() ? "" : ",") + s;
        const std::string guest_resolv = o.root + "/etc/resolv.conf";
        const auto choice = kernel::choose_nameservers(
            dns_spec.empty() ? std::getenv("LINUXITY_DNS") : dns_spec.c_str(), nullptr, guest_resolv,
            host::dns_servers());
        if (choice.origin != kernel::ResolverOrigin::guest_file && !choice.empty())
            cfg->resolv_conf = kernel::render_resolv_conf(choice.servers);
    }
    cfg->machine.mem_total = ram;
    {
        SYSTEM_INFO si{};
        ::GetSystemInfo(&si);
        cfg->machine.ncpu = long(::GetActiveProcessorCount(ALL_PROCESSOR_GROUPS));
        if (cfg->machine.ncpu <= 0) cfg->machine.ncpu = long(si.dwNumberOfProcessors);
    }

    WhpTasks tasks{cfg, o.verbose};
    if (auto st = tasks.boot(ram); !st) {
        std::fprintf(stderr, "linuxity: could not create the %llu MiB guest machine\n",
                     static_cast<unsigned long long>(ram >> 20));
        return 1;
    }
    {
        std::lock_guard l{tasks.mu};
        if (auto* init = tasks.procs.find_mut(1))
            abi::creds::login(*init, ge.login.uid, ge.login.gid, ge.login.groups);
    }
    const std::int32_t pid = tasks.add(0);
    auto fds = std::make_shared<FdTable>();
    fds->reserve_low_fds();
    // The console is pid 1's controlling terminal, as the pty linuxity was
    // launched on is on Linux (run_linux.cpp): job control starts from it.
    for (int fd = 0; fd <= 2; ++fd)
        if (fds->is_tty(fd)) {
            std::lock_guard l{tasks.mu};
            tasks.procs.set_ctty(pid, WhpTasks::kConsoleTty);
            break;
        }
    // ^C and ^Break are the guest's: SIGINT/SIGQUIT to the console's
    // foreground group. The default handler ended linuxity itself.
    static WhpTasks* ctrl_tasks = nullptr;
    ctrl_tasks = &tasks;
    const auto on_ctrl = +[](DWORD ev) -> BOOL {
        if (ev != CTRL_C_EVENT && ev != CTRL_BREAK_EVENT) return FALSE;
        if (ctrl_tasks) ctrl_tasks->terminal_signal(ev == CTRL_C_EVENT ? abi::wire::kSigInt : abi::wire::kSigQuit);
        return TRUE;
    };
    ::SetConsoleCtrlHandler(on_ctrl, TRUE);
    struct Unhook {
        PHANDLER_ROUTINE h;
        ~Unhook() { ::SetConsoleCtrlHandler(h, FALSE); ctrl_tasks = nullptr; }
    } unhook{on_ctrl};

    // pid 1 starts like any exec: one path from a guest file to a running
    // image (whp_exec_image), shared with execve(2). Until then it has an
    // empty address space, only so its namespace (cwd, root) can resolve the
    // program.
    auto boot_space = WhpSpace::create(tasks.machine());
    if (!boot_space) {
        std::fputs("linuxity: guest RAM is exhausted\n", stderr);
        return 1;
    }
    WhpProcess init{tasks, pid, std::move(*boot_space), fds, nullptr};
    // The starting directory: --cwd, or the login's home, or /.
    for (const std::string& d : {o.cwd, ge.login.home, std::string{"/"}})
        if (!d.empty() && init.sys().set_cwd(d)) break;
    // A bare program name is looked up on the guest's PATH, as a shell would.
    std::string program = o.argv[0];
    if (program.find('/') == std::string::npos) {
        std::string path = "/usr/local/bin:/usr/bin:/bin";
        for (const auto& kv : ge.vars) if (kv.starts_with("PATH=")) path = kv.substr(5);
        for (std::size_t at = 0; at <= path.size();) {
            const std::size_t end = std::min(path.find(':', at), path.size());
            const std::string cand = path.substr(at, end - at) + "/" + program;
            if (init.sys().exec_target(cand)) { program = cand; break; }
            at = end + 1;
        }
    }
    auto img = whp_exec_image(init.sys(), tasks.machine(), program, o.argv, ge.vars);
    if (!img) {
        std::fprintf(stderr, "linuxity: cannot run '%s': %s\n", o.argv[0].c_str(),
                     img.error() == Errno::enoent ? "no such file in the rootfs"
                     : img.error() == Errno::enoexec ? "not an x86-64 Linux program"
                     : img.error() == Errno::eacces ? "permission denied (a directory?)"
                     : img.error() == Errno::enomem ? "could not create its address space"
                     : "could not load it");
        return 127;
    }
    if (auto st = init.adopt(std::move(*img)); !st) {
        std::fputs("linuxity: could not start the guest's vCPU\n", stderr);
        return 1;
    }

    const int run_st = init.run();
    std::fflush(stdout);
    // pid 1's main thread is done; the process is done when its last thread
    // is (a thread's exit_group decides the status for all of them).
    init.finish(run_st);
    tasks.task_ended(pid, run_st);
    const int ws = tasks.wait_exit(pid);
    // Anything pid 1 left running goes with it, before the machine does.
    if (!tasks.shutdown(std::chrono::seconds(5))) {
        std::fflush(nullptr);
        ::TerminateProcess(::GetCurrentProcess(), UINT((ws & 0x7f) ? 128 + (ws & 0x7f) : (ws >> 8) & 0xff));
    }
    // Exit like a shell reports a child: the code, or 128 + the signal.
    if (ws & 0x7f) {
        const int sig = ws & 0x7f;
        if (sig != abi::wire::kSigPipe && sig != abi::wire::kSigInt)
            std::fprintf(stderr, "linuxity: the guest was killed by signal %d%s\n", sig,
                         (ws & 0x80) ? " (core dumped)" : "");
        return 128 + sig;
    }
    return (ws >> 8) & 0xff;
}

