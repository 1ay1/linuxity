// linuxity -- the one entry point, on every host.
//
//   lx [...] [CMD]                     run things in an environment (cli.cpp)
//   linuxity VERB ...                  manage environments (cli.cpp)
//   linuxity --root DIR [FLAGS] PROG   the engine on its own (here)
//
// `lx` is the same binary under another name (a symlink); argv[0] picks the
// front door. Re-runs of ourselves use hidden verbs: `__up ENV` runs an
// instance, `__run ENV FLAGS -- CMD` a one-off foreground run.
//
// One command line for every host: one flag parser, one usage text, one set
// of verbs, one Options. What differs per host is only how the guest runs --
// ptrace+seccomp on Linux, Hypervisor.framework on macOS, WHP on Windows --
// and that is host_run() in src/run_<host>.cpp (see host_run.hpp).
#include "host_run.hpp"
#include "options.hpp"
#include "session_bus.hpp"
#include "verbs.hpp"

#include "linuxity/host/refused.hpp"
#include "linuxity/kernel/resolver.hpp"
#include "linuxity/kernel/resources.hpp"

#if !defined(_WIN32)
#include "linuxity/env/config.hpp"
#include "linuxity/env/control.hpp"
#include "linuxity/env/passwd.hpp"
#include "linuxity/env/status.hpp"
#include "linuxity/env/store.hpp"
#include "linuxity/host/tmpdir.hpp"

#include <fcntl.h>
#include <poll.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#if !defined(_WIN32)
int lx_cli_main(int argc, char** argv);   // cli.cpp: the linuxity verbs
int lx_main(int argc, char** argv);       // cli.cpp: lx
#endif

namespace {

using lx::cli::Options;

void usage(const char* argv0) {
    std::fprintf(stderr,
        "The engine on its own: one program, no environment.\n"
        "\n"
        "usage: %s [OPTIONS] <program> [args...]\n"
#if !defined(_WIN32)
        "       (environments: lx, and `linuxity help`)\n"
#endif
        "\n"
        "  Runs a native Linux binary; its syscalls are serviced by the\n"
        "  linuxity runtime (native speed, no emulation). Host: %s.\n"
        "\n"
#if !defined(_WIN32)
        "  --env <name>        take every setting from that environment's env.vibe\n"
#endif
        "  --root <dir>        mount an extracted distro rootfs as guest '/'\n"
        "  --persist <dir>     keep the writable upper layer in <dir>, so writes persist\n"
        "                      across runs (default: ephemeral per-run)\n"
        "  --shared-tmp        share the host's /tmp (default: private)\n"
        "  --no-pacman-overwrite  don't auto-pass pacman --overwrite \"*\"\n"
        "  --cpus <N>          bound CPU to N cores' worth (e.g. 1.5)\n"
        "  --memory <SZ>       memory ceiling, or the VM's RAM on macOS/Windows\n"
        "                      (e.g. 512M, 2G; a bare number is MiB there)\n"
        "  --memory-swap <SZ>  combined memory+swap ceiling\n"
        "  --pids <N>          max tasks in the guest tree (fork-bomb guard)\n"
        "  --cpuset <LIST>     pin to CPUs (e.g. 0-1, 0,2,4)\n"
        "  --bind host[:guest] expose a host dir in the guest tree\n"
        "  --host-pids         share the host's pid space, like docker --pid=host\n"
        "  --hostname <name>   hostname the guest sees\n"
        "  --kernel-release <r> kernel release the guest sees (uname -r)\n"
        "  --user <name|uid>   run as this guest user (from its /etc/passwd)\n"
        "  --cwd <dir>         start in this guest directory\n"
        "  --umask <octal>     file creation mask (default 022)\n"
        "  --dns <a,b,...>     nameservers for the guest's resolv.conf\n"
        "  -e, --setenv K=V    set a variable for the guest\n"
        "  --clean-env         don't inherit the host environment\n"
        "  --status-fd <fd>    write JSON status events, one per line, to <fd>\n"
        "  --quiet             no notices on stderr\n"
        "  --verbose           report every syscall the backend cannot serve yet\n"
        "\n"
        "  The resource bounds are enforced by the HOST kernel where it can\n"
        "  (cgroup v2 or setrlimit on Linux) and the guest's /proc, /sys and\n"
        "  sysinfo are derived to MATCH them.\n",
        argv0,
        lx::cli::host_name());
}

#if !defined(_WIN32)
// Load an environment's config into `o`. Returns false (having printed why).
bool load_env(const std::string& name, Options& o) {
    lx::env::Store store;
    if (std::string why; !store.ensure_storage(false, why))
        std::fprintf(stderr, "linuxity: %s\n", why.c_str());
    if (!store.has(name)) {
        std::fprintf(stderr, "linuxity: no environment '%s' (see `linuxity ls`)\n", name.c_str());
        return false;
    }
    auto r = store.load(name);
    std::vector<lx::env::Diag> diags = r.diags;
    lx::env::check_runnable(r.config, diags);
    bool bad = false;
    for (const auto& d : diags) {
        std::fprintf(stderr, "linuxity: %s: %s\n", store.config_path(name).c_str(),
                     lx::env::format_diag(d).c_str());
        bad = bad || d.error;
    }
    if (bad) return false;
    lx::cli::apply_config(r.config, o);
    // Its image has to be there: without it an instance came up all the
    // same, with nothing in it, and every program was "not found".
    if (struct stat st {}; o.root.empty() || ::stat(o.root.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) {
        std::fprintf(stderr, "linuxity: %s: its files are not there (%s). If it was being made, make it again; "
                             "if there is a backup, `linuxity recover` it\n", name.c_str(), o.root.c_str());
        return false;
    }
    o.env_name = name;
    o.config_path = store.config_path(name);
    o.run_dir = store.run_dir(name);
    o.logs_dir = store.logs_dir(name);
    o.control_path = store.socket_path(name);
    o.pid_path = store.pid_path(name);
    if (!o.persist.empty()) (void)lx::env::mkdirs(o.persist);
    return true;
}
#endif

// --memory: a size with a unit, or (a bare number) MiB -- what the VM hosts
// always took, and too small to mean bytes as a ceiling anyway.
[[nodiscard]] std::optional<std::uint64_t> memory_arg(std::string_view s) {
    if (!s.empty() && s.find_first_not_of("0123456789") == std::string_view::npos) {
        const auto v = lx::kernel::parse_bytes(s);
        return v ? std::optional{*v << 20} : std::nullopt;
    }
    return lx::kernel::parse_bytes(s);
}

// Parse leading flags into `o`. Returns the index of the first non-flag, or
// -1 on a bad flag (already reported). THE flag parser: every host, every
// verb that takes run flags, and every re-exec of linuxity by itself.
int parse_flags(int argc, char** argv, int i, Options& o) {
    using namespace lx;
    auto need = [&](const char* what) -> const char* {
        if (i + 1 >= argc) {
            std::fprintf(stderr, "linuxity: %s needs an argument\n", what);
            std::exit(2);
        }
        o.flags.emplace_back(argv[i + 1]);
        return argv[++i];
    };
    for (; i < argc; ++i) {
        const std::string f = argv[i];
        if (f == "--") { ++i; break; }
        if (f.size() > 1 && f[0] == '-') o.flags.push_back(f);
#if !defined(_WIN32)
        if (f == "--env") { if (!load_env(need("--env"), o)) return -1; }
        else
#endif
        if (f == "--root") { o.root = need("--root"); }
        else if (f == "--persist" || f == "--upper") { o.persist = need("--persist"); }
        else if (f == "--no-pacman-overwrite") { o.pacman_overwrite = false; }
        else if (f == "--pacman-overwrite")    { o.pacman_overwrite = true; }
        else if (f == "--shared-tmp")  { o.private_tmp = false; }
        else if (f == "--private-tmp") { o.private_tmp = true; }
        else if (f == "--cpus")        { o.res.cpus = std::atof(need("--cpus")); }
        else if (f == "--memory" || f == "-m") {
            if (auto b = memory_arg(need("--memory"))) o.res.mem_max = *b;
            else { std::fprintf(stderr, "linuxity: bad --memory size\n"); return -1; }
        }
        else if (f == "--memory-swap") {
            if (auto b = kernel::parse_bytes(need("--memory-swap"))) o.res.swap_and_mem_max = *b;
            else { std::fprintf(stderr, "linuxity: bad --memory-swap size\n"); return -1; }
        }
        else if (f == "--pids")   { o.res.pids_max = std::strtoull(need("--pids"), nullptr, 10); }
        else if (f == "--cpuset") { o.res.cpuset = need("--cpuset"); }
        else if (f == "--host-pids") { o.host_pids = true; }
        else if (f == "--bind" || f == "-b" || f == "-v" || f == "--volume") {
            std::string spec = need("--bind");
            auto colon = spec.find(':');
            std::string host = colon == std::string::npos ? spec : spec.substr(0, colon);
            std::string guest = colon == std::string::npos ? spec : spec.substr(colon + 1);
            if (host.empty() || guest.empty() || guest.front() != '/') {
                std::fprintf(stderr, "linuxity: bad --bind '%s' (want host[:/guest-abs])\n", spec.c_str());
                return -1;
            }
            o.binds.emplace_back(std::move(host), std::move(guest));
        }
        else if (f == "--hostname") { o.hostname = need("--hostname"); }
        else if (f == "--kernel-release") { o.release = need("--kernel-release"); }
        else if (f == "--user" || f == "-u") { o.user = need("--user"); }
        else if (f == "--shell") { o.shell = need("--shell"); }
        else if (f == "--cwd" || f == "-C") { o.cwd = need("--cwd"); }
        else if (f == "--umask") {
            const std::string u = need("--umask");
            if (u.empty() || u.find_first_not_of("01234567") != std::string::npos) {
                std::fprintf(stderr, "linuxity: bad --umask '%s'\n", u.c_str());
                return -1;
            }
            o.umask = static_cast<unsigned>(std::strtoul(u.c_str(), nullptr, 8)) & 0777u;
        }
        else if (f == "--dns") {
            o.dns = kernel::nameservers_from_env(need("--dns"));
        }
        else if (f == "-e" || f == "--setenv") {
            const std::string kv = need("--setenv");
            const auto eq = kv.find('=');
            if (eq == std::string::npos || eq == 0) {
                std::fprintf(stderr, "linuxity: bad -e '%s' (want NAME=value)\n", kv.c_str());
                return -1;
            }
            o.env.emplace_back(kv.substr(0, eq), kv.substr(eq + 1));
        }
        else if (f == "--clean-env") { o.clean_env = true; }
        else if (f == "--timezone") { o.timezone = need("--timezone"); }
        else if (f == "--locale") { o.locale = need("--locale"); }
        else if (f == "--status-fd") { o.status_fd = std::atoi(need("--status-fd")); }
        else if (f == "--quiet" || f == "-q") { o.quiet = true; }
        else if (f == "--pass-fd") { o.pass_fds.push_back(std::atoi(need("--pass-fd"))); }
        else if (f == "--verbose") { o.verbose = true; }
        else if (f == "--foreground") { /* handled by `up` */ }
        else if (f == "-h" || f == "--help") { usage(argv[0]); std::exit(0); }
        else if (f.size() > 1 && f[0] == '-' && f != "-") {
            o.flags.pop_back();
            return i;    // not a run flag: a host's internal mode, or an error
        }
        else break;   // first non-flag: the program
    }
    return i;
}

void setup_status(const Options& o) {
#if !defined(_WIN32)
    auto& st = lx::env::status();
    st.set_quiet(o.quiet);
    if (o.status_fd >= 0 && ::fcntl(o.status_fd, F_GETFD) >= 0) {
        (void)::fcntl(o.status_fd, F_SETFD, FD_CLOEXEC);   // never leak into guests
        st.set_fd(o.status_fd);
    }
#else
    (void)o;
#endif
}

#if !defined(_WIN32)
// `__up ENV`: run the instance. In the background unless
// --foreground; the launcher returns once the control socket is live.
int cmd_up(int argc, char** argv) {
    if (argc < 3) { std::fprintf(stderr, "usage: linuxity __up ENV [--foreground] [--status-fd N]\n"); return 2; }
    Options o;
    o.flags = {"--env", argv[2]};
    if (!load_env(argv[2], o)) return 1;
    const int rest = parse_flags(argc, argv, 3, o);
    if (rest < 0) return 2;
    bool fg = false;
    for (int j = 3; j < argc; ++j) fg = fg || std::string_view{argv[j]} == "--foreground";
    o.instance = true;
    o.argv.clear();

    lx::env::Store store;
    // Is it there to talk to? (Its pid file alone says less: it is written
    // before the instance listens.)
    const auto listening = [&] {
        const int fd = lx::env::control::connect_to(o.control_path);
        if (fd >= 0) ::close(fd);
        return fd >= 0;
    };
    if (fg) {
        if (const ::pid_t p = store.running_pid(o.env_name); p > 0) {
            std::fprintf(stderr, "linuxity: %s is already running (pid %d)\n", o.env_name.c_str(), p);
            return 0;
        }
        setup_status(o);
        return lx::cli::host_run(o, argc, argv);
    }

    // One launcher of an environment at a time. Two used to race (a terminal
    // and a program started at the same moment, as an app does): one won the
    // instance's lock, the other was told "already running" by the instance
    // it had forked and reported that the environment had FAILED to start.
    // The second now waits here, and finds the first one's instance.
    (void)lx::env::mkdirs(o.run_dir);
    const int gate = ::open((o.run_dir + "/start.lock").c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (gate >= 0)   // (bounded: a launcher that hangs must not hold every later one)
        for (int k = 0; k < 6000 && ::flock(gate, LOCK_EX | LOCK_NB) != 0; ++k) ::usleep(10000);
    // An instance holds run/lock for as long as it lives, from before it
    // listens until after it stopped: while it is held and nobody listens,
    // one is coming up or going down. True once one listens; false once the
    // lock is free (or after `ms`): there is none, and one can be started.
    const auto settled = [&](int ms) {
        for (int waited = 0;; waited += 10) {
            if (listening()) return true;
            const int lk = ::open((o.run_dir + "/lock").c_str(), O_RDONLY | O_CLOEXEC);
            if (lk < 0) return false;
            const bool held = ::flock(lk, LOCK_SH | LOCK_NB) != 0;
            ::close(lk);
            if (!held || waited >= ms) return listening();
            ::usleep(10000);
        }
    };
    if (settled(15000)) {
        if (!o.quiet) std::fprintf(stderr, "linuxity: %s is already running\n", o.env_name.c_str());
        return 0;
    }

    (void)lx::env::mkdirs(o.logs_dir);
    struct stat log_was {};
    const ::off_t log_from = ::stat(o.cfg.log.c_str(), &log_was) == 0 ? log_was.st_size : 0;
    // Why it didn't start, as the instance wrote it to its log: said here,
    // where whoever asked can read it (a path to a log is no use on a phone).
    const auto why = [&]() -> std::string {
        std::string said, line;
        if (std::FILE* f = std::fopen(o.cfg.log.c_str(), "re")) {
            (void)std::fseek(f, static_cast<long>(log_from), SEEK_SET);
            char buf[1024];
            while (std::fgets(buf, sizeof buf, f)) {
                line = buf;
                while (!line.empty() && (line.back() == '\n' || line.back() == '\r')) line.pop_back();
                if (line.empty() || line.find("the host refuses syscall") != std::string::npos) continue;
                if (line.rfind("linuxity: ", 0) == 0) line.erase(0, 10);
                if (said.size() < 1500) said += (said.empty() ? "" : "\n") + line;
            }
            std::fclose(f);
        }
        return said;
    };

    // Background: fork, detach, log to the env's log. The child writes a
    // byte to `ready` once it listens (or closes it on failure), so the
    // parent waits for exactly that and no longer.
    for (int attempt = 0;; ++attempt) {
        int ready[2];
        if (::pipe(ready) != 0) { std::perror("linuxity: pipe"); return 1; }
        for (const int fd : ready) (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
        const ::pid_t pid = ::fork();
        if (pid < 0) { std::perror("linuxity: fork"); return 1; }
        if (pid == 0) {
            ::close(ready[0]);
            if (gate >= 0) ::close(gate);      // the launcher's, not the instance's to hold
            (void)::setsid();
            const int log = ::open(o.cfg.log.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
            const int nul = ::open("/dev/null", O_RDWR | O_CLOEXEC);
            if (nul >= 0) ::dup2(nul, 0);
            if (log >= 0) { ::dup2(log, 1); ::dup2(log, 2); }
            // Whatever else the terminal that started us had open is not the
            // guest's: every process in the environment would inherit it.
            const long most = ::sysconf(_SC_OPEN_MAX);
            for (int fd = 3; fd < (most > 0 && most < 65536 ? static_cast<int>(most) : 65536); ++fd)
                if (fd != ready[1] && fd != o.status_fd)
                    if (const int fl = ::fcntl(fd, F_GETFD); fl >= 0 && !(fl & FD_CLOEXEC)) (void)::fcntl(fd, F_SETFD, fl | FD_CLOEXEC);
            o.ready_fd = ready[1];
            setup_status(o);
            std::_Exit(lx::cli::host_run(o, argc, argv));
        }
        ::close(ready[1]);
        char b = 0;
        ::ssize_t n = -1;
        // (two minutes: the slowest start there is, a first one on a phone
        // with its loader to rewrite, takes seconds. Whoever asked is waiting.)
        ::pollfd rp{ready[0], POLLIN, 0};
        int pr;
        do { pr = ::poll(&rp, 1, 120000); } while (pr < 0 && errno == EINTR);
        if (pr == 0) {
            ::close(ready[0]);
            std::fprintf(stderr, "linuxity: %s has not come up in two minutes (pid %d is still at it); its log may say why: linuxity logs @%s\n",
                         o.env_name.c_str(), pid, o.env_name.c_str());
            return 1;
        }
        do { n = ::read(ready[0], &b, 1); } while (n < 0 && errno == EINTR);
        ::close(ready[0]);
        if (n == 1) {
            if (!o.quiet) std::fprintf(stderr, "linuxity: %s is up (pid %d)\n", o.env_name.c_str(), pid);
            return 0;
        }
        int stc = 0;
        while (::waitpid(pid, &stc, 0) < 0 && errno == EINTR) {}
        const int code = WIFEXITED(stc) ? WEXITSTATUS(stc) : 1;
        // 3: another instance held the lock (one started without a launcher,
        // or one still on its way down). Wait for it to listen or to be gone,
        // and in the second case start again, once.
        if (code == 3) {
            if (settled(15000)) return 0;
            if (attempt == 0) continue;
            if (const ::pid_t p = store.running_pid(o.env_name); p > 0)
                std::fprintf(stderr, "linuxity: %s is running (pid %d) but does not answer; `linuxity stop %s` or end that process, then start it again\n",
                             o.env_name.c_str(), p, o.env_name.c_str());
            else
                std::fprintf(stderr, "linuxity: something holds %s/lock but no instance of %s answers\n", o.run_dir.c_str(), o.env_name.c_str());
            return 1;
        }
        const std::string said = why();
        if (said.empty()) std::fprintf(stderr, "linuxity: %s failed to start; see %s\n", o.env_name.c_str(), o.cfg.log.c_str());
        else std::fprintf(stderr, "linuxity: %s failed to start:\n%s\n", o.env_name.c_str(), said.c_str());
        return code ? code : 1;
    }
}

// `__run ENV [--fresh] [flags] [-- program...]`: one program as pid 1 with
// the environment's settings (the user's login shell if none is given).
int cmd_run(int argc, char** argv) {
    if (argc < 3) { std::fprintf(stderr, "usage: linuxity __run ENV [--fresh] [-v host:guest] [-e K=V] [-- program args...]\n"); return 2; }
    Options o;
    o.flags = {"--env", argv[2]};
    if (!load_env(argv[2], o)) return 1;
    // --fresh: like docker run --rm, changes go to a throwaway layer
    bool fresh = false;
    const int orig_argc = argc;
    char** const orig_argv = argv;   // a re-exec under systemd-run must keep --fresh
    std::vector<char*> rest(argv, argv + argc);
    std::erase_if(rest, [&](char* a) { return std::string_view{a} == "--fresh" && (fresh = true); });
    argc = static_cast<int>(rest.size());
    argv = rest.data();
    std::string scratch;
    if (fresh) {
        lx::env::Store store;
        // a re-exec under systemd-run (for exact limits) reuses the same dir
        if (const char* d = std::getenv("LINUXITY_FRESH_DIR"); d && *d) scratch = d;
        else {
            // Next to the env, so a clone stays on one filesystem. Leftovers of
            // runs that died (their pid is gone) are cleared first.
            const std::string tdir = store.dir(o.env_name) + "/temp";
            (void)lx::env::mkdirs(tdir);
            for (const auto& n : lx::env::list_dir(tdir))
                if (const int p = std::atoi(n.c_str()); p > 0 && ::kill(p, 0) != 0 && errno == ESRCH)
                    (void)lx::env::remove_tree(tdir + "/" + n);
            scratch = tdir + "/" + std::to_string(::getpid());
            // Start from what you have now when that's cheap: a clone, or a
            // small enough copy. Otherwise from the clean image.
            const std::string upper = o.cfg.upper;
            constexpr std::uint64_t kCopyMax = 256ull << 20;
            const bool from_now = lx::env::is_dir(upper) &&
                (lx::env::can_clone(tdir) || lx::env::tree_bytes(upper) <= kCopyMax) &&
                lx::env::copy_tree(upper, scratch);
            if (!from_now) {
                (void)lx::env::remove_tree(scratch);
                (void)lx::env::mkdirs(scratch);
                // the image's own owners and modes still apply
                if (const auto m = lx::env::slurp(store.dir(o.env_name) + "/image.meta"))
                    (void)lx::env::write_file_atomic(scratch + "/.linuxity-meta", *m);
                std::fprintf(stderr, "linuxity: --temp starts from the clean image (your changes are too big "
                                     "to copy, and this filesystem can't clone them)\n");
            }
            ::setenv("LINUXITY_FRESH_DIR", scratch.c_str(), 1);
        }
        o.persist = scratch;
        o.flags.insert(o.flags.end(), {"--persist", scratch});
    }
    const int i = parse_flags(argc, argv, 3, o);
    if (i < 0) return 2;
    for (int j = i; j < argc; ++j) o.argv.emplace_back(argv[j]);
    if (o.argv.empty()) o.argv = o.cfg.command;
    std::vector<std::string> layers;
    if (!o.persist.empty()) layers.push_back(o.persist);
    layers.push_back(o.root);
    auto u = lx::env::resolve_user(layers, o.user);
    if (!u && fresh) {
        // a clean-image run predates users added later
        if (!std::getenv("LINUXITY_DELEGATED"))
            std::fprintf(stderr, "linuxity: %s isn't in the clean image; running as root\n", o.user.c_str());
        o.user = "root";
        o.shell.clear();
        o.flags.insert(o.flags.end(), {"--user", "root"});
        u = lx::env::resolve_user(layers, o.user);
    }
    // a bare command name is looked up on the guest's PATH
    if (!o.argv.empty() && o.argv[0].find('/') == std::string::npos) {
        for (const char* dir : {"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}) {
            const std::string cand = std::string{dir} + "/" + o.argv[0];
            bool found = false;
            for (const auto& l : layers) {
                struct ::stat sst{};
                if (::lstat((l + cand).c_str(), &sst) == 0 && (S_ISREG(sst.st_mode) || S_ISLNK(sst.st_mode))) { found = true; break; }
            }
            if (found) { o.argv[0] = cand; break; }
        }
        if (o.argv[0].find('/') == std::string::npos) {
            std::fprintf(stderr, "linuxity: %s: command not found\n", o.argv[0].c_str());
            if (!scratch.empty()) (void)lx::env::remove_tree(scratch);
            return 127;
        }
    }
    if (o.argv.empty())
        o.argv = {o.shell.empty() ? (u ? u->shell : std::string{"/bin/sh"}) : o.shell, "-l"};
    if (o.cwd.empty() && u) o.cwd = u->home;
    setup_status(o);
    const int rc = lx::cli::host_run(o, orig_argc, orig_argv);
    if (!scratch.empty()) (void)lx::env::remove_tree(scratch);
    return rc;
}

int with_args(int (*fn)(int, char**), std::vector<std::string> a) {
    std::vector<char*> av;
    for (auto& x : a) av.push_back(x.data());
    av.push_back(nullptr);
    return fn(static_cast<int>(a.size()), av.data());
}

// Called as `lx` (or lx.exe): argv[0]'s last part, without a suffix.
bool called_as_lx(const char* argv0) {
    std::string_view n = argv0;
    if (const auto s = n.find_last_of('/'); s != std::string_view::npos) n.remove_prefix(s + 1);
    return n == "lx";
}
#endif

}  // namespace

int main(int argc, char** argv) {
#if defined(__linux__)
    lx::host::survive_refused_calls();
#endif
#if !defined(_WIN32)
    if (called_as_lx(argv[0])) return lx_main(argc, argv);
    if (argc < 2) return lx_cli_main(argc, argv);
    const std::string_view sub = argv[1];
    if (sub == "help" && argc > 2 && std::string_view{argv[2]} == "--all") { usage(argv[0]); return 0; }
    // our own re-runs: an instance, a one-off run
    if (sub == "__up") return cmd_up(argc, argv);
    if (sub == "__run") return cmd_run(argc, argv);
    if (sub == "__bus") return lx::cli::session_bus::watcher_main(argc, argv);
    // `linuxity lx ...` works where there's no lx symlink
    if (sub == "lx") {
        std::vector<std::string> a(argv + 1, argv + argc);
        return with_args(lx_main, a);
    }
    // a flag or a path starts the engine on its own (linuxity --root DIR PROG,
    // linuxity /bin/sh); a plain word is a verb. Verbs never contain '/'.
    if (!sub.empty() && sub[0] != '-' && sub.find('/') == std::string_view::npos) return lx_cli_main(argc, argv);
#else
    // The environment verbs (cli.cpp) need the instance supervisor and its
    // control socket, which the Windows backend doesn't have yet. A verb used
    // to fall through to the engine and fail with "give one with --root",
    // which reads as if `linuxity ls` were a typo. Say what is true instead.
    if (argc >= 2) {
        const std::string_view sub = argv[1];
        if (sub == "lx" || lx::cli::find_verb(sub) || !lx::cli::moved_verb(sub).empty()) {
            std::fprintf(stderr,
                "linuxity: `%s` manages environments, which Windows doesn't have yet.\n"
                "  Run a program from an extracted rootfs instead:\n"
                "    linuxity --root C:\\path\\to\\rootfs /bin/bash\n"
                "  Engine flags: linuxity --help\n",
                argv[1]);
            return 2;
        }
    }
#endif
    // anything else: run one program, as linuxity always has
    Options o;
    const int i = parse_flags(argc, argv, 1, o);
    if (i < 0) return 2;
    // a host's private re-entry (macOS fork child / zygote, Windows --check)
    if (i < argc && argv[i][0] == '-' && argv[i][1] != '\0') {
        if (const int rc = lx::cli::host_internal(o, argc, argv, i); rc >= 0) return rc;
        std::fprintf(stderr, "linuxity: unknown option '%s'\n", argv[i]);
        return 2;
    }
    if (i >= argc) { usage(argv[0]); return 2; }
    for (int j = i; j < argc; ++j) o.argv.emplace_back(argv[j]);
    setup_status(o);
    return lx::cli::host_run(o, argc, argv);
}
