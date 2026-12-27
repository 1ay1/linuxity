// linuxity/env/store.hpp
//
// Where environments live and how they are managed. One directory per env:
//
//   $LINUXITY_HOME/envs/<name>/
//       env.vibe        the config (env.vibe is the source of truth)
//       upper/          every write the guest made (the overlay upper)
//       snapshots/<s>/  saved copies of upper/
//       setup           what is left of making it (only until that is done)
//       logs/           a detached instance's log and per-service logs
//       run/            control socket, pid file (only while running)
//
// $LINUXITY_HOME/envs/.trash/<name>@<time>/ is one that was deleted and can
// still be had back. Whatever takes long is made under a name with a leading
// dot and renamed when it is whole, so being killed never leaves half of it.
//
// $LINUXITY_HOME defaults to $XDG_DATA_HOME/linuxity, else
// ~/.local/share/linuxity. The Android app sets it to its files dir.
//
// The rootfs itself is NOT copied: env.vibe points at it, and it is never
// written to. That is what makes reset and snapshot cheap -- they only touch
// upper/.
#pragma once

#include "linuxity/env/config.hpp"
#include "linuxity/env/vibe_edit.hpp"
#include "linuxity/host/case_volume.hpp"
#include "linuxity/host/tmpdir.hpp"

#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>
#if defined(__linux__)
#include <linux/fs.h>     // FICLONE
#include <sys/ioctl.h>
#include <sys/syscall.h>
#elif defined(__APPLE__)
#include <sys/clonefile.h>
#include <sys/mount.h>   // statfs
#endif

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <functional>
#include <optional>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace lx::env {

[[nodiscard]] inline std::string home_dir() {
    if (const char* h = std::getenv("LINUXITY_HOME"); h && *h) return h;
    if (const char* x = std::getenv("XDG_DATA_HOME"); x && *x) return std::string{x} + "/linuxity";
    if (const char* h = std::getenv("HOME"); h && *h) return std::string{h} + "/.local/share/linuxity";
    return lx::host::tmp_path("linuxity-home-" + std::to_string(::getuid()));
}

// Env and snapshot names: [A-Za-z0-9._-], not starting with '.' or '-'.
[[nodiscard]] inline bool valid_name(std::string_view n) {
    if (n.empty() || n.size() > 64 || n[0] == '.' || n[0] == '-') return false;
    for (const char c : n)
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '_' || c == '-' || c == '.'))
            return false;
    return true;
}

[[nodiscard]] inline bool is_dir(const std::string& p) {
    struct ::stat st{};
    return ::stat(p.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
}

[[nodiscard]] inline bool exists(const std::string& p) {
    struct ::stat st{};
    return ::lstat(p.c_str(), &st) == 0;
}

inline bool mkdirs(const std::string& p, mode_t mode = 0755) {
    if (p.empty()) return false;
    std::string cur;
    std::size_t i = 0;
    if (p[0] == '/') { cur = "/"; i = 1; }
    while (i <= p.size()) {
        const auto s = p.find('/', i);
        cur += p.substr(i, (s == std::string::npos ? p.size() : s) - i);
        if (!cur.empty() && cur != "/" && ::mkdir(cur.c_str(), mode) != 0 && errno != EEXIST) return false;
        if (s == std::string::npos) break;
        cur += "/";
        i = s + 1;
    }
    return is_dir(p);
}

[[nodiscard]] inline std::vector<std::string> list_dir(const std::string& p) {
    std::vector<std::string> out;
    if (DIR* d = ::opendir(p.c_str())) {
        while (const ::dirent* e = ::readdir(d)) {
            const std::string_view n = e->d_name;
            if (n == "." || n == "..") continue;
            out.emplace_back(n);
        }
        ::closedir(d);
    }
    std::sort(out.begin(), out.end());
    return out;
}

// Remove a tree without following symlinks. Directories inside it may be
// read-only (a package installed 0555 dirs), so make each writable first.
inline bool remove_tree(const std::string& p) {
    struct ::stat st{};
    if (::lstat(p.c_str(), &st) != 0) return errno == ENOENT;
    if (S_ISDIR(st.st_mode)) {
        (void)::chmod(p.c_str(), 0700);
        bool ok = true;
        for (const auto& n : list_dir(p)) ok = remove_tree(p + "/" + n) && ok;
        return ::rmdir(p.c_str()) == 0 && ok;
    }
    return ::unlink(p.c_str()) == 0;
}

// Copy a tree, keeping symlinks, modes and times. Files are cloned where the
// filesystem can (btrfs, xfs, APFS): instant, and no space until one changes.
// Hard links become separate files; that is fine for an overlay upper.
inline bool copy_tree(const std::string& from, const std::string& to) {
    struct ::stat st{};
    if (::lstat(from.c_str(), &st) != 0) return false;
#if defined(__APPLE__)
    const ::timespec times[2] = {st.st_atimespec, st.st_mtimespec};
#else
    const ::timespec times[2] = {st.st_atim, st.st_mtim};
#endif
    auto keep_times = [&] { (void)::utimensat(AT_FDCWD, to.c_str(), times, AT_SYMLINK_NOFOLLOW); };
    if (S_ISLNK(st.st_mode)) {
        std::string target(static_cast<std::size_t>(st.st_size) + 1, '\0');
        const ::ssize_t n = ::readlink(from.c_str(), target.data(), target.size());
        if (n < 0) return false;
        target.resize(static_cast<std::size_t>(n));
        if (::symlink(target.c_str(), to.c_str()) != 0) return false;
        keep_times();
        return true;
    }
    if (S_ISDIR(st.st_mode)) {
#if defined(__APPLE__)
        // APFS clones a whole tree in one call
        if (!exists(to) && ::clonefile(from.c_str(), to.c_str(), CLONE_NOFOLLOW) == 0) return true;
#endif
        if (::mkdir(to.c_str(), 0700) != 0 && errno != EEXIST) return false;
        bool ok = true;
        for (const auto& n : list_dir(from)) ok = copy_tree(from + "/" + n, to + "/" + n) && ok;
        (void)::chmod(to.c_str(), st.st_mode & 07777);
        keep_times();   // after the children, which touch it
        return ok;
    }
    if (S_ISREG(st.st_mode)) {
#if defined(__APPLE__)
        if (::clonefile(from.c_str(), to.c_str(), CLONE_NOFOLLOW) == 0) return true;   // keeps mode and times
#endif
        const int in = ::open(from.c_str(), O_RDONLY | O_CLOEXEC);
        if (in < 0) return false;
        const int out = ::open(to.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (out < 0) { ::close(in); return false; }
        bool ok = true;
#if defined(__linux__)
        const bool cloned = ::ioctl(out, FICLONE, in) == 0;
#else
        const bool cloned = false;
#endif
        char buf[1 << 16];
        while (!cloned) {
            const ::ssize_t n = ::read(in, buf, sizeof buf);
            if (n == 0) break;
            if (n < 0) { if (errno == EINTR) continue; ok = false; break; }
            for (::ssize_t done = 0; done < n;) {
                errno = 0;
                const ::ssize_t w = ::write(out, buf + done, static_cast<std::size_t>(n - done));
                if (w < 0) { if (errno == EINTR) continue; ok = false; break; }
                done += w;
            }
            if (!ok) break;
        }
        ::close(in);
        (void)::fchmod(out, st.st_mode & 07777);
        (void)::futimens(out, times);
        const int bad = errno;
        if (::close(out) != 0) return false;
        if (!ok) errno = bad;
        return ok;
    }
    // FIFOs and sockets in an upper are leftovers of a run; skip them
    return true;
}

// copy_tree with a thread per core for the files: most of the time goes into
// making thousands of small ones. Returns 0, or the errno of what went wrong.
[[nodiscard]] inline int copy_tree_fast(const std::string& from, const std::string& to) {
#if defined(__APPLE__)
    if (!exists(to) && ::clonefile(from.c_str(), to.c_str(), CLONE_NOFOLLOW) == 0) return 0;
#endif
    struct Dir { std::string from, to; };
    std::vector<Dir> dirs{{from, to}};
    std::vector<std::vector<std::string>> files;
    std::atomic<int> bad{0};
    const auto failed = [&] { int none = 0; bad.compare_exchange_strong(none, errno ? errno : EIO); };
    for (std::size_t d = 0; d < dirs.size() && !bad; ++d) {
        if (::mkdir(dirs[d].to.c_str(), 0700) != 0 && errno != EEXIST) { failed(); break; }
        files.emplace_back();
        DIR* h = ::opendir(dirs[d].from.c_str());
        if (!h) { failed(); break; }
        const Dir here = dirs[d];
        while (const ::dirent* e = ::readdir(h)) {
            const std::string n = e->d_name;
            if (n == "." || n == "..") continue;
            struct ::stat st{};
            const bool sub = e->d_type == DT_DIR ||
                             (e->d_type == DT_UNKNOWN && ::lstat((here.from + "/" + n).c_str(), &st) == 0 && S_ISDIR(st.st_mode));
            if (sub) dirs.push_back({here.from + "/" + n, here.to + "/" + n});
            else files.back().push_back(n);
        }
        ::closedir(h);
    }
    std::atomic<std::size_t> next{0};
    const auto work = [&] {
        for (std::size_t d; (d = next++) < files.size() && !bad;)
            for (const auto& n : files[d])
                if (errno = 0; !copy_tree(dirs[d].from + "/" + n, dirs[d].to + "/" + n)) { failed(); break; }
    };
    std::vector<std::thread> pool(std::clamp(std::thread::hardware_concurrency(), 1u, 8u) - 1);
    for (auto& t : pool) t = std::thread(work);
    work();
    for (auto& t : pool) t.join();
    // modes and times last: a child's making touches its directory
    for (auto it = dirs.rbegin(); it != dirs.rend() && !bad; ++it) {
        struct ::stat st{};
        if (::lstat(it->from.c_str(), &st) != 0) continue;
        (void)::chmod(it->to.c_str(), st.st_mode & 07777);
#if defined(__APPLE__)
        const ::timespec times[2] = {st.st_atimespec, st.st_mtimespec};
#else
        const ::timespec times[2] = {st.st_atim, st.st_mtim};
#endif
        (void)::utimensat(AT_FDCWD, it->to.c_str(), times, AT_SYMLINK_NOFOLLOW);
    }
    return bad;
}

// Everything written under `dir` so far is on the disk when this returns.
inline void sync_tree(const std::string& dir) {
#if defined(__linux__)
    if (const int fd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC); fd >= 0) {
        (void)::syscall(SYS_syncfs, fd);
        ::close(fd);
    }
#else
    (void)dir;
    ::sync();
#endif
}

// Can files in `dir` be cloned (reflinked) instead of copied? Then copy_tree
// of a whole upper is instant and takes no space.
[[nodiscard]] inline bool can_clone(const std::string& dir) {
#if defined(__APPLE__)
    struct ::statfs fs{};
    return ::statfs(dir.c_str(), &fs) == 0 && std::string_view{fs.f_fstypename} == "apfs";
#elif defined(__linux__)
    const std::string a = dir + "/.clone-probe." + std::to_string(::getpid()), b = a + ".b";
    const int in = ::open(a.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (in < 0) return false;
    const int out = ::open(b.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    const bool ok = out >= 0 && ::write(in, "x", 1) == 1 && ::ioctl(out, FICLONE, in) == 0;
    if (out >= 0) ::close(out);
    ::close(in);
    (void)::unlink(a.c_str());
    (void)::unlink(b.c_str());
    return ok;
#else
    (void)dir;
    return false;
#endif
}

[[nodiscard]] inline std::uint64_t tree_bytes(const std::string& p) {
    struct ::stat st{};
    if (::lstat(p.c_str(), &st) != 0) return 0;
    if (!S_ISDIR(st.st_mode)) return static_cast<std::uint64_t>(st.st_blocks) * 512;
    std::uint64_t sum = static_cast<std::uint64_t>(st.st_blocks) * 512;
    for (const auto& n : list_dir(p)) sum += tree_bytes(p + "/" + n);
    return sum;
}

inline bool write_file_atomic(const std::string& path, std::string_view body) {
    const std::string tmp = path + ".tmp." + std::to_string(::getpid());
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    bool ok = true;
    for (std::size_t done = 0; done < body.size();) {
        const ::ssize_t w = ::write(fd, body.data() + done, body.size() - done);
        if (w < 0) { if (errno == EINTR) continue; ok = false; break; }
        done += static_cast<std::size_t>(w);
    }
    ok = ::fsync(fd) == 0 && ok;
    ::close(fd);
    if (!ok || ::rename(tmp.c_str(), path.c_str()) != 0) { ::unlink(tmp.c_str()); return false; }
    return true;
}

[[nodiscard]] inline std::optional<std::string> slurp(const std::string& path) {
    std::ifstream f{path, std::ios::binary};
    if (!f) return std::nullopt;
    std::ostringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

// A short path for the control socket. sun_path is 108 bytes and an app's
// files dir can be long, so fall back to a hashed name under /tmp (or the
// abstract namespace, chosen by the caller) when the natural one won't fit.
[[nodiscard]] inline std::string socket_path_for(const std::string& run_dir) {
    std::string p = run_dir + "/control.sock";
    if (p.size() < 100) return p;
    std::uint64_t h = 1469598103934665603ULL;
    for (const char c : run_dir) { h ^= static_cast<unsigned char>(c); h *= 1099511628211ULL; }
    char buf[64];
    std::snprintf(buf, sizeof buf, "linuxity-%llx.sock", static_cast<unsigned long long>(h));
    return lx::host::tmp_path(buf);
}

class Store {
public:
    explicit Store(std::string home = home_dir()) : home_{std::move(home)} {}

    [[nodiscard]] const std::string& home() const { return home_; }
    [[nodiscard]] std::string envs_dir() const { return home_ + "/envs"; }
    [[nodiscard]] std::string dir(std::string_view n) const { return envs_dir() + "/" + std::string{n}; }
    [[nodiscard]] std::string config_path(std::string_view n) const { return dir(n) + "/env.vibe"; }
    [[nodiscard]] std::string default_upper(std::string_view n) const { return dir(n) + "/upper"; }
    [[nodiscard]] std::string snapshots_dir(std::string_view n) const { return dir(n) + "/snapshots"; }
    [[nodiscard]] std::string logs_dir(std::string_view n) const { return dir(n) + "/logs"; }
    [[nodiscard]] std::string run_dir(std::string_view n) const { return dir(n) + "/run"; }
    [[nodiscard]] std::string socket_path(std::string_view n) const { return socket_path_for(run_dir(n)); }
    [[nodiscard]] std::string pid_path(std::string_view n) const { return run_dir(n) + "/pid"; }

    [[nodiscard]] bool has(std::string_view n) const { return valid_name(n) && exists(config_path(n)); }

    // Environments need a case-sensitive filesystem (host/case_volume.hpp):
    // on a host whose isn't, <home>/envs is a case-sensitive volume, made on
    // first use and attached whenever it isn't. One pathconf once it is.
    // `create` = we're about to make an environment (else only attach an
    // existing volume, never create one just to list nothing).
    bool ensure_storage(bool create, std::string& why) const {
        const std::string image = home_ + "/envs.sparsebundle";
        if (!create && !exists(image) && names().empty()) return true;   // nothing to keep yet
        if (!mkdirs(home_)) { why = "cannot create " + home_; return false; }
        return lx::host::ensure_case_sensitive(envs_dir(), image, why);
    }
    // Scratch for guest runs (/tmp, --fresh layers): on the same volume, so
    // the guest's /tmp is case-sensitive too.
    [[nodiscard]] std::string scratch_dir() const { return envs_dir() + "/.tmp"; }

    // Downloaded images, kept so a second `new` of the same image is instant.
    [[nodiscard]] std::string cache_dir() const { return home_ + "/cache"; }

    // The environment `linuxity` alone opens: the one named in <home>/default,
    // else the only one there is. "" when there's no clear choice.
    [[nodiscard]] std::string default_env() const {
        if (auto t = slurp(home_ + "/default")) {
            std::string n = *t;
            while (!n.empty() && (n.back() == '\n' || n.back() == ' ')) n.pop_back();
            if (has(n)) return n;
        }
        const auto all = names();
        return all.size() == 1 ? all[0] : std::string{};
    }
    bool set_default(std::string_view n) const {
        return mkdirs(home_) && write_file_atomic(home_ + "/default", std::string{n} + "\n");
    }
    [[nodiscard]] std::vector<std::string> names() const {
        std::vector<std::string> out;
        for (auto& n : list_dir(envs_dir()))
            if (has(n)) out.push_back(std::move(n));
        return out;
    }

    // Load and validate. The config's name defaults to the env's, and its
    // upper to <env>/upper; a relative rootfs is relative to the env dir.
    [[nodiscard]] ParseResult load(std::string_view n) const {
        ParseResult r;
        // a swap of upper/ that was cut short (see swap_upper): the old one is
        // whole, and nobody has been told the new one is there
        if (const std::string u = default_upper(n); !exists(u) && is_dir(u + ".before"))
            (void)::rename((u + ".before").c_str(), u.c_str());
        const auto text = slurp(config_path(n));
        if (!text) {
            r.diags.push_back({"", "no such environment: " + std::string{n}, true});
            return r;
        }
        r = parse_config(*text);
        fill_defaults(r.config, n);
        return r;
    }

    void fill_defaults(EnvConfig& c, std::string_view n) const {
        if (c.name.empty()) c.name = std::string{n};
        if (c.upper.empty()) c.upper = default_upper(n);
        else if (c.upper.front() != '/') c.upper = dir(n) + "/" + c.upper;
        if (!c.rootfs.empty() && c.rootfs.front() != '/') c.rootfs = dir(n) + "/" + c.rootfs;
        if (c.log.empty()) c.log = logs_dir(n) + "/linuxity.log";
    }

    // Create a new env pointing at `rootfs`. `extra` is appended to the
    // generated env.vibe (from `env create --set`). Errors are returned as
    // text; empty means success.
    [[nodiscard]] std::string create(std::string_view n, const std::string& rootfs,
                                     std::string_view extra = {}) const {
        if (!valid_name(n)) return "bad name '" + std::string{n} + "' (use letters, digits, . _ -)";
        if (exists(dir(n))) return "environment '" + std::string{n} + "' already exists";
        std::string root = rootfs;
        if (char* rp = ::realpath(rootfs.c_str(), nullptr)) { root = rp; std::free(rp); }
        if (!is_dir(root)) return "rootfs '" + rootfs + "' is not a directory";
        if (!mkdirs(dir(n)) || !mkdirs(default_upper(n)) || !mkdirs(logs_dir(n)))
            return "cannot create " + dir(n) + ": " + std::strerror(errno);
        std::string body = template_text(n, root);
        if (!extra.empty()) { body += "\n"; body += extra; }
        if (auto r = parse_config(body); !r.ok()) {
            (void)remove_tree(dir(n));
            std::string why;
            for (const auto& d : r.diags) if (d.error) why += "\n  " + format_diag(d);
            return "the generated config is invalid:" + why;
        }
        if (!write_file_atomic(config_path(n), body)) {
            (void)remove_tree(dir(n));
            return "cannot write " + config_path(n);
        }
        return {};
    }

    // The env.vibe a new environment starts with: every common setting,
    // most commented out at its default so the file documents itself.
    [[nodiscard]] static std::string template_text(std::string_view n, const std::string& rootfs) {
        std::string t;
        t += "# linuxity environment. Edit by hand or with `linuxity config KEY=VALUE`.\n";
        t += "# Every key: `linuxity config --schema`.\n\n";
        t += "name " + vibe_edit::string_text(n) + "\n";
        t += "rootfs " + vibe_edit::string_text(rootfs) + "\n\n";
        t += "system {\n  hostname " + vibe_edit::string_text(n) + "\n"
             "  # kernel-release 6.12.0\n  # timezone Europe/Berlin\n  # locale en_US.UTF-8\n}\n\n";
        t += "login {\n  user root\n  # shell /usr/bin/zsh\n  # cwd /root\n  # umask 022\n}\n\n";
        t += "network {\n  # dns [ 1.1.1.1 8.8.8.8 ]\n}\n\n";
        t += "limits {\n  # cpus 2\n  # memory 2G\n  # pids 4096\n}\n\n";
        t += "storage {\n  persist true\n}\n\n";
        t += "env {\n  # EDITOR vim\n}\n\n";
        t += "# mount phone {\n#   host /sdcard\n#   at /mnt/phone\n# }\n\n";
        t += "# service sshd {\n#   command [ /usr/bin/sshd -D ]\n#   restart on-failure\n# }\n";
        return t;
    }

    // Put `fresh` in upper/'s place. The old one is kept as the snapshot
    // `keep`, or removed when that is empty. At every moment one of the two is
    // whole and found: load() undoes a swap that didn't finish.
    [[nodiscard]] std::string swap_upper(std::string_view n, const std::string& upper, const std::string& fresh,
                                         const std::string& keep) const {
        const std::string before = upper + ".before";
        sync_tree(fresh);
        if (exists(upper)) (void)remove_tree(before);
        if (exists(upper) && ::rename(upper.c_str(), before.c_str()) != 0) {
            const std::string why = std::strerror(errno);
            (void)remove_tree(fresh);
            return "cannot set " + upper + " aside: " + why;
        }
        if (::rename(fresh.c_str(), upper.c_str()) != 0) {
            const std::string why = std::strerror(errno);
            (void)::rename(before.c_str(), upper.c_str());
            (void)remove_tree(fresh);
            return "cannot put the new state in place: " + why;
        }
        if (!exists(before)) return {};
        if (keep.empty()) { (void)remove_tree(before); return {}; }
        const std::string to = snapshots_dir(n) + "/" + keep;
        if (!mkdirs(snapshots_dir(n)) || !remove_snapshot(to) || ::rename(before.c_str(), to.c_str()) != 0)
            return "done, but the state before is only in " + before;
        if (const auto cfg = slurp(config_path(n))) (void)write_file_atomic(to + ".vibe", *cfg);
        return {};
    }

    // Wipe upper/ so the next run starts from the clean image. `keep`: a
    // snapshot to keep the changes as.
    [[nodiscard]] std::string reset(std::string_view n, const std::string& keep = {}) const {
        auto r = load(n);
        if (!r.ok()) return "cannot load " + std::string{n};
        const std::string fresh = r.config.upper + ".fresh";
        (void)remove_tree(fresh);
        if (!mkdirs(fresh)) return "cannot make " + fresh + ": " + std::strerror(errno);
        // owners and modes of the image itself (see `linuxity new`) outlive a reset
        if (const auto m = slurp(dir(n) + "/image.meta"); m && !write_file_atomic(fresh + "/.linuxity-meta", *m)) {
            const std::string why = std::strerror(errno);
            (void)remove_tree(fresh);
            return "cannot write the image's owners: " + why;
        }
        return swap_upper(n, r.config.upper, fresh, keep);
    }

    [[nodiscard]] std::vector<std::string> snapshots(std::string_view n) const {
        std::vector<std::string> out;
        for (auto& s : list_dir(snapshots_dir(n)))
            if (valid_name(s) && is_dir(snapshots_dir(n) + "/" + s)) out.push_back(std::move(s));
        return out;
    }

    [[nodiscard]] std::string snapshot(std::string_view n, std::string_view snap) const {
        if (!valid_name(snap)) return "bad snapshot name '" + std::string{snap} + "'";
        auto r = load(n);
        if (!r.ok()) return "cannot load " + std::string{n};
        const std::string to = snapshots_dir(n) + "/" + std::string{snap};
        if (exists(to)) return "snapshot '" + std::string{snap} + "' already exists";
        if (!mkdirs(snapshots_dir(n))) return "cannot create " + snapshots_dir(n);
        const std::string tmp = to + ".partial";
        (void)remove_tree(tmp);
        if (const int bad = copy_tree_fast(r.config.upper, tmp)) {
            (void)remove_tree(tmp);
            return std::string{"copy failed: "} + std::strerror(bad);
        }
        sync_tree(tmp);
        // the config at the time, so a restore brings both back
        if (const auto cfg = slurp(config_path(n))) (void)write_file_atomic(tmp + ".vibe", *cfg);
        if (::rename(tmp.c_str(), to.c_str()) != 0) { (void)remove_tree(tmp); return "rename failed"; }
        if (exists(tmp + ".vibe")) (void)::rename((tmp + ".vibe").c_str(), (to + ".vibe").c_str());
        return {};
    }

    // `keep`: a snapshot to keep the state before as.
    [[nodiscard]] std::string restore(std::string_view n, std::string_view snap, const std::string& keep = {}) const {
        auto r = load(n);
        if (!r.ok()) return "cannot load " + std::string{n};
        const std::string from = snapshots_dir(n) + "/" + std::string{snap};
        if (!valid_name(snap) || !is_dir(from)) return "no snapshot '" + std::string{snap} + "'";
        const std::string tmp = r.config.upper + ".restoring";
        (void)remove_tree(tmp);
        if (const int bad = copy_tree_fast(from, tmp)) {
            (void)remove_tree(tmp);
            return std::string{"copy failed: "} + std::strerror(bad);
        }
        const auto cfg = slurp(from + ".vibe");   // (swapping may replace the snapshot called `keep`)
        if (const auto e = swap_upper(n, r.config.upper, tmp, keep); !e.empty()) return e;
        if (cfg) (void)write_file_atomic(config_path(n), *cfg);
        return {};
    }

    [[nodiscard]] std::string drop_snapshot(std::string_view n, std::string_view snap) const {
        const std::string p = snapshots_dir(n) + "/" + std::string{snap};
        if (!valid_name(snap) || !is_dir(p)) return "no snapshot '" + std::string{snap} + "'";
        return remove_snapshot(p) ? std::string{} : "cannot remove " + p;
    }
    static bool remove_snapshot(const std::string& p) {
        (void)::unlink((p + ".vibe").c_str());
        return remove_tree(p);
    }

    // -- the trash: environments deleted but not gone ------------------------

    struct Trashed { std::string id, name; std::int64_t when{0}; };
    [[nodiscard]] std::string trash_dir() const { return envs_dir() + "/.trash"; }
    // Newest first.
    [[nodiscard]] std::vector<Trashed> trash() const {
        std::vector<Trashed> out;
        for (const auto& id : list_dir(trash_dir())) {
            const auto at = id.rfind('@');
            if (at == std::string::npos || !valid_name(std::string_view{id}.substr(0, at))) continue;
            out.push_back({id, id.substr(0, at), std::strtoll(id.c_str() + at + 1, nullptr, 10)});
        }
        std::ranges::sort(out, std::greater{}, &Trashed::when);
        return out;
    }
    [[nodiscard]] std::string to_trash(std::string_view n) const {
        if (!has(n)) return "no such environment: " + std::string{n};
        if (!mkdirs(trash_dir(), 0700)) return "cannot create " + trash_dir();
        auto when = static_cast<std::int64_t>(::time(nullptr));
        std::string to;
        do to = trash_dir() + "/" + std::string{n} + "@" + std::to_string(when++); while (exists(to));
        return ::rename(dir(n).c_str(), to.c_str()) == 0 ? std::string{} : std::string{"cannot remove it: "} + std::strerror(errno);
    }
    // Bring one back, as `as` ("": the name it had).
    [[nodiscard]] std::string untrash(std::string_view id, std::string_view as) const {
        const auto at = id.rfind('@');
        const std::string from = trash_dir() + "/" + std::string{id};
        if (id.find('/') != std::string_view::npos || at == std::string_view::npos || !is_dir(from))
            return "nothing called '" + std::string{id} + "' in the trash";
        const std::string_view name = as.empty() ? id.substr(0, at) : as;
        if (!valid_name(name)) return "bad name '" + std::string{name} + "'";
        if (exists(dir(name))) return "environment '" + std::string{name} + "' already exists";
        return ::rename(from.c_str(), dir(name).c_str()) == 0 ? std::string{} : std::strerror(errno);
    }
    // Remove for good what was deleted before `before`, and what makings that
    // were cut short left behind.
    void sweep(std::int64_t before) const {
        for (const auto& t : trash())
            if (t.when < before) (void)remove_tree(trash_dir() + "/" + t.id);
        for (const auto& f : list_dir(envs_dir())) {
            const auto dot = f.rfind(".making.");
            if (f.front() != '.' || dot == std::string::npos) continue;
            const long pid = std::strtol(f.c_str() + dot + 8, nullptr, 10);
            if (pid > 0 && ::kill(static_cast<::pid_t>(pid), 0) != 0 && errno == ESRCH) (void)remove_tree(envs_dir() + "/" + f);
        }
    }
    // An environment whose settings file is gone (a full disk, a hand) but
    // whose files are there would not be listed, and look lost. Give it
    // default settings back.
    void mend() const {
        for (const auto& n : list_dir(envs_dir())) {
            if (!valid_name(n) || exists(config_path(n)) || !is_dir(dir(n) + "/rootfs/etc")) continue;
            (void)write_file_atomic(config_path(n), template_text(n, "rootfs"));
        }
    }
    // Where an environment is put together before it gets its name.
    [[nodiscard]] std::string staging(std::string_view n) const {
        return envs_dir() + "/." + std::string{n} + ".making." + std::to_string(::getpid());
    }
    // It is whole: on the disk, then under its name.
    [[nodiscard]] std::string publish(const std::string& staged, std::string_view n) const {
        sync_tree(staged);
        if (exists(dir(n))) return "environment '" + std::string{n} + "' already exists";
        return ::rename(staged.c_str(), dir(n).c_str()) == 0 ? std::string{} : std::string{"cannot put it in place: "} + std::strerror(errno);
    }

    [[nodiscard]] std::string remove(std::string_view n) const {
        if (!has(n)) return "no such environment: " + std::string{n};
        // an upper outside the env dir is the user's; leave it
        return remove_tree(dir(n)) ? std::string{} : "cannot remove " + dir(n) + ": " + std::strerror(errno);
    }

    [[nodiscard]] std::string rename(std::string_view from, std::string_view to) const {
        if (!has(from)) return "no such environment: " + std::string{from};
        if (!valid_name(to)) return "bad name '" + std::string{to} + "'";
        if (exists(dir(to))) return "environment '" + std::string{to} + "' already exists";
        if (::rename(dir(from).c_str(), dir(to).c_str()) != 0) return std::strerror(errno);
        return {};
    }

    // The pid of a running instance, or 0. A stale pid file is ignored.
    [[nodiscard]] ::pid_t running_pid(std::string_view n) const {
        const auto t = slurp(pid_path(n));
        if (!t) return 0;
        const long pid = std::strtol(t->c_str(), nullptr, 10);
        // ours to signal, or it is somebody else's process that got the number
        // since (after a restart of the machine, say)
        if (pid <= 0 || ::kill(static_cast<::pid_t>(pid), 0) != 0) return 0;
#if defined(__linux__)
        // ...or another environment's instance: on a phone every instance
        // dies with the app and they come back together, with each other's
        // old numbers. It is this one's if it was run as `__up <name>`.
        if (const auto cmd = slurp("/proc/" + std::to_string(pid) + "/cmdline")) {
            std::string want{"__up"};
            want.push_back('\0');
            want += n;
            want.push_back('\0');
            if (cmd->find(want) == std::string::npos) return 0;
        }
#endif
        return static_cast<::pid_t>(pid);
    }

private:
    std::string home_;
};

}  // namespace lx::env
