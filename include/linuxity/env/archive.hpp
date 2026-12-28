// linuxity/env/archive.hpp
//
// Unpacks a distro image (a tar, gzip/xz/zstd compressed) into a directory,
// as an unprivileged user.
//
// What a plain `tar -x` gets wrong here:
//   * ownership. We can't chown, so the owners and the set-ID bits come back
//     as a list for linuxity's metadata journal, which shows them to guests.
//   * hard links. Android refuses link(2) to apps, so a refused link becomes
//     a copy (fine for the read-only lower layer).
//   * devices and FIFOs can't be made; linuxity serves /dev itself.
//   * safety. Every path is resolved with openat and O_NOFOLLOW from the
//     target directory, so a hostile archive (`..`, absolute paths, a symlink
//     followed by a file "through" it) can't write outside it.
//
// gzip and xz are built in (zlib, present on every host including Android,
// and the vendored XZ Embedded: a phone has no `xz`, and most distributions
// publish .tar.xz); zstd goes through the host's `zstd` when it exists.
#pragma once

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <xz.h>
#include <zlib.h>

#include "linuxity/host/pipe.hpp"

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace lx::env::archive {

enum class Compression { none, gzip, xz, zstd, unknown };

[[nodiscard]] inline Compression sniff(const unsigned char* m, std::size_t n) {
    if (n >= 2 && m[0] == 0x1f && m[1] == 0x8b) return Compression::gzip;
    if (n >= 6 && std::memcmp(m, "\xfd" "7zXZ\0", 6) == 0) return Compression::xz;
    if (n >= 4 && m[0] == 0x28 && m[1] == 0xb5 && m[2] == 0x2f && m[3] == 0xfd) return Compression::zstd;
    if (n >= 262 && std::memcmp(m + 257, "ustar", 5) == 0) return Compression::none;
    return Compression::unknown;
}

[[nodiscard]] inline Compression sniff(const std::string& path) {
    unsigned char m[262] = {};
    std::FILE* f = std::fopen(path.c_str(), "rbe");
    if (!f) return Compression::unknown;
    const std::size_t n = std::fread(m, 1, sizeof m, f);
    std::fclose(f);
    return sniff(m, n);
}

[[nodiscard]] inline const char* tool_for(Compression c) {
    return c == Compression::zstd ? "zstd" : nullptr;
}

[[nodiscard]] inline bool have_tool(const char* name) {
    const char* path = std::getenv("PATH");
    std::string_view rest = path ? path : "/usr/bin:/bin";
    while (!rest.empty()) {
        const auto c = rest.find(':');
        const std::string p = std::string{rest.substr(0, c)} + "/" + name;
        if (::access(p.c_str(), X_OK) == 0) return true;
        if (c == std::string_view::npos) break;
        rest.remove_prefix(c + 1);
    }
    return false;
}

// A byte source: a tar, plain or gzip- or xz-compressed (decoded here,
// member after member), from a file or from stdin as it arrives; or a
// decompressor process's stdout for zstd.
class Source {
public:
    Source() = default;
    Source(const Source&) = delete;
    Source& operator=(const Source&) = delete;
    ~Source() { close(); }
    // Every byte of the archive itself, as it is read: a digest of the file
    // without reading it a second time. Set before open(); see tapped().
    void tap(std::function<void(const char*, std::size_t)> f) { tap_ = std::move(f); }
    // The tap gets all of it (not so when zstd reads the file itself).
    [[nodiscard]] bool tapped() const noexcept { return tap_ && pid_ < 0; }
    // Bytes of the archive read so far, and its size (0: not a file, unknown).
    [[nodiscard]] std::uint64_t offset() const noexcept { return read_; }
    [[nodiscard]] std::uint64_t size() const noexcept { return size_; }

    // `path` "-": stdin, plain, gzip or xz.
    bool open(const std::string& path, std::string& why) {
        const bool in = path == "-";
        in_ = in ? ::dup(0) : ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
        if (in_ < 0) { why = in ? std::string{"cannot read stdin"} : "cannot open " + path + ": " + std::strerror(errno); return false; }
        if (struct ::stat st{}; ::fstat(in_, &st) == 0 && S_ISREG(st.st_mode)) size_ = static_cast<std::uint64_t>(st.st_size);
        buf_.resize(std::size_t{1} << 18);
        // enough of it to tell what it is (a pipe hands over a little at a time)
        while (have_ < 512) {
            const ::ssize_t n = ::read(in_, buf_.data() + have_, buf_.size() - have_);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            have_ += static_cast<std::size_t>(n);
        }
        const Compression c = sniff(reinterpret_cast<const unsigned char*>(buf_.data()), have_);
        const std::string what = in ? std::string{"what is piped in"} : path;
        if (in && have_ == 0) { why = "nothing arrived to unpack"; return false; }
        if (c == Compression::unknown) { why = what + " is not a tar archive (or a compressed one)"; return false; }
        if (c == Compression::none || c == Compression::gzip) {
            read_ = have_;
            if (tap_ && have_) tap_(buf_.data(), have_);
            raw_ = c == Compression::none;
            if (!raw_) {
                if (::inflateInit2(&z_, 15 + 16) != Z_OK) { why = "cannot unpack: out of memory"; return false; }
                inflating_ = true;
                z_.next_in = reinterpret_cast<Bytef*>(buf_.data());
                z_.avail_in = static_cast<uInt>(have_);
            }
            return true;
        }
        if (c == Compression::xz) {
            read_ = have_;
            if (tap_ && have_) tap_(buf_.data(), have_);
            static const bool tables = (::xz_crc32_init(), ::xz_crc64_init(), true);
            (void)tables;
            // (the dictionary is allocated as the stream asks, up to this:
            // xz -9 asks for 64 MiB; more than 256 is nobody's image)
            xz_ = ::xz_dec_init(XZ_DYNALLOC, 256u << 20);
            if (!xz_) { why = "cannot unpack: out of memory"; return false; }
            xzb_.in = reinterpret_cast<const std::uint8_t*>(buf_.data());
            xzb_.in_pos = 0;
            xzb_.in_size = have_;
            return true;
        }
        const char* tool = tool_for(c);
        if (in) { why = std::string{"what is piped in is "} + tool + "-compressed: pipe a .tar, a .tar.gz or a .tar.xz, or name the file"; return false; }
        if (!have_tool(tool)) {
            why = path + " is " + tool + "-compressed and this system has no `" + tool +
                  "`; use a .tar.gz or .tar.xz image, or decompress it first";
            return false;
        }
        ::close(in_);
        in_ = -1;
        int p[2];
        if (host::pipe_cloexec(p) != 0) { why = std::strerror(errno); return false; }
        pid_ = ::fork();
        if (pid_ == 0) {
            ::dup2(p[1], 1);
            const int from = ::open(path.c_str(), O_RDONLY);
            if (from < 0) ::_exit(127);
            ::dup2(from, 0);
            ::execlp(tool, tool, "-dc", static_cast<char*>(nullptr));
            ::_exit(127);
        }
        ::close(p[1]);
        fd_ = p[0];
        return pid_ > 0;
    }
    // Read exactly n bytes; false at end of data or on an error.
    bool read_exact(void* buf, std::size_t n) {
        auto* p = static_cast<char*>(buf);
        if (fd_ >= 0) {
            while (n > 0) {
                const ::ssize_t got = ::read(fd_, p, n);
                if (got < 0 && errno == EINTR) continue;
                if (got <= 0) return false;
                p += got;
                n -= static_cast<std::size_t>(got);
            }
            return true;
        }
        if (raw_) {
            while (n > 0) {
                if (at_ == have_ && !fill()) return false;
                const std::size_t k = std::min(n, have_ - at_);
                std::memcpy(p, buf_.data() + at_, k);
                at_ += k; p += k; n -= k;
            }
            return true;
        }
        if (xz_) {
            if (bad_ || ended_) return false;
            xzb_.out = reinterpret_cast<std::uint8_t*>(p);
            xzb_.out_pos = 0;
            xzb_.out_size = n;
            while (xzb_.out_pos < n) {
                bool last = false;
                if (xzb_.in_pos == xzb_.in_size) {
                    last = !fill();
                    xzb_.in = reinterpret_cast<const std::uint8_t*>(buf_.data());
                    xzb_.in_pos = 0;
                    xzb_.in_size = last ? 0 : have_;
                }
                const ::xz_ret rc = ::xz_dec_catrun(xz_, &xzb_, last ? 1 : 0);
                if (rc == XZ_STREAM_END) { ended_ = true; return xzb_.out_pos == n; }
                // (a check this build can't compute is no error: the image's
                // own checksum, taken of the file, is what vouches for it)
                if (rc != XZ_OK && rc != XZ_UNSUPPORTED_CHECK) { bad_ = true; xz_why_ = rc; return false; }
                if (last) { bad_ = true; return false; }      // cut short
            }
            return true;
        }
        if (!inflating_ || bad_) return false;
        while (n > 0) {
            // (avail_out is 32 bits)
            const std::size_t want = std::min<std::size_t>(n, std::size_t{1} << 30);
            z_.next_out = reinterpret_cast<Bytef*>(p);
            z_.avail_out = static_cast<uInt>(want);
            while (z_.avail_out > 0) {
                if (z_.avail_in == 0) {
                    if (!fill()) { if (!between_) bad_ = true; return false; }   // the end, or cut short inside a member
                    z_.next_in = reinterpret_cast<Bytef*>(buf_.data());
                    z_.avail_in = static_cast<uInt>(have_);
                }
                if (between_) {
                    // gzip members follow one another (a backup is many); what
                    // is no member is padding, as gzip itself takes it
                    if (z_.next_in[0] != 0x1f) { z_.avail_in = 0; ended_ = true; return false; }
                    (void)::inflateReset(&z_);
                    between_ = false;
                }
                const int rc = ::inflate(&z_, Z_NO_FLUSH);
                if (rc == Z_STREAM_END) between_ = true;
                else if (rc != Z_OK && rc != Z_BUF_ERROR) { bad_ = true; return false; }
            }
            p += want;
            n -= want;
        }
        return true;
    }
    // Read what is left: the last checksum comes after the last byte.
    void drain() {
        char buf[4096];
        if (fd_ < 0) while (read_exact(buf, sizeof buf)) {}
    }
    // Why an .xz could not be decoded, or nullptr: it was (or it was none).
    [[nodiscard]] const char* xz_error() const noexcept {
        switch (xz_why_) {
            case XZ_MEM_ERROR: return "out of memory";
            case XZ_MEMLIMIT_ERROR: return "it was compressed with a dictionary larger than 256 MiB";
            case XZ_OPTIONS_ERROR: return "it uses an .xz filter this build doesn't have";
            case XZ_FORMAT_ERROR: case XZ_DATA_ERROR: case XZ_BUF_ERROR: return "it is damaged";
            default: return nullptr;
        }
    }
    // Close; false if the decompressor failed or the compressed stream was bad.
    bool close() {
        bool ok = !bad_;
        if (inflating_) { (void)::inflateEnd(&z_); inflating_ = false; }
        if (xz_) { ::xz_dec_end(xz_); xz_ = nullptr; }
        if (in_ >= 0) { ::close(in_); in_ = -1; }
        if (fd_ >= 0) { ::close(fd_); fd_ = -1; }
        if (pid_ > 0) {
            int st = 0;
            ::waitpid(pid_, &st, 0);
            ok = ok && WIFEXITED(st) && WEXITSTATUS(st) == 0;
            pid_ = -1;
        }
        return ok;
    }

private:
    // The next piece of the archive into buf_; false at its end.
    bool fill() {
        if (in_ < 0 || ended_) return false;
        for (;;) {
            const ::ssize_t n = ::read(in_, buf_.data(), buf_.size());
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) { ended_ = true; if (n < 0) bad_ = true; return false; }
            have_ = static_cast<std::size_t>(n);
            at_ = 0;
            read_ += have_;
            if (tap_) tap_(buf_.data(), have_);
            return true;
        }
    }

    std::function<void(const char*, std::size_t)> tap_;
    std::vector<char> buf_;
    std::size_t have_{0}, at_{0};
    std::uint64_t read_{0}, size_{0};
    ::z_stream z_{};
    ::xz_dec* xz_{nullptr};
    ::xz_buf xzb_{};
    int xz_why_{0};
    bool inflating_{false}, raw_{false}, between_{false}, ended_{false}, bad_{false};
    int in_{-1};       // the archive itself
    int fd_{-1};       // a decompressor's output
    ::pid_t pid_{-1};
};

// What the host couldn't hold for us: owners other than root, and modes the
// metadata journal should restate.
struct Meta {
    std::string path;   // guest path ("/usr/bin/sudo")
    std::uint32_t uid, gid, mode;
};

struct Result {
    std::uint64_t files{0}, dirs{0}, links{0}, copied_links{0}, skipped{0};
    std::uint64_t bytes{0};    // of file contents written
    std::vector<Meta> meta;
    bool ended{false};         // the archive's own end mark was there
    std::string error;
};

// What a caller may want of an unpacking as it goes.
struct Watch {
    // every byte of the archive as it is read: its digest, in the same pass
    std::function<void(const char*, std::size_t)> tap;
    bool tapped{false};        // ...and the tap did get all of it (not through xz or zstd)
    // now and then: entries made, bytes of the archive read and its size (0:
    // unknown), bytes written
    std::function<void(std::uint64_t entries, std::uint64_t read, std::uint64_t size, std::uint64_t written)> progress;
};

namespace detail {

[[nodiscard]] inline std::uint64_t num(const char* f, std::size_t n) {
    if (n && (static_cast<unsigned char>(f[0]) & 0x80)) {   // GNU base-256
        std::uint64_t v = static_cast<unsigned char>(f[0]) & 0x7f;
        for (std::size_t i = 1; i < n; ++i) v = (v << 8) | static_cast<unsigned char>(f[i]);
        return v;
    }
    std::uint64_t v = 0;
    std::size_t i = 0;
    while (i < n && (f[i] == ' ' || f[i] == '\0')) ++i;
    for (; i < n && f[i] >= '0' && f[i] <= '7'; ++i) v = v * 8 + static_cast<unsigned>(f[i] - '0');
    return v;
}

[[nodiscard]] inline std::string field(const char* f, std::size_t n) {
    return std::string{f, ::strnlen(f, n)};
}

// "a/./b/" -> "a/b"; "" for "." or anything with "..".
[[nodiscard]] inline std::string clean(std::string_view p) {
    std::string out;
    while (!p.empty()) {
        const auto s = p.find('/');
        const std::string_view c = p.substr(0, s);
        if (c == "..") return {};
        if (!c.empty() && c != ".") {
            if (!out.empty()) out.push_back('/');
            out.append(c);
        }
        if (s == std::string_view::npos) break;
        p.remove_prefix(s + 1);
    }
    return out;
}

// Open the directory that holds `rel` (creating missing parents), never
// following a symlink. Returns the leaf name in `leaf`, or -1.
inline int open_parent(int root, const std::string& rel, std::string& leaf) {
    int dir = ::dup(root);
    std::string_view rest = rel;
    for (;;) {
        const auto s = rest.find('/');
        if (s == std::string_view::npos) { leaf = std::string{rest}; return dir; }
        const std::string c{rest.substr(0, s)};
        (void)::mkdirat(dir, c.c_str(), 0755);
        const int next = ::openat(dir, c.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        ::close(dir);
        if (next < 0) return -1;
        dir = next;
        rest.remove_prefix(s + 1);
    }
}

inline bool write_all(int fd, const char* p, std::size_t n) {
    while (n > 0) {
        const ::ssize_t w = ::write(fd, p, n);
        if (w < 0) { if (errno == EINTR) continue; return false; }
        p += w;
        n -= static_cast<std::size_t>(w);
    }
    return true;
}

inline bool copy_fd(int in, int out) {
    char buf[1 << 16];
    for (;;) {
        const ::ssize_t n = ::read(in, buf, sizeof buf);
        if (n == 0) return true;
        if (n < 0) { if (errno == EINTR) continue; return false; }
        if (!write_all(out, buf, static_cast<std::size_t>(n))) return false;
    }
}

}  // namespace detail

// Unpack `archive` into `dest` (created if missing). Entries under `strip`
// (e.g. "root.x86_64") have it removed; others are skipped when it's set.
// `progress` gets the entry count now and then. `first`: what the first entry
// has to be called, or this is not the archive it is taken for.
[[nodiscard]] inline Result extract(const std::string& archive, const std::string& dest,
                                    const std::string& strip = {},
                                    const std::function<void(std::uint64_t)>& progress = {},
                                    std::string_view first = {}, Watch* watch = nullptr) {
    Result r;
    Source src;
    if (watch && watch->tap) src.tap(watch->tap);
    if (!src.open(archive, r.error)) return r;
    if (watch) watch->tapped = src.tapped();
    std::uint64_t told = 0;    // bytes written when the watch was last told
    (void)::mkdir(dest.c_str(), 0755);
    const int root = ::open(dest.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (root < 0) { r.error = "cannot open " + dest + ": " + std::strerror(errno); return r; }
    struct DirMode { std::string rel; std::uint32_t mode; std::int64_t mtime; };
    std::vector<DirMode> dirs;
    const std::string strip_clean = detail::clean(strip);

    std::string long_name, long_link;
    std::string pax_path, pax_link;
    std::int64_t pax_size = -1, pax_uid = -1, pax_gid = -1;
    char h[512];
    int zero_blocks = 0;
    std::vector<char> data;
    int at_dir = -1;            // the directory the last entry went into
    std::string at_name;
    const ::mode_t old_umask = ::umask(0);

    while (src.read_exact(h, 512)) {
        bool zero = true;
        for (const char c : h) if (c) { zero = false; break; }
        if (zero) { if (++zero_blocks == 2) { r.ended = true; src.drain(); break; } continue; }
        zero_blocks = 0;

        const char type = h[156];
        std::uint64_t size = detail::num(h + 124, 12);
        if (pax_size >= 0 && type != 'x' && type != 'g') size = static_cast<std::uint64_t>(pax_size);
        const std::uint64_t padded = (size + 511) & ~std::uint64_t{511};

        // metadata records that describe the NEXT entry
        if (type == 'L' || type == 'K' || type == 'x' || type == 'g') {
            data.resize(padded);
            if (padded && !src.read_exact(data.data(), padded)) break;
            const std::string body = size ? std::string{data.data(), ::strnlen(data.data(), size)} : std::string{};
            if (type == 'L') long_name = body;
            else if (type == 'K') long_link = body;
            else if (type == 'x') {
                std::string_view rest{data.data(), size};
                while (!rest.empty()) {
                    const auto sp = rest.find(' ');
                    if (sp == std::string_view::npos) break;
                    const std::size_t len = std::strtoul(std::string{rest.substr(0, sp)}.c_str(), nullptr, 10);
                    if (len == 0 || len > rest.size()) break;
                    const std::string_view rec = rest.substr(sp + 1, len - sp - 2);   // drop "\n"
                    const auto eq = rec.find('=');
                    const std::string_view k = rec.substr(0, eq), v = rec.substr(eq + 1);
                    if (k == "path") pax_path = v;
                    else if (k == "linkpath") pax_link = v;
                    else if (k == "size") pax_size = std::strtoll(std::string{v}.c_str(), nullptr, 10);
                    else if (k == "uid") pax_uid = std::strtoll(std::string{v}.c_str(), nullptr, 10);
                    else if (k == "gid") pax_gid = std::strtoll(std::string{v}.c_str(), nullptr, 10);
                    rest.remove_prefix(len);
                }
            }
            continue;
        }

        std::string name = !pax_path.empty() ? pax_path : !long_name.empty() ? long_name : [&] {
            std::string n = detail::field(h, 100);
            if (std::memcmp(h + 257, "ustar", 5) == 0 && h[345])
                n = detail::field(h + 345, 155) + "/" + n;
            return n;
        }();
        std::string link = !pax_link.empty() ? pax_link : !long_link.empty() ? long_link : detail::field(h + 157, 100);
        const std::uint32_t mode = static_cast<std::uint32_t>(detail::num(h + 100, 8)) & 07777;
        const auto uid = static_cast<std::uint32_t>(pax_uid >= 0 ? pax_uid : static_cast<std::int64_t>(detail::num(h + 108, 8)));
        const auto gid = static_cast<std::uint32_t>(pax_gid >= 0 ? pax_gid : static_cast<std::int64_t>(detail::num(h + 116, 8)));
        const auto mtime = static_cast<std::int64_t>(detail::num(h + 136, 12));
        long_name.clear(); long_link.clear(); pax_path.clear(); pax_link.clear();
        pax_size = pax_uid = pax_gid = -1;

        std::string rel = detail::clean(name);
        if (!first.empty() && r.files == 0 && rel != first) { r.error = "not the expected kind of archive"; goto done; }
        bool keep = !rel.empty();
        if (keep && !strip_clean.empty()) {
            if (rel == strip_clean) keep = false;   // the top dir itself
            else if (rel.starts_with(strip_clean + "/")) rel = rel.substr(strip_clean.size() + 1);
            else keep = false;
        }
        const bool is_file = type == '0' || type == '\0' || type == '7';
        auto skip_data = [&] {
            char buf[512];
            for (std::uint64_t left = is_file ? padded : 0; left > 0; left -= 512)
                if (!src.read_exact(buf, 512)) return false;
            return true;
        };
        if (!keep) { if (!skip_data()) break; continue; }

        // Entries come directory by directory: keep the last one open. (It
        // can't have been swapped for a symlink meanwhile: nothing here
        // removes a directory.)
        const auto cut = rel.rfind('/');
        const std::string parent = cut == std::string::npos ? std::string{} : rel.substr(0, cut);
        std::string leaf = cut == std::string::npos ? rel : rel.substr(cut + 1);
        if (at_dir < 0 || parent != at_name) {
            if (at_dir >= 0) ::close(at_dir);
            at_dir = detail::open_parent(root, rel, leaf);
            at_name = parent;
        }
        const int dir = at_dir;
        // A name the host refuses is one file less; a disk that is full or
        // failing is no unpacked image at all.
        const auto hard = [](int e) { return e == ENOSPC || e == EDQUOT || e == EIO || e == EROFS || e == EMFILE || e == ENOMEM; };
        errno = 0;
        if (dir < 0) { ++r.skipped; if (!skip_data()) break; continue; }

        bool ok = true;
        if (type == '5') {
            if (::mkdirat(dir, leaf.c_str(), 0755) != 0 && errno != EEXIST) ok = false;
            dirs.push_back({rel, mode, mtime});
            ++r.dirs;
        } else if (is_file) {
            (void)::unlinkat(dir, leaf.c_str(), 0);
            const int fd = ::openat(dir, leaf.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
            if (fd < 0) ok = false;
            char buf[1 << 16];
            bool holes = false;
            for (std::uint64_t left = size; left > 0;) {
                const std::size_t k = static_cast<std::size_t>(std::min<std::uint64_t>(left, sizeof buf));
                if (!src.read_exact(buf, k)) { if (fd >= 0) ::close(fd); r.error = "the archive ends early"; goto done; }
                if (fd < 0 || !ok) { left -= k; continue; }
                // a hole stays a hole: a disk image of mostly nothing takes no space
                if (k == sizeof buf && buf[0] == 0 && std::memcmp(buf, buf + 1, k - 1) == 0) {
                    if (::lseek(fd, static_cast<::off_t>(k), SEEK_CUR) < 0) ok = false;
                    holes = true;
                } else if (!detail::write_all(fd, buf, k)) {
                    ok = false;
                }
                left -= k;
                r.bytes += k;
                // (a file of gigabytes is not one silent step)
                if (watch && watch->progress && r.bytes - told >= (std::uint64_t{8} << 20)) {
                    told = r.bytes;
                    watch->progress(r.files + r.dirs + r.links, src.offset(), src.size(), r.bytes);
                }
            }
            if (padded > size) {
                char pad[512];
                if (!src.read_exact(pad, padded - size)) { if (fd >= 0) ::close(fd); r.error = "the archive ends early"; goto done; }
            }
            const int bad = errno;
            if (fd >= 0) {
                if (holes && ::ftruncate(fd, static_cast<::off_t>(size)) != 0) ok = false;
                // Readable by us whatever its mode says: Fedora's and the
                // Enterprise Linuxes' /etc/shadow is 0000 and their sudo
                // 4111, which root reads and runs all the same. Left as they
                // were, root in the guest could do neither (we are no root
                // here). The mode it is to have goes to the journal, below.
                (void)::fchmod(fd, static_cast<mode_t>(mode | 0400));
                const ::timespec ts[2] = {{mtime, 0}, {mtime, 0}};
                (void)::futimens(fd, ts);
                if (::close(fd) != 0) ok = false;
            }
            if (!ok && bad) errno = bad;
            ++r.files;
        } else if (type == '2') {
            (void)::unlinkat(dir, leaf.c_str(), 0);
            if (::symlinkat(link.c_str(), dir, leaf.c_str()) != 0) ok = false;
            ++r.links;
        } else if (type == '1') {
            std::string target = detail::clean(link);
            if (!strip_clean.empty() && target.starts_with(strip_clean + "/")) target = target.substr(strip_clean.size() + 1);
            std::string tleaf;
            const int tdir = target.empty() ? -1 : detail::open_parent(root, target, tleaf);
            (void)::unlinkat(dir, leaf.c_str(), 0);
            if (tdir < 0) ok = false;
            else if (::linkat(tdir, tleaf.c_str(), dir, leaf.c_str(), 0) == 0) ++r.links;
            else {
                // the host refuses hard links (Android): copy
                const int in = ::openat(tdir, tleaf.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
                const int out = in < 0 ? -1 : ::openat(dir, leaf.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
                struct ::stat st{};
                ok = in >= 0 && out >= 0 && ::fstat(in, &st) == 0 && detail::copy_fd(in, out);
                if (out >= 0) { (void)::fchmod(out, st.st_mode & 07777); ::close(out); }
                if (in >= 0) ::close(in);
                ++r.copied_links;
            }
            if (tdir >= 0) ::close(tdir);
        } else {
            ++r.skipped;   // devices, FIFOs: linuxity serves /dev itself
        }
        if (!ok && hard(errno)) { r.error = "cannot write " + rel + ": " + std::strerror(errno); goto done; }
        if (!ok) ++r.skipped;
        if ((type == '5' || is_file) &&
            (uid != 0 || gid != 0 || (mode & 07000) || (type == '5' && (mode & 0700) != 0700) || (is_file && !(mode & 0400))))
            r.meta.push_back({"/" + rel, uid, gid, mode});
        if (progress && ((r.files + r.dirs + r.links) & 1023) == 0) progress(r.files + r.dirs + r.links);
        if (watch && watch->progress && ((r.files + r.dirs + r.links) & 255) == 0) {
            told = r.bytes;
            watch->progress(r.files + r.dirs + r.links, src.offset(), src.size(), r.bytes);
        }
    }
done:
    if (watch && watch->progress) watch->progress(r.files + r.dirs + r.links, src.offset(), src.size(), r.bytes);
    if (at_dir >= 0) ::close(at_dir);
    // directory modes last, deepest first, so a 0555 dir didn't block its
    // own children
    for (auto it = dirs.rbegin(); it != dirs.rend(); ++it) {
        (void)::fchmodat(root, it->rel.c_str(), static_cast<mode_t>(it->mode | 0700), 0);
        const ::timespec ts[2] = {{it->mtime, 0}, {it->mtime, 0}};
        (void)::utimensat(root, it->rel.c_str(), ts, AT_SYMLINK_NOFOLLOW);
    }
    ::umask(old_umask);
    ::close(root);
    if (!src.close() && r.error.empty())
        r.error = src.xz_error() ? std::string{"the archive cannot be unpacked: "} + src.xz_error() : std::string{"the archive is corrupt or truncated"};
    if (r.error.empty() && r.files == 0 && r.dirs == 0) r.error = "the archive is empty";
    return r;
}

}  // namespace lx::env::archive
