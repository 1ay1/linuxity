// linuxity/env/backup.hpp
//
// A whole environment as one stream, and back. Unlike `export`, which is the
// guest's view for any tar to read, this is linuxity's own state as it is on
// the disk: image, changes, deletions, owners, links and settings. What comes
// back is the same environment, and nothing has to run to make or read it.
//
// The format is a tar in gzip (tar -tzf lists it):
//
//   linuxity-backup.json   {"format":1,"name":...,"arch":...,"created":...}
//   env.vibe image.meta    settings; the image's owners
//   rootfs/... upper/...   the two layers (upper/.linuxity-*: linuxity's
//                          lists of owners, deletions and links, last)
//   linuxity-backup.end    {"entries":N,"bytes":M}: nothing is missing
//
// gzip members of 1 MiB each, packed by a thread per core: standard gzip, and
// several times as fast. Every member has its CRC, and the end mark counts
// what came before, so a backup that is damaged or cut short is noticed
// wherever that happened.
#pragma once

#include "linuxity/env/archive.hpp"
#include "linuxity/env/catalog.hpp"
#include "linuxity/env/json.hpp"
#include "linuxity/env/json_read.hpp"
#include "linuxity/env/store.hpp"

#include <condition_variable>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace lx::env::backup {

inline constexpr std::string_view kHead = "linuxity-backup.json", kEnd = "linuxity-backup.end";

using Progress = std::function<void(std::uint64_t done, std::uint64_t total)>;

// Bytes in, gzip out on `fd`, in order.
class GzipPool {
public:
    explicit GzipPool(int fd, unsigned threads, int level) : fd_{fd}, level_{level}, slots_(threads * 2 + 2) {
        for (unsigned k = 0; k < threads; ++k) workers_.emplace_back([this] { pack(); });
        writer_ = std::thread([this] { drain(); });
    }
    ~GzipPool() { (void)finish(); }
    void put(const void* p, std::size_t n) {
        const auto* c = static_cast<const char*>(p);
        while (n > 0) {
            const std::size_t k = std::min(n, kBlock - cur_.size());
            cur_.append(c, k);
            c += k;
            n -= k;
            if (cur_.size() == kBlock) push();
        }
    }
    [[nodiscard]] int error() const { return error_; }   // an errno, or 0
    // Everything is written (or error() says why not).
    bool finish() {
        if (writer_.joinable()) {
            if (!cur_.empty()) push();
            {
                const std::lock_guard g{mu_};
                closed_ = true;
            }
            cv_.notify_all();
            for (auto& w : workers_) w.join();
            writer_.join();
        }
        return error_ == 0;
    }

private:
    static constexpr std::size_t kBlock = 1 << 20;
    enum class State { empty, full, packing, done };
    struct Slot { State state{State::empty}; std::string raw, out; };

    void push() {
        std::unique_lock lk{mu_};
        Slot& s = slots_[in_ % slots_.size()];
        cv_.wait(lk, [&] { return s.state == State::empty; });
        std::swap(s.raw, cur_);
        cur_.clear();
        cur_.reserve(kBlock);
        s.state = State::full;
        ++in_;
        lk.unlock();
        cv_.notify_all();
    }
    void pack() {
        ::z_stream z{};
        if (::deflateInit2(&z, level_, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY) != Z_OK) { fail(ENOMEM); return; }
        for (;;) {
            std::unique_lock lk{mu_};
            cv_.wait(lk, [&] { return next_ < in_ || closed_; });
            if (next_ >= in_) break;
            Slot& s = slots_[next_++ % slots_.size()];
            s.state = State::packing;
            lk.unlock();
            ::deflateReset(&z);
            s.out.resize(::deflateBound(&z, static_cast<uLong>(s.raw.size())) + 32);
            z.next_in = reinterpret_cast<Bytef*>(s.raw.data());
            z.avail_in = static_cast<uInt>(s.raw.size());
            z.next_out = reinterpret_cast<Bytef*>(s.out.data());
            z.avail_out = static_cast<uInt>(s.out.size());
            const int rc = ::deflate(&z, Z_FINISH);
            s.out.resize(z.total_out);
            if (rc != Z_STREAM_END) fail(EIO);
            lk.lock();
            s.state = State::done;
            lk.unlock();
            cv_.notify_all();
        }
        ::deflateEnd(&z);
    }
    void drain() {
        for (std::uint64_t k = 0;; ++k) {
            Slot& s = slots_[k % slots_.size()];
            {
                std::unique_lock lk{mu_};
                cv_.wait(lk, [&] { return (k < in_ && s.state == State::done) || (closed_ && k >= in_); });
                if (k >= in_) return;
            }
            if (!error_ && !archive::detail::write_all(fd_, s.out.data(), s.out.size())) fail(errno);
            {
                const std::lock_guard g{mu_};
                s.state = State::empty;
            }
            cv_.notify_all();
        }
    }
    void fail(int e) { int none = 0; error_.compare_exchange_strong(none, e ? e : EIO); }

    int fd_, level_;
    std::string cur_;
    std::vector<Slot> slots_;
    std::vector<std::thread> workers_;
    std::thread writer_;
    std::mutex mu_;
    std::condition_variable cv_;
    std::uint64_t in_{0}, next_{0};   // blocks handed in; taken by a worker
    bool closed_{false};
    std::atomic<int> error_{0};
};

struct Written {
    std::uint64_t entries{0}, bytes{0};
    std::uint64_t changed{0};      // files a running program changed as they were read
    std::string error;
};

namespace detail {

class Tar {
public:
    Tar(GzipPool& out, Written& w) : out_{&out}, w_{&w} {}
    // `size` bytes of data have to follow, then pad().
    void header(const std::string& name, char type, std::uint32_t mode, std::uint64_t size, std::int64_t mtime, const std::string& link = {}) {
        if (name.size() > 100) long_name(name, 'L');
        if (link.size() > 100) long_name(link, 'K');
        char h[512] = {};
        std::memcpy(h, name.data(), std::min<std::size_t>(name.size(), 100));
        octal(h + 100, 8, mode & 07777);
        octal(h + 108, 8, 0);
        octal(h + 116, 8, 0);
        if (size < (std::uint64_t{1} << 33)) octal(h + 124, 12, size);
        else {                                            // GNU's binary size
            h[124] = static_cast<char>(0x80);
            for (int k = 0; k < 8; ++k) h[135 - k] = static_cast<char>(size >> (8 * k));
        }
        octal(h + 136, 12, static_cast<std::uint64_t>(std::max<std::int64_t>(mtime, 0)));
        h[156] = type;
        std::memcpy(h + 157, link.data(), std::min<std::size_t>(link.size(), 100));
        std::memcpy(h + 257, "ustar  ", 8);
        std::memset(h + 148, ' ', 8);
        unsigned sum = 0;
        for (const char c : h) sum += static_cast<unsigned char>(c);
        std::snprintf(h + 148, 7, "%06o", sum);
        out_->put(h, sizeof h);
        if (type != 'L' && type != 'K') ++w_->entries;
    }
    void data(const void* p, std::size_t n) { out_->put(p, n); w_->bytes += n; }
    void pad(std::uint64_t size) { static constexpr char z[512] = {}; out_->put(z, (512 - size % 512) % 512); }
    void text(std::string_view name, std::string_view body) {
        header(std::string{name}, '0', 0644, body.size(), ::time(nullptr));
        out_->put(body.data(), body.size());
        pad(body.size());
    }
    void end() { static constexpr char z[1024] = {}; out_->put(z, sizeof z); }

private:
    // `width - 1` octal digits and a NUL; what doesn't fit is the field's most
    // (a time past the year 2242; sizes that large go in binary, above)
    static void octal(char* at, int width, std::uint64_t v) {
        v = std::min(v, (std::uint64_t{1} << (3 * (width - 1))) - 1);
        for (int k = width - 2; k >= 0; --k, v >>= 3) at[k] = static_cast<char>('0' + (v & 7));
        at[width - 1] = '\0';
    }
    void long_name(const std::string& s, char type) {
        header("././@LongLink", type, 0644, s.size() + 1, 0);
        out_->put(s.c_str(), s.size() + 1);
        pad(s.size() + 1);
    }
    GzipPool* out_;
    Written* w_;
};

// Open a file or directory of ours that the guest took our own read permission from.
inline int open_ours(const std::string& p, int flags, mode_t mode) {
    int fd = ::open(p.c_str(), flags | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0 && errno == EACCES && ::chmod(p.c_str(), (mode & 07777) | (S_ISDIR(mode) ? 0700 : 0400)) == 0) {
        fd = ::open(p.c_str(), flags | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        (void)::chmod(p.c_str(), mode & 07777);
    }
    return fd;
}

[[nodiscard]] inline std::int64_t mtime_ns(const struct ::stat& st) {
#if defined(__APPLE__)
    return st.st_mtimespec.tv_sec * 1'000'000'000LL + st.st_mtimespec.tv_nsec;
#else
    return st.st_mtim.tv_sec * 1'000'000'000LL + st.st_mtim.tv_nsec;
#endif
}

// Everything under `dir`, each path before what is in it: f(relative path, stat).
template <class F>
void walk(const std::string& dir, const std::string& rel, F&& f) {
    const int fd = open_ours(dir, O_RDONLY | O_DIRECTORY, S_IFDIR | 0700);
    DIR* d = fd < 0 ? nullptr : ::fdopendir(fd);
    if (!d) return;
    std::vector<std::pair<std::string, struct ::stat>> all;
    while (const ::dirent* e = ::readdir(d)) {
        const std::string n = e->d_name;
        struct ::stat st{};
        if (n != "." && n != ".." && ::fstatat(::dirfd(d), n.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0) all.emplace_back(n, st);
    }
    ::closedir(d);
    std::ranges::sort(all, {}, &std::pair<std::string, struct ::stat>::first);
    for (const auto& [n, st] : all) f(rel + "/" + n, st);
    for (const auto& [n, st] : all)
        if (S_ISDIR(st.st_mode)) walk(dir + "/" + n, rel + "/" + n, f);
}

struct Layer { std::string from, as; };
[[nodiscard]] inline std::vector<Layer> layers(const EnvConfig& c) { return {{c.rootfs, "rootfs"}, {c.upper, "upper"}}; }

}  // namespace detail

// A number that is the same as long as nothing in the environment changed.
[[nodiscard]] inline std::string fingerprint(const Store& s, const std::string& name) {
    const auto r = s.load(name);
    std::uint64_t h = 1469598103934665603ULL;
    const auto mix = [&h](std::string_view b) { for (const char c : b) { h ^= static_cast<unsigned char>(c); h *= 1099511628211ULL; } };
    mix(slurp(s.config_path(name)).value_or(""));
    for (const auto& l : detail::layers(r.config))
        detail::walk(l.from, l.as, [&](const std::string& rel, const struct ::stat& st) {
            mix(rel);
            const std::int64_t v[3] = {st.st_mode, S_ISDIR(st.st_mode) ? 0 : static_cast<std::int64_t>(st.st_size),
                                       S_ISDIR(st.st_mode) ? 0 : detail::mtime_ns(st)};
            mix({reinterpret_cast<const char*>(v), sizeof v});
        });
    char out[17];
    std::snprintf(out, sizeof out, "%016llx", static_cast<unsigned long long>(h));
    return out;
}

// `name` onto `fd`. It may be running: files are read one after another, so a
// program that writes meanwhile is caught as a power cut would catch it.
[[nodiscard]] inline Written write(const Store& s, const std::string& name, int fd, const Progress& progress = {}) {
    Written w;
    const auto r = s.load(name);
    if (!r.ok()) { w.error = "cannot load " + name; return w; }
    const auto layers = detail::layers(r.config);
    std::uint64_t total = 0, last = 0;
    if (progress)
        for (const auto& l : layers)
            detail::walk(l.from, l.as, [&](const std::string&, const struct ::stat& st) {
                if (S_ISREG(st.st_mode)) total += static_cast<std::uint64_t>(st.st_size);
            });

    GzipPool gz{fd, std::clamp(std::thread::hardware_concurrency(), 1u, 8u), 1};
    detail::Tar tar{gz, w};
    {
        Json j;
        j.obj().kv("format", 1).kv("name", name).kv("arch", kHostArch).kv("created", static_cast<std::int64_t>(::time(nullptr))).end();
        tar.text(kHead, j.text());
    }
    tar.text("env.vibe", slurp(s.config_path(name)).value_or(""));
    if (const auto m = slurp(s.dir(name) + "/image.meta")) tar.text("image.meta", *m);

    struct Id { std::uint64_t dev, ino; bool operator==(const Id&) const = default; };
    struct Hash { std::size_t operator()(const Id& i) const { return i.ino * 31 + i.dev; } };
    std::unordered_map<Id, std::string, Hash> linked;
    std::vector<char> buf(1 << 18);
    // linuxity's own lists in the upper layer (owners, deletions, links) go
    // last: written to as programs run, they must not be older than the files
    // they are about.
    std::vector<std::pair<std::string, struct ::stat>> lists;
    const auto is_list = [](std::string_view rel) {
        return rel.starts_with("upper/.linuxity-") && rel.find('/', 6) == std::string_view::npos;
    };
    for (const auto& l : layers) {
        tar.header(l.as + "/", '5', 0755, 0, ::time(nullptr));
        const auto one = [&](const std::string& rel, const struct ::stat& st) {
            if (gz.error() || !w.error.empty()) return;
            const std::string path = l.from + rel.substr(l.as.size());
            if (S_ISDIR(st.st_mode)) { tar.header(rel + "/", '5', st.st_mode, 0, st.st_mtime); return; }
            if (S_ISLNK(st.st_mode)) {
                std::string to(static_cast<std::size_t>(st.st_size) + 256, '\0');
                const ::ssize_t n = ::readlink(path.c_str(), to.data(), to.size());
                if (n < 0) { ++w.changed; return; }
                to.resize(static_cast<std::size_t>(n));
                tar.header(rel, '2', 0777, 0, st.st_mtime, to);
                return;
            }
            if (!S_ISREG(st.st_mode)) return;          // sockets: a run's leftovers
            if (st.st_nlink > 1) {
                const auto [it, fresh] = linked.try_emplace(Id{static_cast<std::uint64_t>(st.st_dev), static_cast<std::uint64_t>(st.st_ino)}, rel);
                if (!fresh) { tar.header(rel, '1', st.st_mode, 0, st.st_mtime, it->second); return; }
            }
            const int in = detail::open_ours(path, O_RDONLY, st.st_mode);
            struct ::stat now{};
            if (in < 0 || ::fstat(in, &now) != 0) {
                if (in >= 0) ::close(in);
                if (errno == ENOENT) { ++w.changed; return; }   // gone since it was listed
                w.error = "cannot read " + path + ": " + std::strerror(errno);
                return;
            }
            const auto size = static_cast<std::uint64_t>(now.st_size);
            tar.header(rel, '0', now.st_mode, size, now.st_mtime);
            std::uint64_t left = size;
            while (left > 0) {
                const ::ssize_t n = ::read(in, buf.data(), static_cast<std::size_t>(std::min<std::uint64_t>(left, buf.size())));
                if (n < 0 && errno == EINTR) continue;
                if (n < 0) { w.error = "cannot read " + path + ": " + std::strerror(errno); break; }
                if (n == 0) break;
                tar.data(buf.data(), static_cast<std::size_t>(n));
                left -= static_cast<std::uint64_t>(n);
                if (progress && w.bytes - last > (8u << 20)) { last = w.bytes; progress(w.bytes, std::max(total, w.bytes)); }
            }
            struct ::stat after{};
            if (left > 0 || (::fstat(in, &after) == 0 && (after.st_size != now.st_size || detail::mtime_ns(after) != detail::mtime_ns(now)))) ++w.changed;
            std::fill(buf.begin(), buf.end(), '\0');
            for (; left > 0; left -= std::min<std::uint64_t>(left, buf.size()))      // it shrank
                tar.data(buf.data(), static_cast<std::size_t>(std::min<std::uint64_t>(left, buf.size())));
            tar.pad(size);
            ::close(in);
        };
        detail::walk(l.from, l.as, [&](const std::string& rel, const struct ::stat& st) {
            if (S_ISREG(st.st_mode) && is_list(rel)) lists.emplace_back(rel, st);
            else one(rel, st);
        });
        if (&l == &layers.back())
            for (const auto& [rel, st] : lists) one(rel, st);
    }
    if (w.error.empty()) {
        Json j;
        j.obj().kv("entries", static_cast<std::int64_t>(w.entries)).kv("bytes", static_cast<std::int64_t>(w.bytes)).end();
        tar.text(kEnd, j.text());
        tar.end();
    }
    if (!gz.finish() && w.error.empty()) w.error = std::string{"cannot write the backup: "} + std::strerror(gz.error());
    if (w.error.empty() && progress) progress(w.bytes, w.bytes);
    return w;
}

struct Info { std::string name, arch, error; std::int64_t created{0}; std::uint64_t bytes{0}; };

[[nodiscard]] inline Info read_head(std::string_view body) {
    Info i;
    const auto j = parse_json(std::string{body});
    if (!j || j->num("format") < 1) { i.error = "this is not a linuxity backup"; return i; }
    if (j->num("format") > 1) { i.error = "this backup was made by a newer linuxity"; return i; }
    i.name = j->str("name");
    i.arch = j->str("arch");
    i.created = j->num("created");
    if (!valid_name(i.name)) i.error = "this backup names no environment";
    return i;
}

// Is it a backup, and whole? Reads all of it, writes nothing.
[[nodiscard]] inline Info check(const std::string& file, const Progress& progress = {}) {
    Info i;
    archive::Source src;
    if (!src.open(file, i.error)) return i;
    std::vector<char> buf(1 << 18);
    std::uint64_t entries = 0, bytes = 0, seen = 0;
    bool head = false, end = false;
    char h[512];
    while (src.read_exact(h, 512)) {
        if (h[0] == '\0') break;
        const char type = h[156];
        const std::string name = archive::detail::field(h, 100);
        const std::uint64_t size = type == '0' || type == 'L' || type == 'K' ? archive::detail::num(h + 124, 12) : 0;
        const bool small = name == kHead || name == kEnd;
        std::string body;
        for (std::uint64_t left = (size + 511) & ~std::uint64_t{511}; left > 0;) {
            const auto k = static_cast<std::size_t>(std::min<std::uint64_t>(left, buf.size()));
            if (!src.read_exact(buf.data(), k)) { i.error = "the backup is damaged or cut short"; return i; }
            if (small) body.append(buf.data(), k);
            left -= k;
            seen += k;
            if (progress && (seen & ((64u << 20) - 1)) < k) progress(seen, 0);
        }
        if (small) body.resize(size);
        if (!head) {
            if (name != kHead) { i.error = "this is not a linuxity backup"; return i; }
            i = read_head(body);
            if (!i.error.empty()) return i;
            head = true;
        }
        if (name == kEnd) {
            const auto j = parse_json(body);
            src.drain();
            end = j && j->num("entries") == static_cast<std::int64_t>(entries) && j->num("bytes") == static_cast<std::int64_t>(bytes);
            break;
        }
        if (type != 'L' && type != 'K') {
            ++entries;
            if (name.starts_with("rootfs/") || name.starts_with("upper/")) bytes += size;
        }
    }
    if (!src.close() || !end) i.error = "the backup is damaged or cut short";
    i.bytes = bytes;
    return i;
}

// An environment from a backup, as `as` ("": the name it had). It appears
// whole or not at all. `free_name`: if the name is taken, the next one that
// isn't (box-2, box-3) instead of an error.
[[nodiscard]] inline Info recover(const Store& s, const std::string& file, const std::string& as, bool free_name,
                                  const std::function<void(std::uint64_t entries)>& progress = {}) {
    Info i;
    if (!as.empty() && !valid_name(as)) { i.error = "bad name '" + as + "' (letters, digits, . _ -)"; return i; }
    if (!mkdirs(s.envs_dir())) { i.error = "cannot create " + s.envs_dir(); return i; }
    const std::string tmp = s.staging("recover");
    (void)remove_tree(tmp);
    const auto bad = [&](std::string why) { (void)remove_tree(tmp); i.error = std::move(why); return i; };
    const auto r = archive::extract(file, tmp, {}, progress, kHead);
    const auto head = slurp(tmp + "/" + std::string{kHead});
    if (!r.error.empty()) return bad(head ? r.error : "this is not a linuxity backup");
    if (!head) return bad("this is not a linuxity backup");
    i = read_head(*head);
    if (!i.error.empty()) return bad(i.error);
    if (i.arch != kHostArch) return bad("this backup is of an " + i.arch + " environment; this is an " + std::string{kHostArch} + " machine");
    const auto end = slurp(tmp + "/" + std::string{kEnd});
    const auto j = end ? parse_json(*end) : std::nullopt;
    if (!r.ended || !j || j->num("entries") + 1 != static_cast<std::int64_t>(r.files + r.dirs + r.links + r.copied_links))
        return bad("the backup is cut short");
    if (r.skipped) return bad(std::to_string(r.skipped) + " files of the backup could not be written here");
    (void)::unlink((tmp + "/" + std::string{kHead}).c_str());
    (void)::unlink((tmp + "/" + std::string{kEnd}).c_str());
    if (!as.empty()) i.name = as;
    if (free_name && exists(s.dir(i.name))) {
        const std::string base = i.name.substr(0, 58);
        for (int k = 2; exists(s.dir(i.name)); ++k) i.name = base + "-" + std::to_string(k);
    }
    if (exists(s.dir(i.name))) return bad("environment '" + i.name + "' already exists");

    // the settings as they were, but the layers are where they are now
    auto text = slurp(tmp + "/env.vibe").value_or("");
    if (const auto t = vibe_edit::set(text, "name", vibe_edit::string_text(i.name))) text = *t;
    if (const auto t = vibe_edit::set(text, "rootfs", "rootfs")) text = *t;
    if (const auto t = vibe_edit::unset(text, "upper")) text = *t;
    if (!parse_config(text).ok() || !write_file_atomic(tmp + "/env.vibe", text)) return bad("the backup's settings are not valid");
    if (!mkdirs(tmp + "/upper") || !mkdirs(tmp + "/logs")) return bad(std::string{"cannot finish it: "} + std::strerror(errno));
    if (const auto e = s.publish(tmp, i.name); !e.empty()) return bad(e);
    return i;
}

}  // namespace lx::env::backup
