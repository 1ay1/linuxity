// linuxity/kernel/fuse.hpp
//
// The kernel's side of FUSE. A guest that opens /dev/fuse gets one end of a
// packet socket and linuxity keeps the other: each request is a packet, each
// answer too, as reads and writes of the device are. The host's own FUSE is
// not involved (an app on Android may not have it, and its mounts would not be
// in the guest's tree).
//
// linuxity never waits for a daemon: the daemon is a guest, whose calls stop
// in linuxity. A call that needs an answer which isn't there yet throws
// Waiting; the task waits a moment in its own kernel and makes the call again.
// What was asked for it so far is in its Talk, and is read back in the same
// order, so nothing is asked, or done, twice.
//
// What a mount shows is kept in a directory of linuxity's own, filled as it is
// asked for (abi/fuse_handlers.inc).
#pragma once

#if defined(__linux__)

#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <map>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace lx::kernel::fuse {

// -- the protocol (linux/fuse.h, as of 7.14) ------------------------------

enum class Op : std::uint32_t {
    lookup = 1, forget = 2, getattr = 3, setattr = 4, readlink = 5, symlink = 6, mknod = 8, mkdir = 9,
    unlink = 10, rmdir = 11, rename = 12, link = 13, open = 14, read = 15, write = 16, statfs = 17,
    release = 18, fsync = 20, flush = 25, init = 26, opendir = 27, readdir = 28, releasedir = 29,
    create = 35, destroy = 38,
};

struct InHeader { std::uint32_t len, opcode; std::uint64_t unique, nodeid; std::uint32_t uid, gid, pid, padding; };
struct OutHeader { std::uint32_t len; std::int32_t error; std::uint64_t unique; };
struct Attr {
    std::uint64_t ino, size, blocks, atime, mtime, ctime;
    std::uint32_t atimensec, mtimensec, ctimensec, mode, nlink, uid, gid, rdev, blksize, flags;
};
struct EntryOut {
    std::uint64_t nodeid, generation, entry_valid, attr_valid;
    std::uint32_t entry_valid_nsec, attr_valid_nsec;
    Attr attr;
};
struct AttrOut { std::uint64_t attr_valid; std::uint32_t attr_valid_nsec, dummy; Attr attr; };
struct InitIn { std::uint32_t major, minor, max_readahead, flags; };
struct InitOut { std::uint32_t major, minor, max_readahead, flags; std::uint16_t max_background, congestion; std::uint32_t max_write; };
struct GetattrIn { std::uint32_t flags, dummy; std::uint64_t fh; };
struct SetattrIn {
    std::uint32_t valid, padding;
    std::uint64_t fh, size, lock_owner, atime, mtime, ctime;
    std::uint32_t atimensec, mtimensec, ctimensec, mode, unused4, uid, gid, unused5;
};
struct OpenIn { std::uint32_t flags, open_flags; };
struct OpenOut { std::uint64_t fh; std::uint32_t open_flags, padding; };
struct ReadIn { std::uint64_t fh, offset; std::uint32_t size, read_flags; std::uint64_t lock_owner; std::uint32_t flags, padding; };
struct WriteIn { std::uint64_t fh, offset; std::uint32_t size, write_flags; std::uint64_t lock_owner; std::uint32_t flags, padding; };
struct WriteOut { std::uint32_t size, padding; };
struct ReleaseIn { std::uint64_t fh; std::uint32_t flags, release_flags; std::uint64_t lock_owner; };
struct FlushIn { std::uint64_t fh; std::uint32_t unused, padding; std::uint64_t lock_owner; };
struct MkdirIn { std::uint32_t mode, umask; };
struct MknodIn { std::uint32_t mode, rdev, umask, padding; };
struct CreateIn { std::uint32_t flags, mode, umask, open_flags; };
struct RenameIn { std::uint64_t newdir; };
struct LinkIn { std::uint64_t oldnodeid; };
struct ForgetIn { std::uint64_t nlookup; };
struct Dirent { std::uint64_t ino, off; std::uint32_t namelen, type; };   // the name follows, padded to 8

static_assert(sizeof(InHeader) == 40 && sizeof(OutHeader) == 16 && sizeof(Attr) == 88 && sizeof(EntryOut) == 128 &&
              sizeof(AttrOut) == 104 && sizeof(SetattrIn) == 88 && sizeof(ReadIn) == 40 && sizeof(WriteIn) == 40 &&
              sizeof(InitOut) == 24 && sizeof(Dirent) == 24);

// The directories mounts are shown in. ("linuxity-tmp..." makes them scratch
// ones to FileNamespace::in_scratch: their modes and owners are the guest's.)
inline constexpr std::string_view kDirName = "linuxity-tmpfuse-";
[[nodiscard]] inline bool shown(std::string_view host) noexcept { return host.find(kDirName) != host.npos; }

inline constexpr std::uint64_t kRoot = 1;
inline constexpr std::uint32_t kSetMode = 1, kSetUid = 2, kSetGid = 4, kSetSize = 8, kSetAtime = 16, kSetMtime = 32;

template <class T>
[[nodiscard]] std::string bytes_of(const T& v) {
    static_assert(std::is_trivially_copyable_v<T>);
    return {reinterpret_cast<const char*>(&v), sizeof v};
}
// A name in a request, with its NUL.
[[nodiscard]] inline std::string name_of(std::string_view s) { return std::string{s} + '\0'; }

// -- one task's exchange ---------------------------------------------------

struct Waiting {};   // thrown: the answer isn't here yet

struct Who { std::uint32_t uid{0}, gid{0}, pid{0}; };

struct Reply {
    int error{0};          // an errno, 0 if it went well
    std::string data;
    // the start of the answer as a T, zeros where it was shorter
    template <class T> [[nodiscard]] T as() const {
        static_assert(std::is_trivially_copyable_v<T>);
        T v{};
        std::memcpy(&v, data.data(), std::min(sizeof v, data.size()));
        return v;
    }
};

// What one call of a task has asked for so far.
struct Talk {
    struct Step {
        Op op;
        std::uint64_t node, unique;
        bool done{false};
        bool spent{false};      // its data was used and let go
        std::size_t size{0};    // how much there was
        Reply reply;
    };
    std::deque<Step> steps;     // (a deque: replies are referred to while more are added)
    std::size_t at{0};          // the next one to read back
    std::uint32_t waits{0};
};

// -- a connection ----------------------------------------------------------

class Connection {
public:
    explicit Connection(int fd) : fd_{fd} {}
    ~Connection() { if (fd_ >= 0) ::close(fd_); }
    Connection(const Connection&) = delete;
    Connection& operator=(const Connection&) = delete;

    [[nodiscard]] bool dead() const noexcept { return fd_ < 0; }
    [[nodiscard]] std::uint32_t max_write() const noexcept { return max_write_; }
    // Does the daemon empty a file it is told to open with O_TRUNC?
    [[nodiscard]] bool truncates() const noexcept { return (flags_ & kAtomicTrunc) != 0; }

    // The first request, which a mount makes. 7.14 is the first with splicing,
    // which daemons ask for and give up without (the document portal).
    void start() {
        init_ = post(Op::init, 0, {}, bytes_of(InitIn{7, 14, 128 * 1024, kAsyncRead | kAtomicTrunc | kBigWrites}));
    }

    // Ask, or read back what was asked at this point the last time round.
    const Reply& ask(Talk& t, const Who& who, Op op, std::uint64_t node, std::string_view payload = {}) {
        want(t, 0, who, op, node, payload);
        Talk::Step& s = t.steps[t.at];
        if (!s.done) collect(s);
        if (!s.done) throw Waiting{};
        ++t.at;
        return s.reply;
    }
    // Send the k-th request from here on before it is asked for.
    void want(Talk& t, std::size_t k, const Who& who, Op op, std::uint64_t node, std::string_view payload) {
        const std::size_t i = t.at + k;
        if (i < t.steps.size()) {
            if (t.steps[i].op == op && t.steps[i].node == node) return;
            drop_from(t, i);    // it went another way this time
        }
        if (i > t.steps.size()) return;
        Talk::Step s{op, node, 0, false, false, 0, {}};
        s.unique = post(op, node, who, payload);
        if (s.unique) wanted_[s.unique] = {};
        else fail(s);
        t.steps.push_back(std::move(s));
    }
    // The step just read back: its data isn't needed again.
    static void spend(Talk& t) {
        Talk::Step& s = t.steps[t.at - 1];
        s.spent = true;
        std::string{}.swap(s.reply.data);
    }
    [[nodiscard]] static const Talk::Step& last(const Talk& t) { return t.steps[t.at - 1]; }

    // A request that has no answer, or whose answer nobody needs.
    void tell(const Who& who, Op op, std::uint64_t node, std::string_view payload) { (void)post(op, node, who, payload); }

    void drop(Talk& t) { drop_from(t, 0); t.at = 0; }

    // Read what the daemon has written, and send what didn't fit before.
    void pump() {
        flush();
        while (fd_ >= 0) {
            in_.resize(kMostIn);
            const ::ssize_t n = ::recv(fd_, in_.data(), in_.size(), MSG_DONTWAIT);
            if (n < 0 && errno == EINTR) continue;
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
            if (n <= 0) return hang_up();
            take({in_.data(), static_cast<std::size_t>(n)});
        }
    }

private:
    static constexpr std::size_t kMostIn = 1024 * 1024 + 4096;
    static constexpr std::uint32_t kAsyncRead = 1, kAtomicTrunc = 8, kBigWrites = 32;

    [[nodiscard]] std::uint64_t post(Op op, std::uint64_t node, const Who& who, std::string_view payload) {
        if (fd_ < 0) return 0;
        InHeader h{};
        h.len = static_cast<std::uint32_t>(sizeof h + payload.size());
        h.opcode = static_cast<std::uint32_t>(op);
        h.unique = next_ += 2;
        h.nodeid = node;
        h.uid = who.uid;
        h.gid = who.gid;
        h.pid = who.pid;
        std::string all = bytes_of(h);
        all += payload;
        out_.push_back(std::move(all));
        flush();
        return fd_ < 0 ? 0 : h.unique;
    }
    void flush() {
        while (fd_ >= 0 && !out_.empty()) {
            const std::string& m = out_.front();
            const ::ssize_t n = ::send(fd_, m.data(), m.size(), MSG_DONTWAIT | MSG_NOSIGNAL);
            if (n < 0 && errno == EINTR) continue;
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS)) return;
            if (n < 0) return hang_up();
            out_.pop_front();
        }
    }
    void take(std::string_view m) {
        OutHeader h{};
        const auto wants = [&](std::uint64_t u) { return u == init_ || wanted_.contains(u); };
        if (m.size() >= sizeof h) std::memcpy(&h, m.data(), sizeof h);
        // An answer spliced to the socket can come in several packets, with
        // others' between them.
        if (m.size() < sizeof h || h.len != m.size() || !wants(h.unique)) {
            if (!part_.empty()) {
                part_ += m;
                std::memcpy(&h, part_.data(), sizeof h);
                if (part_.size() < h.len) return;
                const std::string whole = std::exchange(part_, {});
                if (whole.size() == h.len) take(whole);
            } else if (m.size() >= sizeof h && h.len > m.size() && h.len <= kMostIn && wants(h.unique)) part_ = m;
            return;     // (or a notification, or nobody's any more)
        }
        Reply r{h.error < 0 ? -h.error : 0, std::string{m.substr(sizeof h)}};
        if (h.unique == init_) {
            const auto o = r.as<InitOut>();
            if (r.error || o.major != 7) return hang_up();
            max_write_ = std::clamp<std::uint32_t>(o.max_write, 4096, 128 * 1024);
            flags_ = o.flags;
            return;
        }
        if (const auto w = wanted_.find(h.unique); w != wanted_.end()) w->second = {true, std::move(r)};
    }
    void collect(Talk::Step& s) {
        pump();
        const auto w = wanted_.find(s.unique);
        if (w == wanted_.end() || (!w->second.first && fd_ < 0)) {
            if (w != wanted_.end()) wanted_.erase(w);
            return fail(s);
        }
        if (!w->second.first) return;
        s.reply = std::move(w->second.second);
        s.size = s.reply.data.size();
        s.done = true;
        wanted_.erase(w);
    }
    static void fail(Talk::Step& s) { s.reply = {ENOTCONN, {}}; s.done = true; }
    void drop_from(Talk& t, std::size_t i) {
        for (std::size_t k = i; k < t.steps.size(); ++k) wanted_.erase(t.steps[k].unique);
        while (t.steps.size() > i) t.steps.pop_back();
    }
    void hang_up() {
        if (fd_ >= 0) ::close(fd_);
        fd_ = -1;
        out_.clear();
    }

    int fd_;
    std::uint64_t next_{0}, init_{0};
    std::uint32_t max_write_{4096}, flags_{0};
    std::deque<std::string> out_;
    std::string in_, part_;
    std::map<std::uint64_t, std::pair<bool, Reply>> wanted_;    // by its number: is it here, and what it is
};

}  // namespace lx::kernel::fuse

#endif  // __linux__
