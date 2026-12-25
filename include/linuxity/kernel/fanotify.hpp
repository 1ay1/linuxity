// linuxity/kernel/fanotify.hpp
//
// fanotify(7), kept by linuxity. The host's own takes real CAP_SYS_ADMIN, and
// what it gives everyone else names no process, hands out no fds and can hold
// nothing back.
//
// linuxity sees every call that opens, reads, writes or names a file, and
// knows who made it, so it is the event source: abi/fanotify_handlers.inc
// says what a call did (a Happening), and this file decides which groups hear
// of it, as fs/notify/fanotify does -- marks, ignore masks, ON_CHILD, ONDIR,
// merging -- and lays the records out for read(2).
#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace lx::kernel::fanotify {

// -- <linux/fanotify.h> ------------------------------------------------------
inline constexpr std::uint64_t
    kAccess = 0x1, kModify = 0x2, kAttrib = 0x4, kCloseWrite = 0x8, kCloseNowrite = 0x10, kOpen = 0x20,
    kMovedFrom = 0x40, kMovedTo = 0x80, kCreate = 0x100, kDelete = 0x200, kDeleteSelf = 0x400,
    kMoveSelf = 0x800, kOpenExec = 0x1000, kOverflow = 0x4000, kFsError = 0x8000,
    kOpenPerm = 0x10000, kAccessPerm = 0x20000, kOpenExecPerm = 0x40000,
    kOnChild = 0x08000000, kRename = 0x10000000, kOnDir = 0x40000000;
inline constexpr std::uint64_t kPerm = kOpenPerm | kAccessPerm | kOpenExecPerm;
inline constexpr std::uint64_t kFdEvents = kAccess | kModify | kCloseWrite | kCloseNowrite | kOpen | kOpenExec;
inline constexpr std::uint64_t kDirent = kMovedFrom | kMovedTo | kCreate | kDelete | kRename;
inline constexpr std::uint64_t kInodeEvents = kDirent | kAttrib | kMoveSelf | kDeleteSelf;
// what only the object itself and its filesystem hear of
inline constexpr std::uint64_t kSelfOnly = kDeleteSelf | kMoveSelf;

namespace init {
inline constexpr std::uint32_t kCloexec = 0x1, kNonblock = 0x2, kContent = 0x4, kPreContent = 0x8, kClass = 0xc,
    kUnlimitedQueue = 0x10, kUnlimitedMarks = 0x20, kAudit = 0x40, kPidfd = 0x80, kTid = 0x100, kFid = 0x200,
    kDirFid = 0x400, kName = 0x800, kTargetFid = 0x1000, kAll = 0x1fff, kFidBits = 0x1e00,
    kAdminOnly = kClass | kTid | kPidfd | kUnlimitedQueue | kUnlimitedMarks;
}
namespace mark {
inline constexpr std::uint32_t kAdd = 0x1, kRemove = 0x2, kDontFollow = 0x4, kOnlyDir = 0x8, kMount = 0x10,
    kIgnoredMask = 0x20, kSurvModify = 0x40, kFlush = 0x80, kFilesystem = 0x100, kEvictable = 0x200, kIgnore = 0x400,
    kAll = 0x7ff, kType = kMount | kFilesystem;
}
inline constexpr std::uint32_t kAllow = 1, kDeny = 2;
inline constexpr std::size_t kMetaLen = 24, kMaxQueue = 16384, kMaxMerge = 128;

// A file or directory an event names. `pin` is an O_PATH fd on it: the reader
// gets the file itself, whatever its name is by then.
struct Object {
    std::string path;           // the guest's
    std::uint64_t dev{0}, ino{0};
    bool dir{false};
    std::shared_ptr<const int> pin{};
    std::string fsid{std::string(8, '\0')};
    std::string handle{};       // struct file_handle, whole

    [[nodiscard]] bool same(const Object& o) const noexcept { return ino == o.ino && dev == o.dev; }
};
using ObjectRef = std::shared_ptr<const Object>;
[[nodiscard]] inline bool same(const ObjectRef& a, const ObjectRef& b) noexcept {
    return (!a && !b) || (a && b && a->same(*b));
}

// Something a process did.
struct Happening {
    std::uint64_t mask{0};
    ObjectRef target;           // the object; null if it is gone (a delete)
    ObjectRef dir;              // the directory it is in
    std::string name;           // its name there
    ObjectRef dir2;             // rename: where it went
    std::string name2;
    bool by_path{true};         // the call had an open file or path (mount marks see it)
    std::uint64_t mount{0};
    std::string fs;             // which filesystem
    bool is_dir{false};
    std::int32_t pid{0}, tid{0};
    int host_pid{0};
};

struct Mark {
    std::uint32_t type{0};      // 0 (inode), mark::kMount, mark::kFilesystem
    std::string path;           // inode: the object's name, "" once it has none
    std::uint64_t dev{0}, ino{0};
    std::uint64_t mount{0};
    std::string fs;
    std::uint64_t mask{0}, ignore{0};
    bool new_ignore{false};     // FAN_MARK_IGNORE rather than IGNORED_MASK
    bool surv_modify{false}, evictable{false};

    // By inode; or by name, for a file whose copy-on-write twin replaced it.
    [[nodiscard]] bool on(const Object& o) const noexcept {
        return (dev == o.dev && ino == o.ino) || (!path.empty() && path == o.path);
    }
    // What it ignores, legacy flags spelled out (fsnotify_ignore_mask).
    [[nodiscard]] std::uint64_t ignores(bool is_dir, bool as_parent) const noexcept {
        if (!ignore) return 0;
        const std::uint64_t m = new_ignore ? ignore : ignore | kOnDir | (mask & kOnChild);
        if (is_dir && !(m & kOnDir)) return 0;
        if (as_parent && !(m & kOnChild)) return 0;
        return m & ~(kOnDir | kOnChild);
    }
};

struct Event {
    std::uint64_t mask{0};
    std::int32_t pid{0};        // the guest's number for it, thread or process
    int host_pid{0};
    ObjectRef object;           // fd events; or the one fid there is
    // fid events with a directory record
    ObjectRef dir, child, dir2;
    std::string name, name2;
    bool has_name{false};
    std::uint64_t perm{0};      // a permission event's number, 0 = none
};

// Why the asker of a permission event waits, and for what answer.
struct Question {
    int fd{-1};                 // the reader's number for it, once read
    std::uint32_t answer{0};    // kAllow or kDeny, 0 = none yet
};

class Group {
public:
    std::uint64_t id{0};
    std::uint32_t flags{0};         // init::
    std::uint64_t event_flags{0};   // open(2) flags for the event fds
    int signal{-1};                 // our end of the eventfd the guest holds
    std::uint64_t signal_id{0};     // its eventfd-id, as fdinfo shows it
    bool admin{true};               // may see who did things
    std::vector<Mark> marks;
    std::deque<Event> queue;
    std::map<std::uint64_t, Question> questions;

    [[nodiscard]] bool fid_mode() const noexcept { return (flags & init::kFidBits) != 0; }
    [[nodiscard]] int priority() const noexcept { return static_cast<int>((flags & init::kClass) >> 2); }

    // The part of `h` this group asked for, 0 if none. `from`/`to` say which
    // ends of a rename it watches.
    [[nodiscard]] std::uint64_t wants(const Happening& h, bool& from, bool& to) {
        // a write ends an ignore mark that didn't ask to survive it
        if (h.mask & kModify)
            for (Mark& m : marks)
                if (m.ignore && !m.surv_modify && h.target && m.type == 0 && m.on(*h.target)) m.ignore = 0;
        std::uint64_t asked = 0, ignored = 0;
        from = to = false;
        for (const Mark& m : marks) {
            const auto take = [&](bool as_parent) {
                ignored |= m.ignores(h.is_dir, as_parent);
                if (h.is_dir && !(m.mask & kOnDir)) return false;
                if (as_parent && !(m.mask & kOnChild)) return false;
                asked |= m.mask;
                return true;
            };
            switch (m.type) {
                case mark::kMount: if (h.by_path && m.mount == h.mount) (void)take(false); break;
                case mark::kFilesystem: if (m.fs == h.fs && take(false)) from = to = true; break;
                default:
                    if (h.mask & kDirent) {
                        if (h.dir && m.on(*h.dir) && take(false)) from = true;
                        if ((h.mask & kRename) && h.dir2 && m.on(*h.dir2) && take(false)) to = true;
                        break;
                    }
                    if (h.target && m.on(*h.target)) (void)take(false);
                    else if (h.dir && !(h.mask & kSelfOnly) && m.on(*h.dir)) (void)take(true);
            }
        }
        return h.mask & asked & ~ignored & ~(kOnDir | kOnChild);
    }

    // The event this group gets for `h`, fids laid out by its report flags
    // (fanotify_alloc_event).
    [[nodiscard]] Event make(const Happening& h, std::uint64_t mask, bool from, bool to) const {
        Event e;
        e.mask = mask | (fid_mode() && h.is_dir ? kOnDir : 0);
        e.pid = !admin ? 0 : (flags & init::kTid) ? h.tid : h.pid;
        e.host_pid = h.host_pid;
        const bool dirent = (mask & kDirent) != 0;
        if (!fid_mode()) { e.object = h.target; return e; }
        const ObjectRef about = dirent && !(flags & init::kTargetFid) ? h.dir : h.target;
        if (!(flags & init::kDirFid)) { e.object = about; return e; }
        const ObjectRef dirid = dirent || !h.is_dir ? h.dir : h.target;
        const bool wants_child = dirent ? (flags & init::kTargetFid) != 0 : (flags & init::kFid) && !h.is_dir;
        if (wants_child && !same(about, dirid)) e.child = about;
        const bool named = (flags & init::kName) && (dirent || !h.is_dir);
        if (!dirid || !(named || e.child)) { e.object = dirid ? dirid : about; e.child = {}; return e; }
        e.dir = dirid;
        e.has_name = named;
        if (named) e.name = h.name;
        if (mask & kRename) {
            // each end that is watched is reported
            if (to) { e.dir2 = h.dir2; e.name2 = h.name2; }
            if (!from) e.dir = {};
        }
        return e;
    }

    // Queue it, or fold it into one just like it. False if it was dropped.
    bool push(Event e) {
        if (!e.perm && !(e.mask & kRename)) {
            std::size_t n = 0;
            for (auto it = queue.rbegin(); it != queue.rend() && n < kMaxMerge; ++it, ++n) {
                if (it->perm || (it->mask & (kRename | kOverflow)) || it->pid != e.pid ||
                    ((it->mask ^ e.mask) & kOnDir) || !same(it->object, e.object) || !same(it->dir, e.dir) ||
                    !same(it->child, e.child) || it->name != e.name)
                    continue;
                it->mask |= e.mask;
                return true;
            }
        }
        if (queue.size() >= kMaxQueue && !(flags & init::kUnlimitedQueue)) {
            if (queue.back().mask & kOverflow) return false;
            Event o;
            o.mask = kOverflow;
            queue.push_back(std::move(o));
            return false;
        }
        queue.push_back(std::move(e));
        return true;
    }

    // -- the bytes read(2) gives ----------------------------------------------
    [[nodiscard]] std::size_t length(const Event& e) const { return kMetaLen + infos(e, -1).size(); }
    // `fd` is the reader's for the object (-1 = FAN_NOFD), `pidfd` its pidfd.
    [[nodiscard]] std::string record(const Event& e, std::int32_t pid, std::int32_t fd, std::int32_t pidfd) const {
        const std::string info = infos(e, pidfd);
        std::string s;
        put(s, static_cast<std::uint32_t>(kMetaLen + info.size()));
        s += '\3';                              // FANOTIFY_METADATA_VERSION
        s += '\0';
        put(s, static_cast<std::uint16_t>(kMetaLen));
        put(s, e.mask);
        put(s, fd);
        put(s, pid);
        return s + info;
    }

private:
    template <class T> static void put(std::string& s, T v) {
        s.append(reinterpret_cast<const char*>(&v), sizeof v);
    }
    // One FAN_EVENT_INFO_TYPE_* record holding a fid and maybe a name.
    static void fid(std::string& s, std::uint8_t type, const ObjectRef& o, const std::string* name) {
        if (!o) return;
        std::string body = o->fsid + o->handle;
        if (name) { body += *name; body += '\0'; }
        while ((body.size() + 4) % 4) body += '\0';
        s += static_cast<char>(type);
        s += '\0';
        put(s, static_cast<std::uint16_t>(body.size() + 4));
        s += body;
    }
    [[nodiscard]] std::string infos(const Event& e, std::int32_t pidfd) const {
        enum : std::uint8_t { kInfoFid = 1, kDfidName = 2, kDfid = 3, kInfoPidfd = 4, kOldName = 10, kNewName = 12 };
        std::string s;
        if (e.mask & kOverflow) return s;
        if (fid_mode()) {
            if (e.mask & kRename) {
                fid(s, kOldName, e.dir, &e.name);
                fid(s, kNewName, e.dir2, &e.name2);
                fid(s, kInfoFid, e.child, nullptr);
            } else if (e.dir) {
                fid(s, e.has_name ? kDfidName : kDfid, e.dir, e.has_name ? &e.name : nullptr);
                fid(s, kInfoFid, e.child, nullptr);
            } else {
                // the one fid there is: of the object, or of the directory
                static const std::string dot = ".";
                const bool only_fid = (flags & (init::kFid | init::kDirFid)) == init::kFid;
                const bool on_dir = (e.mask & (kDirent | kOnDir)) != 0;
                if (!only_fid && (flags & init::kName) && (e.mask & kOnDir)) fid(s, kDfidName, e.object, &dot);
                else fid(s, !only_fid && on_dir ? kDfid : kInfoFid, e.object, nullptr);
            }
        }
        if (flags & init::kPidfd) {
            s += static_cast<char>(kInfoPidfd);
            s += '\0';
            put(s, std::uint16_t{8});
            put(s, pidfd);
        }
        return s;
    }
};

}  // namespace lx::kernel::fanotify
