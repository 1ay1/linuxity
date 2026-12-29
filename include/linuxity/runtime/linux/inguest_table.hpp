// linuxity/runtime/linux/inguest_table.hpp
//
// The supervisor's side of the in-guest handler's shared table (see
// inguest_abi.h): a file every guest process maps read-only, holding what the
// handler needs to answer a path query exactly as the dispatcher would --
// the mount table, the directories known to be free of symlinks, and the
// paths it must leave to the dispatcher (chmod records, whiteouts, emulated
// links, socket placeholders).
//
// Changes are published with a seqlock; a guest call that overlaps one falls
// back to the trap. Entries are only added between rebuilds, so a stale entry
// costs a fallback, never a wrong answer.
#pragma once

#include "linuxity/runtime/linux/inguest_abi.h"

#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#if defined(__linux__)
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/statfs.h>
#include <time.h>
#include <unistd.h>
#endif

namespace lx::runtime::inguest {

static_assert(sizeof(lx_ig_table) <= LX_IG_TABLE_SIZE, "in-guest table outgrew its mapping");
static_assert(sizeof(lx_ig_proc) <= LX_IG_PROC_SIZE, "per-process area");
static_assert(((LX_IG_TABLE_OFF + offsetof(lx_ig_table, dirs)) & 0xffff) == 0 &&
              ((LX_IG_TABLE_OFF + offsetof(lx_ig_table, own)) & 0xffff) == 0, "near slots in one 64 KB");
static_assert(LX_IG_PROC_OFF + LX_IG_PROC_SIZE <= LX_IG_FDMAP_OFF, "proc area overlaps the fd map");
static_assert(sizeof(lx_ig_stats) <= LX_IG_STATS_SIZE, "the counters");
static_assert(sizeof(lx_ig_low) == 192, "three cache lines");
static_assert(((LX_IG_PROC_OFF | LX_IG_FDMAP_OFF | LX_IG_STACKS_OFF | LX_IG_TABLE_OFF | LX_IG_STATS_OFF |
                LX_IG_BLOB_FILE_OFF | LX_IG_CODE_MAX) & 0xffff) == 0, "parts start on 64 KB");
static_assert(sizeof(lx_ig_fd) == 256, "fd map entry");
static_assert(LX_IG_FDMAP_OFF + LX_IG_FDS * sizeof(lx_ig_fd) + 0x10000 <= LX_IG_STACKS_OFF, "fd map overlaps the stacks");
static_assert(LX_IG_STACKS_OFF + LX_IG_STACKS * LX_IG_STACK_SIZE <= LX_IG_UNION_OFF, "stacks overlap the union slots");
static_assert(LX_IG_UNION_OFF + LX_IG_UNIONS * sizeof(lx_ig_union) <= LX_IG_PRIV_SIZE, "union slots overlap what is after them");
static_assert(((LX_IG_TABLE_OFF | LX_IG_STATS_OFF | LX_IG_TABLE_SIZE | LX_IG_STATS_SIZE) & (LX_IG_HUGE - 1)) == 0,
              "the shared parts can be 2 MB pages (so are the bases, in inguest_abi.h)");
static_assert(offsetof(lx_ig_table, own) + LX_IG_OWN_NEAR * sizeof(lx_ig_own) <= LX_IG_HUGE, "the table's busy parts in its first");
// the numbers src/inguest/entry_x86_64.S's start-up code is written with
static_assert(LX_IG_PRIV_SIZE == 0xa0000 && LX_IG_TABLE_OFF == 0x200000 && LX_IG_TABLE_SIZE == 0x400000 &&
              LX_IG_STATS_OFF == 0x600000 && LX_IG_STATS_SIZE == 0x200000 && LX_IG_BLOB_FILE_OFF == 0x600000 &&
              LX_IG_CODE_MAX == 0x10000 && LX_IG_PROC_OFF == 0x10000 &&
              LX_IG_FDMAP_OFF == 0x20000, "start-up code: region layout");
static_assert(offsetof(lx_ig_proc, ready) == 0x28 && offsetof(lx_ig_proc, boot_key) == 0x30 &&
              offsetof(lx_ig_proc, boot_table) == 0x40, "start-up code: process page");

static_assert(offsetof(lx_ig_proc, crit) == LX_IG_MAIL_PROC && LX_IG_MAIL_PROC % 16 == 0 && sizeof(lx_ig_mail) <= 0x1000 &&
              offsetof(lx_ig_mail, base) == 16 && offsetof(lx_ig_mail, n_fds) == 24 && offsetof(lx_ig_mail, proc) == 32 &&
              offsetof(lx_ig_mail, fds) == 32 + LX_IG_MAIL_PROC, "start-up code: what the supervisor leaves it");

// The 128-bit key the in-guest handler's own syscalls carry (see seccomp_filter.hpp).
// Made once, before the first guest is forked, so the filter and the table
// agree.
struct Key { std::uint64_t k[2]{0, 0}; bool armed{false}; };
inline Key& key() {
    static Key k;
    return k;
}
// Always on. It needs seccomp (the filter lets the blob's own calls
// through), so LINUXITY_TEST_NO_SECCOMP turns it off with it.
// LINUXITY_TEST_ALL_TRAP is for the tests only: it makes every call trap, to
// give them a reference to diff the guest's answers against.
inline bool wanted() {
    static const bool on = [] {
        if (const char* t = std::getenv("LINUXITY_TEST_ALL_TRAP"); t && *t) return false;
        return std::getenv("LINUXITY_TEST_NO_SECCOMP") == nullptr;
    }();
    return on;
}
inline void arm() {
#if defined(__linux__)
    Key& k = key();
    if (k.armed) return;
    if (::getrandom(k.k, sizeof k.k, 0) != static_cast<ssize_t>(sizeof k.k)) return;
    if (k.k[0] == 0 && k.k[1] == 0) return;
    k.armed = true;
#endif
}

struct Mount {
    std::string prefix, base, upper;
    bool is_virtual{false};
    std::uint32_t id{0};
    bool operator==(const Mount&) const = default;
};

class Table {
public:
    Table() = default;
    Table(const Table&) = delete;
    Table& operator=(const Table&) = delete;
    ~Table() { close(); }

    // Create the backing file in `base`, or beside it where that is out of
    // room. False leaves the in-guest handler off. `code` (the blob) goes in
    // after the table, for a process that maps its region itself.
    bool open(const std::string& base, const unsigned char* code = nullptr, std::size_t code_len = 0) {
#if defined(__linux__)
        const std::string dir = roomy(base);
        if (dir.empty()) return false;
        path_ = dir + "/linuxity-fp-" + std::to_string(::getpid()) + "-" +
                std::to_string(key().k[0] & 0xffffffu);
        const int fd = ::open(path_.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (fd < 0) { path_.clear(); return false; }
        if (::ftruncate(fd, static_cast<off_t>(kFileSize + LX_IG_CODE_MAX)) != 0) {
            ::close(fd); ::unlink(path_.c_str()); path_.clear(); return false;
        }
        has_code_ = code && code_len && code_len <= LX_IG_CODE_MAX &&
                    ::pwrite(fd, code, code_len, static_cast<off_t>(LX_IG_BLOB_FILE_OFF)) ==
                        static_cast<ssize_t>(code_len);
        void* p = map_aligned(fd);
        ::close(fd);
        if (p == MAP_FAILED) { ::unlink(path_.c_str()); path_.clear(); return false; }
        t_ = static_cast<lx_ig_table*>(p);
        stats_ = reinterpret_cast<lx_ig_stats*>(static_cast<char*>(p) + LX_IG_TABLE_SIZE);
        t_->magic = LX_IG_MAGIC;
        t_->version = LX_IG_VERSION;
        t_->key[0] = key().k[0];
        t_->key[1] = key().k[1];
        t_->dir_gen = 1;
        if (const char* o = std::getenv("LINUXITY_IG_OFF_OPS")) t_->off_ops = static_cast<std::uint32_t>(std::strtoul(o, nullptr, 0));
        return true;
#else
        (void)dir;
        return false;
#endif
    }
    void close() {
#if defined(__linux__)
        if (t_ && t_->fs_list[0]) ::unlink(t_->fs_list);
        if (t_) { ::munmap(t_, kFileSize); t_ = nullptr; stats_ = nullptr; }
        if (!path_.empty()) { ::unlink(path_.c_str()); path_.clear(); }
#endif
    }

    [[nodiscard]] bool ok() const noexcept { return t_ != nullptr; }
    // On a tmpfs, take what the file's holes will need (see roomy()) before
    // somebody else has. That is a millisecond's work, so not at once: 100 ms
    // in, which most runs never see, and sooner than anybody fills what
    // roomy() asks for. (By a timer: a thread costs every run a tenth.)
    void reserve() {
#if defined(__linux__)
        static char path[256];
        if (!t_ || !in_memory_ || path_.size() >= sizeof path) return;
        std::memcpy(path, path_.c_str(), path_.size() + 1);
        const int sig = SIGRTMAX - 1;
        struct ::sigaction sa{};
        sa.sa_flags = SA_RESTART;
        sa.sa_handler = +[](int) {
            const int was = errno;
            if (const int fd = ::open(path, O_RDWR | O_CLOEXEC); fd >= 0) {
                (void)::fallocate(fd, 0, 0, static_cast<off_t>(kFileSize));
                ::close(fd);
            }
            errno = was;
        };
        if (::sigaction(sig, &sa, nullptr) != 0) return;
        ::sigevent ev{};
        ev.sigev_notify = SIGEV_SIGNAL;
        ev.sigev_signo = sig;
        ::timer_t timer{};
        const ::itimerspec at{{0, 0}, {0, 100'000'000}};
        if (::timer_create(CLOCK_MONOTONIC, &ev, &timer) == 0) (void)::timer_settime(timer, 0, &at, nullptr);
#endif
    }
    // Another program starts with this table. Once a few have, its busy parts
    // are made a 2 MB page each, where the file is in memory and the kernel
    // can: that takes about as long as thirty starts gain by it.
    void started() {
#if defined(__linux__)
        if (!t_ || starts_ == kSettleAfter || ++starts_ != kSettleAfter) return;
        constexpr int kCollapse = 25;   // MADV_COLLAPSE (6.1)
        (void)::madvise(t_, LX_IG_HUGE, kCollapse);
        (void)::madvise(stats_, LX_IG_HUGE, kCollapse);
#endif
    }
    [[nodiscard]] const std::string& path() const noexcept { return path_; }
    // the file holds the blob too: a process can map its region by itself
    [[nodiscard]] bool has_code() const noexcept { return has_code_; }
    [[nodiscard]] const std::uint64_t* key_words() const noexcept { return t_->key; }
    // The two "get the terminal's settings" requests (isatty's question).
    void set_tty_requests(std::uint32_t a, std::uint32_t b, std::uint32_t winsz) {
        if (!t_) return;
        store(&t_->winsz_req, winsz);
        store(&t_->tty_req[0], a);
        store(&t_->tty_req[1], b);
    }
    // The highest guest pid given out (see lx_ig_table.pid_top).
    void set_pid_top(std::uint32_t n) {
        if (t_ && n > t_->pid_top) store(&t_->pid_top, n);
    }

    // Host file (dev, ino, size, mtime) has the rewritten copy `copy` (empty:
    // it needs none), which is file (cdev, cino). False when there is no
    // room: the loader then gets the file as it is.
    bool add_subst(std::uint64_t dev, std::uint64_t ino, std::int64_t size, std::int64_t mtime,
                   std::int64_t mtime_ns, std::string_view copy, std::uint64_t cdev, std::uint64_t cino,
                   std::string_view orig) {
        if (!t_ || copy.size() >= LX_IG_SUBST_PATH) return false;
        const std::uint32_t i = static_cast<std::uint32_t>(ino * 0x9e3779b97f4a7c15ULL >> 40) & (LX_IG_SUBSTS - 1);
        lx_ig_subst* slot = nullptr;
        for (std::uint32_t k = 0; k < 8 && !slot; ++k) {
            lx_ig_subst& s = t_->subst[(i + k) & (LX_IG_SUBSTS - 1)];
            if (s.seq == 0 || (s.dev == dev && s.ino == ino)) slot = &s;
        }
        // a full run: the oldest habit loses its place (its file's opens
        // go back to the supervisor, which puts it in again)
        if (!slot) slot = &t_->subst[(i + subst_evict_++ % 8) & (LX_IG_SUBSTS - 1)];
        lx_ig_subst& s = *slot;
        const std::uint32_t q = s.seq ? s.seq : 2u;
        store(&s.seq, q + 1);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        s.dev = dev; s.ino = ino; s.size = size; s.mtime = mtime; s.mtime_ns = mtime_ns;
        s.cdev = cdev; s.cino = cino;
        s.len = static_cast<std::uint16_t>(copy.size());
        std::memcpy(s.path, copy.data(), copy.size());
        s.path[copy.size()] = 0;
        s.olen = static_cast<std::uint16_t>(orig.size() < sizeof s.orig ? orig.size() : 0);
        std::memcpy(s.orig, orig.data(), s.olen);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        store(&s.seq, q + 2);
        if (copy.empty()) return true;
        // by the copy's inode too, which is what a mapping of it shows
        const auto mine = static_cast<std::uint16_t>(&s - t_->subst + 1);
        const std::uint32_t at = lx_ig_copy_slot(cino);
        std::uint16_t* to = &t_->copies[at];
        for (std::uint32_t k = 0; k < LX_IG_PROBES; ++k) {
            std::uint16_t& c = t_->copies[(at + k) & (LX_IG_COPIES - 1)];
            if (c == mine || c == 0 || t_->subst[c - 1].cino == cino) { to = &c; break; }
        }
        __atomic_store_n(to, mine, __ATOMIC_RELEASE);
        return true;
    }
    // What the blob needs to write a process's own maps, and what uname says.
    void set_maps_names(std::string_view stub, std::string_view dso_dir) {
        if (!t_ || stub.size() >= sizeof t_->stub || dso_dir.size() >= sizeof t_->dso_dir) return;
        begin();
        std::memcpy(t_->stub, stub.data(), stub.size());
        t_->stub[stub.size()] = 0;
        std::memcpy(t_->dso_dir, dso_dir.data(), dso_dir.size());
        t_->dso_dir[dso_dir.size()] = 0;
        end();
    }
    void set_uts(std::span<const std::byte> u) {
        if (!t_ || (u.size() != LX_IG_UTS && !u.empty())) return;
        begin();
        if (!u.empty()) std::memcpy(t_->uts, u.data(), u.size());
        t_->uts_ok = !u.empty();
        end();
    }
    // the table, then one page of counters the guests write
    static constexpr std::size_t kFileSize = LX_IG_TABLE_SIZE + LX_IG_STATS_SIZE;
    static constexpr std::uint32_t kSettleAfter = 32;
#if defined(__linux__)
    // The file has holes, and touching one of a tmpfs that is full is SIGBUS,
    // in the supervisor and in every guest: `dd of=/tmp/x` till ENOSPC, in a
    // guest whose /tmp is on the same one, ended them all. So a tmpfs has to
    // have room to begin with (else the user's own, else the disk), and
    // reserve() takes it.
    [[nodiscard]] std::string roomy(const std::string& base) {
        constexpr std::uint64_t kAhead = 512u << 20;
        const char* const run = std::getenv("XDG_RUNTIME_DIR");
        for (const std::uint64_t ahead : {kAhead, std::uint64_t{0}})
            for (const std::string& d : {base, std::string{run ? run : ""}, std::string{"/var/tmp"}}) {
                struct ::statfs s{};
                if (d.empty() || ::statfs(d.c_str(), &s) != 0) continue;
                in_memory_ = s.f_type == 0x01021994 /*TMPFS_MAGIC*/;
                if (static_cast<std::uint64_t>(s.f_bavail) * static_cast<std::uint64_t>(s.f_bsize) >=
                        2 * kFileSize + (in_memory_ ? ahead : 0) && ::access(d.c_str(), W_OK | X_OK) == 0)
                    return d;
            }
        return {};
    }
    // The file, from an address a 2 MB page can start at.
    static void* map_aligned(int fd) {
        void* const room = ::mmap(nullptr, kFileSize + LX_IG_HUGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        if (room == MAP_FAILED) return room;
        const std::size_t lead = static_cast<std::size_t>(-reinterpret_cast<std::uintptr_t>(room) & (LX_IG_HUGE - 1));
        char* const at = static_cast<char*>(room) + lead;
        void* const p = ::mmap(at, kFileSize, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, fd, 0);
        if (p == MAP_FAILED) { ::munmap(room, kFileSize + LX_IG_HUGE); return p; }
        if (lead) ::munmap(room, lead);
        if (lead != LX_IG_HUGE) ::munmap(at + kFileSize, LX_IG_HUGE - lead);
        return p;
    }
#endif
    [[nodiscard]] std::uint64_t hits() const {
        return stats_ ? __atomic_load_n(&stats_->hits, __ATOMIC_RELAXED) : 0;
    }
    void report_gate() const {
        if (!stats_ || !(t_->off_ops >> 31)) return;
        std::fprintf(stderr, "  blob host calls:");
        for (int nr = 0; nr < 512; ++nr)
            if (stats_->gate[nr]) std::fprintf(stderr, " %d:%u", nr, stats_->gate[nr]);
        std::fprintf(stderr, "\n");
    }
    // Bumped by the blob each time any process logs an fd event, and per
    // process (by tgid slot).
    [[nodiscard]] std::uint32_t evsum() const {
        return stats_ ? __atomic_load_n(&stats_->evsum, __ATOMIC_ACQUIRE) : 0;
    }
    [[nodiscard]] std::uint32_t ev_count(int tgid) const {
        return stats_ ? __atomic_load_n(&stats_->ev[static_cast<std::uint32_t>(tgid) & (LX_IG_CWD_SLOTS - 1)],
                                         __ATOMIC_ACQUIRE) : 0;
    }

    // A guest process: what its host pid is called in the guest, for the
    // blob's own waits. Kept past its end (a wait may be about to name it)
    // until kPidsKept more have gone.
    void add_pid(int host, int guest) {
        if (!stats_ || host <= 0 || guest <= 0) return;
        put_pid(stats_->pids, host, guest);
        put_pid(stats_->gpids, guest, host);
    }
    // A thread's number in the guest, for its gettid and for a signal to it.
    // The last few hundred made: an older one's call is the supervisor's to
    // answer.
    void add_thread(int host, int guest) {
        if (!stats_ || host <= 0 || guest <= 0) return;
        put_pid(stats_->pids, host, guest);
        put_pid(stats_->gpids, guest, host);
        threads_.push_back({host, guest});
        if (threads_.size() <= kThreadsKept) return;
        const auto [h, g] = threads_.front();
        threads_.pop_front();
        drop_pid(stats_->pids, h, g);
        drop_pid(stats_->gpids, g, h);
    }
    void pid_gone(int host, int guest) {
        if (!stats_) return;
        pids_gone_.push_back({host, guest});
        if (pids_gone_.size() <= kPidsKept) return;
        const auto [h, g] = pids_gone_.front();
        pids_gone_.pop_front();
        drop_pid(stats_->pids, h, g);
        drop_pid(stats_->gpids, g, h);
    }
    // The guest pids the blob's waits returned since last time. False: more
    // than there is room for.
    template <class Fn>
    [[nodiscard]] bool take_waited(Fn&& fn) {
        if (!stats_) return true;
        const std::uint32_t wr = __atomic_load_n(&stats_->waited_wr, __ATOMIC_ACQUIRE);
        const bool all = wr - waited_seen_ <= LX_IG_WAITED;
        for (; all && waited_seen_ != wr; ++waited_seen_)
            fn(__atomic_load_n(&stats_->waited[waited_seen_ % LX_IG_WAITED], __ATOMIC_ACQUIRE));
        waited_seen_ = wr;
        return all;
    }
    // The names the blob made and removed since last time, each given to
    // `fn` (and on record when it returns) before the blob stops minding it.
    // One still being made is left for the next time -- for good only when
    // its maker was killed over it, so then what is there decides. The two
    // slots of a rename or a link go to `fn` as one, with the first.
    [[nodiscard]] bool names_waiting() const {
        return stats_ && __atomic_load_n(&stats_->names_wr, __ATOMIC_ACQUIRE) != stats_->names_rd;
    }
    template <class Fn>
    void take_names(Fn&& fn) {
        if (!stats_) return;
        std::uint32_t rd = stats_->names_rd;
        // (before the names: a file whose move is counted is in them)
        moved_seen_ = __atomic_load_n(&stats_->moved, __ATOMIC_ACQUIRE);
        const std::uint32_t wr = __atomic_load_n(&stats_->names_wr, __ATOMIC_ACQUIRE);
        if (rd == wr) return;
        for (std::uint32_t i = rd; i != wr && i - rd < LX_IG_NAMES; ++i) {
            lx_ig_name& m = stats_->names[i & (LX_IG_NAMES - 1)];
            const std::uint32_t s = __atomic_load_n(&m.state, __ATOMIC_ACQUIRE);
            const bool mine = s >> 2 == (i & 0x3fffffffu) && s != 0;
            bool over = mine && (s & 3u) != LX_IG_NAME_BUSY;
            if (!over) {
                const auto now = std::chrono::steady_clock::now();
                if (name_stuck_ != i) { name_stuck_ = i; name_stuck_at_ = now; }
                else if (now - name_stuck_at_ > std::chrono::seconds{2}) over = true;
            }
            if (!over) continue;
            if (mine && (s & 3u) != LX_IG_NAME_NOOP && m.len < LX_IG_FD_PATH && !(name_seen_ >> (i & 63u) & 1u)) {
                const bool pair = m.op == LX_IG_NAME_FROM || m.op == LX_IG_NAME_OF;
                const lx_ig_name& to = stats_->names[(i + 1) & (LX_IG_NAMES - 1)];
                if (m.op != LX_IG_NAME_TO && (!pair || (i + 1 != wr && to.op == LX_IG_NAME_TO && to.len < LX_IG_FD_PATH)))
                    fn(m, pair ? &to : nullptr, (s & 3u) == LX_IG_NAME_DONE);
            }
            name_seen_ |= std::uint64_t{1} << (i & 63u);
        }
        while (rd != wr && (name_seen_ >> (rd & 63u) & 1u)) {
            name_seen_ &= ~(std::uint64_t{1} << (rd & 63u));
            __atomic_store_n(&stats_->names[rd & (LX_IG_NAMES - 1)].state, 0u, __ATOMIC_RELEASE);
            ++rd;
        }
        __atomic_store_n(&stats_->names_rd, rd, __ATOMIC_RELEASE);
    }
    void set_no_robust_list() { if (t_) store(&t_->no_robust_list, 1u); }
    void set_no_rseq() { if (t_) store(&t_->no_rseq, 1u); }
    void set_fork_ok(bool on) { store(&t_->fork_ok, on ? 1u : 0u); }
    void set_thread_ok(bool on) { store(&t_->thread_ok, on ? 1u : 0u); }
    void set_pid_ns() { store(&t_->pid_ns, 1u); }

    void set_enabled(bool on) { store(&t_->enabled, on && !dead_ ? 1u : 0u); }
    [[nodiscard]] bool enabled() const { return t_ && t_->enabled != 0; }
    void set_host_owners(bool on) { store(&t_->host_owners, on ? 1u : 0u); }
    void set_host_nodes(std::uint32_t bits) { if (t_) store(&t_->host_nodes, bits); }
    // Where the guest is to read `text`, its /proc/filesystems, by itself: a
    // file beside the table. False: it can't.
    bool keep_fs_list(std::span<const std::byte> text) {
        if (!t_) return false;
        if (t_->fs_list[0]) return true;
        const std::string at = path_ + ".fs";
        if (at.size() >= sizeof t_->fs_list) return false;
        const int fd = ::open(at.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0444);
        if (fd < 0) return false;
        const bool good = ::write(fd, text.data(), text.size()) == static_cast<ssize_t>(text.size());
        ::close(fd);
        if (!good) { ::unlink(at.c_str()); return false; }
        std::memcpy(t_->fs_list, at.c_str(), at.size() + 1);
        return true;
    }
    // The CPUs the guest is told of, and which of them a task may use that is
    // held on one (none: that is to be asked).
    void set_cpus(long n, const ::cpu_set_t* may) {
        if (!t_ || n <= 0 || n > static_cast<long>(LX_IG_CPU_WORDS * 64)) return;
        std::array<std::uint64_t, LX_IG_CPU_WORDS> m{};
        for (long c = 0; may && c < n; ++c)
            if (CPU_ISSET(static_cast<unsigned>(c), may)) m[static_cast<std::size_t>(c) / 64] |= std::uint64_t{1} << (c % 64);
        for (std::size_t i = 0; i < m.size(); ++i) store64(&t_->cpus[i], m[i]);
        store(&t_->n_cpus, static_cast<std::uint32_t>(n));
    }
    // An op the blob must leave to the trap from now on (or may take again).
    void set_off_op(std::uint32_t bit, bool off) {
        if (!t_) return;
        const std::uint32_t now = off ? t_->off_ops | bit : t_->off_ops & ~bit;
        if (now != t_->off_ops) store(&t_->off_ops, now);
    }

    void set_mounts(const std::vector<Mount>& ms) {
        begin();
        std::uint32_t n = 0;
        bool ok = true;
        for (const Mount& m : ms) {
            if (n == LX_IG_MAX_MOUNTS) { ok = false; break; }
            if (m.prefix.size() >= sizeof t_->mounts[0].prefix ||
                m.base.size() >= sizeof t_->mounts[0].base ||
                m.upper.size() >= sizeof t_->mounts[0].upper) { ok = false; break; }
            lx_ig_mount& d = t_->mounts[n++];
            std::memset(&d, 0, sizeof d);
            put(d.prefix, d.prefix_len, m.prefix);
            put(d.base, d.base_len, m.base);
            put(d.upper, d.upper_len, m.upper);
            d.kind = m.is_virtual ? LX_IG_MNT_VIRTUAL
                     : m.upper.empty() ? LX_IG_MNT_BIND : LX_IG_MNT_OVERLAY;
            d.mnt_id = m.id;
        }
        // a table we can't describe whole would answer from the wrong mount
        t_->n_mounts = ok ? n : 0;
        bump_dirs_locked();
        end();
    }

    // A path (and everything under it) the in-guest handler must not answer.
    void add_tree(std::string_view guest) { add_exc(lx_ig_hash(guest.data(), len(guest))); }
    // A removed name: the path itself, and its directory may not be listed
    // natively (the merged listing hides the name).
    void add_whiteout(std::string_view guest) {
        add_tree(guest);
        const std::size_t cut = guest.rfind('/');
        const std::string_view dir = cut == 0 ? std::string_view{"/"} : guest.substr(0, cut);
        if (cut != std::string_view::npos)
            add_exc(lx_ig_hash(dir.data(), len(dir)) ^ LX_IG_WO_DIR_SALT);
    }
    // The name is there again. (Its directory keeps the merged listing.)
    void drop_whiteout(std::string_view guest) {
        if (!t_) return;
        const std::uint64_t h = lx_ig_hash(guest.data(), len(guest));
        const std::uint32_t i = static_cast<std::uint32_t>(h) & (LX_IG_EXC_SLOTS - 1);
        for (std::uint32_t k = 0; k < LX_IG_PROBES; ++k) {
            std::uint64_t& slot = t_->exc[(i + k) & (LX_IG_EXC_SLOTS - 1)];
            if (slot == 0) return;
            if (slot != h) continue;
            begin();
            store64(&slot, kExcDead);
            end();
            --exc_count_;
            return;
        }
    }
    // This host path is mounted somewhere.
    void add_mounted(std::string_view path) { add_exc(lx_ig_hash(path.data(), len(path)) ^ LX_IG_MNT_SALT); }
    // Exactly this guest path, or this host path.
    void add_leaf(std::string_view path) {
        if (!t_) return;
        // the length first, as the bloom before the entry (add_exc)
        const std::uint32_t n = len(path) & 511u;
        __atomic_fetch_or(&t_->leaf_lens[n / 64], std::uint64_t{1} << (n % 64), __ATOMIC_RELEASE);
        add_exc(lx_ig_hash(path.data(), len(path)) ^ LX_IG_LEAF_SALT);
    }

    // The owner (and mode, or LX_IG_OWN_HOST_MODE) on record for a guest
    // path. False when there is no room: the path must be a leaf then.
    [[nodiscard]] bool set_own(std::string_view guest, std::uint32_t uid, std::uint32_t gid, std::uint32_t mode) {
        if (!t_) return true;
        exc_clean_ = false;
        const std::uint64_t h = lx_ig_hash(guest.data(), len(guest));
        const bool plain = uid == 0 && gid == 0 && mode == LX_IG_OWN_HOST_MODE;
        for (std::uint32_t k = 0; k < LX_IG_NEAR_PROBES + LX_IG_PROBES; ++k) {
            lx_ig_own& o = t_->own[lx_ig_slot(h, k, LX_IG_OWN_NEAR, LX_IG_OWN_SLOTS)];
            if (o.hash == h) {
                if (o.uid == uid && o.gid == gid && o.mode == mode) return true;
                const bool was_plain = o.uid == 0 && o.gid == 0 && o.mode == LX_IG_OWN_HOST_MODE;
                begin();
                o.uid = uid; o.gid = gid; o.mode = mode;
                end();
                if (plain && !was_plain) ++own_dead_;
                else if (was_plain && !plain && own_dead_) --own_dead_;
                return true;
            }
            if (o.hash == 0) {
                if (plain) return true;
                begin();
                o.uid = uid; o.gid = gid; o.mode = mode;
                store64(&o.hash, h);
                end();
                return true;
            }
        }
        return plain;
    }
    // Enough records went away that starting over is worth it.
    [[nodiscard]] bool own_stale() const { return own_dead_ > LX_IG_OWN_SLOTS / 4; }

    // Forget every exception, before adding the live set back.
    void clear_exc_begin() {
        begin();
        // A table nothing was put in yet is the file's zeros: writing them
        // again would make the kernel give 2.5 MB of pages to every start.
        if (!exc_clean_) {
            std::memset(t_->exc, 0, sizeof t_->exc);
            std::memset(t_->exc_bloom, 0, sizeof t_->exc_bloom);
            std::memset(t_->leaf_lens, 0, sizeof t_->leaf_lens);
            std::memset(t_->own, 0, sizeof t_->own);
        }
        exc_clean_ = true;
        exc_count_ = 0;
        own_dead_ = 0;
    }
    void clear_exc_end() { end(); }
    [[nodiscard]] bool exc_crowded() const { return exc_count_ > LX_IG_EXC_SLOTS / 2; }

    // A guest directory whose whole path is free of symlinks right now.
    void add_dir(std::string_view guest, bool in_upper = true) {
        if (guest.empty() || guest.size() > 0xffff) return;
        const std::uint64_t h = lx_ig_hash(guest.data(), len(guest));
        const std::uint32_t gen = t_->dir_gen;
        for (std::uint32_t k = 0; k < LX_IG_NEAR_PROBES + LX_IG_PROBES; ++k) {
            lx_ig_dir& d = t_->dirs[lx_ig_slot(h, k, LX_IG_DIR_NEAR, LX_IG_DIR_SLOTS)];
            const std::uint32_t g = d.gen;
            if (g == gen && d.hash == h && d.len == guest.size()) return;   // there
            if (g == gen && d.hash != 0) continue;                           // taken
            store(&d.gen, 0u);
            store64(&d.hash, h);
            d.len = static_cast<std::uint16_t>(guest.size());
            d.no_upper = in_upper ? 0 : 1;
            store(&d.gen, gen);
            return;
        }
    }
    // Every directory answer so far may be wrong (a rename, an rmdir).
    void bump_dirs() { begin(); bump_dirs_locked(); end(); }
    [[nodiscard]] std::uint32_t dir_gen() const { return t_ ? t_->dir_gen : 0; }
    // What an fd's path is current by, for one that has what take_names gave.
    [[nodiscard]] std::uint32_t fd_gen() const { return dir_gen() + moved_seen_; }

    // The cwd the blob uses for relative paths in host process `tgid`.
    // Unknown, long or full: no slot, and relative paths fall back.
    void set_cwd(int tgid, std::string_view cwd) {
        if (!t_ || tgid <= 0) return;
        lx_ig_cwd* slot = find_cwd(tgid, true);
        if (!slot) return;
        const bool ok = !slot->shared && !cwd.empty() && cwd[0] == '/' && cwd.size() < LX_IG_CWD_MAX;
        const std::uint32_t s = cwd_lock(*slot);
        slot->len = ok ? static_cast<std::uint32_t>(cwd.size()) : 0u;
        if (ok) std::memcpy(slot->path, cwd.data(), cwd.size());
        store(&slot->seq, s + 2);
    }
    // The cwd is some other process's too: only the supervisor says what it
    // is, and changes it, from here on.
    void share_cwd(int tgid) {
        lx_ig_cwd* slot = t_ && tgid > 0 ? find_cwd(tgid, true) : nullptr;
        if (!slot) return;
        const std::uint32_t s = cwd_lock(*slot);
        slot->shared = 1;
        slot->len = 0;
        store(&slot->seq, s + 2);
    }
    // Where the process is by its slot. Empty: that doesn't say.
    [[nodiscard]] std::string cwd_of(int tgid) {
        lx_ig_cwd* slot = t_ ? find_cwd(tgid, false) : nullptr;
        if (!slot) return {};
        const std::uint32_t s = cwd_lock(*slot);
        std::string out{slot->path, std::min<std::uint32_t>(slot->len, LX_IG_CWD_MAX)};
        store(&slot->seq, s);
        return out;
    }
    // A directory was renamed: whoever is in it is where it is now. Goes by
    // the slots, which have what a process did by itself a moment ago.
    void move_cwds(std::string_view from, std::string_view to) {
        if (!t_) return;
        for (lx_ig_cwd& c : stats_->cwds) {
            if (c.tgid <= 0) continue;
            const std::uint32_t s = cwd_lock(c);
            const std::string_view at{c.path, std::min<std::uint32_t>(c.len, LX_IG_CWD_MAX)};
            if (at.starts_with(from) && (at.size() == from.size() || at[from.size()] == '/')) {
                const std::string now = std::string{to}.append(at.substr(from.size()));
                const bool fits = now.size() < LX_IG_CWD_MAX;
                c.len = fits ? static_cast<std::uint32_t>(now.size()) : 0u;
                if (fits) std::memcpy(c.path, now.data(), now.size());
                store(&c.seq, s + 2);
            } else {
                store(&c.seq, s);
            }
        }
    }
    void copy_cwd(int from, int to) {
        if (!t_ || !find_cwd(from, false)) return;
        set_cwd(to, cwd_of(from));
    }
    void drop_cwd(int tgid) {
        lx_ig_cwd* slot = t_ ? find_cwd(tgid, false) : nullptr;
        if (!slot) return;
        // A tombstone (-1) keeps later probes' chains intact and is free for
        // the next process. (It used to keep the tgid, and be nobody's: after
        // 256 processes no new one had a slot, and in a long-running
        // environment every relative path trapped from then on.)
        const std::uint32_t s = cwd_lock(*slot);   // (one that was killed at a chdir never let go)
        slot->len = 0;
        slot->shared = 0;
        __atomic_store_n(&slot->tgid, -1, __ATOMIC_RELEASE);
        store(&slot->seq, s + 2);
        // one that ends a chain needn't be there at all
        std::uint32_t i = static_cast<std::uint32_t>(slot - stats_->cwds);
        if (stats_->cwds[(i + 1) & (LX_IG_CWD_SLOTS - 1)].tgid != 0) return;
        for (std::uint32_t k = 0; k < LX_IG_CWD_SLOTS && stats_->cwds[i].tgid == -1; ++k, i = (i - 1) & (LX_IG_CWD_SLOTS - 1))
            __atomic_store_n(&stats_->cwds[i].tgid, 0, __ATOMIC_RELEASE);
    }

private:
    static constexpr std::size_t kPidsKept = 512;
    std::deque<std::pair<int, int>> pids_gone_;
    static constexpr std::size_t kThreadsKept = 512;
    std::deque<std::pair<int, int>> threads_;
    std::uint32_t waited_seen_{0};
    std::uint64_t name_seen_{0};         // of names[]: taken, one before it still busy
    std::uint32_t name_stuck_{~0u};
    std::uint32_t moved_seen_{0};
    std::chrono::steady_clock::time_point name_stuck_at_{};
    static_assert(LX_IG_NAMES == 64);
    static constexpr std::uint64_t kPidDead = 1;   // a slot whose entry went: a probe goes on past it
    static std::uint64_t pid_pair(int key, int v) {
        return static_cast<std::uint64_t>(static_cast<std::uint32_t>(key)) << 32 | static_cast<std::uint32_t>(v);
    }
    static void put_pid(std::uint64_t* m, int key, int v) {
        std::uint64_t* spare = nullptr;
        for (std::uint32_t k = 0; k < LX_IG_PROBES; ++k) {
            std::uint64_t& s = m[(static_cast<std::uint32_t>(key) + k) % LX_IG_PIDS];
            if (s >> 32 == static_cast<std::uint32_t>(key)) { store64(&s, pid_pair(key, v)); return; }
            if (s <= kPidDead && !spare) spare = &s;
            if (s == 0) break;
        }
        if (spare) store64(spare, pid_pair(key, v));
    }
    static void drop_pid(std::uint64_t* m, int key, int v) {
        for (std::uint32_t k = 0; k < LX_IG_PROBES; ++k) {
            std::uint64_t& s = m[(static_cast<std::uint32_t>(key) + k) % LX_IG_PIDS];
            if (s == 0) return;
            if (s == pid_pair(key, v)) { store64(&s, kPidDead); return; }
        }
    }
    lx_ig_table* t_{nullptr};
    bool dead_{false};
    bool has_code_{false};
    bool in_memory_{false};   // the file is a tmpfs's
    std::uint32_t subst_evict_{0};
    std::uint32_t starts_{0};
    lx_ig_stats* stats_{nullptr};
    std::string path_;
    static constexpr std::uint64_t kExcDead = 1;   // a slot whose entry went; no path hashes to it in practice
    std::size_t exc_count_{0};
    std::size_t own_dead_{0};
    bool exc_clean_{true};   // exc, exc_bloom and own are as the file was made: zeros
    int depth_{0};

    // Take a slot (its seq odd), and say what seq was: put that back for
    // nothing changed, 2 more for a change. Its process holds it for a chdir
    // or two; one that is dead, or off the CPU for long, is not waited for.
    static std::uint32_t cwd_lock(lx_ig_cwd& c) {
        for (int i = 0; i < 2000; ++i) {
            std::uint32_t s = __atomic_load_n(&c.seq, __ATOMIC_ACQUIRE);
            if (!(s & 1) && __atomic_compare_exchange_n(&c.seq, &s, s + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                __atomic_thread_fence(__ATOMIC_SEQ_CST);
                return s;
            }
            if (i > 100) ::sched_yield();
        }
        return (__atomic_load_n(&c.seq, __ATOMIC_ACQUIRE) | 1u) - 1;
    }
    lx_ig_cwd* find_cwd(int tgid, bool make) {
        const std::uint32_t start = static_cast<std::uint32_t>(tgid) & (LX_IG_CWD_SLOTS - 1);
        lx_ig_cwd* spare = nullptr;
        for (std::uint32_t k = 0; k < LX_IG_CWD_SLOTS; ++k) {
            lx_ig_cwd& c = stats_->cwds[(start + k) & (LX_IG_CWD_SLOTS - 1)];
            if (c.tgid == tgid) return &c;
            if (c.tgid <= 0 && !spare) spare = &c;
            if (c.tgid == 0) break;
        }
        if (make && spare) {
            __atomic_store_n(&spare->tgid, tgid, __ATOMIC_RELEASE);
            return spare;
        }
        return nullptr;
    }
    static std::uint32_t len(std::string_view s) { return static_cast<std::uint32_t>(s.size()); }
    template <std::size_t N>
    static void put(char (&dst)[N], std::uint16_t& n, const std::string& s) {
        std::memcpy(dst, s.data(), s.size());
        dst[s.size()] = 0;
        n = static_cast<std::uint16_t>(s.size());
    }
    static void store(std::uint32_t* p, std::uint32_t v) { __atomic_store_n(p, v, __ATOMIC_RELEASE); }
    static void store64(std::uint64_t* p, std::uint64_t v) { __atomic_store_n(p, v, __ATOMIC_RELEASE); }
    // They nest: a rebuild adds its entries one by one, and in between the
    // table is half of what it should be.
    void begin() {
        if (depth_++ == 0) store(&t_->seq, t_->seq + 1);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
    }
    void end() {
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        if (--depth_ == 0) store(&t_->seq, t_->seq + 1);
    }
    void bump_dirs_locked() {
        std::uint32_t g = t_->dir_gen + 1;
        // wrapped (2^31 writes): old entries could match again. The shared
        // cache is cleared; processes' own caches can't be, so the in-guest handler
        // goes off rather than risk a stale answer.
        if (g >= 0x7fffffffu) {
            std::memset(t_->dirs, 0, sizeof t_->dirs);
            dead_ = true;
            store(&t_->enabled, 0u);
            g = 1;
        }
        store(&t_->dir_gen, g);
    }
    void bloom_set(std::uint64_t h) {
        constexpr std::uint32_t kBits = LX_IG_EXC_BLOOM_WORDS * 64;
        for (const std::uint32_t b : {static_cast<std::uint32_t>(h) & (kBits - 1),
                                      static_cast<std::uint32_t>(h >> 32) & (kBits - 1)})
            __atomic_fetch_or(&t_->exc_bloom[b / 64], std::uint64_t{1} << (b % 64), __ATOMIC_RELEASE);
    }
    void add_exc(std::uint64_t h) {
        if (!t_) return;
        exc_clean_ = false;
        // the bloom first: a reader that finds h in exc[] has seen its bits
        bloom_set(h);
        const std::uint32_t i = static_cast<std::uint32_t>(h) & (LX_IG_EXC_SLOTS - 1);
        std::uint64_t* spare = nullptr;
        for (std::uint32_t k = 0; k < LX_IG_PROBES; ++k) {
            std::uint64_t& slot = t_->exc[(i + k) & (LX_IG_EXC_SLOTS - 1)];
            if (slot == h) return;
            if (slot <= kExcDead && !spare) spare = &slot;
            if (slot == 0) break;
        }
        if (spare) {
            begin();
            store64(spare, h);
            end();
            ++exc_count_;
            return;
        }
        // a full run: readers can't find a free slot either, so they treat
        // the whole run as excepted -- including h. Bump seq so a call
        // already past the check doesn't use its answer.
        begin();
        end();
        ++exc_count_;
    }
};

}  // namespace lx::runtime::inguest
