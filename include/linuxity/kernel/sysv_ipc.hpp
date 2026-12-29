// linuxity/kernel/sysv_ipc.hpp
//
// System V IPC (sysvipc(7)) for hosts without it: Android builds its kernel
// with CONFIG_SYSVIPC off, so msgget/semget/shmget are ENOSYS there. The
// queues and semaphore sets live here; a shared memory segment is a real
// host file that each attaching guest process maps MAP_SHARED, so the memory
// is genuinely shared. One registry per IPC namespace.
#pragma once

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <deque>

#include "linuxity/host/tmpdir.hpp"
#include <map>
#include <optional>
#include <string>
#include <tuple>
#include <type_traits>
#include <unordered_map>
#include <vector>
#if !defined(_WIN32)
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

namespace lx::kernel {

struct IpcPerm {
    std::int32_t key{0};
    std::uint32_t uid{0}, gid{0}, cuid{0}, cgid{0};
    std::uint32_t mode{0};
    std::uint16_t seq{0};
};

struct MsgQueue {
    IpcPerm perm;
    std::deque<std::pair<std::int64_t, std::string>> msgs;   // (mtype, text)
    std::uint64_t cbytes{0}, qbytes{16384};                  // MSGMNB
    std::int64_t stime{0}, rtime{0}, ctime{0};
    std::int32_t lspid{0}, lrpid{0};
};

struct Sem { std::uint16_t val{0}; std::int32_t pid{0}; };
struct SemSet {
    IpcPerm perm;
    std::vector<Sem> sems;
    std::int64_t otime{0}, ctime{0};
};

struct ShmSeg {
    IpcPerm perm;
    std::uint64_t size{0};
    std::string file;                 // the host file holding the memory
    std::int64_t atime{0}, dtime{0}, ctime{0};
    std::int32_t cpid{0}, lpid{0};
    std::uint64_t nattch{0};
    bool removed{false};              // IPC_RMID'd: goes when nattch hits 0
    // Bytes of it that are in memory: the pages its file has been given.
    [[nodiscard]] std::uint64_t resident() const {
#if !defined(_WIN32)
        struct ::stat st{};
        if (!file.empty() && ::stat(file.c_str(), &st) == 0) return static_cast<std::uint64_t>(st.st_blocks) * 512;
#endif
        return 0;
    }
};

// One IPC namespace's objects. Ids follow Linux: index + seq * 32768.
struct IpcSpace {
    std::map<std::int32_t, MsgQueue> msq;
    std::map<std::int32_t, SemSet> sem;
    std::map<std::int32_t, ShmSeg> shm;
    // The object made last under each key (gone by now, perhaps: look).
    std::unordered_map<std::int32_t, std::int32_t> msq_keys, sem_keys, shm_keys;
    template <class Map>
    [[nodiscard]] std::unordered_map<std::int32_t, std::int32_t>& keys_of(const Map& m) {
        if constexpr (std::is_same_v<typename Map::mapped_type, MsgQueue>) return (void)m, msq_keys;
        else if constexpr (std::is_same_v<typename Map::mapped_type, SemSet>) return (void)m, sem_keys;
        else return (void)m, shm_keys;
    }
    std::uint16_t seq{0};
    // (an index is one object's at a time, whatever its seq: *_STAT names it by that)
    template <class M> [[nodiscard]] std::int32_t new_id(const M& m) {
        constexpr std::int32_t kSeqs = 64, kStep = 32768;
        auto idx = static_cast<std::int32_t>(m.size());
        // the one after the last, but where some in between have gone
        bool taken = false;
        for (std::int32_t s = 0; s < kSeqs && !taken; ++s) taken = m.contains(idx + s * kStep);
        if (taken) {
            std::vector<bool> used(m.size() + 1);
            for (const auto& [id, _] : m)
                if (const auto i = static_cast<std::size_t>(id % kStep); i < used.size()) used[i] = true;
            idx = static_cast<std::int32_t>(std::find(used.begin(), used.end(), false) - used.begin());
        }
        return idx < 32000 ? idx + static_cast<std::int32_t>(seq++ % kSeqs) * kStep : -1;
    }
};

struct ShmAttach { std::uint64_t ns; std::int32_t shmid; std::uint64_t size; };

class SysvIpc {
public:
    ~SysvIpc() {
#if !defined(_WIN32)
        for (auto& [_, s] : spaces_)
            for (auto& [__, g] : s.shm) if (!g.file.empty()) ::unlink(g.file.c_str());
        if (!dir_.empty()) ::rmdir(dir_.c_str());
#endif
#if defined(__linux__)
        // The guest's objects end with it, as an IPC namespace's do; on the
        // host they would stay until a reboot, against its limits. Only in
        // the process that made them: a fork has a copy of this table.
        if (::getpid() == made_by_)
            for (const auto& [k, _] : host_) {
                if (k.first == Kind::msg) (void)::syscall(SYS_msgctl, k.second, 0, nullptr);
                else if (k.first == Kind::sem) (void)::syscall(SYS_semctl, k.second, 0, 0, 0L);
                else (void)::syscall(SYS_shmctl, k.second, 0, nullptr);
            }
#endif
    }
    [[nodiscard]] IpcSpace& space(std::uint64_t ns) { return spaces_[ns]; }
    // Does the host kernel have SysV IPC? Then the syscalls (and
    // /proc/sysvipc) are the host's; otherwise linuxity's own objects.
    // LINUXITY_EMULATE_SYSV=1 forces the emulation, for testing.
    //
    // Darwin always has all three SysV families; its backend translates the
    // ABI (runtime/darwin/trap.hpp do_ipc), so there is nothing to probe --
    // and the probe's syscall(2) is deprecated (unsupported) on Darwin.
    // A Linux kernel can be built without SysV, or a sandbox (Android's
    // seccomp) can refuse it, so there it is asked once.
    [[nodiscard]] static bool host_backed() {
#if defined(_WIN32)
        return false;
#else
        static const bool has = [] {
            if (std::getenv("LINUXITY_EMULATE_SYSV")) return false;
#if defined(__linux__)
            const long id = ::syscall(SYS_msgget, 0 /*IPC_PRIVATE*/, 01000 | 0600);
            if (id < 0) return errno != ENOSYS;
            ::syscall(SYS_msgctl, id, 0 /*IPC_RMID*/, nullptr);
#endif
            return true;
        }();
        return has;
#endif
    }
    [[nodiscard]] const IpcSpace* find_space(std::uint64_t ns) const {
        auto it = spaces_.find(ns);
        return it == spaces_.end() ? nullptr : &it->second;
    }

    // Where segment files live: a private dir both linuxity and its guests
    // can open (TMPDIR on Android is /data/local/tmp).
    [[nodiscard]] std::string seg_dir() {
#if defined(_WIN32)
        return {};
#else
        if (!dir_.empty()) return dir_;
        std::string d = host::tmp_path("linuxity-sysvipc-" + std::to_string(::getpid()));
        if (::mkdir(d.c_str(), 0700) == 0 || errno == EEXIST) dir_ = d;
        return dir_;
#endif
    }

    // -- attachments, per guest process --------------------------------------
    void attach(std::int32_t pid, std::uint64_t addr, ShmAttach a) { att_[pid][addr] = a; }
    [[nodiscard]] std::optional<ShmAttach> attachment(std::int32_t pid, std::uint64_t addr) const {
        auto p = att_.find(pid);
        if (p == att_.end()) return std::nullopt;
        auto a = p->second.find(addr);
        if (a == p->second.end()) return std::nullopt;
        return a->second;
    }
    void detach(std::int32_t pid, std::uint64_t addr) {
        auto p = att_.find(pid);
        if (p == att_.end()) return;
        if (auto a = p->second.find(addr); a != p->second.end()) {
            drop_attach(a->second);
            p->second.erase(a);
        }
    }
    // A forked child shares its parent's attachments (each counts once more).
    void inherit(std::int32_t child, std::int32_t parent) {
        auto p = att_.find(parent);
        if (p == att_.end() || p->second.empty()) return;
        for (const auto& [addr, a] : p->second) {
            att_[child][addr] = a;
            if (auto* g = seg(a)) ++g->nattch;
        }
    }
    // exec: every mapping is gone (SEM_UNDO stays with the process).
    void process_gone_maps(std::int32_t pid) {
        if (auto p = att_.find(pid); p != att_.end()) {
            for (auto& [_, a] : p->second) drop_attach(a);
            att_.erase(p);
        }
    }
    // exit: every mapping is gone, and SEM_UNDO adjustments apply.
    void process_gone(std::int32_t pid) {
        process_gone_maps(pid);
        if (auto u = undo_.find(pid); u != undo_.end()) {
            for (const auto& [k, adj] : u->second) {
                auto& s = spaces_[k.ns];
                if (auto it = s.sem.find(k.semid); it != s.sem.end() && k.num < it->second.sems.size()) {
                    auto& v = it->second.sems[k.num].val;
                    const int nv = static_cast<int>(v) + adj;
                    v = static_cast<std::uint16_t>(nv < 0 ? 0 : nv > 32767 ? 32767 : nv);
                }
            }
            undo_.erase(u);
        }
    }

    // -- SEM_UNDO ------------------------------------------------------------
    struct UndoKey {
        std::uint64_t ns; std::int32_t semid; std::size_t num;
        bool operator<(const UndoKey& o) const {
            return std::tie(ns, semid, num) < std::tie(o.ns, o.semid, o.num);
        }
    };
    void note_undo(std::int32_t pid, UndoKey k, int op) { undo_[pid][k] -= op; }
    [[nodiscard]] const void* undo_of(std::int32_t pid) const {
        const auto u = undo_.find(pid);
        return u == undo_.end() ? nullptr : &u->second;
    }
    void clear_undo(std::uint64_t ns, std::int32_t semid, std::optional<std::size_t> num = {}) {
        for (auto& [_, m] : undo_)
            std::erase_if(m, [&](const auto& e) {
                return e.first.ns == ns && e.first.semid == semid && (!num || e.first.num == *num);
            });
    }

    // Free a segment's memory once removed and unattached.
    void maybe_free(std::uint64_t ns, std::int32_t id) {
        auto& s = spaces_[ns];
        auto it = s.shm.find(id);
        if (it == s.shm.end() || !it->second.removed || it->second.nattch) return;
#if !defined(_WIN32)
        if (!it->second.file.empty()) ::unlink(it->second.file.c_str());
#endif
        s.shm.erase(it);
    }

    // -- the host's own objects ----------------------------------------------
    // Where the host has SysV IPC, guests use its objects; but every one of
    // them belongs to the one host user, open to nobody else (mode 0600). Who
    // owns it in the guest, and what mode it has there, is kept here. An
    // object some host program made has no entry and is the host's to judge.
    enum class Kind : std::uint8_t { msg, sem, shm };
    struct HostObject { IpcPerm perm; std::int32_t cpid{0}; };
    [[nodiscard]] HostObject* host_object(Kind k, std::int32_t id) {
        auto it = host_.find({k, id});
        return it == host_.end() ? nullptr : &it->second;
    }
    [[nodiscard]] const HostObject* host_object(Kind k, std::int32_t id) const {
        auto it = host_.find({k, id});
        return it == host_.end() ? nullptr : &it->second;
    }
    void note_host_object(Kind k, std::int32_t id, HostObject o) {
#if defined(__linux__)
        made_by_ = ::getpid();
#endif
        host_[{k, id}] = o;
    }
    void forget_host_object(Kind k, std::int32_t id) { host_.erase({k, id}); }
    [[nodiscard]] std::size_t host_objects(Kind k) const {
        std::size_t n = 0;
        for (const auto& [key, o] : host_) n += key.first == k;
        return n;
    }

private:
    ShmSeg* seg(const ShmAttach& a) {
        auto& s = spaces_[a.ns];
        auto it = s.shm.find(a.shmid);
        return it == s.shm.end() ? nullptr : &it->second;
    }
    void drop_attach(const ShmAttach& a) {
        if (auto* g = seg(a)) {
            if (g->nattch) --g->nattch;
            maybe_free(a.ns, a.shmid);
        }
    }
    std::map<std::uint64_t, IpcSpace> spaces_;
    std::map<std::int32_t, std::map<std::uint64_t, ShmAttach>> att_;
    std::map<std::int32_t, std::map<UndoKey, int>> undo_;
    std::map<std::pair<Kind, std::int32_t>, HostObject> host_;
    int made_by_{-1};
    std::string dir_;
};

}  // namespace lx::kernel
