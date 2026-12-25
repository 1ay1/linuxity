// linuxity/kernel/keys.hpp
//
// The guest's keyrings (keyrings(7)): add_key, request_key and keyctl.
//
// Handed to the host, those calls work on the keyrings of the user running
// linuxity: the guest would see that user's session keys, leave its own among
// them, and count against an ordinary user's quota though it is root. So the
// guest has its own set, which ends with the run.
//
// Key types: keyring, user, logon, big_key. Others (encrypted, asymmetric,
// ...) are answered as by a kernel built without them.
//
// Results are the syscalls': a serial, a size or 0, or -errno.
#pragma once

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <map>
#include <random>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace lx::kernel {

class Keyrings {
public:
    using Serial = std::int32_t;

    // The errno values this file answers with, negated.
    static constexpr std::int64_t
        kEperm = -1, kEnoent = -2, kEagain = -11, kEacces = -13, kEexist = -17, kEnodev = -19, kEnotdir = -20,
        kEinval = -22, kEdeadlk = -35, kEopnotsupp = -95, kEdquot = -122, kEnokey = -126, kEkeyexpired = -127,
        kEkeyrevoked = -128;
    // What an operation needs of a key.
    enum Need : std::uint32_t { any = 0, view = 1, read = 2, write = 4, search = 8, link = 16, setattr = 32 };
    // The ids that name one of the caller's keyrings.
    enum Special : Serial { thread = -1, process = -2, session = -3, user = -4, user_session = -5, group = -6 };

    static constexpr std::uint32_t kPosAll = 0x3f000000, kUsrView = 0x10000, kUsrRead = 0x20000, kUsrLink = 0x100000,
                                   kUsrAll = 0x3f0000, kPosSetattr = 0x20000000, kPermMask = 0x3f3f3f3f;
    static constexpr std::uint32_t kMaxKeys = 200, kMaxBytes = 20000, kRootMaxKeys = 1000000, kRootMaxBytes = 25000000;
    static constexpr std::int64_t kGcDelay = 300, kPersistentExpiry = 259200, kNegativeTimeout = 60;

    // Who is asking. session and reqkey are the caller's credentials' own.
    struct Caller {
        std::int32_t pid{0}, tid{0};
        std::uint32_t ruid{0}, uid{0}, gid{0};      // uid, gid: the filesystem ids
        const std::vector<std::uint32_t>* groups{nullptr};
        bool admin{false};                          // CAP_SYS_ADMIN
        Serial* session{nullptr};
        std::int32_t* reqkey{nullptr};
    };

    struct Key {
        std::string type, desc, payload;
        std::uint32_t uid{0}, gid{0}, perm{0};
        std::int64_t expiry{0};                     // seconds, 0 = never
        std::int64_t revoked{0};
        std::int32_t negative{0};                   // the errno a use of it gets
        bool closed{false};                         // KEYCTL_RESTRICT_KEYRING: takes no more links
        std::vector<Serial> links;                  // a keyring's keys
        std::uint32_t bytes{0};                     // what it costs its owner's quota

        [[nodiscard]] bool ring() const noexcept { return type == "keyring"; }
    };

    // `alive(pid, tid)`, and `each_session(f)`: f(serial) for every process's
    // session keyring. A key nothing leads to is gone.
    void set_roots(std::function<bool(std::int32_t, std::int32_t)> alive,
                   std::function<void(const std::function<void(Serial)>&)> each_session) {
        alive_ = std::move(alive);
        each_session_ = std::move(each_session);
    }

    // What happens to a key, for whoever watches it (watch_queue(7)): the
    // kernel's NOTIFY_KEY_* subtypes, and `gone` when the key itself is no
    // more. `aux` is the other key of a link or an unlink.
    enum Event : int { gone = -1, instantiated = 0, updated = 1, linked = 2, unlinked = 3, cleared = 4, revoked_ = 5,
                       invalidated = 6, attr_set = 7 };
    void set_event_sink(std::function<void(Serial, int, std::uint32_t)> f) { events_ = std::move(f); }

    // -- the calls ----------------------------------------------------------
    std::int64_t add_key(const Caller& c, const std::string& type, const std::string* desc, std::string payload, Serial ring) {
        const Ref r = lookup(c, ring, true, write);
        if (r.id < 0) return r.id;
        if (!known(type)) return kEnodev;
        if (!at(r.id).ring()) return kEnotdir;
        if (const auto e = check_payload(type, desc ? *desc : std::string{}, payload); e < 0) return e;
        if (!desc) return kEinval;
        if (type != "keyring")
            for (const Serial s : at(r.id).links) {
                Key& k = at(s);
                if (k.type != type || k.desc != *desc || k.revoked) continue;
                if (!allowed(k, c, r.possessed, write)) return kEacces;
                const auto e = fill(k, std::move(payload));
                if (e >= 0) note(s, updated);
                return e < 0 ? e : s;
            }
        std::uint32_t perm = kPosAll | kUsrView;
        if (type == "logon") perm &= ~0x02000000u;       // nothing reads it
        const auto id = create(c, type, *desc, perm);
        if (id < 0) return id;
        std::int64_t e = fill(at(static_cast<Serial>(id)), std::move(payload));
        if (e >= 0) e = attach(r.id, static_cast<Serial>(id));
        if (e < 0) { destroy(static_cast<Serial>(id)); return e; }
        sweep();
        return id;
    }

    // With `make`, a key that isn't found is made negative: there is no
    // /sbin/request-key helper to fill it in.
    std::int64_t request_key(const Caller& c, const std::string& type, const std::string& desc, bool make, Serial dest) {
        Ref to{0, false};
        if (dest) {
            to = lookup(c, dest, true, write);
            if (to.id < 0) return to.id;
        }
        if (!known(type)) return kEnokey;
        const auto found = search_all(c, type, desc);
        if (found >= 0) {
            if (dest)
                if (const auto e = attach(to.id, static_cast<Serial>(found)); e < 0) return e;
            return found;
        }
        if (found != kEagain) return found;
        if (!make) return kEnokey;
        if (!dest) {
            to = default_dest(c);
            if (to.id < 0) return to.id;
            if (!allowed(at(to.id), c, true, write)) return kEacces;
        }
        const auto id = create(c, type, desc, kPosAll | kUsrView);
        if (id < 0) return id;
        Key& k = at(static_cast<Serial>(id));
        k.negative = static_cast<std::int32_t>(-kEnokey);
        k.expiry = now() + kNegativeTimeout;
        if (const auto e = attach(to.id, static_cast<Serial>(id)); e < 0) { destroy(static_cast<Serial>(id)); return e; }
        sweep();
        return kEnokey;
    }

    // KEYCTL_GET_KEYRING_ID
    std::int64_t id_of(const Caller& c, Serial id, bool make) { return lookup(c, id, make, search).id; }

    std::int64_t join_session(const Caller& c, const std::string* name) {
        if (!name) return new_session(c);
        if (!name->empty() && name->front() == '.') return kEperm;
        for (const auto& [id, k] : keys_)
            if (k.ring() && k.desc == *name && !k.revoked && allowed(k, c, false, search)) {
                *c.session = id;
                sweep();
                return id;
            }
        const auto id = create(c, "keyring", *name, kPosAll | kUsrView | kUsrRead | kUsrLink);
        if (id > 0) *c.session = static_cast<Serial>(id);
        sweep();
        return id;
    }

    std::int64_t update(const Caller& c, Serial id, std::string payload) {
        const Ref r = lookup(c, id, false, write);
        if (r.id < 0) return r.id;
        Key& k = at(r.id);
        if (k.ring()) return kEopnotsupp;
        if (const auto e = check_payload(k.type, k.desc, payload); e < 0) return e;
        const auto e = fill(k, std::move(payload));
        if (e >= 0) note(r.id, updated);
        return e;
    }

    std::int64_t revoke(const Caller& c, Serial id) {
        Ref r = lookup(c, id, false, write);
        if (r.id == kEacces) r = lookup(c, id, false, setattr);
        if (r.id < 0) return r.id;
        Key& k = at(r.id);
        k.revoked = std::max<std::int64_t>(now(), 1);
        note(r.id, revoked_);
        clear_links(r.id);
        charge(k, -cost(k));
        k.payload.clear();
        sweep();
        return 0;
    }

    std::int64_t invalidate(const Caller& c, Serial id) {
        const Ref r = lookup(c, id, false, search);
        if (r.id < 0) return r.id;
        note(r.id, invalidated);
        for (auto& [ring, k] : keys_) std::erase(k.links, r.id);
        destroy(r.id);
        sweep();
        return 0;
    }

    static constexpr std::uint32_t kSame = 0xffffffffu;
    std::int64_t chown(const Caller& c, Serial id, std::uint32_t uid, std::uint32_t gid) {
        if (uid == kSame && gid == kSame) return 0;
        const Ref r = lookup(c, id, true, setattr, /*partial=*/true);
        if (r.id < 0) return r.id;
        Key& k = at(r.id);
        if (!c.admin) {
            if (uid != kSame && k.uid != uid) return kEacces;
            if (gid != kSame && gid != k.gid && !in_group(c, gid)) return kEacces;
        }
        if (uid != kSame && uid != k.uid) {
            Use& to = use_[uid];
            if (to.keys + 1 > max_keys(uid) || to.bytes + k.bytes > max_bytes(uid)) return kEdquot;
            Use& from = use_[k.uid];
            --from.keys; from.bytes -= k.bytes;
            ++to.keys;   to.bytes += k.bytes;
            k.uid = uid;
        }
        if (gid != kSame) k.gid = gid;
        note(r.id, attr_set);
        return 0;
    }

    std::int64_t set_perm(const Caller& c, Serial id, std::uint32_t perm) {
        if (perm & ~kPermMask) return kEinval;
        const Ref r = lookup(c, id, true, setattr, true);
        if (r.id < 0) return r.id;
        Key& k = at(r.id);
        if (!c.admin && k.uid != c.uid) return kEacces;
        k.perm = perm;
        note(r.id, attr_set);
        return 0;
    }

    std::int64_t set_timeout(const Caller& c, Serial id, std::uint32_t secs) {
        const Ref r = lookup(c, id, true, setattr, true);
        if (r.id < 0) return r.id;
        at(r.id).expiry = secs ? now() + secs : 0;
        note(r.id, attr_set);
        return 0;
    }

    // The key itself, for KEYCTL_DESCRIBE and KEYCTL_GET_SECURITY.
    std::int64_t describe(const Caller& c, Serial id, Key& out) {
        const Ref r = lookup(c, id, true, view, true);
        if (r.id < 0) return r.id;
        out = at(r.id);
        return 0;
    }

    std::int64_t clear(const Caller& c, Serial id) {
        const Ref r = lookup(c, id, true, write);
        if (r.id < 0) return r.id;
        if (!at(r.id).ring()) return kEnotdir;
        clear_links(r.id);
        note(r.id, cleared);
        sweep();
        return 0;
    }

    std::int64_t link_key(const Caller& c, Serial id, Serial ring) {
        const Ref to = lookup(c, ring, true, write);
        if (to.id < 0) return to.id;
        const Ref k = lookup(c, id, true, link);
        if (k.id < 0) return k.id;
        const auto e = attach(to.id, k.id);
        sweep();
        return e;
    }

    std::int64_t unlink_key(const Caller& c, Serial id, Serial ring) {
        const Ref from = lookup(c, ring, false, write);
        if (from.id < 0) return from.id;
        const Ref k = lookup(c, id, false, any, true);
        if (k.id < 0) return k.id;
        if (!at(from.id).ring()) return kEnotdir;
        if (!detach(from.id, k.id)) return kEnoent;
        sweep();
        return 0;
    }

    std::int64_t move_key(const Caller& c, Serial id, Serial from_ring, Serial to_ring, bool excl) {
        const Ref k = lookup(c, id, true, link);
        if (k.id < 0) return k.id;
        const Ref from = lookup(c, from_ring, false, write);
        if (from.id < 0) return from.id;
        const Ref to = lookup(c, to_ring, true, write);
        if (to.id < 0) return to.id;
        if (from.id == to.id) return 0;
        if (!at(from.id).ring() || !at(to.id).ring()) return kEnotdir;
        if (std::ranges::count(at(from.id).links, k.id) == 0) return kEnoent;
        if (excl)
            for (const Serial s : at(to.id).links)
                if (at(s).type == at(k.id).type && at(s).desc == at(k.id).desc) return kEexist;
        if (const auto e = attach(to.id, k.id); e < 0) return e;
        (void)detach(from.id, k.id);
        sweep();
        return 0;
    }

    std::int64_t search_ring(const Caller& c, Serial ring, const std::string& type, const std::string& desc, Serial dest) {
        const Ref r = lookup(c, ring, false, search);
        if (r.id < 0) return r.id;
        Ref to{0, false};
        if (dest) {
            to = lookup(c, dest, true, write);
            if (to.id < 0) return to.id;
        }
        if (!known(type)) return kEnokey;
        if (!at(r.id).ring()) return kEnotdir;
        const auto found = search_tree(c, r.id, r.possessed, type, desc, 0);
        if (found < 0) return found == kEagain ? static_cast<std::int64_t>(kEnokey) : found;
        if (dest) {
            if (!allowed(at(static_cast<Serial>(found)), c, r.possessed, link)) return kEacces;
            if (const auto e = attach(to.id, static_cast<Serial>(found)); e < 0) return e;
        }
        return found;
    }

    // KEYCTL_READ: all of it; the caller sees what fits.
    std::int64_t read_key(const Caller& c, Serial id, std::string& out) {
        const Ref r = lookup(c, id, false, any);
        if (r.id < 0) return r.id;
        const Key& k = at(r.id);
        if (k.negative) return -k.negative;
        if (!allowed(k, c, r.possessed, read) && !r.possessed) return kEacces;
        if (k.type == "logon") return kEopnotsupp;
        if (!k.ring()) out = k.payload;
        else out.assign(reinterpret_cast<const char*>(k.links.data()), k.links.size() * sizeof(Serial));
        return static_cast<std::int64_t>(out.size());
    }

    // KEYCTL_SET_REQKEY_KEYRING: where request_key puts a key it makes.
    std::int64_t set_reqkey(const Caller& c, std::int32_t where) {
        const std::int32_t old = *c.reqkey;
        if (where == -1) return old;
        if (where < 0 || where > 5) return kEinval;
        if (where == 1 || where == 2)
            if (const Ref r = own(c, where == 1 ? thread : process, true); r.id < 0) return r.id;
        *c.reqkey = where;
        return old;
    }

    std::int64_t restrict_ring(const Caller& c, Serial id, bool has_type) {
        const Ref r = lookup(c, id, false, setattr);
        if (r.id < 0) return r.id;
        Key& k = at(r.id);
        if (!k.ring()) return kEnotdir;
        if (has_type) return kEnoent;         // no type here has a restriction of its own
        if (k.closed) return kEexist;
        k.closed = true;
        return 0;
    }

    // KEYCTL_GET_PERSISTENT: `uid`'s keyring that outlives its sessions.
    std::int64_t persistent(const Caller& c, std::uint32_t uid, Serial dest) {
        const Ref to = lookup(c, dest, true, write);
        if (to.id < 0) return to.id;
        if (!at(to.id).ring()) return kEnotdir;
        Serial& p = persistent_[uid];
        if (!usable(p)) {
            const auto id = create(owner(c, uid), "keyring", "_persistent." + std::to_string(uid),
                                   kPosAll | kUsrView | kUsrRead, /*quota=*/false);
            if (id < 0) return id;
            p = static_cast<Serial>(id);
        }
        at(p).expiry = now() + kPersistentExpiry;
        const Serial id = p;
        const auto e = attach(to.id, id);
        return e < 0 ? e : id;
    }

    // The thread and process keyrings end with an exec, all with an exit.
    void exec(std::int32_t pid) {
        if (process_.erase(pid) + std::erase_if(thread_, [&](const auto& t) { return t.second.first == pid; })) sweep();
    }

    // -- /proc --------------------------------------------------------------
    // /proc/keys: what the caller may view. `ids(v, is_gid)` puts an id in
    // the reader's user namespace.
    template <class Ids> [[nodiscard]] std::string keys_text(const Caller& c, Ids&& ids) {
        sweep();
        const auto mine = possessed_by(c);
        const std::int64_t t = now();
        std::string s;
        for (const auto& [id, k] : keys_) {
            if (!allowed(k, c, mine.count(id) != 0, view)) continue;
            char left[24] = "perm";
            if (k.expiry && k.expiry <= t) std::snprintf(left, sizeof left, "expd");
            else if (k.expiry) {
                const auto n = static_cast<unsigned long long>(k.expiry - t);
                n < 60 ? std::snprintf(left, sizeof left, "%llus", n)
                    : n < 3600 ? std::snprintf(left, sizeof left, "%llum", n / 60)
                    : n < 86400 ? std::snprintf(left, sizeof left, "%lluh", n / 3600)
                    : n < 604800 ? std::snprintf(left, sizeof left, "%llud", n / 86400)
                                 : std::snprintf(left, sizeof left, "%lluw", n / 604800);
            }
            char head[128];
            std::snprintf(head, sizeof head, "%08x I%c-%c-%c-- %5d %4s %08x %5d %5d %-9.9s ", static_cast<unsigned>(id),
                          k.revoked ? 'R' : '-', 'Q', k.negative ? 'N' : '-', refs(id), left, k.perm,
                          static_cast<int>(ids(k.uid, false)), static_cast<int>(ids(k.gid, true)), k.type.c_str());
            s += head;
            s += k.desc;
            if (k.ring()) s += k.links.empty() ? std::string{": empty"} : ": " + std::to_string(k.links.size());
            else if (!k.negative) s += ": " + std::to_string(k.payload.size());
            s += '\n';
        }
        return s;
    }
    template <class Ids> [[nodiscard]] std::string users_text(Ids&& ids) {
        sweep();
        std::string s;
        for (const auto& [uid, u] : use_) {
            if (u.keys == 0) continue;
            char line[128];
            std::snprintf(line, sizeof line, "%5u: %5u %u/%u %u/%u %u/%u\n", ids(uid, false), u.keys + 1, u.keys, u.keys,
                          u.keys, max_keys(uid), u.bytes, max_bytes(uid));
            s += line;
        }
        return s;
    }

private:
    struct Ref {
        Serial id;             // or -errno
        bool possessed;
        Ref(std::int64_t i, bool p) : id{static_cast<Serial>(i)}, possessed{p} {}
    };
    struct Use { std::uint32_t keys{0}, bytes{0}; };
    static constexpr int kMaxDepth = 6;

    [[nodiscard]] static std::int64_t now() {
        return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    }
    [[nodiscard]] static bool known(std::string_view t) noexcept {
        return t == "keyring" || t == "user" || t == "logon" || t == "big_key";
    }
    [[nodiscard]] static std::uint32_t max_keys(std::uint32_t uid) noexcept { return uid ? kMaxKeys : kRootMaxKeys; }
    [[nodiscard]] static std::uint32_t max_bytes(std::uint32_t uid) noexcept { return uid ? kMaxBytes : kRootMaxBytes; }
    [[nodiscard]] Key& at(Serial id) { return keys_.at(id); }
    [[nodiscard]] bool usable(Serial id) const {
        const auto it = keys_.find(id);
        return it != keys_.end() && !it->second.revoked && !(it->second.expiry && it->second.expiry <= now());
    }
    [[nodiscard]] static bool in_group(const Caller& c, std::uint32_t gid) {
        return gid == c.gid || (c.groups && std::ranges::count(*c.groups, gid) != 0);
    }
    [[nodiscard]] static bool allowed(const Key& k, const Caller& c, bool possessed, std::uint32_t need) {
        std::uint32_t p = k.uid == c.uid ? k.perm >> 16
                        : (k.perm & 0x3f00u) && in_group(c, k.gid) ? k.perm >> 8 : k.perm;
        if (possessed) p |= k.perm >> 24;
        return (p & need) == need;
    }
    [[nodiscard]] static Caller owner(Caller c, std::uint32_t uid) {
        c.uid = uid;
        c.gid = kSame;
        return c;
    }

    [[nodiscard]] static std::int64_t check_payload(const std::string& type, const std::string& desc, const std::string& p) {
        if (type == "keyring") return p.empty() ? 0 : kEinval;
        if (type == "logon" && !desc.empty())        // "service:name"
            if (const auto colon = desc.find(':'); colon == 0 || colon == std::string::npos) return kEinval;
        const std::size_t most = type == "big_key" ? 1024 * 1024 : 32767;
        return p.empty() || p.size() > most ? kEinval : 0;
    }

    // -- quota --------------------------------------------------------------
    std::int64_t charge(Key& k, std::int64_t more) {
        Use& u = use_[k.uid];
        if (more > 0 && u.bytes + static_cast<std::uint64_t>(more) > max_bytes(k.uid)) return kEdquot;
        u.bytes = static_cast<std::uint32_t>(u.bytes + more);
        k.bytes = static_cast<std::uint32_t>(k.bytes + more);
        return 0;
    }
    // What a key's payload takes of the quota; a big_key's is kept elsewhere.
    [[nodiscard]] static std::int64_t cost(const Key& k) {
        return k.type == "big_key" ? (k.payload.empty() ? 0 : 16) : static_cast<std::int64_t>(k.payload.size());
    }
    std::int64_t fill(Key& k, std::string payload) {
        const std::int64_t was = cost(k);
        std::swap(k.payload, payload);
        if (const auto e = charge(k, cost(k) - was); e < 0) { std::swap(k.payload, payload); return e; }
        k.negative = 0;
        k.expiry = 0;
        return 0;
    }

    [[nodiscard]] std::int64_t create(const Caller& c, const std::string& type, const std::string& desc, std::uint32_t perm,
                                      bool quota = true) {
        Use& u = use_[c.uid];
        const auto bytes = static_cast<std::uint32_t>(desc.size() + 1);
        if (quota && (u.keys + 1 > max_keys(c.uid) || u.bytes + bytes > max_bytes(c.uid))) return kEdquot;
        Serial id = 0;
        while (id < 3 || keys_.count(id)) id = static_cast<Serial>(rng_() & 0x7fffffffu);
        Key k;
        k.type = type;
        k.desc = desc;
        k.uid = c.uid;
        k.gid = c.gid;
        k.perm = perm;
        k.bytes = bytes;
        ++u.keys;
        u.bytes += bytes;
        keys_.emplace(id, std::move(k));
        return id;
    }
    void destroy(Serial id) {
        const auto it = keys_.find(id);
        if (it == keys_.end()) return;
        Use& u = use_[it->second.uid];
        --u.keys;
        u.bytes -= it->second.bytes;
        keys_.erase(it);
        note(id, gone);
    }
    void note(Serial id, int what, std::uint32_t aux = 0) const {
        if (events_) events_(id, what, aux);
    }

    // -- links --------------------------------------------------------------
    [[nodiscard]] bool leads_to(Serial from, Serial to, int depth) {
        if (from == to) return true;
        if (depth > kMaxDepth) return false;
        for (const Serial s : at(from).links)
            if (at(s).ring() && leads_to(s, to, depth + 1)) return true;
        return false;
    }
    std::int64_t attach(Serial ring, Serial id) {
        Key& r = at(ring);
        if (!r.ring()) return kEnotdir;
        if (r.closed) return kEperm;
        const Key& k = at(id);
        if (k.ring() && leads_to(id, ring, 0)) return kEdeadlk;
        // (a link that was there already is made again, and said again)
        for (Serial& s : r.links) {
            if (s == id) { note(ring, linked, static_cast<std::uint32_t>(id)); return 0; }
            if (at(s).type == k.type && at(s).desc == k.desc) {   // takes its place
                s = id;
                note(ring, linked, static_cast<std::uint32_t>(id));
                return 0;
            }
        }
        if (const auto e = charge(r, 4); e < 0) return e;
        r.links.push_back(id);
        note(ring, linked, static_cast<std::uint32_t>(id));
        return 0;
    }
    bool detach(Serial ring, Serial id) {
        Key& r = at(ring);
        if (std::erase(r.links, id) == 0) return false;
        (void)charge(r, -4);
        note(ring, unlinked, static_cast<std::uint32_t>(id));
        return true;
    }
    void clear_links(Serial ring) {
        Key& r = at(ring);
        (void)charge(r, -4 * static_cast<std::int64_t>(r.links.size()));
        r.links.clear();
    }

    // -- finding ------------------------------------------------------------
    // The keyrings a search starts at.
    [[nodiscard]] std::vector<Serial> roots(const Caller& c) {
        std::vector<Serial> v;
        if (const auto t = thread_.find(c.tid); t != thread_.end()) v.push_back(t->second.second);
        if (const auto p = process_.find(c.pid); p != process_.end()) v.push_back(p->second);
        if (*c.session && keys_.count(*c.session)) v.push_back(*c.session);
        else if (const auto u = users_.find(c.ruid); u != users_.end()) v.push_back(u->second.second);
        std::erase_if(v, [&](Serial s) { return keys_.count(s) == 0; });
        return v;
    }
    void possess(const Caller& c, Serial id, int depth, std::set<Serial>& seen) {
        const Key& k = at(id);
        if (!allowed(k, c, true, search) || !seen.insert(id).second || depth > kMaxDepth) return;
        for (const Serial s : k.links) possess(c, s, depth + 1, seen);
    }
    [[nodiscard]] std::set<Serial> possessed_by(const Caller& c) {
        std::set<Serial> s;
        for (const Serial r : roots(c)) possess(c, r, 0, s);
        return s;
    }
    // -EAGAIN: nothing there by that name.
    [[nodiscard]] std::int64_t search_tree(const Caller& c, Serial id, bool possessed, const std::string& type,
                                           const std::string& desc, int depth) {
        const Key& k = at(id);
        if (k.type == type && k.desc == desc) {
            if (k.revoked) return kEkeyrevoked;
            if (k.expiry && k.expiry <= now()) return kEkeyexpired;
            if (!allowed(k, c, possessed, search)) return kEacces;
            return k.negative ? -k.negative : id;
        }
        if (!k.ring() || depth > kMaxDepth || !usable(id) || !allowed(k, c, possessed, search)) return kEagain;
        std::int64_t why = kEagain;
        for (const Serial s : k.links) {
            const auto got = search_tree(c, s, possessed, type, desc, depth + 1);
            if (got >= 0) return got;
            if (why == kEagain) why = got;
        }
        return why;
    }
    [[nodiscard]] std::int64_t search_all(const Caller& c, const std::string& type, const std::string& desc) {
        std::int64_t why = kEagain;
        for (const Serial r : roots(c)) {
            const auto got = search_tree(c, r, true, type, desc, 0);
            if (got >= 0) return got;
            if (why == kEagain) why = got;
        }
        return why;
    }

    [[nodiscard]] std::int64_t new_session(const Caller& c) {
        const auto id = create(c, "keyring", "_ses", kPosAll | kUsrView | kUsrRead);
        if (id > 0) *c.session = static_cast<Serial>(id);
        sweep();
        return id;
    }
    // The user's two keyrings, made on first use; the second links the first.
    [[nodiscard]] std::int64_t user_rings(const Caller& c) {
        auto& [mine, ses] = users_[c.ruid];
        const Caller o = owner(c, c.ruid);
        constexpr std::uint32_t perm = (kPosAll & ~kPosSetattr) | kUsrAll;
        if (!keys_.count(mine)) {
            const auto id = create(o, "keyring", "_uid." + std::to_string(c.ruid), perm, false);
            if (id < 0) return id;
            mine = static_cast<Serial>(id);
        }
        if (!keys_.count(ses)) {
            const auto id = create(o, "keyring", "_uid_ses." + std::to_string(c.ruid), perm, false);
            if (id < 0) return id;
            ses = static_cast<Serial>(id);
            (void)attach(ses, mine);
        }
        return 0;
    }
    // One of the caller's own keyrings, by its special id.
    [[nodiscard]] Ref own(const Caller& c, Serial which, bool make) {
        const auto fresh = [&](const char* name) { return create(c, "keyring", name, kPosAll | kUsrView); };
        switch (which) {
            case thread: {
                if (const auto it = thread_.find(c.tid); it != thread_.end() && keys_.count(it->second.second)) return {it->second.second, true};
                if (!make) return {kEnokey, true};
                const auto id = fresh("_tid");
                if (id > 0) thread_[c.tid] = {c.pid, static_cast<Serial>(id)};
                return {id, true};
            }
            case process: {
                if (const auto it = process_.find(c.pid); it != process_.end() && keys_.count(it->second)) return {it->second, true};
                if (!make) return {kEnokey, true};
                const auto id = fresh("_pid");
                if (id > 0) process_[c.pid] = static_cast<Serial>(id);
                return {id, true};
            }
            case session:
                if (*c.session && keys_.count(*c.session)) return {*c.session, true};
                if (make) return {new_session(c), true};
                [[fallthrough]];
            case user_session: case user: {
                if (const auto e = user_rings(c); e < 0) return {e, true};
                const auto& u = users_[c.ruid];
                return {which == user ? u.first : u.second, true};
            }
            case group: return {kEinval, false};
            default: return {which < 0 && which >= -8 ? kEnokey : kEinval, false};
        }
    }
    [[nodiscard]] Ref default_dest(const Caller& c) {
        switch (*c.reqkey) {
            case 0: case 1: if (const Ref r = own(c, thread, false); r.id > 0) return r; [[fallthrough]];
            case 2: if (const Ref r = own(c, process, false); r.id > 0) return r; [[fallthrough]];
            case 3: return own(c, session, false);
            case 4: return own(c, user, true);
            default: return own(c, user_session, true);
        }
    }

    // The key a call names, if the caller may use it so. `partial` takes one
    // that is revoked, expired or not filled in.
    [[nodiscard]] Ref lookup(const Caller& c, Serial id, bool make, std::uint32_t need, bool partial = false) {
        Ref r{0, false};
        if (id <= 0) {
            r = own(c, id, make);
            if (r.id < 0) return r;
        } else {
            if (!keys_.count(id)) return {kEnokey, false};
            r = {id, possessed_by(c).count(id) != 0};
        }
        const Key& k = at(r.id);
        if (!partial) {
            if (k.revoked) return {kEkeyrevoked, false};
            if (k.expiry && k.expiry <= now()) return {kEkeyexpired, false};
        }
        if (need && !allowed(k, c, r.possessed, need)) return {kEacces, false};
        return r;
    }

    // -- the end of keys ------------------------------------------------------
    [[nodiscard]] int refs(Serial id) const {
        int n = 1;
        for (const auto& [r, k] : keys_) n += static_cast<int>(std::ranges::count(k.links, id));
        return n;
    }
    // Drop the keys no process and no keyring leads to, and those long dead.
    // With many keys, only once a good part of them may have changed.
    void sweep() {
        if (keys_.size() > 4096 && ++since_sweep_ < keys_.size() / 8) return;
        since_sweep_ = 0;
        const std::int64_t t = now();
        const auto dead = [&](const Key& k) {
            return (k.expiry && k.expiry + kGcDelay <= t) || (k.revoked && k.revoked + kGcDelay <= t);
        };
        std::set<Serial> live;
        std::vector<Serial> todo;
        const auto reach = [&](Serial id) {
            if (const auto it = keys_.find(id); it != keys_.end() && !dead(it->second) && live.insert(id).second) todo.push_back(id);
        };
        std::erase_if(process_, [&](const auto& p) { return alive_ && !alive_(p.first, p.first); });
        std::erase_if(thread_, [&](const auto& p) { return alive_ && !alive_(p.second.first, p.first); });
        for (const auto& [pid, id] : process_) reach(id);
        for (const auto& [tid, p] : thread_) reach(p.second);
        for (const auto& [uid, p] : users_) { reach(p.first); reach(p.second); }
        for (const auto& [uid, id] : persistent_) reach(id);
        if (each_session_) each_session_(reach);
        while (!todo.empty()) {
            const Serial id = todo.back();
            todo.pop_back();
            for (const Serial s : at(id).links) reach(s);
        }
        std::vector<Serial> unreached;
        for (const auto& [id, k] : keys_) if (!live.count(id)) unreached.push_back(id);
        if (unreached.empty()) return;
        for (const Serial id : unreached) destroy(id);
        for (auto& [id, k] : keys_) {
            const auto n = std::erase_if(k.links, [&](Serial s) { return keys_.count(s) == 0; });
            if (n) (void)charge(k, -4 * static_cast<std::int64_t>(n));
        }
    }

    std::map<Serial, Key> keys_;
    std::map<std::uint32_t, Use> use_;                                    // by owner
    std::unordered_map<std::int32_t, Serial> process_;                    // by pid
    std::unordered_map<std::int32_t, std::pair<std::int32_t, Serial>> thread_;   // by tid: its pid, the keyring
    std::map<std::uint32_t, std::pair<Serial, Serial>> users_;            // _uid.N, _uid_ses.N
    std::map<std::uint32_t, Serial> persistent_;
    std::function<bool(std::int32_t, std::int32_t)> alive_;
    std::function<void(const std::function<void(Serial)>&)> each_session_;
    std::function<void(Serial, int, std::uint32_t)> events_;
    std::size_t since_sweep_{0};
    std::minstd_rand rng_{std::random_device{}()};
};

}  // namespace lx::kernel
