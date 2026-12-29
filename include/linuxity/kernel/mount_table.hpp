// linuxity/kernel/mount_table.hpp
//
// The guest's mounts, as the kernel keeps them: one TREE per mount namespace.
//
// A mount hangs off the mount that held its mount point when it was made, so
// a later mount over /a hides what was mounted at /a/b, and unmounting it
// brings /a/b back. Lookups don't walk the tree: every change marks which
// mounts a path walk can still reach, and among those the longest prefix
// wins (deepest), which is what a walk would have found.
//
// Propagation (mount_namespaces(7)) is peer groups: mounts with the same
// `shared` group see each other's mounts and unmounts, one with `master` set
// receives that group's and sends nothing back.
//
// A tree nobody has mounted yet -- open_tree(OPEN_TREE_CLONE), fsmount -- is
// kept apart under kDetachedRoot, a name the guest's fd is bound to, so every
// *at call through that fd finds it like any directory.
#pragma once

#include "linuxity/abi/result.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace lx::kernel {

// mount_setattr(2)'s bits.
namespace mnt_attr {
inline constexpr std::uint32_t kRdonly = 0x1, kNosuid = 0x2, kNodev = 0x4, kNoexec = 0x8,
                               kAtime = 0x70, kNoatime = 0x10, kStrictatime = 0x20,
                               kNodiratime = 0x80, kIdmap = 0x100000, kNosymfollow = 0x200000;
}

enum class Propagation : std::uint8_t { priv, shared, slave, unbindable };

inline constexpr std::string_view kDetachedRoot = "/.linuxity-mnt/";

// Producer: what fills a virtual mount (/proc, /sys); empty for a host dir.
template <class Producer>
struct MountEntry {
    std::string prefix;       // where it is, from the tree's root
    std::string host_base{};  // real (lower) dir; empty for a virtual mount
    std::string upper{};      // writable overlay dir; empty = none
    Producer producer{};
    std::string origin{};     // the path the producer knows `prefix` as; empty = prefix
    bool guest{false};        // made by the guest, so it may unmount it
    std::uint32_t attrs{0};   // mnt_attr
    std::uint64_t id{0};      // statx's stx_mnt_id, mountinfo's first field
    std::uint64_t parent{0};  // 0 = the root of its tree
    std::uint32_t shared{0};  // peer group; 0 = none
    std::uint32_t master{0};  // the group it is a slave of; 0 = none
    bool unbindable{false};
    bool reach{true};         // a path walk can end in it
    std::string fstype{};     // for mountinfo; empty = what holds host_base
    std::string source{};
    std::shared_ptr<void> scratch{};   // the dir behind a tmpfs, while a mount uses it
    std::string options{};    // the filesystem's own, for mountinfo ("user_id=1000")
    std::uint32_t minor{0};   // its device is 0:minor; 0 = that of its directory

    [[nodiscard]] bool ro() const noexcept { return (attrs & mnt_attr::kRdonly) != 0; }
};

template <class Producer>
class MountTable {
public:
    using Mount = MountEntry<Producer>;
    using List = std::vector<Mount>;

    MountTable() { cur_ = &ns_[0]; }
    MountTable(const MountTable&) = delete;
    MountTable& operator=(const MountTable&) = delete;

    // -- paths ------------------------------------------------------------
    [[nodiscard]] static bool under(std::string_view p, std::string_view dir) {
        if (dir == "/") return true;
        return p.starts_with(dir) && (p.size() == dir.size() || p[dir.size()] == '/');
    }
    [[nodiscard]] static bool strictly_under(std::string_view p, std::string_view dir) {
        return p.size() > dir.size() && under(p, dir);
    }
    [[nodiscard]] static std::string join(std::string_view dir, std::string_view p) {
        if (dir == "/") return std::string{p.empty() ? "/" : p};
        if (p == "/" || p.empty()) return std::string{dir};
        return std::string{dir} + std::string{p};
    }
    // `p` below `dir`: "" for dir itself, else "/...".
    [[nodiscard]] static std::string below(std::string_view p, std::string_view dir) {
        if (dir == "/") return p == "/" ? std::string{} : std::string{p};
        return std::string{p.substr(std::min(p.size(), dir.size()))};
    }
    [[nodiscard]] static bool detached_path(std::string_view p) { return p.starts_with(kDetachedRoot); }
    // The root of the detached tree `p` is in ("/.linuxity-mnt/7").
    [[nodiscard]] static std::string_view detached_root(std::string_view p) {
        return p.substr(0, std::min(p.size(), p.find('/', kDetachedRoot.size())));
    }
    // What the producer of `m` calls guest path `abs`.
    [[nodiscard]] static std::string producer_path(const Mount& m, std::string_view abs) {
        return m.origin.empty() ? std::string{abs} : join(m.origin, below(abs, m.prefix));
    }

    // -- the current namespace --------------------------------------------
    void select(std::uint64_t ns) {
        if (ns == cur_id_) return;
        const auto it = ns_.find(ns);
        cur_ = it == ns_.end() ? &ns_[0] : &it->second;
        cur_id_ = ns;
    }
    [[nodiscard]] std::uint64_t selected() const noexcept { return cur_id_; }
    [[nodiscard]] const List& list() const noexcept { return *cur_; }
    [[nodiscard]] const List& initial() const { return ns_.at(0); }
    [[nodiscard]] const List& of(std::uint64_t ns) const {
        const auto it = ns_.find(ns);
        return it == ns_.end() ? ns_.at(0) : it->second;
    }
    [[nodiscard]] bool only_initial() const noexcept { return ns_.size() == 1; }
    // Does a mount of the guest's, in any namespace, show just this host file?
    // (One in a layer written to is known by its place there.)
    [[nodiscard]] bool shows(std::string_view host) const {
        return any_bind([&](const Mount& m) { return m.host_base == host || m.upper == host; });
    }
    // ...this, or something in it?
    [[nodiscard]] bool shows_under(std::string_view host) const {
        return any_bind([&](const Mount& m) { return under(m.host_base, host) || under(m.upper, host); });
    }
    // The host files and directories, as written to, that the guest's mounts
    // in every namespace but the first, or in none, show: sorted, each once.
    [[nodiscard]] std::vector<std::string> shown_elsewhere() const {
        std::vector<std::string> r;
        const auto in = [&](const List& l) {
            for (const Mount& m : l) if (is_bind(m)) r.push_back(m.upper.empty() ? m.host_base : m.upper);
        };
        for (const auto& [id, l] : ns_) if (id != 0) in(l);
        in(detached_);
        std::sort(r.begin(), r.end());
        r.erase(std::unique(r.begin(), r.end()), r.end());
        return r;
    }
    // That file is `to` now, which `keep` holds on to for as long as they do.
    void show_instead(std::string_view host, const std::string& to, const std::shared_ptr<void>& keep) {
        each_bind([&](Mount& m) {
            if (m.host_base != host && m.upper != host) return;
            m.host_base = to;
            m.upper.clear();
            m.scratch = std::make_shared<std::pair<std::shared_ptr<void>, std::shared_ptr<void>>>(m.scratch, keep);
        });
    }
    // Host path `from` is `to` now (and `to` is `from`, with `swap`), and in
    // the image, if a layer over it was meant, `low_from` would be `low_to`.
    void host_moved(const std::string& from, const std::string& to, bool swap,
                    const std::string& low_from, const std::string& low_to) {
        const auto one = [](Mount& m, const std::string& a, const std::string& b, const std::string& la, const std::string& lb) {
            std::string& p = m.upper.empty() ? m.host_base : m.upper;
            if (!under(p, a)) return false;
            p = b + p.substr(a.size());
            if (!m.upper.empty() && !la.empty() && under(m.host_base, la)) m.host_base = lb + m.host_base.substr(la.size());
            return true;
        };
        each_bind([&](Mount& m) {
            if (!one(m, from, to, low_from, low_to) && swap) (void)one(m, to, from, low_to, low_from);
        });
    }
    [[nodiscard]] bool any_detached() const noexcept { return !detached_.empty(); }

    // The mount holding `abs`.
    [[nodiscard]] const Mount* deepest(std::string_view abs) const {
        const List& l = detached_path(abs) ? detached_ : *cur_;
        const Mount* best = nullptr;
        for (const Mount& m : l)
            if (m.reach && under(abs, m.prefix) && (!best || m.prefix.size() > best->prefix.size())) best = &m;
        return best;
    }
    // The mount whose root `abs` is, or null.
    [[nodiscard]] const Mount* at(std::string_view abs) const {
        const Mount* m = deepest(abs);
        return m && m->prefix == abs ? m : nullptr;
    }

    // -- building ---------------------------------------------------------
    // A mount linuxity itself sets up, in any order: each hangs off the
    // longest prefix there is, so /dev/pts may come before /dev.
    void add_boot(Mount m) {
        List& l = ns_[0];
        m.id = next_id_++;
        l.push_back(std::move(m));
        for (std::size_t i = 0; i < l.size(); ++i) {
            const Mount* p = nullptr;
            for (std::size_t j = 0; j < l.size(); ++j) {
                const bool holds = strictly_under(l[i].prefix, l[j].prefix) || (l[j].prefix == l[i].prefix && j < i);
                if (holds && (!p || l[j].prefix.size() >= p->prefix.size())) p = &l[j];
            }
            l[i].parent = p ? p->id : 0;
        }
        settle(l);
    }

    // The guest's mounts of what is on the host, wherever they are.
    [[nodiscard]] static bool is_bind(const Mount& m) { return m.guest && !m.producer && !m.host_base.empty(); }
    template <class F> [[nodiscard]] bool any_bind(F&& f) const {
        const auto in = [&](const List& l) { return std::any_of(l.begin(), l.end(), [&](const Mount& m) { return is_bind(m) && f(m); }); };
        return in(detached_) || std::any_of(ns_.begin(), ns_.end(), [&](const auto& n) { return in(n.second); });
    }
    template <class F> void each_bind(F&& f) {
        for (auto& [id, l] : ns_) for (Mount& m : l) if (is_bind(m)) f(m);
        for (Mount& m : detached_) if (is_bind(m)) f(m);
    }

    // `m` seen from `src` (at or under its prefix), placed at `at`.
    [[nodiscard]] static Mount sub_mount(const Mount& m, std::string_view src, std::string at) {
        Mount c = m;
        const std::string rel = below(src, m.prefix);
        if (m.producer) {
            c.origin = producer_path(m, src);
        } else if (!rel.empty()) {
            c.host_base = join(m.host_base, rel);
            if (!c.upper.empty()) c.upper = join(m.upper, rel);
        }
        c.prefix = std::move(at);
        c.guest = true;
        return c;
    }

    // A copy of what is at `src`, as a tree at `root`: the mount holding it,
    // and with `rec` the mounts below. Empty if it can't be (unbindable).
    [[nodiscard]] List clone_tree(std::string_view src, bool rec, const std::string& root) {
        const Mount* top = deepest(src);
        if (!top || top->unbindable) return {};
        List out;
        out.push_back(sub_mount(*top, src, root));
        std::unordered_map<std::uint64_t, std::uint64_t> ids{{top->id, next_id_}};
        out.front().id = next_id_++;
        out.front().parent = 0;
        if (rec) {
            const List& l = detached_path(src) ? detached_ : *cur_;
            each_child_first_parent(l, top->id, [&](const Mount& c) {
                if (c.unbindable || !strictly_under(c.prefix, src) || !ids.count(c.parent)) return;
                Mount n = c;
                if (n.producer && n.origin.empty()) n.origin = n.prefix;
                n.prefix = join(root, below(c.prefix, src));
                n.guest = true;
                n.parent = ids[c.parent];
                n.id = ids[c.id] = next_id_++;
                out.push_back(std::move(n));
            });
        }
        return out;
    }
    [[nodiscard]] List fresh(Mount m) {
        m.id = next_id_++;
        m.parent = 0;
        m.guest = true;
        List l;
        l.push_back(std::move(m));
        return l;
    }

    // Mount `tree` (rooted anywhere) at `target`; `beneath` slips it under
    // the mount already there. Peers of the mount it lands on get copies.
    // `moving`: the list the tree is still part of. A mount being moved is
    // in its namespace throughout, so if it is a peer of where it lands it
    // gets a copy of itself like any other; it leaves its place after that.
    Errno attach(List tree, const std::string& target, bool beneath = false, List* moving = nullptr) {
        if (tree.empty()) return Errno::einval;
        List& l = list_of(target);
        const Mount* on = deepest(target);
        if (!on) return Errno::enoent;
        std::uint64_t over = 0;
        if (beneath) {
            // the top mount must be one a path can see past: not a root, and
            // propagation would otherwise put it both under and over itself
            if (on->prefix != target || on->parent == 0) return Errno::einval;
            const Mount* up = by_id(l, on->parent);
            if (!up) return Errno::einval;
            if (up->shared && on->shared) return Errno::einval;
            over = on->id;
            on = up;
        }
        const Mount dest = *on;
        if (dest.shared)
            for (const Mount& m : tree) if (m.unbindable) return Errno::einval;
        const auto top = tree.front().id;
        if (dest.shared) {
            for (Mount& m : tree) if (!m.shared) m.shared = next_group_++;
            if (moving)
                for (Mount& m : *moving)
                    for (const Mount& t : tree) if (t.id == m.id) m.shared = t.shared;
            List heard = tree;
            rebase(heard, target);
            propagate(dest, target, heard);
        }
        if (moving) {
            tree = take(*moving, top);
            settle(*moving);
        }
        rebase(tree, target);
        List& home = list_of(target);   // propagate doesn't touch it, but may have grown ns_
        graft(home, std::move(tree), dest.id, over);
        settle(home);
        return Errno::ok;
    }

    // Move the mount at `src`, and all on it, to `target`.
    Errno move(std::string_view src, const std::string& target, bool beneath = false) {
        const Mount* m = at(src);
        if (!m) return Errno::einval;
        const bool from_detached = detached_path(src);
        if (!from_detached) {
            if (m->parent == 0) return Errno::einval;
            List& l = *cur_;
            if (const Mount* p = by_id(l, m->parent); p && p->shared) return Errno::einval;
            const std::set<std::uint64_t> mine = subtree(l, m->id);
            const Mount* on = deepest(target);
            if (on && mine.count(on->id)) return Errno::eloop;
        } else if (m->parent != 0) {
            return Errno::einval;       // only a whole detached tree
        }
        List& from = from_detached ? detached_ : *cur_;
        if (!from_detached) {
            List tree;
            const auto ids = subtree(from, m->id);
            tree.push_back(*m);
            for (const Mount& x : from) if (x.id != tree.front().id && ids.count(x.id)) tree.push_back(x);
            return attach(std::move(tree), target, beneath, &from);
        }
        const List before = from;
        List tree = take(from, m->id);
        settle(from);
        const Errno e = attach(std::move(tree), target, beneath);
        if (e != Errno::ok) { from = before; settle(from); }
        return e;
    }

    // Unmount what is at `at_path`: EBUSY with mounts on it unless `detach`.
    Errno unmount(std::string_view at_path, bool detach) {
        const Mount* m = at(at_path);
        if (!m || !m->guest || m->parent == 0) return Errno::einval;
        const Mount gone = *m;
        List& l = list_of(at_path);
        const auto mine = subtree(l, gone.id);
        if (mine.size() > 1 && !detach) return Errno::ebusy;
        // What goes with it, per list: the mount at the same place on every
        // mount that hears from its parent, whatever that mount is (the
        // kernel doesn't ask whether it once came from here). Chosen first,
        // against the tree as it stands, and taken out together after: one
        // of them may sit on another, or be held only by another.
        std::map<List*, std::set<std::uint64_t>> dead;
        std::vector<std::pair<List*, std::uint64_t>> asked;
        if (const Mount* p = by_id(l, gone.parent); p && p->shared) {
            const Mount parent = *p;
            for_each_receiver(parent, [&](List& ql, const Mount& q, std::uint32_t, std::uint32_t) {
                const auto where = same_place(parent, gone.prefix, q);
                if (where.empty()) return;
                for (const Mount& c : ql)
                    if (c.parent == q.id && c.prefix == where && c.guest && c.id != gone.id) {
                        asked.emplace_back(&ql, c.id);
                        break;
                    }
            });
        }
        List& home = list_of(at_path);
        for (const auto id : mine) dead[&home].insert(id);
        // One of them goes unless a mount below it stays. A mount sitting
        // exactly on top of it (this one was slipped under that one when it
        // arrived) doesn't hold it: that one moves down onto what this was on.
        for (bool grew = true; grew;) {
            grew = false;
            for (const auto& [lp, id] : asked) {
                auto& ids = dead[lp];
                if (ids.count(id)) continue;
                const Mount* c = by_id(*lp, id);
                bool held = false;
                for (const Mount& k : *lp) held = held || (k.parent == id && k.prefix != c->prefix && !ids.count(k.id));
                if (!held || detach) grew = ids.insert(id).second || grew;
            }
        }
        for (auto& [lp, ids] : dead) {
            List& ql = *lp;
            // (MNT_DETACH: what hangs below one of them, but not on it, goes too)
            for (bool grew = detach; grew;) {
                grew = false;
                for (const Mount& m : ql) {
                    if (ids.count(m.id) || !ids.count(m.parent)) continue;
                    const Mount* up = by_id(ql, m.parent);
                    if (up && up->prefix != m.prefix && !mine.count(m.parent)) grew = ids.insert(m.id).second || grew;
                }
            }
            for (Mount& m : ql) {
                if (ids.count(m.id)) continue;
                std::uint64_t up = m.parent;
                for (const Mount* a; up && ids.count(up) && (a = by_id(ql, up));) up = a->parent;
                m.parent = up;
            }
            for (const Mount& m : ql) if (ids.count(m.id) && m.shared) heir_[m.shared] = m.master;
            std::erase_if(ql, [&](const Mount& m) { return ids.count(m.id) != 0; });
        }
        settle_all();
        drop_empty_groups();
        return Errno::ok;
    }

    // Run `f` on the mount at `path`, and with `rec` on all below it.
    template <class F>
    Errno change(std::string_view path, bool rec, F&& f) {
        const Mount* m = at(path);
        if (!m) return Errno::einval;
        List& l = list_of(path);
        const auto ids = rec ? subtree(l, m->id) : std::set<std::uint64_t>{m->id};
        for (Mount& x : l) if (ids.count(x.id)) f(x);
        return Errno::ok;
    }
    Errno set_propagation(std::string_view path, Propagation to, bool rec) {
        const Errno e = change(path, rec, [&](Mount& m) {
            switch (to) {
                case Propagation::shared:
                    if (!m.shared) m.shared = next_group_++;
                    m.unbindable = false;
                    break;
                case Propagation::slave:
                    // alone in its group there is nobody to be a slave of
                    if (m.shared && members(m.shared) > 1) m.master = m.shared;
                    m.shared = 0;
                    m.unbindable = false;
                    break;
                case Propagation::priv: case Propagation::unbindable:
                    m.shared = m.master = 0;
                    m.unbindable = to == Propagation::unbindable;
                    break;
            }
        });
        drop_empty_groups();
        return e;
    }
    // move_mount(MOVE_MOUNT_SET_GROUP): `to` joins `from`'s groups.
    Errno join_group(std::string_view from, std::string_view to) {
        const Mount* a = at(from);
        const Mount* b = at(to);
        if (!a || !b || b->shared || b->master || (!a->shared && !a->master)) return Errno::einval;
        const auto shared = a->shared, master = a->master;
        return change(to, false, [&](Mount& m) { m.shared = shared; m.master = master; });
    }

    // -- detached trees ---------------------------------------------------
    // Keep `tree` unmounted; the path its fd is bound to.
    [[nodiscard]] std::string keep_detached(List tree) {
        const std::string root = std::string{kDetachedRoot} + std::to_string(next_detached_++);
        rebase(tree, root);
        for (Mount& m : tree) detached_.push_back(std::move(m));
        settle(detached_);
        return root;
    }
    // Drop the detached trees no fd holds. `held(root)` says.
    template <class F>
    void sweep_detached(F&& held) {
        const auto keep = [&](const Mount& m) { return held(detached_root(m.prefix)); };
        const auto n = detached_.size();
        std::erase_if(detached_, [&](const Mount& m) { return !keep(m); });
        if (detached_.size() != n) drop_empty_groups();
    }

    // -- namespaces -------------------------------------------------------
    void clone_ns(std::uint64_t from, std::uint64_t to) {
        List copy = of(from);
        std::unordered_map<std::uint64_t, std::uint64_t> ids;
        for (Mount& m : copy) { ids[m.id] = next_id_; m.id = next_id_++; }
        for (Mount& m : copy) if (m.parent) m.parent = ids[m.parent];
        ns_[to] = std::move(copy);
        cur_ = &ns_[ns_.count(cur_id_) ? cur_id_ : 0];
    }
    template <class F>
    bool sweep_ns(F&& in_use) {
        const auto n = ns_.size();
        for (auto it = ns_.begin(); it != ns_.end();)
            it = it->first == 0 || it->first == cur_id_ || in_use(it->first) ? std::next(it) : ns_.erase(it);
        if (ns_.size() == n) return false;
        drop_empty_groups();
        return true;
    }

    // pivot_root(2): the mount at `new_root` becomes the root, the old root
    // goes to `put_old`.
    Errno pivot(const std::string& new_root, const std::string& put_old, std::string_view old_root) {
        const Mount* n = deepest(new_root);
        const Mount* r = deepest(old_root);
        const Mount* holder = deepest(put_old);
        if (!n || !r || !holder) return Errno::einval;
        if (n->id == r->id || holder->id == r->id) return Errno::ebusy;
        if (n->prefix != new_root) return Errno::einval;
        List& l = *cur_;
        if (!subtree(l, n->id).count(holder->id)) return Errno::einval;
        const Mount* np = by_id(l, n->parent);
        if (r->shared || (np && np->shared)) return Errno::einval;
        const auto nid = n->id, hid = holder->id;
        const auto mine = subtree(l, nid);
        const std::string old_at = strictly_under(put_old, new_root) ? below(put_old, new_root) : std::string{"/"};
        for (Mount& m : l) {
            if (m.producer && m.origin.empty()) m.origin = m.prefix;
            // (what new_root was mounted over, at the same path, is the old tree's)
            m.prefix = mine.count(m.id) ? join("/", below(m.prefix, new_root))
                                        : join(old_at, under(m.prefix, old_root) ? below(m.prefix, old_root) : m.prefix);
            if (m.prefix.empty()) m.prefix = "/";
            m.guest = true;
            if (m.id == nid) m.parent = 0;
            else if (m.parent == 0) m.parent = hid;
        }
        settle(l);
        return Errno::ok;
    }

private:
    [[nodiscard]] List& list_of(std::string_view path) { return detached_path(path) ? detached_ : *cur_; }
    [[nodiscard]] static const Mount* by_id(const List& l, std::uint64_t id) {
        for (const Mount& m : l) if (m.id == id) return &m;
        return nullptr;
    }
    // Every descendant of `top`, a parent always before its children.
    template <class F>
    static void each_child_first_parent(const List& l, std::uint64_t top, F&& f) {
        std::vector<std::uint64_t> todo{top};
        for (std::size_t i = 0; i < todo.size(); ++i)
            for (const Mount& m : l)
                if (m.parent == todo[i] && m.id != todo[i]) { todo.push_back(m.id); f(m); }
    }
    [[nodiscard]] static std::set<std::uint64_t> subtree(const List& l, std::uint64_t top) {
        std::set<std::uint64_t> s{top};
        each_child_first_parent(l, top, [&](const Mount& m) { s.insert(m.id); });
        return s;
    }
    // Remove `top` and all below it from `l`, root first.
    [[nodiscard]] static List take(List& l, std::uint64_t top) {
        const auto ids = subtree(l, top);
        List out;
        for (Mount& m : l) if (m.id == top) out.push_back(m);
        for (Mount& m : l) if (m.id != top && ids.count(m.id)) out.push_back(std::move(m));
        std::erase_if(l, [&](const Mount& m) { return ids.count(m.id) != 0; });
        return out;
    }
    static void rebase(List& tree, const std::string& root) {
        const std::string old = tree.front().prefix;
        for (Mount& m : tree) {
            if (m.producer && m.origin.empty()) m.origin = m.prefix;
            m.prefix = join(root, below(m.prefix, old));
        }
    }
    // Put `tree` on mount `on`, and the mount `over` (if any) on top of it.
    static void graft(List& l, List tree, std::uint64_t on, std::uint64_t over) {
        tree.front().parent = on;
        const auto top = tree.front().id;
        if (over) for (Mount& m : l) if (m.id == over) m.parent = top;
        for (Mount& m : tree) l.push_back(std::move(m));
    }

    // -- which mounts a path walk reaches ----------------------------------
    static void settle(List& l) {
        std::unordered_map<std::uint64_t, std::vector<Mount*>> kids;
        std::vector<Mount*> todo;
        for (Mount& m : l) {
            m.reach = false;
            if (m.parent) kids[m.parent].push_back(&m);
            else todo.push_back(&m);
        }
        while (!todo.empty()) {
            Mount* m = todo.back();
            todo.pop_back();
            auto& ks = kids[m->id];
            const auto over = std::ranges::find_if(ks, [&](const Mount* c) { return c->prefix == m->prefix; });
            if (over != ks.end()) { todo.push_back(*over); continue; }   // covered, and all on it
            m->reach = true;
            for (Mount* c : ks)
                if (std::ranges::none_of(ks, [&](const Mount* d) { return d != c && strictly_under(c->prefix, d->prefix); }))
                    todo.push_back(c);
        }
    }
    void settle_all() {
        for (auto& [id, l] : ns_) settle(l);
        settle(detached_);
    }

    // -- propagation --------------------------------------------------------
    // The file a guest path names, whatever the mount it is reached through.
    [[nodiscard]] static std::string file_of(const Mount& m, std::string_view abs) {
        return m.producer ? "\1" + producer_path(m, abs) : join(m.host_base, below(abs, m.prefix));
    }
    // Where on `q` the file is that `path` names on `p`; "" if q doesn't show it.
    [[nodiscard]] static std::string same_place(const Mount& p, std::string_view path, const Mount& q) {
        const std::string file = file_of(p, path), root = file_of(q, q.prefix);
        return under(file, root) ? join(q.prefix, below(file, root)) : std::string{};
    }
    // Every mount that receives what happens on `from`: f(list, mount, the
    // group it heard from, its own group). `from` itself is not one.
    template <class F>
    void for_each_receiver(const Mount& from, F&& f) {
        std::vector<std::uint32_t> todo{from.shared};
        std::set<std::uint32_t> seen{from.shared};
        via_.clear();
        const auto lists = [&] {
            std::vector<List*> v;
            for (auto& [id, l] : ns_) v.push_back(&l);
            v.push_back(&detached_);
            return v;
        }();
        for (std::size_t i = 0; i < todo.size(); ++i) {
            const std::uint32_t g = todo[i];
            for (List* l : lists) {
                const List now = *l;    // f may add to it
                for (const Mount& q : now) {
                    if (q.id == from.id) continue;
                    const bool peer = q.shared == g && i == 0, slave = q.master == g;
                    if (!peer && !slave) continue;
                    f(*l, q, g, q.shared);
                    if (slave && q.shared && seen.insert(q.shared).second) {
                        todo.push_back(q.shared);
                        via_[q.shared] = g;
                    }
                }
            }
        }
    }
    void propagate(const Mount& dest, std::string_view target, const List& tree) {
        // the group each copied mount has, per group its receivers are in:
        // peers join the original's, slaves hear from it
        std::map<std::uint32_t, std::vector<std::uint32_t>> groups;
        for (const Mount& m : tree) groups[dest.shared].push_back(m.shared);
        for_each_receiver(dest, [&](List& ql, const Mount& q, std::uint32_t heard, std::uint32_t own) {
            const std::string where = same_place(dest, target, q);
            if (where.empty()) return;
            // what it copies: the copy its master's group got, or, where a
            // master on the way doesn't show the place and got none, the
            // one before that
            std::uint32_t from = heard;
            while (!groups.count(from) && via_.count(from)) from = via_[from];
            const auto src = groups[from];
            if (src.empty()) return;
            List copy = tree;
            rebase(copy, where);
            if (own && own != heard && !groups.count(own))
                for (std::size_t i = 0; i < copy.size(); ++i) groups[own].push_back(next_group_++);
            std::unordered_map<std::uint64_t, std::uint64_t> ids;
            for (std::size_t i = 0; i < copy.size(); ++i) {
                Mount& c = copy[i];
                ids[c.id] = next_id_;
                c.id = next_id_++;
                if (i) c.parent = ids[c.parent];
                if (own == heard) { c.shared = src[i]; }
                else { c.master = src[i]; c.shared = own ? groups[own][i] : 0; }
            }
            // a mount already there stays on top
            std::uint64_t over = 0;
            for (const Mount& c : ql) if (c.parent == q.id && c.prefix == where) over = c.id;
            graft(ql, std::move(copy), q.id, over);
            settle(ql);
        });
    }
    [[nodiscard]] std::size_t members(std::uint32_t g) const {
        std::size_t n = 0;
        for (const auto& [id, l] : ns_) for (const Mount& m : l) n += m.shared == g;
        for (const Mount& m : detached_) n += m.shared == g;
        return n;
    }
    // The last peer of a group is gone: its slaves hear from what it heard
    // from, or from no one.
    void drop_empty_groups() {
        std::set<std::uint32_t> live;
        const auto each = [&](auto&& f) {
            for (auto& [id, l] : ns_) for (Mount& m : l) f(m);
            for (Mount& m : detached_) f(m);
        };
        each([&](Mount& m) { live.insert(m.shared); });
        each([&](Mount& m) {
            while (m.master && !live.count(m.master)) {
                const auto it = heir_.find(m.master);
                m.master = it == heir_.end() ? 0 : it->second;
            }
        });
    }

    std::map<std::uint64_t, List> ns_;   // node-based: cur_ stays valid
    std::map<std::uint32_t, std::uint32_t> via_;   // for_each_receiver: the group a group was reached from
    std::map<std::uint32_t, std::uint32_t> heir_;  // what a group that may be gone was a slave of
    List detached_;
    List* cur_{nullptr};
    std::uint64_t cur_id_{0};
    std::uint64_t next_id_{21};
    std::uint64_t next_detached_{1};
    std::uint32_t next_group_{1};
};

}  // namespace lx::kernel
