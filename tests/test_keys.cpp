// The guest's keyrings (kernel/keys.hpp) with no guest: who finds what, who
// may, what it costs, and when a key is gone.
#include "linuxity/kernel/keys.hpp"

#include <cstdio>
#include <set>
#include <string>
#include <vector>

using lx::kernel::Keyrings;

static int fails = 0;
#define CHECK(cond) do { if (!(cond)) { \
    std::printf("keys: FAIL line %d: %s\n", __LINE__, #cond); ++fails; } } while (0)

namespace {
using K = Keyrings;

struct Proc {
    std::int32_t pid;
    std::uint32_t uid;
    K::Serial session{0};
    std::int32_t reqkey{0};
    K::Caller operator()() { return {pid, pid, uid, uid, uid, nullptr, uid == 0, &session, &reqkey}; }
};
}  // namespace

int main() {
    K k;
    Proc root{1, 0}, child{2, 0}, user{3, 1000}, other{4, 1001};
    std::set<std::int32_t> live{1, 2, 3, 4};
    k.set_roots([&](std::int32_t pid, std::int32_t) { return live.count(pid) != 0; },
                [&](const std::function<void(K::Serial)>& f) {
                    for (const Proc* p : {&root, &child, &user, &other}) if (live.count(p->pid) && p->session) f(p->session);
                });
    const std::string a = "a", b = "b", bad = "noservice", good = "svc:x";
    std::string got;

    // a session of one's own, shared by a child until it joins another
    const auto ses = k.join_session(root(), nullptr);
    CHECK(ses > 0 && root.session == ses);
    child.session = root.session;
    const auto id = k.add_key(root(), "user", &a, "one", K::session);
    CHECK(id > 0);
    CHECK(k.request_key(child(), "user", a, false, 0) == id);
    CHECK(k.read_key(child(), static_cast<K::Serial>(id), got) == 3 && got == "one");
    CHECK(k.join_session(child(), nullptr) > 0);
    CHECK(k.request_key(child(), "user", a, false, 0) == K::kEnokey);

    // the same name again updates it; types check what they are given
    CHECK(k.add_key(root(), "user", &a, "two", K::session) == id);
    CHECK(k.add_key(root(), "user", &b, "", K::session) == K::kEinval);
    CHECK(k.add_key(root(), "user", &b, std::string(32768, 'x'), K::session) == K::kEinval);
    CHECK(k.add_key(root(), "nosuch", &b, "x", K::session) == K::kEnodev);
    CHECK(k.add_key(root(), "logon", &bad, "x", K::session) == K::kEinval);
    const auto logon = k.add_key(root(), "logon", &good, "x", K::session);
    CHECK(logon > 0 && k.read_key(root(), static_cast<K::Serial>(logon), got) == K::kEopnotsupp);

    // another user sees none of it
    CHECK(k.read_key(user(), static_cast<K::Serial>(id), got) == K::kEacces);
    CHECK(k.update(user(), static_cast<K::Serial>(id), "x") == K::kEacces);
    CHECK(k.set_perm(root(), static_cast<K::Serial>(id), 0x3f010002) == 0);
    CHECK(k.read_key(user(), static_cast<K::Serial>(id), got) == 3 && got == "two");

    // an ordinary user has 200 keys and 20000 bytes
    CHECK(k.join_session(user(), nullptr) > 0);
    CHECK(k.add_key(user(), "user", &a, std::string(20000, 'x'), K::session) == K::kEdquot);
    CHECK(k.add_key(user(), "user", &a, std::string(10000, 'x'), K::session) > 0);
    CHECK(k.clear(user(), K::session) == 0);
    CHECK(k.add_key(user(), "user", &a, std::string(10000, 'x'), K::session) > 0);   // clearing gave it back
    std::int64_t last = 1;
    int made = 0;
    for (; made < 300 && last > 0; ++made) last = k.add_key(user(), "keyring", nullptr, "", K::session);
    CHECK(last == K::kEinval);          // no name
    for (made = 0, last = 1; made < 300 && last > 0; ++made) {
        const std::string n = std::to_string(made);
        last = k.add_key(user(), "keyring", &n, "", K::session);
    }
    CHECK(last == K::kEdquot && made > 150 && made <= 200);

    // rings in rings, but never in a circle
    const auto sub = static_cast<K::Serial>(k.add_key(root(), "keyring", &b, "", K::session));
    CHECK(sub > 0);
    CHECK(k.link_key(root(), root.session, sub) == K::kEdeadlk);
    CHECK(k.link_key(root(), static_cast<K::Serial>(id), sub) == 0);
    CHECK(k.unlink_key(root(), static_cast<K::Serial>(id), K::session) == 0);
    CHECK(k.unlink_key(root(), static_cast<K::Serial>(id), K::session) == K::kEnoent);
    CHECK(k.search_ring(root(), K::session, "user", a, 0) == id);      // still, through `sub`
    CHECK(k.move_key(root(), static_cast<K::Serial>(id), sub, K::session, false) == 0);
    CHECK(k.search_ring(root(), sub, "user", a, 0) == K::kEnokey);

    // revoked: there, and no use; invalidated: gone
    CHECK(k.revoke(root(), static_cast<K::Serial>(id)) == 0);
    CHECK(k.read_key(root(), static_cast<K::Serial>(id), got) == K::kEkeyrevoked);
    CHECK(k.invalidate(root(), static_cast<K::Serial>(logon)) == 0);
    CHECK(k.read_key(root(), static_cast<K::Serial>(logon), got) == K::kEnokey);

    // request_key with something to tell the helper leaves a negative key
    CHECK(k.request_key(root(), "user", "neg", true, 0) == K::kEnokey);
    CHECK(k.request_key(root(), "user", "neg", false, 0) == K::kEnokey);

    // a process keyring ends with an exec, a session with its last process
    CHECK(k.add_key(other(), "user", &a, "x", K::process) > 0);
    CHECK(k.request_key(other(), "user", a, false, 0) > 0);
    k.exec(other.pid);
    CHECK(k.request_key(other(), "user", a, false, 0) == K::kEnokey);
    CHECK(k.join_session(other(), nullptr) > 0);
    const auto left = static_cast<K::Serial>(k.add_key(other(), "user", &a, "x", K::session));
    CHECK(left > 0);
    live.erase(other.pid);
    CHECK(k.clear(root(), sub) == 0);
    CHECK(k.read_key(root(), left, got) == K::kEnokey);

    // -- what happens to a key is said, in order (watch_queue(7)) -----------
    {
        struct Seen { K::Serial key; int what; std::uint32_t aux; };
        std::vector<Seen> seen;
        k.set_event_sink([&](K::Serial key, int what, std::uint32_t aux) { seen.push_back({key, what, aux}); });
        const auto is = [&](std::size_t i, K::Serial key, int what, std::uint32_t aux = 0) {
            return i < seen.size() && seen[i].key == key && seen[i].what == what && seen[i].aux == aux;
        };
        const std::string w = "watched";
        const auto ring = static_cast<K::Serial>(k.join_session(root(), nullptr));
        const auto id = static_cast<K::Serial>(k.add_key(root(), "user", &w, "a", K::session));
        const auto u = static_cast<std::uint32_t>(id);
        CHECK(id > 0 && is(seen.size() - 1, ring, K::linked, u));
        seen.clear();
        CHECK(k.update(root(), id, "b") == 0 && seen.size() == 1 && is(0, id, K::updated));
        CHECK(k.add_key(root(), "user", &w, "c", K::session) == id && is(1, id, K::updated));     // the same key, updated
        seen.clear();
        CHECK(k.set_perm(root(), id, 0x3f3f0000) == 0 && is(0, id, K::attr_set));
        CHECK(k.set_timeout(root(), id, 1000) == 0 && is(1, id, K::attr_set));
        CHECK(k.chown(root(), id, K::kSame, 5) == 0 && is(2, id, K::attr_set));
        CHECK(k.link_key(root(), id, K::session) == 0 && is(3, ring, K::linked, u));              // said again
        seen.clear();
        // unlinked from the only keyring that led to it: then it is gone
        CHECK(k.unlink_key(root(), id, K::session) == 0 && seen.size() == 2);
        CHECK(is(0, ring, K::unlinked, u) && is(1, id, K::gone));
        seen.clear();
        const auto two = static_cast<K::Serial>(k.add_key(root(), "user", &w, "a", K::session));
        seen.clear();
        CHECK(k.revoke(root(), two) == 0 && is(0, two, K::revoked_));
        seen.clear();
        CHECK(k.clear(root(), K::session) == 0 && is(0, ring, K::cleared) && is(1, two, K::gone));
        seen.clear();
        const auto three = static_cast<K::Serial>(k.add_key(root(), "user", &w, "a", K::session));
        seen.clear();
        CHECK(k.invalidate(root(), three) == 0 && is(0, three, K::invalidated) && is(1, three, K::gone));
        k.set_event_sink({});
    }

    if (fails) return 1;
    std::puts("keys: keyrings, permissions, quotas, lifetimes and events hold");
    return 0;
}
