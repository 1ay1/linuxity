// The mount trees (kernel/mount_table.hpp) with no guest: what covers what,
// what an unmount brings back, and who hears about it.
#include "linuxity/kernel/mount_table.hpp"

#include <cstdio>
#include <functional>
#include <string>

using namespace lx;
using namespace lx::kernel;

static int fails = 0;
#define CHECK(cond) do { if (!(cond)) { \
    std::printf("mount_table: FAIL line %d: %s\n", __LINE__, #cond); ++fails; } } while (0)

namespace {
using Table = MountTable<std::function<int(std::string_view)>>;
using Mount = Table::Mount;

Mount dir(std::string prefix, std::string host) {
    Mount m;
    m.prefix = std::move(prefix);
    m.host_base = std::move(host);
    return m;
}
std::string host_of(const Table& t, std::string_view p) {
    const auto* m = t.deepest(p);
    return m ? Table::join(m->host_base, Table::below(p, m->prefix)) : "";
}
Errno mount(Table& t, std::string at, std::string host, bool beneath = false) {
    return t.attach(t.fresh(dir("/", std::move(host))), at, beneath);
}
void boot(Table& t) {
    t.add_boot(dir("/dev/pts", "/h/pts"));   // before what holds it
    t.add_boot(dir("/", "/h/root"));
    t.add_boot(dir("/dev", "/h/dev"));
}
}  // namespace

int main() {
    {   // boot order doesn't matter; a cover hides what was below, and back
        Table t;
        boot(t);
        CHECK(host_of(t, "/dev/pts/0") == "/h/pts/0");
        CHECK(host_of(t, "/devil") == "/h/root/devil");
        CHECK(mount(t, "/a/b", "/h/b") == Errno::ok);
        CHECK(mount(t, "/a", "/h/a") == Errno::ok);
        CHECK(host_of(t, "/a/b/f") == "/h/a/b/f");
        CHECK(t.unmount("/a", false) == Errno::ok);
        CHECK(host_of(t, "/a/b/f") == "/h/b/f");
        CHECK(t.unmount("/a/b", false) == Errno::ok);
        CHECK(t.unmount("/a/b", false) == Errno::einval);
    }
    {   // beneath, busy, detach
        Table t;
        boot(t);
        CHECK(mount(t, "/m", "/h/top") == Errno::ok);
        CHECK(mount(t, "/m", "/h/under", true) == Errno::ok);
        CHECK(host_of(t, "/m/f") == "/h/top/f");
        CHECK(t.unmount("/m", false) == Errno::ok);
        CHECK(host_of(t, "/m/f") == "/h/under/f");
        CHECK(mount(t, "/m/n", "/h/n") == Errno::ok);
        CHECK(t.unmount("/m", false) == Errno::ebusy);
        CHECK(t.unmount("/m", true) == Errno::ok);
        CHECK(host_of(t, "/m/n/f") == "/h/root/m/n/f");
        CHECK(mount(t, "/", "/h/x", true) == Errno::einval);
    }
    {   // binds: rec takes what is below, unbindable stays behind
        Table t;
        boot(t);
        CHECK(mount(t, "/s/one", "/h/one") == Errno::ok);
        CHECK(mount(t, "/s/two", "/h/two") == Errno::ok);
        CHECK(t.set_propagation("/s/two", Propagation::unbindable, false) == Errno::ok);
        CHECK(t.attach(t.clone_tree("/s", true, "/"), "/t") == Errno::ok);
        CHECK(host_of(t, "/t/f") == "/h/root/s/f");
        CHECK(host_of(t, "/t/one/f") == "/h/one/f");
        CHECK(host_of(t, "/t/two/f") == "/h/root/s/two/f");
        CHECK(t.clone_tree("/s/two", false, "/").empty());
        CHECK(t.attach(t.clone_tree("/s/one", false, "/"), "/u") == Errno::ok);
        CHECK(t.move("/u", "/v") == Errno::ok);
        CHECK(host_of(t, "/v/f") == "/h/one/f" && host_of(t, "/u/f") == "/h/root/u/f");
        CHECK(mount(t, "/v/in", "/h/in") == Errno::ok);
        CHECK(t.move("/v", "/v/in") == Errno::eloop);
        CHECK(t.move("/v/none", "/w") == Errno::einval);
        CHECK(host_of(t, "/v/in/f") == "/h/in/f");
    }
    {   // peers, slaves, private copies across namespaces
        Table t;
        boot(t);
        CHECK(t.set_propagation("/", Propagation::shared, true) == Errno::ok);
        t.clone_ns(0, 7);   // a peer
        t.clone_ns(0, 8);   // a slave
        t.clone_ns(0, 9);   // private
        t.select(8);
        CHECK(t.set_propagation("/", Propagation::slave, true) == Errno::ok);
        t.select(9);
        CHECK(t.set_propagation("/", Propagation::priv, true) == Errno::ok);
        t.select(0);
        CHECK(mount(t, "/m", "/h/m") == Errno::ok);
        for (const auto& [ns, sees] : {std::pair{7, true}, {8, true}, {9, false}}) {
            t.select(static_cast<std::uint64_t>(ns));
            CHECK((host_of(t, "/m/f") == "/h/m/f") == sees);
        }
        t.select(8);         // a slave sends nothing back
        CHECK(mount(t, "/n", "/h/n") == Errno::ok);
        CHECK(t.at("/m")->master != 0 && t.at("/m")->shared == 0);
        t.select(7);         // a peer does
        CHECK(host_of(t, "/n/f") == "/h/root/n/f");
        CHECK(t.at("/m")->shared != 0);
        CHECK(t.unmount("/m", false) == Errno::ok);
        for (const std::uint64_t ns : {0u, 8u}) { t.select(ns); CHECK(!t.at("/m")); }
        t.select(0);
        CHECK(t.sweep_ns([](std::uint64_t) { return false; }) && t.only_initial());
    }
    {   // shared bind: a mount in one shows in the other
        Table t;
        boot(t);
        CHECK(mount(t, "/a", "/h/a") == Errno::ok);
        CHECK(t.set_propagation("/a", Propagation::shared, false) == Errno::ok);
        CHECK(t.attach(t.clone_tree("/a", false, "/"), "/b") == Errno::ok);
        CHECK(t.at("/b")->shared == t.at("/a")->shared);
        CHECK(mount(t, "/b/x", "/h/x") == Errno::ok);
        CHECK(host_of(t, "/a/x/f") == "/h/x/f");
        CHECK(t.move("/b/x", "/c") == Errno::einval);   // not off a shared mount
        CHECK(t.unmount("/a/x", false) == Errno::ok);
        CHECK(!t.at("/b/x"));
    }
    {   // detached trees, and pivot_root onto itself
        Table t;
        boot(t);
        const std::string d = t.keep_detached(t.fresh(dir("/", "/h/d")));
        CHECK(host_of(t, d + "/f") == "/h/d/f");
        t.sweep_detached([&](std::string_view r) { return r == d; });
        CHECK(t.move(d, "/new") == Errno::ok && !t.any_detached());
        CHECK(host_of(t, "/new/f") == "/h/d/f");
        t.clone_ns(0, 3);
        t.select(3);
        CHECK(t.pivot("/new", "/new", "/") == Errno::ok);
        CHECK(host_of(t, "/f") == "/h/root/f");         // the old root is on top
        CHECK(t.unmount("/", true) == Errno::ok);
        CHECK(host_of(t, "/f") == "/h/d/f" && host_of(t, "/dev/x") == "/h/d/dev/x");
        t.select(0);
        CHECK(host_of(t, "/f") == "/h/root/f");
    }
    {   // pivot_root to what is mounted over another mount (bubblewrap, on a /tmp of its own)
        Table t;
        boot(t);
        t.clone_ns(0, 3);
        t.select(3);
        CHECK(mount(t, "/tmp", "/h/tmp") == Errno::ok && mount(t, "/tmp", "/h/box") == Errno::ok);
        CHECK(t.pivot("/tmp", "/tmp/old", "/") == Errno::ok);
        CHECK(host_of(t, "/f") == "/h/box/f" && host_of(t, "/old/f") == "/h/root/f");
        CHECK(host_of(t, "/old/tmp/f") == "/h/tmp/f" && host_of(t, "/old/dev/x") == "/h/dev/x");
    }
    if (fails == 0) std::puts("mount_table: cover, beneath, bind, propagation, detach and pivot as the kernel has them");
    return fails ? 1 : 0;
}
