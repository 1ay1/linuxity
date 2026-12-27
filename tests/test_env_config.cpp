// tests/test_env_config.cpp
//
// env.vibe: parsing, type errors, unknown-key hints, the text editor that
// keeps comments, the passwd lookup, and the env store's
// create/reset/snapshot/restore cycle.
#include "linuxity/env/config.hpp"
#include "linuxity/env/json_read.hpp"
#include "linuxity/env/passwd.hpp"
#include "linuxity/env/backup.hpp"
#include "linuxity/env/catalog.hpp"
#include "linuxity/env/digest.hpp"
#include "linuxity/env/store.hpp"
#include "linuxity/kernel/journal_tail.hpp"
#include "linuxity/env/vibe_edit.hpp"

#include <cstdio>
#include <cstdlib>
#include <limits>
#include <string>
#include <unistd.h>

using namespace lx::env;

namespace {

int failures = 0;

void check(bool ok, const char* what) {
    if (!ok) {
        std::fprintf(stderr, "FAIL: %s\n", what);
        ++failures;
    }
}

bool has_diag(const ParseResult& r, std::string_view path, bool error) {
    for (const auto& d : r.diags)
        if (d.path == path && d.error == error) return true;
    return false;
}

void test_parse_full() {
    const auto r = parse_config(R"(
name dev
rootfs /srv/arch
system {
  hostname pixel
  kernel-release 6.12.0
  timezone Europe/Berlin
}
network {
  dns [ 1.1.1.1 9.9.9.9 ]
}
login {
  user ayush
  shell /usr/bin/zsh
  umask 027
  command [ /usr/bin/tmux new -A ]
}
limits {
  cpus 1.5
  memory 2G
  pids 512
}
env {
  EDITOR vim
  LANG "en_US.UTF-8"
}
mount {
  phone { host /sdcard at /mnt/phone }
}
service {
  web {
    command [ python -m http.server 8000 ]
    restart always
    env { PORT 8000 }
  }
}
)");
    check(r.ok(), "full config parses");
    const auto& c = r.config;
    check(c.name == "dev" && c.rootfs == "/srv/arch", "top-level keys");
    check(c.hostname == "pixel", "system.hostname");
    check(c.kernel_release == "6.12.0", "kernel-release that looks like a number");
    check(c.dns.size() == 2 && c.dns[1] == "9.9.9.9", "network.dns list");
    check(c.user == "ayush" && c.shell == "/usr/bin/zsh", "login user/shell");
    check(umask_value(c) == 027, "umask written bare is read as octal");
    check(c.command.size() == 3 && c.command[2] == "-A", "login.command list");
    check(c.limits.cpus && *c.limits.cpus == 1.5, "limits.cpus float");
    check(c.limits.mem_max && *c.limits.mem_max == (std::uint64_t{2} << 30), "limits.memory size");
    check(c.limits.pids_max && *c.limits.pids_max == 512, "limits.pids");
    check(c.env.size() == 2 && c.env[0].first == "EDITOR", "env table");
    check(c.mounts.size() == 1 && c.mounts[0].at == "/mnt/phone", "mount table");
    check(c.services.size() == 1 && c.services[0].restart == Restart::always &&
              c.services[0].env.size() == 1 && c.services[0].env[0].second == "8000",
          "service table");
}

void test_defaults() {
    const auto r = parse_config("");
    check(r.ok(), "empty config is valid");
    check(r.config.hostname == "linuxity" && r.config.user == "root" && r.config.persist,
          "defaults when nothing is set");
    std::vector<Diag> d;
    check_runnable(r.config, d);
    check(!d.empty() && d[0].path == "rootfs", "a runnable env needs a rootfs");
}

void test_errors() {
    auto r = parse_config("limits { cpus lots }\n");
    check(has_diag(r, "limits.cpus", true), "wrong type is an error");
    r = parse_config("system { hostnme x }\n");
    check(has_diag(r, "system.hostnme", false), "unknown key is a warning");
    bool hint = false;
    for (const auto& d : r.diags) hint = hint || d.message.find("system.hostname") != std::string::npos;
    check(hint, "unknown key suggests the near miss");
    r = parse_config("compat { fifos maybe }\n");
    check(has_diag(r, "compat.fifos", true), "a choice outside its set is an error");
    r = parse_config("service { x { user nobody } }\n");
    check(has_diag(r, "service.x.command", true), "a service needs a command");
    r = parse_config("mount { m { host /a at rel } }\n");
    check(has_diag(r, "mount.m.at", true), "a mount point must be absolute");
    r = parse_config("system {\n");
    check(!r.ok() && r.diags[0].line > 0, "a syntax error carries its line");
}

void test_editor() {
    const std::string doc =
        "# my env\n"
        "name dev   # keep me\n"
        "system {\n"
        "  hostname old  # the box\n"
        "}\n"
        "network {\n"
        "  dns [\n"
        "    1.1.1.1\n"
        "  ]\n"
        "}\n";
    auto t = vibe_edit::set(doc, "system.hostname", "pixel");
    check(t && t->find("hostname pixel  # the box") != std::string::npos, "set keeps the trailing comment");
    check(t && t->find("# my env") != std::string::npos, "set keeps other comments");
    t = vibe_edit::set(*t, "network.dns", "[ 9.9.9.9 ]");
    check(t && parse_config(*t).config.dns == std::vector<std::string>{"9.9.9.9"},
          "set replaces a multi-line array");
    t = vibe_edit::set(*t, "login.user", "ayush");
    check(t && parse_config(*t).config.user == "ayush", "set creates a missing section");
    t = vibe_edit::set(*t, "system.timezone", "UTC");
    check(t && parse_config(*t).config.timezone == "UTC" && parse_config(*t).config.hostname == "pixel",
          "set adds a key to an existing section");
    t = vibe_edit::set(*t, "env.EDITOR", "vim");
    check(t && parse_config(*t).config.env.size() == 1, "set into a user-named table");
    t = vibe_edit::unset(*t, "system.timezone");
    check(t && parse_config(*t).config.timezone.empty(), "unset removes the key");
    check(t && parse_config(*t).ok(), "the edited document still parses");
    check(vibe_edit::string_text("1.5") == "\"1.5\"", "a numeric-looking string is quoted");
    check(vibe_edit::string_text("/usr/bin/zsh") == "/usr/bin/zsh", "a path stays bare");
}

void test_passwd() {
    const char* pw =
        "root:x:0:0:root:/root:/bin/bash\n"
        "ayush:x:1000:1000::/home/ayush:/usr/bin/zsh\n";
    const char* gr =
        "root:x:0:\n"
        "wheel:x:10:ayush,other\n"
        "ayush:x:1000:\n"
        "audio:x:92:ayush\n";
    auto u = find_user(pw, "ayush");
    check(u && u->uid == 1000 && u->home == "/home/ayush" && u->shell == "/usr/bin/zsh", "passwd by name");
    check(find_user(pw, "1000").has_value(), "passwd by uid");
    check(!find_user(pw, "nobody"), "missing user");
    const auto g = groups_of(gr, "ayush", 1000);
    check(g.size() == 3 && g[0] == 1000, "primary first, then member groups");
}

void test_json_read() {
    auto v = parse_json(R"({"op":"spawn","argv":["a","b c"],"rows":24,"tty":true,"env":{"X":"1"}})");
    check(v && v->str("op") == "spawn", "json string");
    check(v && v->strs("argv").size() == 2 && v->strs("argv")[1] == "b c", "json array");
    check(v && v->num("rows") == 24 && v->flag("tty"), "json number and bool");
    check(v && v->str_map("env").size() == 1, "json object of strings");
    check(!parse_json("{\"a\":}"), "bad json is rejected");
    check(parse_json(R"({"s":"\u00e9\n"})")->str("s") == "\xc3\xa9\n", "json escapes");
}

void test_store() {
    const std::string home = "/tmp/lx-test-store-" + std::to_string(::getpid());
    const std::string rootfs = home + "-rootfs";
    (void)remove_tree(home);
    (void)mkdirs(rootfs + "/etc");
    Store s{home};
    check(s.create("box", rootfs).empty(), "create");
    check(s.has("box") && s.names() == std::vector<std::string>{"box"}, "list");
    check(!s.create("box", rootfs).empty(), "create twice fails");
    check(!s.create("../x", rootfs).empty(), "bad name rejected");
    auto r = s.load("box");
    // create() stores the rootfs canonicalized (on macOS /tmp is a symlink
    // to /private/tmp), so compare against what realpath says
    std::string canon = rootfs;
    if (char* rp = ::realpath(rootfs.c_str(), nullptr)) { canon = rp; std::free(rp); }
    check(r.ok() && r.config.rootfs == canon && r.config.hostname == "box", "template loads");
    check(r.config.upper == s.default_upper("box"), "upper defaults into the env dir");

    // reset / snapshot / restore only ever touch upper/
    (void)write_file_atomic(r.config.upper + "/marker", "one");
    check(s.snapshot("box", "s1").empty(), "snapshot");
    (void)write_file_atomic(r.config.upper + "/marker", "two");
    check(s.restore("box", "s1").empty(), "restore");
    check(slurp(r.config.upper + "/marker").value_or("") == "one", "restore brings the old upper back");
    check(s.reset("box").empty() && !exists(r.config.upper + "/marker") && is_dir(r.config.upper),
          "reset empties upper");
    check(s.snapshots("box") == std::vector<std::string>{"s1"}, "snapshot listed");
    check(s.drop_snapshot("box", "s1").empty() && s.snapshots("box").empty(), "drop snapshot");
    check(exists(rootfs + "/etc"), "the rootfs is never touched");
    check(s.rename("box", "box2").empty() && s.has("box2"), "rename");
    check(s.remove("box2").empty() && !s.has("box2"), "remove");
    (void)remove_tree(home);
    (void)remove_tree(rootfs);
}

// Nothing an environment holds is gone before what replaces it is there.
void test_store_keeps() {
    const std::string home = "/tmp/lx-test-keep-" + std::to_string(::getpid());
    (void)remove_tree(home);
    Store s{home};
    const std::string st = s.staging("box");
    (void)mkdirs(st + "/rootfs/etc");
    (void)mkdirs(st + "/upper");
    (void)write_file_atomic(st + "/rootfs/etc/os-release", "PRETTY_NAME=Test\n");
    (void)write_file_atomic(st + "/env.vibe", Store::template_text("box", "rootfs"));
    check(!s.has("box") && s.names().empty(), "an environment being made isn't one yet");
    check(s.publish(st, "box").empty() && s.has("box"), "published whole");
    const std::string upper = s.default_upper("box");

    (void)write_file_atomic(upper + "/work", "mine");
    check(s.reset("box", "before-reset").empty() && !exists(upper + "/work"), "reset");
    check(slurp(s.snapshots_dir("box") + "/before-reset/work").value_or("") == "mine", "reset --keep keeps the changes as a snapshot");
    (void)write_file_atomic(upper + "/later", "x");
    check(s.restore("box", "before-reset", "before-restore").empty(), "restore");
    check(slurp(upper + "/work").value_or("") == "mine" && exists(s.snapshots_dir("box") + "/before-restore/later"),
          "restore --keep keeps what it replaced");

    // killed between the two renames of a swap: the old state is found again
    check(::rename(upper.c_str(), (upper + ".before").c_str()) == 0, "(set up a swap cut short)");
    check(s.load("box").ok() && slurp(upper + "/work").value_or("") == "mine", "a swap cut short is undone");

    // the trash
    check(s.to_trash("box").empty() && !s.has("box") && s.trash().size() == 1, "deleted to the trash");
    const std::string id = s.trash().empty() ? "" : s.trash()[0].id;
    check(!s.untrash("../x", "").empty() && !s.untrash(id, "a/b").empty(), "bad trash names are refused");
    check(s.untrash(id, "back").empty() && s.has("back") && s.trash().empty(), "and had back, under another name");
    check(slurp(s.default_upper("back") + "/work").value_or("") == "mine", "with everything in it");
    check(s.to_trash("back").empty(), "(deleted again)");
    s.sweep(0);
    check(s.trash().size() == 1, "the trash keeps what is newer than asked");
    s.sweep(std::numeric_limits<std::int64_t>::max());
    check(s.trash().empty(), "and lets go of what is older");

    // a making that died, and a settings file that is gone
    (void)mkdirs(s.envs_dir() + "/.dead.making.999999999/rootfs");
    (void)mkdirs(s.dir("found") + "/rootfs/etc");
    s.sweep(0);
    s.mend();
    check(!exists(s.envs_dir() + "/.dead.making.999999999"), "what a killed `new` left is swept");
    check(s.has("found") && s.load("found").ok(), "an environment without settings gets them back");

    // a backup: whole, checked, and noticed when it isn't
    (void)mkdirs(s.default_upper("found"));
    (void)write_file_atomic(s.default_upper("found") + "/kept", "v");
    (void)mkdirs(s.dir("found") + "/rootfs/usr/" + std::string(120, 'n'));
    check(::symlink("os-release", (s.dir("found") + "/rootfs/etc/link").c_str()) == 0, "(a symlink)");
    const std::string file = home + "/b.lxb";
    int fd = ::open(file.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    const auto w = backup::write(s, "found", fd);
    ::close(fd);
    check(w.error.empty() && w.entries > 5, "backup written");
    check(backup::check(file).error.empty() && backup::check(file).name == "found", "and found whole");
    {   // unpacked and summed in one pass over it (a backup is many gzip members)
        Sha256 sum;
        archive::Watch watch;
        std::uint64_t read = 0, size = 0, calls = 0;
        watch.tap = [&](const char* p, std::size_t n) { sum.update(p, n); };
        watch.progress = [&](std::uint64_t, std::uint64_t r, std::uint64_t sz, std::uint64_t) { read = r; size = sz; ++calls; };
        const auto r = archive::extract(file, home + "/unpacked", {}, {}, {}, &watch);
        check(r.error.empty() && r.ended && watch.tapped && sum.hex() == file_digest(file, "sha256"), "the digest taken while unpacking is the file's");
        check(calls > 0 && size > 0 && read == size && r.bytes > 0, "and its progress ends at the file's size");
        check(slurp(home + "/unpacked/upper/kept").value_or("") == "v", "with the files there");
        (void)remove_tree(home + "/unpacked");
    }
    const auto got = backup::recover(s, file, "again", false);
    check(got.error.empty() && slurp(s.default_upper("again") + "/kept").value_or("") == "v" &&
              is_dir(s.dir("again") + "/rootfs/usr/" + std::string(120, 'n')) && exists(s.dir("again") + "/rootfs/etc/link") &&
              s.load("again").config.name == "again", "recovered under a new name, long names and links too");
    check(!backup::recover(s, file, "again", false).error.empty(), "never over an environment that is there");
    check(backup::recover(s, file, "again", true).name == "again-2" && s.has("again-2") && s.remove("again-2").empty(), "unless asked for the next free name");
    const std::string all = slurp(file).value_or("");
    for (const std::size_t cut : {all.size() - 1, all.size() - 40, all.size() / 2, std::size_t{100}}) {
        (void)write_file_atomic(file, all.substr(0, cut));
        check(!backup::check(file).error.empty() && !backup::recover(s, file, "half", false).error.empty() && !exists(s.dir("half")),
              "a backup cut short is refused, and leaves nothing");
    }
    std::string bad = all;
    bad[bad.size() / 2] = static_cast<char>(bad[bad.size() / 2] ^ 0x40);
    (void)write_file_atomic(file, bad);
    check(!backup::check(file).error.empty() && !backup::recover(s, file, "half", false).error.empty() && !exists(s.dir("half")),
          "so is one with a flipped bit");
    (void)write_file_atomic(file, "hello");
    check(!backup::recover(s, file, "half", false).error.empty(), "and what is no backup at all");
    check(list_dir(s.envs_dir()) == std::vector<std::string>({".trash", "again", "found"}), "nothing half-made is left behind");

    // a journal's torn end
    const std::string j = home + "/journal";
    (void)write_file_atomic(j, "/a\n/b\n/usr/li");
    lx::kernel::JournalTail::mend(j);
    check(slurp(j).value_or("") == "/a\n/b\n", "half a line at a journal's end is cut off");
    (void)write_file_atomic(j, std::string{"/a\n"} + std::string(64, '\0'));
    lx::kernel::JournalTail::mend(j);
    check(slurp(j).value_or("") == "/a\n", "and the zeroes of a power cut");
    (void)remove_tree(home);
}

void test_schema() {
    const auto v = parse_json(schema_json());
    check(v.has_value(), "schema is valid json");
    const JValue* f = v ? v->get("fields") : nullptr;
    check(f && f->a.size() == std::size(kFields), "schema lists every field");
    const auto c = parse_json(config_json(parse_config("system { hostname x }").config));
    check(c && c->get("system") && c->get("system")->str("hostname") == "x", "config as json");
}

// The catalog: where today's build of an image is, and its checksum among
// the forms publishers list them in.
void test_catalog() {
    using namespace lx::env;
    const std::string lxc = "alpine;edge;arm64;default;20261225_13:00;/images/alpine/edge/arm64/default/20261225_13:00/\n"
                            "debian;trixie;amd64;default;20261225_05:24;/images/debian/trixie/amd64/default/20261225_05:24/\n"
                            "debian;trixie;arm64;cloud;20261225_05:24;/images/debian/trixie/arm64/cloud/20261225_05:24/\n"
                            "debian;trixie;arm64;default;20261225_05:24;/images/debian/trixie/arm64/default/20261225_05:24/\n";
    check(pick_build(lxc, "debian;trixie;arm64;default;") == "/images/debian/trixie/arm64/default/20261225_05:24/", "a build in a list of them");
    check(pick_build(lxc, "debian;sid;arm64;default;").empty(), "a build that isn't listed");
    check(pick_build("# Latest as of Sun\n20261220T234601Z/stage3-arm64-openrc-20261220T234601Z.tar.xz 247971820\n", "stage3-arm64-openrc-") ==
              "20261220T234601Z/stage3-arm64-openrc-20261220T234601Z.tar.xz", "a build named with its size after it");
    check(pick_build("2a8f  chimera-linux-aarch64-ROOTFS-20261103-bootstrap.tar.gz\na15c  chimera-linux-aarch64-ROOTFS-20261103-full.tar.gz\n",
                     "chimera-linux-aarch64-ROOTFS-") == "chimera-linux-aarch64-ROOTFS-20261103-bootstrap.tar.gz", "a build in a list of checksums");
    check(pick_build("x;y;/images/../../etc/\n", "x;y;").empty() && pick_build("x;y;/a/$(id)/\n", "x;y;").empty(), "a name that would lead elsewhere is refused");
    check(with_build("https://h{}rootfs.tar.xz", "/a/b/") == "https://h/a/b/rootfs.tar.xz", "the build in an address");

    const std::string h64(64, 'a'), other(64, 'b');
    check(checksum_in(h64 + "\n", "f.tar") == h64, "a checksum alone");
    check(checksum_in("D41D8CD98F00B204E9800998ECF8427E  whatever\n", "f.tar") == "d41d8cd98f00b204e9800998ecf8427e", "the one line of a file's own checksum");
    check(checksum_in(other + "  rootfs.squashfs\n" + h64 + "  rootfs.tar.xz\n", "rootfs.tar.xz") == h64, "sha256sum's list");
    check(checksum_in(other + " *a.tar.gz\n" + h64 + " *b.tar.gz\n", "b.tar.gz") == h64, "sha256sum's list, binary marks");
    check(checksum_in("# f.wsl: 1 bytes\nSHA256 (other.wsl) = " + other + "\nSHA256 (f.wsl) = " + h64 + "\n", "f.wsl") == h64, "BSD's form");
    check(checksum_in("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n# SHA256 HASH\n" + h64 + "  s.tar.xz\n-----BEGIN PGP SIGNATURE-----\nabc\n", "s.tar.xz") == h64,
          "a signed list");
    check(checksum_in(other + "  a\n" + other + "  b\n", "c").empty() && checksum_in("<html>not found</html>\n", "c").empty(), "a list without the file gives nothing");

    // every image: an address, a way to check it, a name to keep it under that is its own
    std::vector<std::string> names;
    for (const auto& i : kImages) {
        const std::string id = std::string{i.distro} + ":" + std::string{i.version} + " " + std::string{i.arch};
        check(i.url.starts_with("https://") && (!i.checksum.empty() || !i.checksum_url.empty()), ("an address and a checksum: " + id).c_str());
        check(i.index.empty() == (i.url.find("{}") == std::string_view::npos) && i.index.empty() == i.pick.empty(), ("an index where the address has a gap: " + id).c_str());
        check(!i.setup.empty() && i.size_mb > 0 && !i.title.empty() && !i.note.empty(), ("the rest of it: " + id).c_str());
        if (i.arch == kHostArch) names.push_back(image_file_name(i));
    }
    for (std::size_t a2 = 0; a2 < names.size(); ++a2)
        for (std::size_t b2 = a2 + 1; b2 < names.size(); ++b2) check(names[a2] != names[b2], ("two images kept under one name: " + names[a2]).c_str());
    check(find_image("ubuntu") && find_image("ubuntu")->version == "24.04" && find_image("ubuntu:26.04") && find_image("debian:12") && !find_image("debian:99"),
          "an image by its distribution, or that and a version");
}

}  // namespace

int main() {
    test_catalog();
    test_parse_full();
    test_defaults();
    test_errors();
    test_editor();
    test_passwd();
    test_json_read();
    test_store();
    test_store_keeps();
    test_schema();
    if (failures) {
        std::fprintf(stderr, "env_config: %d failure(s)\n", failures);
        return 1;
    }
    std::puts("env_config: ok");
    return 0;
}
