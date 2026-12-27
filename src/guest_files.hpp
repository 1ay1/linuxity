// src/guest_files.hpp -- the files a guest finds in /etc that linuxity serves.
//
// A pristine rootfs ships /etc/resolv.conf empty or absent, and /etc/hostname
// and /etc/hosts that know nothing of the name the environment was given.
// linuxity serves those three as virtual files (it never mutates the image),
// and /etc/machine-id where the image has none.
// That was done only by the Linux runner, so on a Mac every fresh
// environment had no DNS at all: `apk add git` said "DNS: transient error"
// and every first command failed. It is policy over the rootfs and Options,
// not over how a guest runs, so every host calls this.
#pragma once

#include "options.hpp"

#include "linuxity/env/json.hpp"
#include "linuxity/env/status.hpp"
#include "linuxity/env/store.hpp"
#include "linuxity/kernel/resolver.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>
#include <string_view>

namespace lx::cli {

namespace detail {
[[nodiscard]] inline kernel::VirtualFile text_file(std::string_view body) {
    kernel::VirtualFile vf;
    vf.bytes.assign(reinterpret_cast<const std::byte*>(body.data()),
                    reinterpret_cast<const std::byte*>(body.data() + body.size()));
    return vf;
}

// 32 lowercase hex digits, as machine-id(5) has them
[[nodiscard]] inline bool machine_id_ok(std::string_view s) {
    if (!s.empty() && s.back() == '\n') s.remove_suffix(1);
    if (s.size() != 32) return false;
    for (const char c : s)
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    return s.find_first_not_of('0') != std::string_view::npos;
}

// A machine id: random, as a first boot makes one (`from_image` false), or
// one that follows from the image, the same in every process of a run.
[[nodiscard]] inline std::string machine_id_new(const Options& o, bool from_image) {
    static constexpr char kHex[] = "0123456789abcdef";
    unsigned char raw[16] = {};
    bool random = false;
    if (!from_image)
        if (std::FILE* f = std::fopen("/dev/urandom", "rb")) {
            random = std::fread(raw, 1, sizeof raw, f) == sizeof raw;
            std::fclose(f);
        }
    if (!random) {
        std::uint64_t a = 1469598103934665603ull, b = 0x9e3779b97f4a7c15ull;
        for (const char c : o.root) {
            a = (a ^ static_cast<unsigned char>(c)) * 1099511628211ull;
            b = (b + static_cast<unsigned char>(c)) * 0xff51afd7ed558ccdull;
            b ^= b >> 33;
        }
        for (int i = 0; i < 8; ++i) {
            raw[i] = static_cast<unsigned char>(a >> (8 * i));
            raw[8 + i] = static_cast<unsigned char>(b >> (8 * i));
        }
    }
    raw[6] = static_cast<unsigned char>((raw[6] & 0x0f) | 0x40);   // a v4 UUID, as systemd makes them
    raw[8] = static_cast<unsigned char>((raw[8] & 0x3f) | 0x80);
    std::string id;
    for (const unsigned char c : raw) { id += kHex[c >> 4]; id += kHex[c & 15]; }
    return id;
}
}  // namespace detail

// Mount /etc/resolv.conf, /etc/hostname and /etc/hosts into `k` for a
// rootfs run. Returns the served resolv.conf body, shared so `linuxity
// reload` can change it live. `quiet_events` is for a fork child, which
// rebuilds the same namespace and must not repeat the parent's notices.
template <class K>
std::shared_ptr<std::string> mount_guest_files(K& k, const Options& o, bool quiet_events = false) {
    auto resolv = std::make_shared<std::string>();
    if (o.root.empty()) return resolv;
    auto& st = env::status();

    // DNS: kernel/resolver.hpp picks the nameservers (network.dns / --dns or
    // LINUXITY_DNS > the image's own > the host's resolv.conf > public).
    // The image's own needs no help: then the file is left alone, options
    // and all. Opt out with network.manage-dns=false or LINUXITY_NO_DNS=1.
    if (o.manage_dns && !std::getenv("LINUXITY_NO_DNS")) {
        const auto gpc = k.files().classify("/etc/resolv.conf");
        std::string guest_resolv =
            gpc.realm == kernel::Realm2::host_backed ? gpc.host_path : std::string{};
        // (one that came with the image and names only the machine it was
        // built on is none; one written here since, naming a resolver that
        // runs in the environment, is the user's and stays)
        if (guest_resolv.starts_with(o.root + "/") && kernel::all_loopback(kernel::nameservers_from_file(guest_resolv.c_str())))
            guest_resolv.clear();
        std::string dns_spec;
        for (const auto& s : o.dns) dns_spec += (dns_spec.empty() ? "" : ",") + s;
        const auto choice = kernel::choose_nameservers(
            dns_spec.empty() ? std::getenv("LINUXITY_DNS") : dns_spec.c_str(),
            "/etc/resolv.conf", guest_resolv);
        if (choice.origin != kernel::ResolverOrigin::guest_file && !choice.empty()) {
            *resolv = kernel::render_resolv_conf(choice.servers);
            k.files().mount_virtual("/etc/resolv.conf",
                [resolv](std::string_view) -> Result<kernel::VirtualFile> {
                    return detail::text_file(*resolv);
                });
        }
        if (!quiet_events) {
            const std::string origin{kernel::origin_name(choice.origin)};
            st.event("dns", choice.empty() ? std::string{"no nameservers found"}
                                           : "dns from " + origin + " (" + choice.servers.front() + ")",
                     [&](env::Json& j) { j.kv("origin", origin).kv("servers", choice.servers); });
        }
    }

    // /etc/hostname follows system.hostname (and a live reload). With an env
    // the config owns the name; a bare --root run keeps the image's file if
    // it has one. Read from the machine on every open, like uname.
    {
        const auto hpc = k.files().classify("/etc/hostname");
        if (hpc.realm != kernel::Realm2::host_backed || !o.env_name.empty())
            k.files().mount_virtual("/etc/hostname", [&k](std::string_view) -> Result<kernel::VirtualFile> {
                return detail::text_file(k.machine().nodename + "\n");
            });
    }

    // "/" is the image's root directory: 0755 in every distribution. The
    // directory that holds it on the host is whatever the host made it --
    // 0700 when an app made it (Android), or anyone under a tight umask --
    // and shown as that, nobody but root could list "/" (`ls /`: Permission
    // denied, for the user every environment on a phone is made with).
    // Unless the guest has said otherwise (Arch's filesystem package: 0555).
    if (!quiet_events && !k.files().meta().lookup("/")) k.files().meta().set_mode("/", 0755);

    // /etc/machine-id: what a machine writes at its first boot, and an image
    // comes without (the file is empty, or not there). Nothing boots here,
    // and without it nothing finds a session bus: "Cannot spawn a message
    // bus without a machine-id", from every program that keeps its settings
    // behind one (Thunar, anything of GNOME's or Xfce's). So it is written
    // here as a first boot writes it: a file among the environment's
    // changes, the guest's to read, replace or remove from then on. Where
    // there is nowhere to write but the image (which stays as it came), one
    // is served instead. One the image or the user has put there stays.
    {
        const auto mpc = k.files().classify("/etc/machine-id");
        const std::string own = mpc.realm == kernel::Realm2::host_backed ? env::slurp(mpc.host_path).value_or("") : std::string{};
        if (!detail::machine_id_ok(own) && mpc.realm != kernel::Realm2::virtual_file) {
            bool written = false;
            if (!quiet_events) {
                const auto wpc = k.files().classify("/etc/machine-id", /*for_write=*/true);
                const std::string image = o.root + (o.root.ends_with('/') ? "" : "/");
                if (wpc.realm == kernel::Realm2::host_backed && !wpc.host_path.empty() && !wpc.host_path.starts_with(image)) {
                    written = env::write_file_atomic(wpc.host_path, detail::machine_id_new(o, false) + "\n");
                    if (written) k.files().clear_whiteout_if_any("/etc/machine-id");
                }
            }
            if (!written)
                k.files().mount_virtual("/etc/machine-id", [id = detail::machine_id_new(o, true) + "\n"](std::string_view) -> Result<kernel::VirtualFile> {
                    return detail::text_file(id);
                });
        }
    }

    // /etc/hosts: the image's own, plus the hostname when it lacks it, so
    // sudo and friends can resolve it (WSL and Docker do the same). Live, so
    // a hostname change shows up at once. network.manage-hosts=false turns
    // it off and leaves the file editable.
    if (o.manage_hosts) {
        const auto hpc = k.files().classify("/etc/hosts");
        const std::string image_hosts = hpc.realm == kernel::Realm2::host_backed ? hpc.host_path : std::string{};
        k.files().mount_virtual("/etc/hosts", [&k, image_hosts](std::string_view) -> Result<kernel::VirtualFile> {
            std::string body = image_hosts.empty() ? std::string{} : env::slurp(image_hosts).value_or("");
            if (body.empty()) body = "127.0.0.1\tlocalhost\n::1\t\tlocalhost ip6-localhost ip6-loopback\n";
            if (body.back() != '\n') body.push_back('\n');
            const std::string& h = k.machine().nodename;
            bool named = false;
            std::size_t at = 0;
            while (!named && (at = body.find(h, at)) != std::string::npos) {
                const bool left = at == 0 || body[at - 1] == ' ' || body[at - 1] == '\t';
                const std::size_t e = at + h.size();
                const bool right = e == body.size() || body[e] == ' ' || body[e] == '\t' || body[e] == '\n' || body[e] == '.';
                named = left && right;
                at = e;
            }
            if (!named) body += "127.0.1.1\t" + h + "\n";
            return detail::text_file(body);
        });
    }
    return resolv;
}

}  // namespace lx::cli
