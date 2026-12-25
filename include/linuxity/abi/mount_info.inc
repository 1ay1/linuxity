// statmount, listmount and open_tree_attr, included inside class Syscalls
// (abi/syscall.hpp). What they say of a mount is its /proc/self/mountinfo
// line, taken apart, so the two can't disagree.

    // The 64-bit id statx(STATX_MNT_ID_UNIQUE) gives, never the same as a
    // small one. Ours aren't reused, so it is the small one, moved up.
    static constexpr std::uint64_t kUniqueMount = std::uint64_t{1} << 31;

    struct MountLine {
        std::uint64_t id{0}, parent{0}, shared{0}, master{0};
        std::uint32_t major{0}, minor{0};
        bool unbindable{false};
        std::string root, at, opts, fs, source, super;
    };
    // The caller's mounts, those it can reach from its root.
    [[nodiscard]] std::vector<MountLine> mount_lines() {
        const auto unescape = [](std::string_view s) {
            std::string o;
            for (std::size_t i = 0; i < s.size(); ++i)
                if (s[i] == '\\' && i + 3 < s.size()) {
                    o += static_cast<char>((s[i + 1] - '0') * 64 + (s[i + 2] - '0') * 8 + (s[i + 3] - '0'));
                    i += 3;
                } else {
                    o += s[i];
                }
            return o;
        };
        std::vector<MountLine> out;
        const auto vf = k_.files().produce("/proc/" + std::to_string(ids().pid) + "/mountinfo");
        if (!vf) return out;
        std::string_view text{reinterpret_cast<const char*>(vf->bytes.data()), vf->bytes.size()};
        while (!text.empty()) {
            const auto eol = std::min(text.find('\n'), text.size());
            std::vector<std::string> w;
            for (std::string_view l = text.substr(0, eol); !l.empty();) {
                const auto sp = std::min(l.find(' '), l.size());
                w.push_back(unescape(l.substr(0, sp)));
                l.remove_prefix(std::min(sp + 1, l.size()));
            }
            text.remove_prefix(std::min(eol + 1, text.size()));
            const auto dash = std::ranges::find(w, "-");
            if (w.size() < 9 || w.end() - dash < 4) continue;
            MountLine m;
            m.id = std::strtoull(w[0].c_str(), nullptr, 10);
            m.parent = std::strtoull(w[1].c_str(), nullptr, 10);
            (void)std::sscanf(w[2].c_str(), "%u:%u", &m.major, &m.minor);
            m.root = w[3];
            m.at = w[4];
            m.opts = w[5];
            for (auto t = w.begin() + 6; t != dash; ++t) {
                if (t->starts_with("shared:")) m.shared = std::strtoull(t->c_str() + 7, nullptr, 10);
                if (t->starts_with("master:")) m.master = std::strtoull(t->c_str() + 7, nullptr, 10);
                if (*t == "unbindable") m.unbindable = true;
            }
            m.fs = dash[1];
            m.source = dash[2];
            m.super = dash[3];
            out.push_back(std::move(m));
        }
        return out;
    }
    [[nodiscard]] static bool has_opt(std::string_view opts, std::string_view o) noexcept {
        for (std::size_t at = 0; at <= opts.size();) {
            const auto end = std::min(opts.find(',', at), opts.size());
            if (opts.substr(at, end - at) == o) return true;
            at = end + 1;
        }
        return false;
    }

    struct MountQuery { std::uint64_t id{0}, param{0}; };   // struct mnt_id_req
    [[nodiscard]] Errno read_mount_query(std::uint64_t at, MountQuery& q) {
        const std::uint32_t size = [&] {
            std::array<std::byte, 4> b{};
            std::uint32_t v = 0;
            if (!mem_.copy_in(uaddr(at), b)) return ~0u;
            std::memcpy(&v, b.data(), 4);
            return v;
        }();
        if (size == ~0u) return Errno::efault;
        if (size > 4096) return Errno::e2big;
        if (size < 24) return Errno::einval;
        std::vector<std::byte> raw(std::max<std::size_t>(size, 32));
        if (!mem_.copy_in(uaddr(at), std::span{raw}.first(size))) return Errno::efault;
        if (std::ranges::any_of(raw.begin() + 32, raw.end(), [](std::byte b) { return b != std::byte{}; })) return Errno::e2big;
        std::uint32_t spare = 0;
        std::uint64_t ns = 0;
        std::memcpy(&spare, raw.data() + 4, 4);
        std::memcpy(&q.id, raw.data() + 8, 8);
        std::memcpy(&q.param, raw.data() + 16, 8);
        std::memcpy(&ns, raw.data() + 24, 8);
        if (spare || q.id <= kUniqueMount) return Errno::einval;
        return !ns || ns == mount_ns_number() ? Errno::ok : Errno::enoent;
    }
    [[nodiscard]] std::uint64_t mount_ns_number() {
        const auto id = me().ns[kernel::NsKind::mnt];
        return id ? id : k_.procs().ns().initial(kernel::NsKind::mnt);
    }
    // A mount the caller's root doesn't lead to: there, but not to be seen.
    [[nodiscard]] Errno unseen_mount(std::uint64_t id) {
        for (const auto& m : k_.files().mount_table().list())
            if (m.id + kUniqueMount == id) return may_mount() ? Errno::enoent : Errno::eperm;
        return Errno::enoent;
    }

    // statmount(req, buf, bufsize, flags)
    [[nodiscard]] Outcome do_statmount(const Regs& r) {
        enum Want : std::uint64_t {
            sb_basic = 1, mnt_basic = 2, propagate_from = 4, mnt_root = 8, mnt_point = 0x10, fs_type = 0x20, ns_id = 0x40,
            mnt_opts = 0x80, fs_subtype = 0x100, sb_source = 0x200, opt_array = 0x400, opt_sec_array = 0x800,
            supported_mask = 0x1000, all = 0x7fff,
        };
        constexpr std::uint64_t kStrings = mnt_root | mnt_point | fs_type | mnt_opts | fs_subtype | sb_source | opt_array | opt_sec_array;
        constexpr std::size_t kFixed = 512;
        if (r.arg[3]) return eno(Errno::einval);
        MountQuery q;
        if (const Errno e = read_mount_query(r.arg[0], q); e != Errno::ok) return eno(e);
        const std::uint64_t want = q.param, room = r.arg[2];
        if ((want & kStrings) && room <= kFixed) return eno(Errno::eoverflow);
        const auto lines = mount_lines();
        const auto it = std::ranges::find(lines, q.id, [](const MountLine& m) { return m.id + kUniqueMount; });
        if (it == lines.end()) return eno(unseen_mount(q.id));
        const MountLine& m = *it;

        std::vector<std::byte> out(kFixed);
        const auto u32 = [&](std::size_t off, std::uint64_t v) {
            const auto n = static_cast<std::uint32_t>(v);
            std::memcpy(out.data() + off, &n, 4);
        };
        const auto u64 = [&](std::size_t off, std::uint64_t v) { std::memcpy(out.data() + off, &v, 8); };
        std::uint64_t mask = 0;
        std::string strings(1, '\0');       // offset 0 is the empty one
        const auto text = [&](std::uint64_t bit, std::size_t off, const std::string& s) {
            if (!(want & bit) || s.empty()) return;
            u32(off, strings.size());
            strings.append(s).push_back('\0');
            mask |= bit;
        };
        if (want & sb_basic) {
            u32(16, m.major);
            u32(20, m.minor);
            std::uint64_t magic = static_cast<std::uint64_t>(wire::synthetic_fs_type(m.at, wire::FsMagic::tmpfs));
#if defined(__linux__)
            // a file the guest is given in place of the image's is on the image's filesystem
            for (const std::string& at : {m.at, m.fs == lines.front().fs ? std::string{"/"} : m.at}) {
                if (m.fs == "tmpfs") break;   // whatever the host keeps it on
                struct ::statfs sf{};
                const auto pc = k_.files().classify(at);
                if (pc.realm != kernel::Realm2::host_backed || ::statfs(pc.host_path.c_str(), &sf) != 0) continue;
                magic = static_cast<std::uint64_t>(sf.f_type);
                break;
            }
#endif
            u64(24, magic);
            u32(32, (has_opt(m.super, "ro") ? 1u : 0u) | (has_opt(m.super, "sync") ? 0x10u : 0u) |
                        (has_opt(m.super, "dirsync") ? 0x80u : 0u) | (has_opt(m.super, "lazytime") ? 0x2000000u : 0u));
            mask |= sb_basic;
        }
        if (want & mnt_basic) {
            namespace a = kernel::mnt_attr;
            std::uint32_t attrs = 0;
            for (const auto& [name, bit] : {std::pair{"ro", a::kRdonly}, {"nosuid", a::kNosuid}, {"nodev", a::kNodev},
                                            {"noexec", a::kNoexec}, {"noatime", a::kNoatime}, {"nodiratime", a::kNodiratime},
                                            {"nosymfollow", a::kNosymfollow}})
                if (has_opt(m.opts, name)) attrs |= bit;
            if (!(attrs & a::kNoatime) && !has_opt(m.opts, "relatime")) attrs |= a::kStrictatime;
            const std::uint32_t prop = (m.shared ? 0x100000u : 0u) | (m.master ? 0x80000u : 0u) | (m.unbindable ? 0x20000u : 0u);
            u64(40, m.id + kUniqueMount);
            u64(48, m.parent + kUniqueMount);
            u32(56, m.id);
            u32(60, m.parent);
            u64(64, attrs);
            u64(72, prop ? prop : 0x40000u /*private*/);
            u64(80, m.shared);
            u64(88, m.master);
            mask |= mnt_basic;
        }
        if (want & propagate_from) {
            const bool here = m.master && std::ranges::any_of(lines, [&](const MountLine& o) { return o.shared == m.master; });
            u64(96, here ? m.master : 0);
            mask |= propagate_from;
        }
        if (want & ns_id) {
            u64(112, mount_ns_number());
            mask |= ns_id;
        }
        const auto comma = m.super.find(',');
        std::string opts = comma == std::string::npos ? std::string{} : m.super.substr(comma + 1);
        text(fs_type, 36, m.fs);
        text(mnt_root, 104, m.root);
        text(mnt_point, 108, m.at);
        text(mnt_opts, 4, opts);
        text(sb_source, 124, m.source);
        if ((want & opt_array) && !opts.empty()) {
            u32(128, static_cast<std::uint64_t>(std::ranges::count(opts, ',')) + 1);
            std::ranges::replace(opts, ',', '\0');
            text(opt_array, 132, opts);
        }
        if (want & supported_mask) {
            u64(144, all);
            mask |= supported_mask;
        }
        if (mask & kStrings) {
            const auto b = std::as_bytes(std::span{strings});
            out.insert(out.end(), b.begin(), b.end());
        }
        if (out.size() > room && out.size() > kFixed) return eno(Errno::eoverflow);
        u32(0, out.size());
        u64(8, mask);
        out.resize(std::min<std::size_t>(out.size(), room));
        return mem_.copy_out(uaddr(r.arg[1]), out) ? val(0) : eno(Errno::efault);
    }

    // listmount(req, ids, nr, flags): the mounts under one, or all of them.
    [[nodiscard]] Outcome do_listmount(const Regs& r) {
        constexpr std::uint64_t kReverse = 1, kRoot = ~std::uint64_t{0};
        const std::uint64_t nr = r.arg[2];
        if (r.arg[3] & ~kReverse) return eno(Errno::einval);
        if (nr > 1000000) return eno(Errno::eoverflow);
        MountQuery q;
        if (const Errno e = read_mount_query(r.arg[0], q); e != Errno::ok) return eno(e);
        if (q.param && q.param <= kUniqueMount) return eno(Errno::einval);
        const auto lines = mount_lines();
        std::set<std::uint64_t> under;      // `top` and what hangs off it
        if (q.id != kRoot) {
            const std::uint64_t top = q.id - kUniqueMount;
            if (std::ranges::find(lines, top, &MountLine::id) == lines.end()) return eno(unseen_mount(q.id));
            under.insert(top);
            for (std::size_t before = 0; before != under.size();) {
                before = under.size();
                for (const MountLine& m : lines) if (under.count(m.parent)) under.insert(m.id);
            }
            under.erase(top);
        }
        std::vector<std::uint64_t> found;
        for (const MountLine& m : lines) if (q.id == kRoot || under.count(m.id)) found.push_back(m.id + kUniqueMount);
        const bool down = r.arg[3] & kReverse;
        if (q.param) std::erase_if(found, [&](std::uint64_t id) { return down ? id >= q.param : id <= q.param; });
        std::ranges::sort(found);
        if (down) std::ranges::reverse(found);
        if (found.size() > nr) found.resize(static_cast<std::size_t>(nr));
        if (!found.empty() && !mem_.copy_out(uaddr(r.arg[1]), std::as_bytes(std::span{found}))) return eno(Errno::efault);
        return val(static_cast<std::int64_t>(found.size()));
    }

    // open_tree_attr(dfd, path, flags, attr, size): open_tree, then
    // mount_setattr on the tree it made.
    [[nodiscard]] Outcome do_open_tree_attr(const Regs& r) {
        constexpr std::uint64_t kClone = 1, kRecursive = 0x8000;
        if (!r.arg[3]) return r.arg[4] ? eno(Errno::einval) : do_open_tree(r);
        MountAttrs a;
        if (const Errno e = read_mount_attrs(r.arg[3], r.arg[4], a); e != Errno::ok) return eno(e);
        if (!(r.arg[2] & kClone)) {
            const auto at = mount_path(r, r.arg[0], r.arg[1], !(r.arg[2] & 0x100), r.arg[2] & 0x1000);
            if (!at) return eno(at.error());
            if (const Errno e = apply_mount_attrs(*at, a, r.arg[2] & kRecursive); e != Errno::ok) return eno(e);
            return do_open_tree(r);
        }
        Outcome o = do_open_tree(r);
        if (last_tree_.empty()) return o;
        if (const Errno e = apply_mount_attrs(last_tree_, a, r.arg[2] & kRecursive); e != Errno::ok) return eno(e);
        return o;
    }
