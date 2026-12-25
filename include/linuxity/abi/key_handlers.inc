// add_key, request_key and keyctl, included inside class Syscalls
// (abi/syscall.hpp): the calls' arguments and errors. The keyrings are
// linuxity's own (kernel/keys.hpp).

    [[nodiscard]] kernel::Keyrings::Caller key_caller() { return k_.procs().key_caller(me(), ids().tid); }

    // A string of at most `max` bytes with its NUL.
    [[nodiscard]] Result<std::string> key_string(std::uint64_t at, std::size_t max = 4096) {
        if (!at) return err<std::string>(Errno::efault);
        std::string s = read_string(uaddr(at));
        if (cstr_fault_) return err<std::string>(Errno::efault);
        if (s.size() >= max) return err<std::string>(Errno::einval);
        return ok(std::move(s));
    }
    [[nodiscard]] Result<std::string> key_type(std::uint64_t at) {
        auto t = key_string(at, 32);
        if (t && t->empty()) return err<std::string>(Errno::einval);
        if (t && t->front() == '.') return err<std::string>(Errno::eperm);
        return t;
    }
    [[nodiscard]] Result<std::string> key_payload(std::uint64_t at, std::uint64_t len) {
        if (len > 1024 * 1024 - 1) return err<std::string>(Errno::einval);
        std::string p(static_cast<std::size_t>(len), '\0');
        if (len && !mem_.copy_in(uaddr(at), std::as_writable_bytes(std::span{p}))) return err<std::string>(Errno::efault);
        return ok(std::move(p));
    }
    // What a read-like keyctl returns: the whole size, and the bytes if they fit.
    [[nodiscard]] Outcome key_answer(std::uint64_t at, std::uint64_t room, std::string_view s) {
        if (at && s.size() <= room && !mem_.copy_out(uaddr(at), std::as_bytes(std::span{s}))) return eno(Errno::efault);
        return val(static_cast<std::int64_t>(s.size()));
    }

    // add_key(type, description, payload, plen, keyring)
    [[nodiscard]] Outcome do_add_key(const Regs& r) {
        if (r.arg[3] > 1024 * 1024 - 1) return eno(Errno::einval);
        const auto type = key_type(r.arg[0]);
        if (!type) return eno(type.error());
        std::string desc;
        if (r.arg[1]) {
            auto d = key_string(r.arg[1]);
            if (!d) return eno(d.error());
            desc = *std::move(d);
            if (desc.starts_with('.') && *type == "keyring") return eno(Errno::eperm);
        }
        auto payload = key_payload(r.arg[2], r.arg[3]);
        if (!payload) return eno(payload.error());
        return val(k_.procs().keys().add_key(key_caller(), *type, desc.empty() ? nullptr : &desc, *std::move(payload),
                                             static_cast<std::int32_t>(r.arg[4])));
    }

    // request_key(type, description, callout_info, dest_keyring)
    [[nodiscard]] Outcome do_request_key(const Regs& r) {
        const auto type = key_type(r.arg[0]);
        if (!type) return eno(type.error());
        const auto desc = key_string(r.arg[1]);
        if (!desc) return eno(desc.error());
        if (r.arg[2])
            if (const auto info = key_string(r.arg[2]); !info) return eno(info.error());
        return val(k_.procs().keys().request_key(key_caller(), *type, *desc, r.arg[2] != 0, static_cast<std::int32_t>(r.arg[3])));
    }

    [[nodiscard]] Outcome do_keyctl(const Regs& r) {
        enum Op : std::uint32_t {
            get_id = 0, join = 1, update = 2, revoke = 3, chown = 4, setperm = 5, describe = 6, clear = 7, link = 8,
            unlink = 9, search = 10, read = 11, instantiate = 12, negate = 13, set_reqkey = 14, set_timeout = 15,
            assume = 16, security = 17, to_parent = 18, reject = 19, instantiate_iov = 20, invalidate = 21,
            persistent = 22, restrict = 29, move = 30, capabilities = 31, watch_key = 32,
        };
        auto& keys = k_.procs().keys();
        const auto c = key_caller();
        const auto a = [&](std::size_t i) { return static_cast<std::int32_t>(r.arg[i]); };
        const auto u = [&](std::size_t i) { return static_cast<std::uint32_t>(r.arg[i]); };
        switch (u(0)) {
            case get_id: return val(keys.id_of(c, a(1), a(2) != 0));
            case join: {
                if (!r.arg[1]) return val(keys.join_session(c, nullptr));
                const auto name = key_string(r.arg[1]);
                return name ? val(keys.join_session(c, &*name)) : eno(name.error());
            }
            case update: {
                if (r.arg[3] > 4096) return eno(Errno::einval);
                auto p = key_payload(r.arg[2], r.arg[3]);
                return p ? val(keys.update(c, a(1), *std::move(p))) : eno(p.error());
            }
            case revoke: return val(keys.revoke(c, a(1)));
            case chown: return val(keys.chown(c, a(1), in_ns(u(2), false), in_ns(u(3), true)));
            case setperm: return val(keys.set_perm(c, a(1), u(2)));
            case describe: {
                kernel::Keyrings::Key k;
                if (const auto e = keys.describe(c, a(1), k); e < 0) return val(e);
                char ids[64];
                std::snprintf(ids, sizeof ids, ";%d;%d;%08x;", static_cast<int>(ns_id(k.uid, false)),
                              static_cast<int>(ns_id(k.gid, true)), k.perm);
                const std::string s = k.type + ids + k.desc;
                return key_answer(r.arg[2], r.arg[3], {s.c_str(), s.size() + 1});
            }
            case clear: return val(keys.clear(c, a(1)));
            case link: return val(keys.link_key(c, a(1), a(2)));
            case unlink: return val(keys.unlink_key(c, a(1), a(2)));
            case search: {
                const auto type = key_type(r.arg[2]);
                if (!type) return eno(type.error());
                const auto desc = key_string(r.arg[3]);
                return desc ? val(keys.search_ring(c, a(1), *type, *desc, a(4))) : eno(desc.error());
            }
            case read: {
                std::string s;
                if (const auto e = keys.read_key(c, a(1), s); e < 0) return val(e);
                return key_answer(r.arg[2], r.arg[3], s);
            }
            // only the helper a request_key started may do these, and none is
            case instantiate: case negate: case reject: case instantiate_iov: return eno(Errno::eperm);
            case assume: return a(1) < 0 ? eno(Errno::einval) : val(a(1) == 0 ? 0 : kernel::Keyrings::kEnokey);
            case set_reqkey: return val(keys.set_reqkey(c, a(1)));
            case set_timeout: return val(keys.set_timeout(c, a(1), u(2)));
            case security: {
                kernel::Keyrings::Key k;
                if (const auto e = keys.describe(c, a(1), k); e < 0) return val(e);
                return key_answer(r.arg[2], r.arg[3], {"", 1});   // no label
            }
            case to_parent: {
                auto* p = k_.procs().find_mut(ids().ppid);
                if (!p || p->pid <= 1 || !p->threads.empty() || p->uids != me().uids || p->gids != me().gids || !*c.session)
                    return eno(Errno::eperm);
                p->session_keyring = *c.session;
                return val(0);
            }
            case invalidate: return val(keys.invalidate(c, a(1)));
            case persistent: {
                const std::uint32_t uid = u(1) == creds::kKeep ? c.ruid : in_ns(u(1), false);
                if (uid != c.ruid && uid != me().uids[1] && !creds::capable(me(), 7 /*CAP_SETUID*/)) return eno(Errno::eperm);
                return val(keys.persistent(c, uid, a(2)));
            }
            case restrict: {
                if (!r.arg[2] && r.arg[3]) return eno(Errno::einval);
                if (r.arg[2])
                    if (const auto type = key_type(r.arg[2]); !type) return eno(type.error());
                return val(keys.restrict_ring(c, a(1), r.arg[2] != 0));
            }
            case move: return u(4) & ~1u ? eno(Errno::einval) : val(keys.move_key(c, a(1), a(2), a(3), u(4) & 1u));
            case watch_key: return do_watch_key(r);
            case capabilities: {
                // all of the first byte but Diffie-Hellman (4) and public keys
                // (8), and in the second the notifications (0x10: watch_key)
                std::string s(static_cast<std::size_t>(std::min<std::uint64_t>(r.arg[2], 4096)), '\0');
                if (!s.empty()) s[0] = static_cast<char>(0xf3);
                if constexpr (requires { mem_.host_tid(); })
                    if (s.size() > 1) s[1] = 0x10;   // KEYCTL_CAPS1_NOTIFICATIONS
                if (!s.empty() && !mem_.copy_out(uaddr(r.arg[1]), std::as_bytes(std::span{s}))) return eno(Errno::efault);
                return val(2);
            }
            default: return eno(Errno::enotsup);
        }
    }
