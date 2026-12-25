// linuxity/runtime/linux/inguest.inc -- included inside class PtraceTrap.
//
// The trap side of the in-guest handler (see inguest.hpp): which tasks
// get a region, when a site gets patched, keeping the dispatcher's fd table
// in step with what the blob did, and turning a fault in the blob into "fall
// back". Everything here runs with the current task stopped.
public:
    // Create the table (once, before the first guest call) and hook the
    // kernel's change logs. Off if anything is missing: every call traps.
    template <class K, class S>
    void ig_setup(K& k, S& sys) {
        if (!inguest::wanted() || !inguest::key().armed || !inguest::layout().ok) return;
        const auto code = inguest::blob();
        if (!ig_own_.open(host::tmp_base(), code.data(), code.size())) return;
        ig_table_ = &ig_own_;
        ig_own_.set_tty_requests(static_cast<std::uint32_t>(abi::wire::bits(abi::wire::Ioctl::tcgets)),
                                 static_cast<std::uint32_t>(abi::wire::bits(abi::wire::Ioctl::tcgets2)));
        auto& fs = k.files();
        fs.set_on_clean_dir([this](std::string_view d, bool in_upper) { if (ig_live_) ig_own_.add_dir(d, in_upper); });
        fs.set_on_fd_change([this](std::int32_t pid, int fd, bool held) { ig_fd_held(pid, fd, held); });
        fs.set_whiteout_log(&ig_wo_log_);
        fs.meta().set_change_log(&ig_meta_log_);
        ig_rebuild(k, sys);
    }

    // Bring the table up to date with everything that changed since the
    // last trap. Cheap when nothing did.
    template <class K, class S>
    void ig_sync(K& k, S& sys) {
        if (!ig_table_) return;
        auto& fs = k.files();
        // a rename moved some process's cwd along with it
        if (const auto n = fs.cwd_moves(); n != ig_cwd_moves_seen_) {
            ig_cwd_moves_seen_ = n;
            for (const auto& [t, reg] : ig_regions_) ig_note_cwd_of(k, t);
        }
        const bool off = sys.landlock_active() || sys.fanotify_active() || fs.meta().any_flags() || fs.has_private_mounts() ||
                         fs.any_chroot() || ig_own_.exc_crowded();
        if (off != ig_off_) {
            ig_off_ = off;
            ig_own_.set_enabled(!off);
            ig_live_ = !off;
        }
        if (off) { ig_meta_log_.clear(); ig_wo_log_.clear(); return; }
        if (fs.layout_version() != ig_layout_seen_ ||
            fs.links().version() != ig_links_seen_ ||
            sys.sock_placeholder_count() != ig_socks_seen_) {
            ig_rebuild(k, sys);
            return;
        }
        for (const auto& p : ig_meta_log_) ig_own_.add_leaf(p);
        for (const auto& p : ig_wo_log_) ig_own_.add_whiteout(p);
        if (!ig_wo_log_.empty() || fs.dirs_version() != ig_dirs_seen_) {
            ig_own_.bump_dirs();
            ig_dirs_seen_ = fs.dirs_version();
        }
        ig_meta_log_.clear();
        ig_wo_log_.clear();
    }

    // Before the dispatcher looks at a trapped call: apply the fd changes
    // the blob made, in any process, so the dispatcher's fd tables are as
    // current as the processes' real ones. Cheap when there are none, and
    // otherwise only the processes in a slot that counted one are looked at
    // (walking every region for each event was most of the supervisor's own
    // time with 1500 processes).
    template <class K>
    void ig_before_dispatch(K& k) {
        if (!ig_table_) return;
        const std::uint32_t sum = ig_own_.evsum();
        if (sum == ig_evsum_seen_) return;
        ig_evsum_seen_ = sum;
        for (std::size_t s = 0; s < LX_IG_CWD_SLOTS; ++s) {
            const std::uint32_t n = ig_own_.ev_count(static_cast<int>(s));
            if (n == ig_slot_seen_[s]) continue;
            ig_slot_seen_[s] = n;
            for (std::size_t i = 0; i < ig_slot_tgs_[s].size(); ++i) {
                const ::pid_t tg = ig_slot_tgs_[s][i];
                const auto it = ig_regions_.find(tg);
                if (it == ig_regions_.end()) continue;
                inguest::Region& reg = it->second;
                if (!reg.base || !reg.owner || n == reg.ev_seen) continue;
                reg.ev_seen = n;
                ig_drain(k, tg, reg);
            }
        }
    }

    // The current task trapped on a handled syscall. Count the site; at the
    // threshold, map the region (once per process) and patch the site, then
    // run the call again down the new route. True when it did that (the
    // call is handled, don't dispatch it); false to dispatch as usual.
    template <class K, class S>
    [[nodiscard]] bool ig_maybe_patch(const abi::Regs& ar, std::uint64_t pc, K& k, S& sys) {
        if (!ig_table_) return false;
        ig_sync(k, sys);
        const abi::Sysno sc = abi::decode(kTraceeArch, ar.nr);
#if defined(__x86_64__)
        tasks_[cur_].loader_open = false;
        // a rewritten library's start-up code has mapped a region
        if (sc == abi::Sysno::ioctl && static_cast<std::uint32_t>(ar.arg[1]) == LX_IG_ATTACH_CMD &&
            static_cast<std::int32_t>(ar.arg[0]) == -1)
            return ig_attach(k, sys, ar.arg[2]);
#endif
        if (!inguest::handled(sc)) return false;
        const ::pid_t tg = host_tgid_of(cur_);
        auto it = ig_regions_.find(tg);
        if (it == ig_regions_.end()) ig_note_cwd_of(k, tg);
        else ig_note_privileged(it->second, sys.caller_privileged());
#if defined(__x86_64__)
        // An open the blob left to us, from a rewritten loader: what it
        // opens it maps, so it gets the rewritten copy (see redirect()).
        if (it != ig_regions_.end() && it->second.self && it->second.base &&
            (sc == abi::Sysno::open || sc == abi::Sysno::openat)) {
            const std::uint64_t at = ig_proc_field(it->second.base, offsetof(lx_ig_proc, loader_open));
            const std::uint64_t path = sc == abi::Sysno::open ? ar.arg[0] : ar.arg[1];
            std::uint32_t mark = 0;
            if (ig_get(cur_, at, mark) && mark == (static_cast<std::uint32_t>(path) | 1u)) {
                (void)ig_put(cur_, at, std::uint32_t{0});
                tasks_[cur_].loader_open = true;
            }
        }
#endif
        return ig_try_patch(ar, pc, k, sys);
    }

    // After the dispatcher ran any call: publish what it changed (a chmod, an
    // unlink, a mount) before the task runs on and can ask the blob, and keep
    // the fd map and the cwd in step with a trapped close, dup2 or chdir.
    template <class K, class S>
    void ig_after_dispatch(const abi::Regs& ar, K& k, S& sys) {
        if (!ig_table_) return;
        ig_sync(k, sys);
        const abi::Sysno sc = abi::decode(kTraceeArch, ar.nr);
        const ::pid_t tg = host_tgid_of(cur_);
        using S2 = abi::Sysno;
        // A seccomp filter of the guest's own judges every call the process
        // makes, the blob's included (see ig_barred).
        if ((sc == S2::seccomp && ar.arg[0] <= 1) || (sc == S2::prctl && ar.arg[0] == 22 /*PR_SET_SECCOMP*/))
            if (ig_filtered_.insert(tg).second) ig_bar_changed(tg);
        if (ig_regions_.empty()) return;
        if (sc == S2::prlimit64 && ar.arg[2] != 0) {   // (its pid is the host's by now)
            const auto who = static_cast<::pid_t>(static_cast<std::int32_t>(ar.arg[0]));
            ig_note_limits(who > 0 ? host_tgid_of(who) : tg, sys);
        }
        auto it = ig_regions_.find(tg);
        if (it == ig_regions_.end()) return;
        // The cwd counts from the first call we saw, not from when the region
        // is mapped: a chdir in between left the blob in the old directory.
        if (sc == S2::chdir || sc == S2::fchdir || sc == S2::chroot) ig_note_cwd_of(k, tg);
        if (!it->second.base) return;
        ig_note_ident(it->second, sc, sys);
        if (!it->second.held_ok) ig_seed_held(k, it->second, tg);
        if (sc == S2::dup2 || sc == S2::dup3) { ig_mark_bound(it->second, static_cast<int>(ar.arg[1])); ig_clear_fd(it->second, static_cast<int>(ar.arg[1])); }
        else if (sc == S2::getdents64 || sc == S2::lseek) ig_note_stream(k, it->second, static_cast<int>(ar.arg[0]));
        else ig_note_privileged(it->second, sys.caller_privileged());
    }

    // Before the dispatcher acts on an fd whose merged listing the blob was
    // serving (a getdents or lseek the blob gave up on, a dup, an exec that
    // keeps it open): take the listing over at the cookie the blob reached,
    // so the guest reads on from the same entry.
    template <class K>
    void ig_before_call(const abi::Regs& ar, K& k) {
        if (ig_regions_.empty()) return;
        using S2 = abi::Sysno;
        const abi::Sysno sc = abi::decode(kTraceeArch, ar.nr);
        // A trapped close: forget the fd while this task still holds the
        // number. Once the kernel frees it another thread can open it, and a
        // late clear would wipe that thread's entry.
        if (sc == S2::close || sc == S2::close_range) {
            auto it = ig_regions_.find(host_tgid_of(cur_));
            if (it == ig_regions_.end() || !it->second.base) return;
            if (sc == S2::close) {
                ig_mark_bound(it->second, static_cast<int>(ar.arg[0]));
                ig_clear_fd(it->second, static_cast<int>(ar.arg[0]));
            } else {
                ig_clear_range(it->second, ar.arg[0], ar.arg[1]);
            }
            return;
        }
        const bool exec = sc == S2::execve || sc == S2::execveat;
        if (!exec && sc != S2::getdents64 && sc != S2::lseek && sc != S2::dup &&
            sc != S2::dup2 && sc != S2::dup3 && sc != S2::fcntl)
            return;
        const ::pid_t tg = host_tgid_of(cur_);
        auto it = ig_regions_.find(tg);
        if (it == ig_regions_.end() || !it->second.base || !it->second.owner) return;
        const std::uint64_t base = it->second.base;
        if (!exec) {
            ig_take_union(k, tg, base, static_cast<int>(ar.arg[0]));
            return;
        }
        for (std::uint32_t i = 0; i < LX_IG_UNIONS; ++i) {
            std::int32_t fd1 = 0;
            if (ig_get(cur_, base + LX_IG_UNION_OFF + i * sizeof(lx_ig_union) + offsetof(lx_ig_union, fd), fd1) && fd1 > 0)
                ig_take_union(k, tg, base, fd1 - 1);
        }
    }

    // A trapped open or dup just made fd `fd` for guest path `gp`: write what
    // it is into the process's fd map. Called with the task still stopped,
    // so its next call sees the entry.
    template <class K>
    void ig_note_fd(K& k, int fd, const std::string& gp) {
        if (!ig_table_ || fd < 0 || fd >= static_cast<int>(LX_IG_FDS)) return;
        const ::pid_t tg = host_tgid_of(cur_);
        auto it = ig_regions_.find(tg);
        if (it == ig_regions_.end() || !it->second.base) return;
        ig_mark_bound(it->second, fd);
        ig_write_fd(it->second.base, fd, ig_entry_for(k, fd, gp, gpid_of(tg)));
    }

    void ig_report() {
        if (!ig_table_) return;
        std::fprintf(stderr, "linuxity in-guest: %llu calls answered in the guest, %llu sites patched\n",
                     static_cast<unsigned long long>(ig_hits()),
                     static_cast<unsigned long long>(ig_patch_count_));
        ig_own_.report_gate();
    }

    [[nodiscard]] bool ig_on() const noexcept {
        return ig_table_ && ig_table_->enabled() && inguest::layout().ok && seccomp_;
    }
    // Calls answered in the guest.
    [[nodiscard]] std::uint64_t ig_hits() const { return ig_table_ ? ig_table_->hits() : 0; }

    // A SIGSEGV/SIGBUS in the blob's guarded copy: resume at its fault
    // return (which makes the call fall back) instead of delivering it.
    [[nodiscard]] bool ig_fixup_fault(::pid_t w) {
#if defined(__x86_64__)
        if (ig_dso_state_ == 1 && ig_fixup_probe(w)) return true;
#endif
        if (ig_regions_.empty()) return false;
        Regs r{};
        if (!Regs::fetch(w, r)) return false;
        auto it = ig_regions_.find(host_tgid_of(w));
        if (it == ig_regions_.end() || !it->second.base) return false;
        const auto& L = inguest::layout();
        const std::uint64_t b = it->second.base;
        if (r.pc() < b + L.guard_start || r.pc() >= b + L.guard_end) return false;
        if (ig_debug()) std::fprintf(stderr, "[fp] %d fault in a guarded copy, falling back\n", w);
        r.set_pc(b + L.fault_ret);
        return r.store(w);
    }

    // exec replaced the image: its region and patches are gone. A vfork
    // parent that shared its memory owns it alone again.
    void ig_forget(::pid_t tg) {
        auto it = ig_regions_.find(tg);
        if (it == ig_regions_.end()) return;
        const inguest::Region gone = std::move(it->second);
        ig_regions_.erase(it);
        std::erase(ig_slot_tgs_[ig_slot(tg)], tg);
        if (gone.shared && gone.parent_tg) ig_unshare(gone.parent_tg);
    }
    // the process is gone (its pid may be reused)
    void ig_reaped(::pid_t tg) {
        ig_forget(tg);
        ig_filtered_.erase(tg);
        if (ig_table_) ig_table_->drop_cwd(tg);
    }
    // fork copies the region, the patched code and the fd map: the child's
    // copy describes the child's fds, which are a copy too. A vfork (or any
    // CLONE_VM) child shares the parent's memory instead, so the map is the
    // parent's and neither may change fds in the guest until the child
    // execs or exits.
    void ig_inherit(::pid_t parent_tg, ::pid_t child_tg) {
        // a seccomp filter is the child's too (and stays through exec)
        if (child_tg != parent_tg && ig_filtered_.count(parent_tg)) ig_filtered_.insert(child_tg);
        auto it = ig_regions_.find(parent_tg);
        if (it == ig_regions_.end() || child_tg == parent_tg) return;
        inguest::Region r = it->second;
        r.hits.clear();
        r.verified = false;
        r.parent_tg = parent_tg;
        r.ev_seen = 0;
        r.privileged = -1;
        const bool shared = it->second.base && ig_shares_memory(child_tg, it->second.base);
        r.shared = shared;
        r.owner = !shared && it->second.base;
        ig_region(child_tg) = std::move(r);
        if (it->second.base) {
            if (shared) {
                // no one changes fds in the guest now; the parent's map stays
                ig_set_owner(child_tg, it->second.base, 0);
            } else {
                // the child's own copy of the proc page names the child
                ig_set_owner(child_tg, it->second.base, child_tg);
                // (a tracer of the parent's is not the child's)
                (void)ig_put(child_tg, ig_proc_field(it->second.base, offsetof(lx_ig_proc, disabled)),
                             std::uint32_t{ig_barred(child_tg) ? 1u : 0u});
                // ...and not yet who it is: its first trapped call says
                (void)ig_put(child_tg, ig_proc_field(it->second.base, offsetof(lx_ig_proc, ids_ok)), std::uint32_t{0});
                ig_region(child_tg).ident = {};
                // nor which fd numbers the supervisor holds anything for:
                // its table is made (from its parent's) at its first call
                (void)ig_put(child_tg, ig_proc_field(it->second.base, offsetof(lx_ig_proc, held_ok)), std::uint32_t{0});
                ig_region(child_tg).held_ok = false;
                // the child's ring is a copy of the parent's: anything the
                // parent logged but we hadn't applied was applied to the
                // parent's table, which the child's table copies at its
                // first call (set_current_pid); start the child's ring empty
                ig_reset_ring(child_tg, it->second.base);
            }
        }
        // a child starts in its parent's directory
        if (ig_table_) ig_table_->copy_cwd(parent_tg, child_tg);
    }

#if defined(__x86_64__)
    // -- libraries rewritten ahead of time (dso_patch.hpp) --------------------

    // The rewritten copy to map in place of host file `host`, or null: it
    // has none, or this guest can't use one.
    [[nodiscard]] const std::string* ig_copy_of(const std::string& host, bool for_current = true) {
        if (!ig_dso_ok()) return nullptr;
        if (for_current && ig_barred(host_tgid_of(cur_))) return nullptr;
        struct ::stat st{};
        if (::stat(host.c_str(), &st) != 0) return nullptr;
        const auto boot = ig_boot_code();
        const dso::Copy* c = ig_dso_.get(host, st, boot);
        if (c && !c->path.empty()) {
            // still there? Someone may have emptied the cache.
            struct ::stat cs{};
            if (::stat(c->path.c_str(), &cs) != 0 || static_cast<std::uint64_t>(cs.st_ino) != c->ino ||
                static_cast<std::uint64_t>(cs.st_dev) != c->dev) {
                ig_dso_.forget_all();
                c = ig_dso_.get(host, st, boot);
            }
        }
        if (!c) return nullptr;
        // the blob then opens it for a loader without asking
        if (ig_table_)
            (void)ig_own_.add_subst(static_cast<std::uint64_t>(st.st_dev), static_cast<std::uint64_t>(st.st_ino),
                                    static_cast<std::int64_t>(st.st_size), static_cast<std::int64_t>(st.st_mtim.tv_sec),
                                    static_cast<std::int64_t>(st.st_mtim.tv_nsec), c->path, c->dev, c->ino);
        return c->path.empty() ? nullptr : &c->path;
    }
    // The current process's host maps, as the guest is to read them: a
    // rewritten copy is the file it was made from (name, device, inode),
    // and what linuxity mapped for itself (the region, a copy's stubs) is
    // memory with no file behind it. The addresses stay: they are taken.
    void ig_guest_maps(std::string& maps) {
        const auto rit = ig_regions_.find(host_tgid_of(cur_));
        const std::uint64_t base = rit != ig_regions_.end() ? rit->second.base : 0;
        if (!base && !ig_dso_.any()) return;
        const std::string& dir = ig_dso_.dir();
        std::string out;
        out.reserve(maps.size());
        std::size_t pos = 0;
        while (pos < maps.size()) {
            std::size_t eol = maps.find('\n', pos);
            if (eol == std::string::npos) eol = maps.size();
            const std::string_view line{maps.data() + pos, eol - pos};
            pos = eol + 1;
            unsigned long long lo = 0, hi = 0, off = 0;
            char perms[8]{};
            int consumed = 0;
            const std::string l{line};
            if (std::sscanf(l.c_str(), "%llx-%llx %7s %llx %n", &lo, &hi, perms, &off, &consumed) < 4) {
                out.append(line).push_back('\n');
                continue;
            }
            const auto anonymous = [&] {
                char head[96];
                std::snprintf(head, sizeof head, "%08llx-%08llx %s 00000000 00:00 0 \n", lo, hi, perms);
                out += head;
            };
            if (base && lo >= base && hi <= base + LX_IG_REGION_SIZE) { anonymous(); continue; }
            const std::size_t slash = line.find(" /");
            const dso::Origin* o = nullptr;
            if (slash != std::string_view::npos && !dir.empty() && line.substr(slash + 1).starts_with(dir)) {
                std::string name{line.substr(slash + 1)};
                if (name.ends_with(" (deleted)")) name.resize(name.size() - 10);
                o = ig_dso_.original(name);
            }
            if (!o) { out.append(line).push_back('\n'); continue; }
            if (off >= ((o->size + 0xfff) & ~0xfffull)) { anonymous(); continue; }   // the stubs, their state
            char head[128];
            const int n = std::snprintf(head, sizeof head, "%08llx-%08llx %s %08llx %02x:%02x %llu ", lo, hi, perms, off,
                                        static_cast<unsigned>(((o->dev >> 8) & 0xfff) | ((o->dev >> 32) & ~0xfffull)),
                                        static_cast<unsigned>((o->dev & 0xff) | ((o->dev >> 12) & ~0xffull)),
                                        static_cast<unsigned long long>(o->ino));
            out.append(head, static_cast<std::size_t>(n));
            if (n < 73) out.append(static_cast<std::size_t>(73 - n), ' ');
            out += o->path;
            out.push_back('\n');
        }
        maps = std::move(out);
    }

    // `st` is the stat of a guest's fd: if the fd is a rewritten copy, the
    // guest is told about the file it asked for.
    void ig_stat_original(struct ::stat& st) const {
        if (!ig_dso_.any() || !S_ISREG(st.st_mode)) return;
        const std::string* o = ig_dso_.original_of(static_cast<std::uint64_t>(st.st_dev),
                                                   static_cast<std::uint64_t>(st.st_ino));
        struct ::stat real{};
        if (o && ::stat(o->c_str(), &real) == 0) st = real;
    }

private:
    dso::Cache ig_dso_;
    int ig_dso_state_{0};   // 0 not asked yet, 1 on, 2 off

    [[nodiscard]] bool ig_dso_ok() {
        if (ig_dso_state_ == 0) {
            const auto& L = inguest::layout();
            // a guest that is really chrooted can't open a file outside its root
            const bool chrooted = !root_.empty() && ::geteuid() == 0;
            const bool ok = inguest::wanted() && L.ok && L.boot_end > L.boot && !chrooted && ig_dso_.usable();
            if (ok) ig_dso_.set_wants([](std::uint32_t nr) { return inguest::handled(abi::decode(kTraceeArch, nr)); });
            ig_dso_state_ = ok ? 1 : 2;
        }
        return ig_dso_state_ == 1;
    }
    [[nodiscard]] static std::span<const unsigned char> ig_boot_code() {
        const auto& L = inguest::layout();
        return inguest::blob().subspan(L.boot, L.boot_end - L.boot);
    }

    // The start-up code's one read of memory that may not be readable (see
    // entry_x86_64.S): make it read a zero.
    [[nodiscard]] bool ig_fixup_probe(::pid_t w) {
        siginfo_t si{};
        if (::ptrace(PTRACE_GETSIGINFO, w, 0, &si) != 0) return false;
        if (reinterpret_cast<std::uint64_t>(si.si_addr) !=
            LX_IG_FIXED_BASE + LX_IG_PROC_OFF + offsetof(lx_ig_proc, ready))
            return false;
        Regs r{};
        if (!Regs::fetch(w, r)) return false;
        const auto b = inguest::blob();
        const auto& L = inguest::layout();
        unsigned char have[16]{};
        if (L.boot_probe + sizeof have > b.size() || !ig_peek(w, r.pc(), have, sizeof have)) return false;
        if (std::memcmp(have, b.data() + L.boot_probe, sizeof have) != 0) return false;
        r.r.r11 = 0;
        r.set_pc(r.pc() + 3);   // mov (%r11),%r11
        return r.store(w);
    }

    // ioctl(-1, LX_IG_ATTACH_CMD, base) from the start-up code: the process
    // has anonymous memory for a region at `base`. Tell it where the table
    // is and fill in its process page and fd map; it maps the rest itself.
    template <class K, class S>
    bool ig_attach(K& k, S& sys, std::uint64_t base) {
        const auto answer = [&](int e) { (void)resume(-static_cast<std::int64_t>(e)); return true; };
        if (base != LX_IG_FIXED_BASE || !ig_table_ || !ig_table_->has_code() || !seccomp_ || !inguest::layout().ok)
            return answer(EBADF);
        struct { std::uint64_t key[2]; char path[sizeof(lx_ig_proc{}.boot_table)]; } boot{};
        const std::string& tpath = ig_table_->path();
        if (tpath.size() >= sizeof boot.path) return answer(EBADF);
        const ::pid_t tg = host_tgid_of(cur_);
        const auto it = ig_regions_.find(tg);
        if (it == ig_regions_.end()) ig_note_cwd_of(k, tg);
        else if (it->second.base || it->second.failed || it->second.shared) return answer(EBADF);
        if (ig_barred(tg)) return answer(EBADF);
        boot.key[0] = inguest::key().k[0];
        boot.key[1] = inguest::key().k[1];
        std::memcpy(boot.path, tpath.data(), tpath.size());
        if (!ig_put(cur_, ig_proc_field(base, offsetof(lx_ig_proc, boot_key)), boot)) return answer(EBADF);
        inguest::Region& reg = ig_region(tg);
        ig_adopt(reg, tg, base, k, sys);
        reg.self = true;
        ig_note_ident(reg, abi::Sysno::ioctl, sys);
        if (ig_debug()) std::fprintf(stderr, "[fp] %d mapped its own region\n", cur_);
        return answer(0);
    }
public:
#endif

private:
    static constexpr std::uint32_t kIgThreshold = 3;
public:
    // Processes that make every call the plain way, with the blob out of it:
    //   * one traced by another guest process (strace, gdb): its tracer is
    //     to see each call it makes, and a call the blob answers is never
    //     made;
    //   * one with a seccomp filter of its own (a sandbox: sshd's, file's,
    //     a browser's): the filter judges the blob's calls too, and kills
    //     for a stat the program never asked for. Kept through fork and
    //     exec, as the kernel keeps the filter.
    // Such a process is not given rewritten libraries at exec either, so
    // it runs the very code it would anywhere.
    [[nodiscard]] bool ig_barred(::pid_t tg) {
        if (ig_filtered_.count(tg)) return true;
        for (const auto& [tid, tr] : gtr_) {
            (void)tr;
            if (host_tgid_of(tid) == tg) return true;
        }
        return false;
    }
    void ig_bar_changed(::pid_t tg) {
        const auto it = ig_regions_.find(tg);
        if (it == ig_regions_.end() || !it->second.base) return;
        (void)ig_put(tg, ig_proc_field(it->second.base, offsetof(lx_ig_proc, disabled)),
                     std::uint32_t{ig_barred(tg) ? 1u : 0u});
    }
    void ig_tracing_changed(::pid_t tg) { ig_bar_changed(tg); }
    std::unordered_set<::pid_t> ig_filtered_;
private:
    static constexpr std::uint32_t kIgMapAfter = 24;
    static constexpr std::size_t kIgMaxSites = 512;
    inguest::Table* ig_table_{nullptr};
    inguest::Table ig_own_;
    std::unordered_map<::pid_t, inguest::Region> ig_regions_;
    // the processes with a region, by the slot their fd events are counted in
    std::array<std::vector<::pid_t>, LX_IG_CWD_SLOTS> ig_slot_tgs_;
    std::array<std::uint32_t, LX_IG_CWD_SLOTS> ig_slot_seen_{};
    [[nodiscard]] static std::size_t ig_slot(::pid_t tg) {
        return static_cast<std::uint32_t>(tg) & (LX_IG_CWD_SLOTS - 1);
    }
    // tg's region, made if it has none
    [[nodiscard]] inguest::Region& ig_region(::pid_t tg) {
        const auto [it, fresh] = ig_regions_.try_emplace(tg);
        if (fresh) ig_slot_tgs_[ig_slot(tg)].push_back(tg);
        return it->second;
    }
    // tg's events are to be looked at again at the next trap
    void ig_look_again(::pid_t tg) {
        ig_evsum_seen_ = ~ig_own_.evsum();
        ig_slot_seen_[ig_slot(tg)] = ~ig_own_.ev_count(tg);
    }
    std::uint64_t ig_patch_count_{0};
    std::vector<std::string> ig_meta_log_, ig_wo_log_;
    std::uint64_t ig_layout_seen_{~0ull}, ig_links_seen_{~0ull}, ig_dirs_seen_{0};
    std::uint64_t ig_cwd_moves_seen_{0};
    std::size_t ig_socks_seen_{~std::size_t{0}};
    std::uint32_t ig_evsum_seen_{0};
    bool ig_off_{true}, ig_live_{false};

    static bool ig_debug() {
        static const bool on = std::getenv("LINUXITY_IG_DEBUG") != nullptr;
        return on;
    }
    bool ig_skip(const char* why, std::uint64_t site) {
        if (ig_debug()) std::fprintf(stderr, "[fp] %d site %#llx: %s\n", cur_,
                                     static_cast<unsigned long long>(site), why);
        return false;
    }

    // -- the per-process page and the fd map, written from here ---------------

    template <class T>
    bool ig_put(::pid_t w, std::uint64_t at, const T& v) {
        ::iovec l{const_cast<T*>(&v), sizeof v}, r{reinterpret_cast<void*>(at), sizeof v};
        return ::process_vm_writev(w, &l, 1, &r, 1, 0) == static_cast<ssize_t>(sizeof v);
    }
    template <class T>
    bool ig_get(::pid_t w, std::uint64_t at, T& v) {
        ::iovec l{&v, sizeof v}, r{reinterpret_cast<void*>(at), sizeof v};
        return ::process_vm_readv(w, &l, 1, &r, 1, 0) == static_cast<ssize_t>(sizeof v);
    }
    static std::uint64_t ig_proc_field(std::uint64_t base, std::size_t off) { return base + LX_IG_PROC_OFF + off; }

    void ig_set_owner(::pid_t w, std::uint64_t base, ::pid_t owner) {
        (void)ig_put(w, ig_proc_field(base, offsetof(lx_ig_proc, owner)), static_cast<std::int32_t>(owner));
    }
    void ig_reset_ring(::pid_t w, std::uint64_t base) {
        std::uint32_t wr = 0;
        if (ig_get(w, ig_proc_field(base, offsetof(lx_ig_proc, ev_wr)), wr))
            (void)ig_put(w, ig_proc_field(base, offsetof(lx_ig_proc, ev_rd)), wr);
    }
    // The child shares the parent's memory if a write through one shows in
    // the other.
    bool ig_shares_memory(::pid_t child, std::uint64_t base) {
        const std::uint64_t at = ig_proc_field(base, offsetof(lx_ig_proc, probe));
        const std::uint64_t token = (static_cast<std::uint64_t>(child) << 32) ^ ++ig_probe_seq_;
        if (!ig_put(cur_, at, token)) return true;   // can't tell: assume shared
        std::uint64_t seen = 0;
        if (!ig_get(child, at, seen)) return true;
        return seen == token;
    }
    std::uint64_t ig_probe_seq_{0};
    std::vector<lx_ig_ev> ig_evs_;               // ig_drain's copy of the ring
    const inguest::Region* ig_draining_{nullptr};
    // A vfork child that shared `tg`'s memory has gone: `tg` owns its map again.
    void ig_unshare(::pid_t tg) {
        auto it = ig_regions_.find(tg);
        if (it == ig_regions_.end() || !it->second.base) return;
        it->second.owner = true;
        ig_set_owner(tg, it->second.base, tg);
        ig_look_again(tg);   // what it logged before it shared
    }
    void ig_note_privileged(inguest::Region& reg, bool priv) {
        if (!reg.base || reg.privileged == (priv ? 1 : 0)) return;
        if (ig_put(cur_, ig_proc_field(reg.base, offsetof(lx_ig_proc, privileged)),
                   static_cast<std::uint32_t>(priv ? 1 : 0)))
            reg.privileged = priv ? 1 : 0;
    }
    // Which fd numbers the dispatcher's table holds anything for, in the
    // process's proc page (lx_ig_proc.held): written whole once the process
    // has a table, then bit by bit as the table changes (ig_fd_held).
    template <class K>
    void ig_seed_held(K& k, inguest::Region& reg, ::pid_t tg) {
        if (!reg.base || !reg.owner) return;
        const std::int32_t gp = gpid_of(tg);
        if (!k.files().has_fd_table(gp)) return;
        struct { std::uint32_t ok, limits; std::uint64_t bits[LX_IG_FDS / 64]; } page{};
        page.ok = 1;
        page.limits = reg.limits;
        // (a number past what the page holds is never plain to the blob)
        k.files().for_each_held_fd_in(gp, [&](int fd) {
            if (fd < 0 || fd >= static_cast<int>(LX_IG_FDS)) return;
            page.bits[static_cast<unsigned>(fd) / 64] |= std::uint64_t{1} << (static_cast<unsigned>(fd) % 64);
        });
        static_assert(offsetof(lx_ig_proc, own_limits) == offsetof(lx_ig_proc, held_ok) + 4 &&
                      offsetof(lx_ig_proc, held) == offsetof(lx_ig_proc, held_ok) + 8);
        if (!ig_put(tg, ig_proc_field(reg.base, offsetof(lx_ig_proc, held_ok)), page)) return;
        std::memcpy(reg.held.data(), page.bits, sizeof page.bits);
        reg.held_ok = true;
    }
    // Which of tg's limits are the dispatcher's to answer (own_limits).
    template <class S>
    void ig_note_limits(::pid_t tg, S& sys) {
        const auto it = ig_regions_.find(tg);
        if (it == ig_regions_.end() || !it->second.base) return;
        const std::uint32_t now = it->second.limits | LX_IG_LIMITS_KNOWN | sys.own_limits_of(gpid_of(tg));
        if (now != it->second.limits && ig_put(tg, ig_proc_field(it->second.base, offsetof(lx_ig_proc, own_limits)), now))
            it->second.limits = now;
    }
    void ig_fd_held(std::int32_t gpid, int fd, bool held) {
        if (ig_regions_.empty()) return;
        const ::pid_t tg = host_tid_of(gpid);
        if (tg <= 0) return;
        if (const auto it = ig_regions_.find(tg); it != ig_regions_.end()) ig_set_held(it->second, tg, fd, held);
    }
    void ig_set_held(inguest::Region& reg, ::pid_t tg, int fd, bool held) {
        if (fd < 0 || fd >= static_cast<int>(LX_IG_FDS) || !reg.held_ok || !reg.base) return;
        const unsigned w = static_cast<unsigned>(fd) / 64;
        const std::uint64_t bit = std::uint64_t{1} << (static_cast<unsigned>(fd) % 64);
        std::uint64_t& word = reg.held[w];
        if (((word & bit) != 0) == held) return;
        word ^= bit;
        if (&reg == ig_draining_) return;   // written once, when the drain is over
        ig_write_held(reg, tg, w);
    }
    void ig_write_held(inguest::Region& reg, ::pid_t tg, std::size_t w) {
        if (!ig_put(tg, ig_proc_field(reg.base, offsetof(lx_ig_proc, held) + w * 8), reg.held[w])) {
            // can't say: the blob then asks about every fd
            reg.held_ok = false;
            (void)ig_put(tg, ig_proc_field(reg.base, offsetof(lx_ig_proc, held_ok)), std::uint32_t{0});
        }
    }
    // Keep the proc page's "who am I" in step with the dispatcher, so the
    // blob can answer getpid and get*id. Called after every trapped call of
    // the process, with the task still stopped: a call that changes an id
    // has changed it by now. A call that moves the process to another user
    // namespace takes the answers away until the next call shows where it
    // landed; in one, another process's write to its id map can change
    // them, so there they are never given out.
    template <class S>
    void ig_note_ident(inguest::Region& reg, abi::Sysno sc, S& sys) {
        if constexpr (requires { sys.caller_ident(); }) {
            std::array<std::uint32_t, 6> now{};
            using S2 = abi::Sysno;
            const bool moving = sc == S2::unshare || sc == S2::setns || sc == S2::execve || sc == S2::execveat;
            if (reg.owner && !moving)
                if (const auto c = sys.caller_ident())
                    now = {1u, static_cast<std::uint32_t>(c->pid), c->uid, c->euid, c->gid, c->egid};
            if (now == reg.ident) return;
            if (ig_put(cur_, ig_proc_field(reg.base, offsetof(lx_ig_proc, ids_ok)), now)) reg.ident = now;
        }
    }

    // Seqlock write of one entry into the current task's memory.
    void ig_write_fd(std::uint64_t base, int fd, lx_ig_fd e) {
        if (fd < 0 || fd >= static_cast<int>(LX_IG_FDS)) return;
        const std::uint64_t at = base + LX_IG_FDMAP_OFF + static_cast<std::uint64_t>(fd) * sizeof(lx_ig_fd);
        std::uint32_t seq = 0;
        if (!ig_get(cur_, at, seq)) return;
        // even: nobody is writing it (the task is stopped, and a blob writer
        // in another thread would be mid-call: then leave the entry to it)
        if (seq & 1) return;
        e.flags |= LX_IG_FD_BYSUP;
#if defined(__x86_64__)
        // One call: the kernel copies the pieces in order, and on this arch
        // another thread sees the stores in the order they were made (odd
        // seq, the entry, even seq).
        std::uint32_t odd = seq + 1, even = seq + 2;
        ::iovec lv[3] = {{&odd, sizeof odd},
                         {reinterpret_cast<char*>(&e) + sizeof e.seq, sizeof e - sizeof e.seq},
                         {&even, sizeof even}};
        ::iovec rv[3] = {{reinterpret_cast<void*>(at), sizeof odd},
                         {reinterpret_cast<void*>(at + sizeof e.seq), sizeof e - sizeof e.seq},
                         {reinterpret_cast<void*>(at), sizeof even}};
        (void)::process_vm_writev(cur_, lv, 3, rv, 3, 0);
#else
        if (!ig_put(cur_, at, seq + 1)) return;
        e.seq = seq + 1;
        ::iovec lb{reinterpret_cast<char*>(&e) + sizeof e.seq, sizeof e - sizeof e.seq};
        ::iovec rb{reinterpret_cast<void*>(at + sizeof e.seq), sizeof e - sizeof e.seq};
        (void)::process_vm_writev(cur_, &lb, 1, &rb, 1, 0);
        (void)ig_put(cur_, at, seq + 2);
#endif
    }
    void ig_clear_fd(inguest::Region& reg, int fd) {
        if (reg.base) ig_write_fd(reg.base, fd, lx_ig_fd{});
    }
    void ig_clear_range(inguest::Region& reg, std::uint64_t lo, std::uint64_t hi) {
        if (!reg.base) return;
        for (std::uint64_t fd = lo; fd <= hi && fd < LX_IG_FDS; ++fd)
            ig_write_fd(reg.base, static_cast<int>(fd), lx_ig_fd{});
    }

    // What fd map entry fd `fd` (bound to guest path `gp`) gets: a host
    // file or dir, and how its listing goes.
    template <class K>
    lx_ig_fd ig_entry_for(K& k, int fd, const std::string& gp, std::int32_t gpid) {
        lx_ig_fd e{};
        auto& fs = k.files();
        if (gp.empty() || gp.size() >= LX_IG_FD_PATH) return e;
        char link[64];
        std::snprintf(link, sizeof link, "/proc/%d/fd/%d", cur_, fd);
        struct ::stat st{};
        if (::stat(link, &st) != 0) return e;
        if (gp[0] != '/' || !(S_ISDIR(st.st_mode) || S_ISREG(st.st_mode)) ||
            fs.classify(gp).realm != kernel::Realm2::host_backed) {
            // Not a host file or dir the blob can answer for. If the name is
            // all the dispatcher keeps for it, the blob can still close and
            // duplicate it.
            if (!fs.fd_only_named_in(gpid, fd)) return e;
            e.kind = LX_IG_FD_NAMED;
            e.len = static_cast<std::uint16_t>(gp.size());
            e.gen = ig_own_.dir_gen();
            e.dev = static_cast<std::uint64_t>(st.st_dev);
            e.ino = static_cast<std::uint64_t>(st.st_ino);
            std::memcpy(e.path, gp.data(), gp.size());
            return e;
        }
        e.kind = LX_IG_FD_HOST;
#if defined(__x86_64__)
        if (S_ISREG(st.st_mode) && ig_dso_.original_of(static_cast<std::uint64_t>(st.st_dev),
                                                      static_cast<std::uint64_t>(st.st_ino)))
            e.flags |= LX_IG_FD_COPY;
#endif
        e.len = static_cast<std::uint16_t>(gp.size());
        // opened in the upper layer: the host path the classify picked
        if (const auto up = fs.upper_path_of(gp); !up.empty()) {
            struct ::stat us{};
            if (::lstat(up.c_str(), &us) == 0 && us.st_dev == st.st_dev && us.st_ino == st.st_ino)
                e.flags |= LX_IG_FD_UPPER;
        }
        if (S_ISDIR(st.st_mode)) {
            e.flags |= LX_IG_FD_DIR;
            // A listing the dispatcher serves (a union being read, a virtual
            // dir): only it may read or seek. An overlay dir not read yet
            // stays undecided (the blob or the dispatcher decides at the
            // first getdents, the dispatcher's open may not have bound its
            // stream yet). A plain bind-mounted dir is the host's own.
            const int ds = fs.dir_state_in(gpid, fd);
            if (ds == 2) e.flags |= LX_IG_FD_STREAM;
            else if (ds == 0 && !fs.is_overlay_path(gp)) e.flags |= LX_IG_FD_NATIVE;
        }
        e.gen = ig_own_.dir_gen();
        e.dev = static_cast<std::uint64_t>(st.st_dev);
        e.ino = static_cast<std::uint64_t>(st.st_ino);
        std::memcpy(e.path, gp.data(), gp.size());
        return e;
    }

    // A trapped getdents or lseek on a dir: the dispatcher is now serving
    // that fd's listing, so the blob must leave it alone.
    template <class K>
    void ig_note_stream(K& k, inguest::Region& reg, int fd) {
        if (fd < 0 || fd >= static_cast<int>(LX_IG_FDS) || !reg.base) return;
        if (k.files().dir_state_in(gpid_of(host_tgid_of(cur_)), fd) != 2) return;
        lx_ig_fd e{};
        const std::uint64_t at = reg.base + LX_IG_FDMAP_OFF + static_cast<std::uint64_t>(fd) * sizeof(lx_ig_fd);
        if (!ig_get(cur_, at, e) || e.kind != LX_IG_FD_HOST || (e.flags & LX_IG_FD_STREAM)) return;
        e.flags = static_cast<std::uint8_t>((e.flags | LX_IG_FD_STREAM) & ~LX_IG_FD_NATIVE);
        ig_write_fd(reg.base, fd, e);
    }

    // The dispatcher just (un)bound fd `fd` itself, at a trap: blob events
    // for it reserved before now are older than that, and must not undo it.
    void ig_mark_bound(inguest::Region& reg, int fd) {
        if (fd < 0 || fd >= static_cast<int>(LX_IG_FDS) || !reg.base) return;
        std::uint32_t wr = 0;
        if (!ig_get(cur_, ig_proc_field(reg.base, offsetof(lx_ig_proc, ev_wr)), wr)) return;
        reg.fd_mark[fd] = wr;
    }

    // Was blob event `idx` for fd `fd` reserved before the dispatcher's own
    // last (un)bind of that fd?
    static bool ig_older(const inguest::Region& reg, int fd, std::uint32_t idx) {
        auto it = reg.fd_mark.find(fd);
        return it != reg.fd_mark.end() && static_cast<std::int32_t>(idx - it->second) < 0;
    }

    // Take fd's merged listing from the blob (see ig_before_call). Close the
    // slot to new users first, let a call already inside finish, then read
    // where it got to. Closed is -(fd+1), not 0: union_alloc takes a 0 slot
    // as free and would rewind it before we read cum.
    template <class K>
    void ig_take_union(K& k, ::pid_t tg, std::uint64_t base, int fd) {
        if (fd < 0 || fd >= static_cast<int>(LX_IG_FDS)) return;
        const std::uint64_t fat = base + LX_IG_FDMAP_OFF + static_cast<std::uint64_t>(fd) * sizeof(lx_ig_fd);
        lx_ig_fd e{};
        if (!ig_get(cur_, fat, e) || (e.seq & 1) || !(e.flags & LX_IG_FD_UNION)) return;
        if (!e.ref || e.ref > LX_IG_UNIONS) return;
        const std::uint64_t ua = base + LX_IG_UNION_OFF + (e.ref - 1) * sizeof(lx_ig_union);
        std::int32_t fd1 = 0;
        if (!ig_get(cur_, ua + offsetof(lx_ig_union, fd), fd1)) return;
        std::uint64_t cum = 0;
        const bool ours = fd1 == fd + 1;
        if (ours) {
            (void)ig_put(cur_, ua + offsetof(lx_ig_union, fd), std::int32_t{-(fd + 1)});
            // a thread mid-call releases the lock within microseconds; a
            // stopped one never will, so don't wait for long
            for (int i = 0; i < 20000; ++i) {
                std::uint32_t lock = 0;
                if (!ig_get(cur_, ua + offsetof(lx_ig_union, lock), lock) || lock == 0) break;
            }
            (void)ig_get(cur_, ua + offsetof(lx_ig_union, cum), cum);
        }
        k.files().seek_dir_in(gpid_of(tg), fd, cum);
        e.flags = static_cast<std::uint8_t>((e.flags | LX_IG_FD_STREAM) & ~LX_IG_FD_UNION);
        e.ref = 0;
        ig_write_fd(base, fd, e);
        if (ours) (void)ig_put(cur_, ua + offsetof(lx_ig_union, fd), std::int32_t{0});
    }

    // Apply process tg's logged fd events to the dispatcher's table. An
    // event names only an fd; what it is now is read from the fd map, which
    // the blob wrote before logging. So order and repeats don't matter.
    template <class K>
    void ig_drain(K& k, ::pid_t tg, inguest::Region& reg) {
        const std::uint64_t pb = reg.base + LX_IG_PROC_OFF;
        static_assert(offsetof(lx_ig_proc, ev_wr) == offsetof(lx_ig_proc, ev_rd) + 4);
        std::array<std::uint32_t, 2> ends{};
        if (!ig_get(tg, pb + offsetof(lx_ig_proc, ev_rd), ends)) return;
        const auto [rd, wr] = ends;
        // All of them in one read (two pieces where the ring wraps); one not
        // finished yet is read again below.
        const std::uint32_t n = std::min<std::uint32_t>(wr - rd, LX_IG_EVENTS);
        const auto slot = [&](std::uint32_t i) {
            return pb + offsetof(lx_ig_proc, ev) + static_cast<std::uint64_t>(i & (LX_IG_EVENTS - 1)) * sizeof(lx_ig_ev);
        };
        if (ig_evs_.size() < n) ig_evs_.resize(n);
        if (n > 0) {
            const std::uint32_t head = std::min<std::uint32_t>(n, LX_IG_EVENTS - (rd & (LX_IG_EVENTS - 1)));
            ::iovec l{ig_evs_.data(), n * sizeof(lx_ig_ev)};
            ::iovec r[2] = {{reinterpret_cast<void*>(slot(rd)), head * sizeof(lx_ig_ev)},
                            {reinterpret_cast<void*>(slot(rd + head)), (n - head) * sizeof(lx_ig_ev)}};
            if (::process_vm_readv(tg, &l, 1, r, head < n ? 2 : 1, 0) != static_cast<ssize_t>(l.iov_len)) return;
        }
        const auto held_before = reg.held;
        ig_draining_ = &reg;
        const std::int32_t g = gpid_of(tg);
        auto& fs = k.files();
        // Replay in reservation order. A slot another thread hasn't finished
        // writing blocks the rest (a later event may be for the same fd);
        // that thread is mid-call in the blob, so wait for it a little.
        std::uint32_t i = rd;
        int spins = 0;
        while (i != wr) {
            if (i - rd >= n) break;
            lx_ig_ev& ev = ig_evs_[i - rd];
            if (ev.seq != i + 1 && !ig_get(tg, slot(i), ev)) break;
            if (ev.seq != i + 1) {
                if (++spins > 20000) break;   // leave it for the next trap
                continue;
            }
            const std::uint32_t idx = i++;
            if (ev.op == LX_IG_EV_NOOP || ev.fd < 0 || ev.fd >= static_cast<int>(LX_IG_FDS)) continue;
            if (ig_older(reg, ev.fd, idx)) continue;   // the dispatcher rebound it since
            if (ev.op == LX_IG_EV_CLOSE) {
                fs.apply_guest_fd(g, ev.fd, nullptr, false);
                continue;
            }
            if (ev.len >= LX_IG_FD_PATH) continue;
            const std::string p(ev.path, ev.len);
            const bool lazy = (ev.flags & LX_IG_FD_DIR) && !(ev.flags & LX_IG_FD_NATIVE);
            // the decision to list natively, for an fd the dispatcher already
            // has bound to this path: drop just its unbuilt stream
            const bool same = fs.path_of_fd_in(g, ev.fd) == p &&
                              (fs.dir_state_in(g, ev.fd) != 0) == lazy;
            if (!same) fs.apply_guest_fd(g, ev.fd, &p, lazy);
        }
        ig_draining_ = nullptr;
        // An fd opened and closed since the last look leaves held[] as it was.
        for (std::size_t w = 0; reg.held_ok && w < reg.held.size(); ++w)
            if (reg.held[w] != held_before[w]) ig_write_held(reg, tg, w);
        if (i != rd) (void)ig_put(tg, pb + offsetof(lx_ig_proc, ev_rd), i);
        if (i != wr) {
            // something unfinished: look again at the next trap
            ig_look_again(tg);
            reg.ev_seen = ~reg.ev_seen;
        }
    }

    template <class K>
    void ig_note_cwd_of(K& k, ::pid_t tg) {
        const std::int32_t g = gpid_of(tg);
        auto& fs = k.files();
        if (fs.cwd_known(g)) ig_own_.set_cwd(tg, fs.cwd_of(g));
        else ig_own_.set_cwd(tg, {});
    }

    // Everything from scratch: mounts, exceptions, dirs.
    template <class K, class S>
    void ig_rebuild(K& k, S& sys) {
        auto& fs = k.files();
        std::vector<inguest::Mount> ms;
        bool describable = true;
        fs.for_each_shared_mount([&](const std::string& prefix, const std::string& base,
                                     const std::string& upper, bool is_virtual, bool ro,
                                     bool moved, std::uint64_t id) {
            if (moved && !is_virtual) describable = false;
            // the handler knows nothing of read-only: it leaves such a mount alone
            ms.push_back({prefix, base, upper, is_virtual || ro, static_cast<std::uint32_t>(id)});
        });
        if (!describable) ms.clear();
        ig_own_.set_mounts(ms);
        ig_own_.clear_exc_begin();
        fs.meta().for_each_path([&](const std::string& p) { ig_own_.add_leaf(p); });
        fs.for_each_whiteout([&](const std::string& p) { ig_own_.add_whiteout(p); });
        fs.links().for_each_path([&](const std::string& p) { ig_own_.add_leaf(p); });
        sys.for_each_sock_placeholder([&](const std::string& p) { ig_own_.add_leaf(p); });
        ig_own_.clear_exc_end();
        ig_meta_log_.clear();
        ig_wo_log_.clear();
        ig_layout_seen_ = fs.layout_version();
        ig_links_seen_ = fs.links().version();
        ig_dirs_seen_ = fs.dirs_version();
        ig_socks_seen_ = sys.sock_placeholder_count();
        const bool off = sys.landlock_active() || sys.fanotify_active() || fs.meta().any_flags() || fs.has_private_mounts() ||
                         fs.any_chroot() || ms.empty() || ig_own_.exc_crowded();
        ig_off_ = off;
        ig_live_ = !off;
        ig_own_.set_enabled(!off);
    }

    // -- mapping a region and patching a site ----------------------------------

    template <class K, class S>
    [[nodiscard]] bool ig_try_patch(const abi::Regs& ar, std::uint64_t pc, K& k, S& sys) {
        if (!ig_on()) return ig_skip("off", pc);
        Task& t = tasks_[cur_];
        if (t.refused) return false;
        const ::pid_t tg = host_tgid_of(cur_);
        if (ig_barred(tg)) return false;
        inguest::Region& reg = ig_region(tg);
        if (reg.failed) return ig_skip("region failed", pc);
        const std::uint64_t site = pc - inguest::kSiteLen;
        if (reg.patched.count(site)) return false;   // patched, or not patchable
        // a stub's own code (an x86 stub's jump back lands on the original
        // syscall, never here, but be sure)
        if (ig_in_own_pages(reg, site)) return false;
        // A short-lived process (the loader's few opens, then exit or exec)
        // would pay more to set up the region than the traps it saves.
        if (!reg.base && ++reg.calls < kIgMapAfter) return false;
        if (++reg.hits[site] < kIgThreshold) return false;
        if (reg.patched.size() >= kIgMaxSites) return ig_skip("too many sites", site);

        // read the site and check it is the exact pattern
        unsigned char code[16]{};
        if (!ig_peek(cur_, site, code, sizeof code)) { reg.hits[site] = 0; return ig_skip("peek", site); }
        bool plain = inguest::site_ok(code, static_cast<std::uint32_t>(ar.nr));
#if defined(__x86_64__)
        if (!plain) {
            const std::uint64_t args[3] = {ar.arg[0], ar.arg[1], ar.arg[2]};
            plain = inguest::site_ok_by_value(code, ar.nr, args, [&](unsigned disp, std::uint64_t& v) {
                return ig_get(cur_, t.regs.sp() + disp, v);
            });
        }
#endif
        if (!plain) {
            reg.hits[site] = 0;
            reg.patched.insert(site);   // never look at it again
            if (ig_debug()) {
                // what stands there, from a little before it
                unsigned char around[24]{};
                (void)ig_peek(cur_, site - 12, around, sizeof around);
                std::fprintf(stderr, "[fp] %d nr=%llu before the syscall at %#llx:", cur_, static_cast<unsigned long long>(ar.nr),
                             static_cast<unsigned long long>(site + inguest::kSiteLen));
                for (const unsigned char c : around) std::fprintf(stderr, " %02x", c);
                std::fputc('\n', stderr);
            }
            return ig_skip("not a plain site", site);
        }
        // A record copied at fork may be stale: a vfork child can exec
        // before its fork event is seen, and its new image has no region.
        if (reg.base && !reg.verified) {
            std::uint64_t magic = 0;
            if (!ig_get(cur_, reg.base, magic) || magic != LX_IG_MAGIC) {
                reg = inguest::Region{};
                reg.hits[site] = kIgThreshold;
            }
            reg.verified = true;
        }
        // a vfork child: its memory is its parent's, leave it alone
        if (reg.shared) return false;
        if (!reg.base && !ig_map_region(reg, tg, k, sys)) return ig_skip("map region", site);
        const std::uint64_t stub = ig_alloc_stub(reg, site);
        if (!stub) {
            reg.patched.insert(site);
            return ig_skip("no stub page in range", site);
        }
        if (!ig_write_stub(reg, stub, site, code)) return ig_skip("write stub", site);
        if (!ig_patch_site(site, stub)) { reg.patched.insert(site); return ig_skip("patch", site); }
        reg.patched.insert(site);
        ++ig_patch_count_;
        if (ig_debug()) std::fprintf(stderr, "[fp] %d patched %#llx -> %#llx\n", cur_,
                                     static_cast<unsigned long long>(site), static_cast<unsigned long long>(stub));
        // run the guest's call again from the patched site
        return ig_restart_at(site);
    }

    // Resume the current task at `at` (a patched site) with the registers it
    // had when its syscall trapped: the moved instruction runs again in the
    // stub, so redoing it is harmless (it only loads the syscall number or
    // a stack slot). The trapped call is skipped.
    bool ig_restart_at(std::uint64_t at) {
        Task& t = tasks_[cur_];
        const Regs entry = t.regs;
        Regs skip = entry;
        skip.skip_call();
        skip.set_ret(-static_cast<std::int64_t>(EINTR));
        if (!store_and_skip(skip)) return true;
        if (!step_to_exit(cur_)) return true;
        Regs back = entry;
        back.set_pc(at);
        back.restore_nr_reg();
        (void)back.store(cur_);
        t.regs = entry;
        sys_done(cur_);
        t.action = Action::none;
        resume_task(cur_);
        return true;
    }

    static bool ig_in_own_pages(const inguest::Region& reg, std::uint64_t at) {
        if (reg.base && at >= reg.base && at < reg.base + LX_IG_REGION_SIZE) return true;
        for (const auto& [page, used] : reg.used) {
            (void)used;
            if (at >= page && at < page + LX_IG_NEAR_SIZE) return true;
        }
        return false;
    }

    static bool ig_peek(::pid_t w, std::uint64_t at, unsigned char* out, std::size_t n) {
        ::iovec l{out, n}, r{reinterpret_cast<void*>(at), n};
        if (::process_vm_readv(w, &l, 1, &r, 1, 0) == static_cast<ssize_t>(n)) return true;
        for (std::size_t off = 0; off < n; off += sizeof(long)) {
            errno = 0;
            const long v = ::ptrace(PTRACE_PEEKTEXT, w, reinterpret_cast<void*>((at + off) & ~7ull), 0);
            if (errno) return false;
            const std::uint64_t base = (at + off) & ~7ull;
            for (int k = 0; k < 8; ++k) {
                const std::uint64_t a = base + static_cast<std::uint64_t>(k);
                if (a >= at && a < at + n) out[a - at] = static_cast<unsigned char>(static_cast<unsigned long>(v) >> (8 * k));
            }
        }
        return true;
    }
    // Writes through ptrace, which can write read-only (text) pages.
    static bool ig_poke(::pid_t w, std::uint64_t at, const unsigned char* src, std::size_t n) {
        std::size_t off = 0;
        while (off < n) {
            const std::uint64_t word = (at + off) & ~7ull;
            errno = 0;
            long v = ::ptrace(PTRACE_PEEKTEXT, w, reinterpret_cast<void*>(word), 0);
            if (errno) return false;
            auto* b = reinterpret_cast<unsigned char*>(&v);
            for (int k = 0; k < 8; ++k) {
                const std::uint64_t a = word + static_cast<std::uint64_t>(k);
                if (a >= at + off && a < at + n) b[k] = src[a - at];
            }
            if (::ptrace(PTRACE_POKETEXT, w, reinterpret_cast<void*>(word), reinterpret_cast<void*>(v)) != 0)
                return false;
            off = (word + 8) - at;
        }
        return true;
    }

    // Map the region into the current task's process: anonymous memory for
    // code, the proc page, the fd map and the stacks, and the table file over
    // its slot. Then seed the fd map from what the dispatcher knows.
    template <class K, class S>
    bool ig_map_region(inguest::Region& reg, ::pid_t tg, K& k, S& sys) {
        using Sn = abi::Sysno;
        const auto blob = inguest::blob();
        const std::string& tpath = ig_table_->path();
        const Regs entry = tasks_[cur_].regs;
        const std::uint64_t spath = (entry.sp() - 1024 - tpath.size() - 1) & ~std::uint64_t{15};
        if (!poke_path(spath, tpath, /*dead_scratch=*/true)) { reg.failed = true; return false; }
        constexpr std::uint64_t kProt = PROT_READ | PROT_WRITE;
        constexpr std::uint64_t kPriv = MAP_PRIVATE | MAP_ANONYMOUS;
        const std::uint64_t sz = LX_IG_REGION_SIZE;
        std::vector<std::int64_t> rets;
        std::uint64_t base = 0;
        bool good = false;
        {
            const std::vector<GuestCall> first = {
                {Sn::mmap, {0, sz, kProt, kPriv, static_cast<std::uint64_t>(-1), 0}},
                {Sn::openat, {static_cast<std::uint64_t>(-100), spath, O_RDWR | O_CLOEXEC, 0, 0, 0}},
            };
            if (!ig_run(first, rets)) return false;
            if (rets.size() < 2 || rets[0] < 0 || rets[1] < 0) {
                if (!rets.empty() && rets[0] >= 0) (void)ig_run1(Sn::munmap, {static_cast<std::uint64_t>(rets[0]), sz, 0, 0, 0, 0});
                if (rets.size() >= 2 && rets[1] >= 0) (void)ig_run1(Sn::close, {static_cast<std::uint64_t>(rets[1]), 0, 0, 0, 0, 0});
                reg.failed = true;
                return false;
            }
            base = static_cast<std::uint64_t>(rets[0]);
            const auto fd = static_cast<std::uint64_t>(rets[1]);
            const std::int64_t m = ig_run1(Sn::mmap, {base + LX_IG_TABLE_OFF, LX_IG_TABLE_SIZE, PROT_READ,
                                                      MAP_SHARED | MAP_FIXED, fd, 0});
            const std::int64_t s = ig_run1(Sn::mmap, {base + LX_IG_STATS_OFF, 0x1000, PROT_READ | PROT_WRITE,
                                                      MAP_SHARED | MAP_FIXED, fd, LX_IG_TABLE_SIZE});
            (void)ig_run1(Sn::close, {fd, 0, 0, 0, 0, 0});
            good = m == static_cast<std::int64_t>(base + LX_IG_TABLE_OFF) &&
                   s == static_cast<std::int64_t>(base + LX_IG_STATS_OFF);
        }
        if (good) {
            ::iovec l{const_cast<unsigned char*>(blob.data()), blob.size()};
            ::iovec r{reinterpret_cast<void*>(base), blob.size()};
            good = ::process_vm_writev(cur_, &l, 1, &r, 1, 0) == static_cast<ssize_t>(blob.size()) ||
                   ig_poke(cur_, base, blob.data(), blob.size());
        }
        if (good) {
            // code r-x; guard pages after the proc page and below the stacks
            good = ig_run1(Sn::mprotect, {base, LX_IG_CODE_MAX, PROT_READ | PROT_EXEC, 0, 0, 0}) == 0 &&
                   ig_run1(Sn::mprotect, {base + LX_IG_PROC_OFF + LX_IG_PROC_SIZE,
                                          LX_IG_FDMAP_OFF - LX_IG_PROC_OFF - LX_IG_PROC_SIZE, PROT_NONE, 0, 0, 0}) == 0 &&
                   ig_run1(Sn::mprotect, {base + LX_IG_STACKS_OFF - 0x1000, 0x1000, PROT_NONE, 0, 0, 0}) == 0;
        }
        if (!good) {
            (void)ig_run1(Sn::munmap, {base, sz, 0, 0, 0, 0});
            reg.failed = true;
            return false;
        }
        ig_adopt(reg, tg, base, k, sys);
        return true;
    }

    // The current task's process has a region at `base`: it is this
    // process's own, and its fd map starts as what the dispatcher knows.
    template <class K, class S>
    void ig_adopt(inguest::Region& reg, ::pid_t tg, std::uint64_t base, K& k, S& sys) {
        reg.base = base;
        reg.verified = true;
        reg.owner = true;
        reg.ev_seen = ig_own_.ev_count(tg);
        ig_set_owner(cur_, base, tg);
        ig_note_privileged(reg, sys.caller_privileged());
        reg.limits = 0;
        ig_note_limits(tg, sys);
        // what the dispatcher already knows of this process's fds
        const std::int32_t gp = gpid_of(tg);
        k.files().for_each_fd_path_in(gp, [&](int fd, const std::string& p) {
            if (fd >= 0 && fd < static_cast<int>(LX_IG_FDS)) ig_write_fd(base, fd, ig_entry_for(k, fd, p, gp));
        });
        ig_seed_held(k, reg, tg);
    }

    // One call in the current task; its raw return.
    std::int64_t ig_run1(abi::Sysno nr, std::array<std::uint64_t, 6> a) {
        std::vector<std::int64_t> rets;
        if (!ig_run({{nr, a}}, rets) || rets.empty()) return -EIO;
        return rets[0];
    }
    // Run calls in the current task and leave it at the entry stop it trapped
    // on, as if nothing happened.
    bool ig_run(const std::vector<GuestCall>& calls, std::vector<std::int64_t>& rets) {
        Task& t = tasks_[cur_];
        const Regs entry = t.regs;
        rets.clear();
        for (const auto& c : calls) {
            Regs r = entry;
            for (int k = 0; k < 6; ++k) {
                std::uint64_t v = c.a[static_cast<std::size_t>(k)];
                if (v >= kStepRet && v < kStepRet + rets.size()) v = static_cast<std::uint64_t>(rets[v - kStepRet]);
                r.set_arg(k, v);
            }
            r.set_nr(encode(kTraceeArch, c.nr));
            if (!r.store(cur_) || !r.commit_nr(cur_)) return false;
            if (!step_to_exit(cur_)) return false;
            Regs after{};
            if (!Regs::fetch(cur_, after)) return false;
            rets.push_back(static_cast<std::int64_t>(after.ret()));
            Regs again = entry;
            again.rewind_to_syscall();
            if (!again.store(cur_)) return false;
            if (!step_to_entry(cur_)) return false;
        }
        (void)entry.store(cur_);
        (void)entry.commit_nr(cur_);
        return true;
    }

    // A stub slot within branch range of `site`, mapping a page if needed.
    std::uint64_t ig_alloc_stub(inguest::Region& reg, std::uint64_t site) {
        using Sn = abi::Sysno;
        for (auto& [page, used] : reg.used)
            if (used < LX_IG_SLOTS && inguest::in_branch_range(site, page) &&
                inguest::in_branch_range(site, page + LX_IG_NEAR_SIZE))
                return page + static_cast<std::uint64_t>(used++) * LX_IG_SLOT_SIZE;
        const std::uint64_t win = site & ~(LX_IG_NEAR_SIZE - 1);
        for (int k = 1; k <= 64; ++k) {
            for (const int sign : {-1, 1}) {
                const std::int64_t delta = sign * static_cast<std::int64_t>(k) * 0x1000000LL;   // 16MB steps
                const std::uint64_t hint = static_cast<std::uint64_t>(static_cast<std::int64_t>(win) + delta);
                if (hint < 0x10000) continue;
                const std::int64_t got = ig_run1(Sn::mmap, {hint, LX_IG_NEAR_SIZE, PROT_READ | PROT_WRITE,
                                                            MAP_PRIVATE | MAP_ANONYMOUS | 0x100000 /*FIXED_NOREPLACE*/,
                                                            static_cast<std::uint64_t>(-1), 0});
                if (got < 0 && got >= -4095) continue;
                const auto page = static_cast<std::uint64_t>(got);
                if (!inguest::in_branch_range(site, page) ||
                    !inguest::in_branch_range(site, page + LX_IG_NEAR_SIZE)) {
                    (void)ig_run1(Sn::munmap, {page, LX_IG_NEAR_SIZE, 0, 0, 0, 0});
                    continue;
                }
                reg.near[win] = page;
                reg.used[page] = 1;
                return page;
            }
        }
        return 0;
    }

    bool ig_write_stub(inguest::Region& reg, std::uint64_t stub, std::uint64_t site, const unsigned char* code) {
        using Sn = abi::Sysno;
        const auto s = inguest::make_stub(stub, reg.base + inguest::layout().common, code, site);
        if (s.size() > LX_IG_SLOT_SIZE) return false;
        if (!ig_poke(cur_, stub, s.data(), s.size())) return false;
        const std::uint64_t page = stub & ~(LX_IG_NEAR_SIZE - 1);
        if (!reg.near_rx.count(page)) {
            if (ig_run1(Sn::mprotect, {page, LX_IG_NEAR_SIZE, PROT_READ | PROT_EXEC, 0, 0, 0}) != 0) return false;
            reg.near_rx.insert(page);
        }
#if defined(__aarch64__)
        // new code in a page another thread may run: make it visible
        (void)ig_run1(Sn::membarrier, {1u << 3 /*PRIVATE_EXPEDITED_SYNC_CORE*/, 0, 0, 0, 0, 0});
#endif
        return true;
    }

    // Replace the site's moved instruction with a jump to the stub. With
    // other threads in the process, only as part of one aligned 8-byte
    // write, so none can run half of the old and half of the new.
    bool ig_patch_site(std::uint64_t site, std::uint64_t stub) {
        const ::pid_t tg = host_tgid_of(cur_);
        std::size_t threads = 0;
        for (const auto& [tid, task] : tasks_) {
            (void)task;
            if (host_tgid_of(tid) == tg && ++threads > 1) break;
        }
        const auto j = inguest::make_jump(site, stub);
#if defined(__x86_64__)
        if (threads > 1 && (site & 7) + j.size() > 8) return false;
        return ig_poke(cur_, site, j.data(), j.size());
#else
        (void)threads;   // one aligned word: atomic for any number of threads
        if (!ig_poke(cur_, site, j.data(), j.size())) return false;
        (void)ig_run1(abi::Sysno::membarrier, {1u << 3, 0, 0, 0, 0, 0});
        return true;
#endif
    }
