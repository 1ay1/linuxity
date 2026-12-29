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
        ig_own_.reserve();
        ig_own_.set_fork_ok(!sys.processes_limited());
        // (no arguments: EINVAL from a kernel that has the call)
        ig_own_.set_thread_ok(!sys.processes_limited() && !host_filters() && ::syscall(435 /*clone3*/, nullptr, 0) == -1 && errno == EINVAL);
        if (!host_pids_) ig_own_.set_pid_top(static_cast<std::uint32_t>(next_gpid_ - 1));
        ig_own_.set_tty_requests(static_cast<std::uint32_t>(abi::wire::bits(abi::wire::Ioctl::tcgets)),
                                 static_cast<std::uint32_t>(abi::wire::bits(abi::wire::Ioctl::tcgets2)),
                                 static_cast<std::uint32_t>(abi::wire::bits(abi::wire::Ioctl::tiocgwinsz)));
        auto& fs = k.files();
        // (a name of another mount namespace's may be another directory here)
        fs.set_on_clean_dir([this, &fs](std::string_view d, bool in_upper) {
            if (ig_live_ && fs.current_mnt_ns() == 0) ig_own_.add_dir(d, in_upper);
        });
        fs.set_on_fd_change([this](std::int32_t pid, int fd, bool held) { ig_fd_held(pid, fd, held); });
        fs.set_whiteout_log(&ig_wo_log_);
        fs.meta().set_change_log(&ig_meta_log_);
        fs.links().set_change_log(&ig_link_log_);
        fs.set_on_move([this](std::string_view from, std::string_view to) { ig_own_.move_cwds(from, to); });
        ig_on_name_ = [&sys](const std::string& from, const std::string& to, bool moved) {
            if (moved) sys.note_moved(from, to, /*all=*/false, /*image_too=*/false);   // (nor does the blob move what the image has)
            else sys.note_linked(from, to);
        };
        ig_rebuild(k, sys);
    }

    // Bring the table up to date with everything that changed since the
    // last trap. Cheap when nothing did.
    template <class K, class S>
    void ig_sync(K& k, S& sys) {
        if (!ig_table_) return;
        if (ig_cpu_news_ != colo_.news()) {
            ig_cpu_news_ = colo_.news();
            ig_own_.set_cpus(k.machine().ncpu, colo_.everyones());
        }
        auto& fs = k.files();
        const char* const why = ig_off_why(fs, sys, false);
        const bool off = why != nullptr;
        ig_own_.set_off_op(kIgOpFutimens, fs.meta().any_flags());
        const bool resumed = !off && ig_off_;
        if (off && !ig_off_) {
            ig_off_ = true;
            ig_why_ = why;
            ig_own_.set_enabled(false);
            ig_live_ = false;
        }
        if (off) { ig_meta_log_.clear(); ig_wo_log_.clear(); ig_link_log_.clear(); return; }
        // (nothing was kept up while it was off: a file removed under a
        // fanotify watch was there again once the watch was gone)
        // (a name that ceased to be one of several is still left to the
        // dispatcher; when there are many of those, start over)
        if (resumed || fs.links().gone() - ig_links_gone_ > LX_IG_EXC_SLOTS / 8 ||
            sys.sock_placeholders_version() != ig_socks_seen_ || ig_own_.own_stale() ||
            (fs.layout_version() != ig_layout_seen_ && !ig_mounts_same(fs))) {
            ig_rebuild(k, sys);
            return;
        }
        ig_mounts_changed(fs);
        for (const auto& p : ig_link_log_) ig_own_.add_leaf(p);
        ig_link_log_.clear();
        if (ig_meta_log_.empty() && ig_wo_log_.empty() && fs.dirs_version() == ig_dirs_seen_) return;
        const auto here = ig_as_everyone(fs);
        for (const auto& p : ig_meta_log_) ig_note_record(fs, p);
        for (const auto& p : ig_wo_log_) {
            if (fs.is_whiteout(p)) ig_own_.add_whiteout(p);
            else if (!ig_flagged_.count(p)) ig_own_.drop_whiteout(p);
        }
        // (a chmod or chown of a directory changes who may walk it)
        if (!ig_wo_log_.empty() || !ig_meta_log_.empty() || fs.dirs_version() != ig_dirs_seen_) {
            ig_own_.bump_dirs();
            ig_dirs_seen_ = fs.dirs_version();
        }
        ig_meta_log_.clear();
        ig_wo_log_.clear();
    }

    // Put on record what the blob made, removed and renamed (lx_ig_name): a
    // new file's owner and mode, that a removed one's record is gone, and
    // whose is another's now.
    template <class K>
    void ig_take_names(K& k) {
        if (!ig_table_ || !ig_own_.names_waiting()) return;
        auto& fs = k.files();
        const kernel::MetaStore::Batch batch{fs.meta()};
        bool renamed = false;
        ig_own_.take_names([&](const lx_ig_name& m, const lx_ig_name* other, bool sure) {
            const std::string p(m.path, m.len), to = other ? std::string(other->path, other->len) : std::string{};
            const bool made = m.op == LX_IG_NAME_MADE, moved = m.op == LX_IG_NAME_FROM;
            if (!sure) {   // killed over it: is it there?
                const auto there = [&](const std::string& at, struct ::stat& st) {
                    const auto pc = fs.classify(at, /*for_write=*/false, /*follow=*/false);
                    return !pc.host_path.empty() && ::lstat(pc.host_path.c_str(), &st) == 0;
                };
                struct ::stat st{}, ts{};
                if (other) {
                    if (!there(to, ts) || ts.st_ino != other->ino || ts.st_dev != other->dev || there(p, st) == moved) return;
                } else if (there(p, st) != made) {
                    return;
                }
            }
            const std::size_t logged = ig_meta_log_.size();
            if (other) {
                ig_on_name_(p, to, moved);
                if (moved) {
                    ig_moves_.push_back({p, to, other->dev, other->ino});
                    renamed = true;
                }
            } else {
                fs.meta().forget(p);
                if (m.op == LX_IG_NAME_NODIR) renamed = true;
                if (made && (m.uid || m.gid)) fs.meta().set_owner(p, m.uid, m.gid);
                if (made && m.mode != LX_IG_OWN_HOST_MODE) fs.meta().set_mode(p, m.mode);
            }
            if (!ig_live_) return;
            ig_note_record(fs, p);
            if (other) ig_note_record(fs, to);
            // (in the table now; and it changes nobody's way to anywhere)
            if (ig_meta_log_.size() > logged) ig_meta_log_.resize(logged);
        });
        if (renamed) fs.name_moved();
    }
    // The fds open on a file the blob renamed have its new name. By now their
    // tables have what was opened before that, and since: one opened by the
    // old name after it is another file, so the inode tells.
    template <class K>
    void ig_move_fds(K& k) {
        for (const IgMove& m : std::exchange(ig_moves_, {}))
            k.files().move_fds(m.from, m.to, [&](std::int32_t pid, int fd) {
                const ::pid_t host = host_tid_of(pid);
                struct ::stat st{};
                return host > 0 && ::stat(("/proc/" + std::to_string(host) + "/fd/" + std::to_string(fd)).c_str(), &st) == 0 &&
                       st.st_ino == m.ino && st.st_dev == m.dev;
            });
    }
    struct IgMove { std::string from, to; std::uint64_t dev, ino; };
    std::vector<IgMove> ig_moves_;
    std::function<void(const std::string&, const std::string&, bool)> ig_on_name_;

    // Before the dispatcher looks at a trapped call: apply the fd changes
    // the blob made, in any process, so the dispatcher's fd tables are as
    // current as the processes' real ones. Cheap when there are none, and
    // otherwise only the processes in a slot that counted one are looked at
    // (walking every region for each event was most of the supervisor's own
    // time with 1500 processes).
    template <class K>
    void ig_before_dispatch(K& k) {
        if (!ig_table_) return;
        const auto here = ig_as_everyone(k.files());
        ig_take_names(k);
        if (ig_mailed_n_) ig_mail_read(host_tgid_of(cur_));
        const std::uint32_t sum = ig_own_.evsum();
        if (sum == ig_evsum_seen_) { if (!ig_moves_.empty()) ig_move_fds(k); return; }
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
        if (!ig_moves_.empty()) ig_move_fds(k);
    }
    // Task w, which has shared memory now, stops as it exits.
    void ig_exit_told(::pid_t w) {
        const auto it = ig_regions_.find(host_tgid_of(w));
        if (it != ig_regions_.end() && it->second.base)
            (void)ig_put(w, ig_proc_field(it->second.base, offsetof(lx_ig_proc, exit_told)), std::uint32_t{1});
    }

    // The current task trapped on a handled syscall. Count the site; at the
    // threshold, map the region (once per process) and patch the site, then
    // run the call again down the new route. True when it did that (the
    // call is handled, don't dispatch it); false to dispatch as usual.
    template <class K, class S>
    [[nodiscard]] bool ig_maybe_patch(const abi::Regs& ar, std::uint64_t pc, K& k, S& sys) {
        if (!ig_table_) return false;
        const auto here = ig_as_everyone(k.files());   // (who gets a region is one of them)
        ig_sync(k, sys);
        const abi::Sysno sc = abi::decode(kTraceeArch, ar.nr);
        tasks_[cur_].loader_open = false;
        // a rewritten library's start-up code has mapped a region
        if (sc == abi::Sysno::ioctl && static_cast<std::uint32_t>(ar.arg[1]) == LX_IG_ATTACH_CMD &&
            static_cast<std::int32_t>(ar.arg[0]) == -1)
            return ig_attach(k, sys, ar.arg[2]);
        // the blob's wait returned a process the shared map had no room for
        if (sc == abi::Sysno::ioctl && static_cast<std::uint32_t>(ar.arg[1]) == LX_IG_PID_CMD &&
            static_cast<std::int32_t>(ar.arg[0]) == -1) {
            (void)resume(gpid_of(static_cast<::pid_t>(static_cast<std::int32_t>(ar.arg[2]))));
            return true;
        }
        // the blob's logs were full; they have been read by now (ig_before_dispatch)
        if (sc == abi::Sysno::ioctl && static_cast<std::uint32_t>(ar.arg[1]) == LX_IG_FLUSH_CMD &&
            static_cast<std::int32_t>(ar.arg[0]) == -1) {
            (void)resume(0);
            return true;
        }
        if (!inguest::handled(sc)) return false;
        // (a call made in place of an io_uring_enter: the site is that call's)
        if (!tasks_[cur_].uring.empty()) return false;
        const ::pid_t tg = host_tgid_of(cur_);
        auto it = ig_regions_.find(tg);
        if (it == ig_regions_.end()) ig_note_cwd_of(k, tg);
        else ig_note_privileged(it->second, sys.caller_privileged());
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
        // (With no filter, or with flags where there are none, it fails, and
        // is there to: libseccomp asks so as it starts what there is, in GIMP,
        // whose plug-ins were all barred for it.)
        const bool strict = sc == S2::seccomp ? ar.arg[0] == 0 && !ar.arg[1] && !ar.arg[2] : ar.arg[1] == 1;
        if ((sc == S2::seccomp && (strict || (ar.arg[0] == 1 && ar.arg[2]))) ||
            (sc == S2::prctl && ar.arg[0] == 22 /*PR_SET_SECCOMP*/ && (strict || ar.arg[2])))
            if (ig_filtered_.insert(tg).second) ig_bar_changed(tg);
        ig_note_uts(sys, sc == S2::sethostname || sc == S2::setdomainname);
        if (sc == S2::setns || (sc == S2::unshare && (ar.arg[0] & 0x7e020080 /*any CLONE_NEW...*/))) {
            ig_ns_used_ = true;
            ig_set_apart(tg);
        }
        // (and whoever has its root and cwd in common with the caller)
        if (sc == S2::chroot)
            k.files().for_each_chrooted([&](std::int32_t pid) {
                if (const ::pid_t h = host_tid_of(pid); h > 0) ig_set_apart(host_tgid_of(h));
            });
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
        // (an exec's page goes with its image, or stays as it is)
        if (sc == S2::execve || sc == S2::execveat) return;
        ig_note_ident(it->second, sc, sys);
        // (PR_SET_MM may name another file as the program)
        if (sc == S2::chroot || (sc == S2::prctl && ar.arg[0] == 35 /*PR_SET_MM*/))
            (void)ig_put(cur_, ig_proc_field(it->second.base, offsetof(lx_ig_proc, exe_len)), std::uint32_t{0});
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
        std::array<std::int32_t, LX_IG_UNIONS> fds{};
        std::array<::iovec, LX_IG_UNIONS> at{};
        for (std::uint32_t i = 0; i < LX_IG_UNIONS; ++i)
            at[i] = {reinterpret_cast<void*>(base + LX_IG_UNION_OFF + i * sizeof(lx_ig_union) + offsetof(lx_ig_union, fd)),
                     sizeof fds[i]};
        ::iovec l{fds.data(), sizeof fds};
        if (::process_vm_readv(cur_, &l, 1, at.data(), at.size(), 0) != static_cast<::ssize_t>(sizeof fds)) return;
        for (const std::int32_t fd1 : fds)
            if (fd1 > 0) ig_take_union(k, tg, base, fd1 - 1);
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
        ig_note_at(it->second, fd, ig_write_fd(it->second.base, fd, ig_entry_for(k, fd, gp, gpid_of(tg))));
    }

    void ig_report() {
        if (!ig_table_) return;
        std::fprintf(stderr, "linuxity in-guest: %llu calls answered in the guest, %llu sites patched\n",
                     static_cast<unsigned long long>(ig_hits()),
                     static_cast<unsigned long long>(ig_patch_count_));
        if (ig_why_) std::fprintf(stderr, "linuxity in-guest: %s because of %s\n", ig_off_ ? "off" : "was off", ig_why_);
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
        if (ig_dso_state_ == 1 && ig_fixup_probe(w)) return true;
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

    // tg's region and patches are gone.
    void ig_forget(::pid_t tg) {
        ig_no_wait_.erase(tg);
        auto it = ig_regions_.find(tg);
        if (it == ig_regions_.end()) return;
        const inguest::Region gone = std::move(it->second);
        if (gone.mail) --ig_mailed_n_;
        ig_regions_.erase(it);
        std::erase(ig_slot_tgs_[ig_slot(tg)], tg);
    }
    // exec replaced tg's image
    void ig_execed(::pid_t tg) {
        ig_forget(tg);
        ig_left(tg);
    }
    // the process is gone (its pid may be reused)
    void ig_reaped(::pid_t tg) {
        ig_execed(tg);
        ig_filtered_.erase(tg);
        ig_apart_.erase(tg);
        if (ig_table_) ig_table_->drop_cwd(tg);
    }

    // -- processes in one memory (vfork, CLONE_VM without CLONE_THREAD) -------
    // Kept whether or not there is a region in it: the blob takes the process
    // page's word for who it runs as.
    [[nodiscard]] bool ig_vm_shared(::pid_t tg) const { return ig_vm_of_.count(tg) || ig_vm_in_.count(tg); }
    void ig_vm_lent(::pid_t parent_tg, ::pid_t child_tg) {
        const auto p = ig_vm_of_.find(parent_tg);
        const ::pid_t whose = p == ig_vm_of_.end() ? parent_tg : p->second;
        ig_vm_of_[child_tg] = whose;
        if (whose) ++ig_vm_in_[whose];
    }
    // tg is out of the memory it was in. The last one to leave another's
    // hands it back; one that leaves its own to others leaves it to nobody.
    void ig_left(::pid_t tg) {
        if (const auto it = ig_vm_of_.find(tg); it != ig_vm_of_.end()) {
            const ::pid_t whose = it->second;
            ig_vm_of_.erase(it);
            if (const auto n = ig_vm_in_.find(whose); n != ig_vm_in_.end() && --n->second == 0) {
                ig_vm_in_.erase(n);
                ig_unshare(whose);
            }
        }
        if (ig_vm_in_.erase(tg))
            for (auto& [who, whose] : ig_vm_of_)
                if (whose == tg) whose = 0;
    }
    std::unordered_map<::pid_t, ::pid_t> ig_vm_of_;        // who is in whose (0: its owner has left)
    std::unordered_map<::pid_t, std::uint32_t> ig_vm_in_;  // whose has how many others in it

    // -- signals that hit the blob in the middle of a call --------------------
    // w stopped with `sig` on its way in. If it has one of the blob's stacks
    // (struct lx_ig_crit), block everything there, queue the signal
    // again and let it finish: true, and w is to run on without it.
    [[nodiscard]] bool ig_hold_signal(::pid_t w, int sig) {
        if (ig_regions_.empty()) return false;
        switch (sig) {   // not blocked there: a fault, or nothing a handler sees
            case SIGKILL: case SIGSTOP: case SIGSEGV: case SIGBUS: case SIGILL:
            case SIGFPE: case SIGTRAP: case SIGSYS: return false;
            default: break;
        }
        const ::pid_t tg = host_tgid_of(w);
        const auto it = ig_regions_.find(tg);
        Regs r{};
        if (it == ig_regions_.end() || !it->second.base || !Regs::fetch(w, r)) return false;
        const std::uint64_t base = it->second.base;
        // (an empty stack's pointer is its end)
        const std::uint64_t in = r.sp() - 1 - (base + LX_IG_STACKS_OFF);
        const bool on = in < LX_IG_STACKS * LX_IG_STACK_SIZE;
        if (!on && r.pc() - base >= LX_IG_CODE_MAX) return false;
        // In its vfork: before the call, or the child, or back in the parent?
        const auto& L = inguest::layout();
        const std::uint64_t pc = r.pc() - base;
        const auto ret = static_cast<std::int64_t>(r.ret());
        const bool forking = pc >= L.fork_start && pc < L.fork_end;
        const bool before = forking && (pc < L.fork_done || (pc == L.fork_done && ret <= -512 && ret >= -516));
        if (forking && !before && pc < L.fork_parent && ret == 0) return false;   // the child holds nothing
        std::array<lx_ig_crit, LX_IG_STACKS> all_of{};
        const std::uint64_t at = ig_proc_field(base, offsetof(lx_ig_proc, crit));
        siginfo_t si{};
        if (!ig_get(w, at, all_of)) return false;
        // on it, or about to be or just off it: its frame is a little up the
        // thread's own stack (one LENT is its parent's, for a child on that
        // same stack)
        std::size_t n = on ? in / LX_IG_STACK_SIZE : 0;
        if (!on) while (n < all_of.size() && (!all_of[n].frame || all_of[n].frame - r.sp() >= 0x1000 ||
                                              (!forking && (all_of[n].frame & LX_IG_LENT)))) ++n;
        if (n == all_of.size() || ::ptrace(PTRACE_GETSIGINFO, w, 0, &si) != 0) return false;
        lx_ig_crit& c = all_of[n];
        // A stop that a SIGCONT has caught up with is void, and queueing it
        // again would undo the SIGCONT.
        if ((sig == SIGTSTP || sig == SIGTTIN || sig == SIGTTOU) && cont_pending(w)) return true;
        constexpr auto bit = [](int s) { return std::uint64_t{1} << (s - 1); };
        const std::uint64_t all = ~(bit(SIGKILL) | bit(SIGSTOP) | bit(SIGSEGV) | bit(SIGBUS) | bit(SIGILL) |
                                    bit(SIGFPE) | bit(SIGTRAP));
        std::uint64_t mask = 0;
        const auto size = reinterpret_cast<void*>(sizeof mask);
        if (::ptrace(PTRACE_GETSIGMASK, w, size, &mask) != 0) return false;
        if (!(c.frame & LX_IG_HELD)) {
            c.frame |= LX_IG_HELD;
            c.mask = mask;
            if (!ig_put(w, at + n * sizeof c, c)) return false;
        }
        if (::ptrace(PTRACE_SETSIGMASK, w, size, &all) != 0) return false;
        // Only a code of ours is ours to queue; what the signal said goes
        // back in when it is delivered.
        siginfo_t again{};
        again.si_signo = sig;
        again.si_code = SI_QUEUE;
        again.si_value.sival_int = kLateMark;
        if (::syscall(SYS_rt_tgsigqueueinfo, tg, w, sig, &again) != 0) {
            (void)::ptrace(PTRACE_SETSIGMASK, w, size, &mask);
            return false;
        }
        ig_late_[w].push_back(si);
        if (before) {   // the child would start with all of it blocked: the call is given up
            r.set_pc(base + L.fork_done);
            r.set_ret(LX_IG_FALLBACK);
            r.skip_call();
            (void)r.store(w);
        }
        if (ig_debug()) std::fprintf(stderr, "[fp] %d signal %d held back\n", w, sig);
        return true;
    }
    // w stopped with `sig`, and some it was to get wait their turn: the first
    // of that number is the one it gets now, with what it said.
    void ig_late_signal(::pid_t w, int sig) {
        const auto it = ig_late_.find(w);
        if (it == ig_late_.end()) return;
        auto& q = it->second;
        siginfo_t si{};
        const auto first = std::find_if(q.begin(), q.end(), [&](const siginfo_t& s) { return s.si_signo == sig; });
        if (first == q.end() || ::ptrace(PTRACE_GETSIGINFO, w, 0, &si) != 0) return;
        const siginfo_t was = *first;
        q.erase(first);
        // Not ours: it was queued meanwhile. A realtime one goes behind; any
        // other took the place of ours, of which the kernel keeps one.
        const bool ours = si.si_code == SI_QUEUE && si.si_value.sival_int == kLateMark;
        if (!ours && sig >= 32) q.push_back(si);
        if (q.empty()) ig_late_.erase(it);
        (void)::ptrace(PTRACE_SETSIGINFO, w, 0, &was);
    }
    [[nodiscard]] static bool cont_pending(::pid_t w) {
        char path[40], line[256];
        std::snprintf(path, sizeof path, "/proc/%d/status", static_cast<int>(w));
        std::FILE* f = host::fopen_cloexec(path, "r");
        if (!f) return false;
        unsigned long long own = 0, shared = 0;
        while (std::fgets(line, sizeof line, f))
            if (std::sscanf(line, "SigPnd: %llx", &own) != 1 && std::sscanf(line, "ShdPnd: %llx", &shared) == 1) break;
        std::fclose(f);
        return ((own | shared) >> (SIGCONT - 1)) & 1;
    }
    static constexpr int kLateMark = 0x4c58eb20;
    std::unordered_map<::pid_t, std::vector<siginfo_t>> ig_late_;   // held back, by host tid, in order

    // fork copies the region, the patched code and the fd map: the child's
    // copy describes the child's fds, which are a copy too. A vfork (or any
    // CLONE_VM) child shares the parent's memory instead, so the map is the
    // parent's and neither may change fds in the guest until the child
    // execs or exits.
    void ig_inherit(::pid_t parent_tg, ::pid_t child_tg, bool shared, bool new_ns = false) {
        if (new_ns) ig_ns_used_ = true;
        // a seccomp filter is the child's too (and stays through exec)
        if (child_tg != parent_tg && ig_filtered_.count(parent_tg)) ig_filtered_.insert(child_tg);
        if (child_tg != parent_tg && (new_ns || ig_apart_.count(parent_tg))) ig_apart_.insert(child_tg);
        if (shared && child_tg != parent_tg) ig_vm_lent(parent_tg, child_tg);
        auto it = ig_regions_.find(parent_tg);
        if (it == ig_regions_.end() || child_tg == parent_tg) return;
        inguest::Region r = it->second;
        if (r.mail) ++ig_mailed_n_;
        r.hits.clear();
        r.verified = false;
        r.ev_seen = 0;
        r.privileged = -1;
        r.shared = shared && it->second.base;
        r.owner = !shared && it->second.base;
        if (shared) {
            // the page stays the parent's: nothing of the child goes there
            r.ident = {};
            r.held_ok = false;
        }
        ig_region(child_tg) = std::move(r);
        if (it->second.base) {
            if (shared) {
                // no one changes fds in the guest now; the parent's map stays
                ig_set_owner(child_tg, it->second.base, 0);
                if (ig_apart_.count(child_tg)) ig_bar_changed(child_tg);
            } else {
                // The child's own copy of the process page is about the child,
                // all of it told in one go. (Barred: a tracer of the parent's
                // is not the child's. The stacks are free: whoever was on one
                // is a thread the child hasn't got.)
                const struct { std::uint32_t disabled, pad; std::int32_t owner; } top{ig_barred(child_tg) ? 1u : 0u, 0, child_tg};
                const std::array<lx_ig_crit, LX_IG_STACKS> stacks{};
                static_assert(offsetof(lx_ig_proc, owner) == offsetof(lx_ig_proc, disabled) + 8);
                // It is who its parent was, by a pid of its own. In a pid
                // namespace, its first trapped call says instead.
                auto who = it->second.ident;
                if (who[0] && !ig_apart_.count(child_tg) && static_cast<std::int32_t>(who[1]) == gpid_of(parent_tg))
                    who[1] = static_cast<std::uint32_t>(gpid_of(child_tg));
                else
                    who = {};
                // Which fd numbers the supervisor holds something for is a copy
                // of what its parent's page said when it forked, and right for
                // the child: what the parent had done to its fds and not been
                // looked at yet is in the fd map, which the blob goes by first,
                // or shows as held still. (Its table is made, from its parent's,
                // at its first call, and the page then written from that.)
                const std::uint32_t held_ok = it->second.held_ok ? 1 : 0;
                // the child's ring is a copy of the parent's: anything the
                // parent logged but we hadn't applied was applied to the
                // parent's table, which the child's table copies at its
                // first call (set_current_pid); start the child's ring empty,
                // from where its copy ends
                std::uint32_t ev_rd = 0;
                (void)ig_get(child_tg, ig_proc_field(it->second.base, offsetof(lx_ig_proc, ev_wr)), ev_rd);
                const std::uint64_t pb = ig_proc_field(it->second.base, 0);
                const auto src = [](const auto& v) { return ::iovec{const_cast<void*>(static_cast<const void*>(&v)), sizeof v}; };
                const auto dst = [pb](std::size_t off, std::size_t n) { return ::iovec{reinterpret_cast<void*>(pb + off), n}; };
                const ::iovec from[] = {src(top), src(who), src(held_ok), src(ev_rd), src(stacks)};
                const ::iovec to[] = {dst(offsetof(lx_ig_proc, disabled), sizeof top),
                                      dst(offsetof(lx_ig_proc, ids_ok), sizeof who), dst(offsetof(lx_ig_proc, held_ok), sizeof held_ok),
                                      dst(offsetof(lx_ig_proc, ev_rd), sizeof ev_rd), dst(offsetof(lx_ig_proc, crit), sizeof stacks)};
                const bool told = ::process_vm_writev(child_tg, from, std::size(from), to, std::size(to), 0) ==
                                  static_cast<::ssize_t>(sizeof top + sizeof who + sizeof held_ok + sizeof ev_rd + sizeof stacks);
                ig_region(child_tg).ident = told ? who : decltype(who){};
                ig_region(child_tg).held_ok = false;
            }
        }
        // a child starts in its parent's directory
        if (ig_table_) ig_table_->copy_cwd(parent_tg, child_tg);
    }

    // -- libraries rewritten ahead of time (dso_patch.hpp) --------------------

    // The rewritten copy to map in place of host file `host`, or null: it
    // has none, or this guest can't use one.
    [[nodiscard]] const std::string* ig_copy_of(const std::string& host, bool for_current = true) {
        if (!ig_dso_ok()) return nullptr;
        if (for_current && ig_barred(host_tgid_of(cur_))) return nullptr;
        struct ::stat st{};
        if (kernel::StatOnce::stat(host, st) != 0) return nullptr;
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
                                    static_cast<std::int64_t>(st.st_mtim.tv_nsec), c->path, c->dev, c->ino, host);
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
        std::string_view last;
        const dso::Origin* o = nullptr;
        std::size_t pos = 0;
        while (pos < maps.size()) {
            std::size_t eol = maps.find('\n', pos);
            if (eol == std::string::npos) eol = maps.size();
            const std::string_view line{maps.data() + pos, eol - pos};
            pos = eol + 1;
            const std::size_t slash = line.find(" /");
            const bool ours = slash != std::string_view::npos && !dir.empty() && line.substr(slash + 1).starts_with(dir);
            std::uint64_t at = 0;
            (void)std::from_chars(line.data(), line.data() + line.size(), at, 16);
            if (!ours && !(base && at >= base && at < base + LX_IG_REGION_SIZE)) {   // nearly all of them
                out.append(line).push_back('\n');
                continue;
            }
            // "lo-hi perms off dev ino   name": the first three stay as they are
            const std::size_t sp = line.find(' ');
            const char* const end = line.data() + line.size();
            std::uint64_t hi = 0, off = 0;
            const std::size_t dash = line.find('-');
            if (sp == std::string_view::npos || dash > sp || line.size() < sp + 6 ||
                std::from_chars(line.data() + dash + 1, end, hi, 16).ec != std::errc{} ||
                std::from_chars(line.data() + sp + 6, end, off, 16).ec != std::errc{}) {
                out.append(line).push_back('\n');
                continue;
            }
            const auto anonymous = [&] { out.append(line.substr(0, sp + 6)).append("00000000 00:00 0 \n"); };
            if (base && at >= base && hi <= base + LX_IG_REGION_SIZE) { anonymous(); continue; }
            if (ours && line.substr(slash + 1) != last) {   // (a file's parts follow each other)
                last = line.substr(slash + 1);
                std::string name{last};
                if (name.ends_with(" (deleted)")) name.resize(name.size() - 10);
                o = ig_dso_.original(name);
            }
            if (!ours || !o) { out.append(line).push_back('\n'); continue; }
            if (off >= ((o->size + 0xfff) & ~0xfffull)) { anonymous(); continue; }   // the stubs, their state
            const std::size_t from = out.size();
            out.append(line.substr(0, line.find(' ', sp + 6) + 1));
            char id[64];
            const int n = std::snprintf(id, sizeof id, "%02x:%02x %llu ",
                                        static_cast<unsigned>(((o->dev >> 8) & 0xfff) | ((o->dev >> 32) & ~0xfffull)),
                                        static_cast<unsigned>((o->dev & 0xff) | ((o->dev >> 12) & ~0xffull)),
                                        static_cast<unsigned long long>(o->ino));
            out.append(id, static_cast<std::size_t>(n));
            if (const std::size_t w = out.size() - from; w < 73) out.append(73 - w, ' ');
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
    unsigned ig_cpu_news_{0};   // Colocate::news() when the table was told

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
    // src/inguest/entry_*.S): make it read a zero.
    [[nodiscard]] bool ig_fixup_probe(::pid_t w) {
        siginfo_t si{};
        if (::ptrace(PTRACE_GETSIGINFO, w, 0, &si) != 0) return false;
        if (reinterpret_cast<std::uint64_t>(si.si_addr) !=
            dso::fixed_base() + LX_IG_PROC_OFF + offsetof(lx_ig_proc, ready))
            return false;
        Regs r{};
        if (!Regs::fetch(w, r)) return false;
        const auto b = inguest::blob();
        const auto& L = inguest::layout();
        unsigned char have[16]{};
        if (L.boot_probe + sizeof have > b.size() || !ig_peek(w, r.pc(), have, sizeof have)) return false;
        if (std::memcmp(have, b.data() + L.boot_probe, sizeof have) != 0) return false;
#if defined(__x86_64__)
        r.r.r11 = 0;
        r.set_pc(r.pc() + 3);   // mov (%r11),%r11
#else
        r.r.regs[9] = 0;
        r.set_pc(r.pc() + 4);   // ldar x9, [x9]
#endif
        return r.store(w);
    }

    // ioctl(-1, LX_IG_ATTACH_CMD, base) from the start-up code: the process
    // has anonymous memory for a region at `base`. Tell it where the table
    // is and fill in its process page and fd map; it maps the rest itself.
    template <class K, class S>
    bool ig_attach(K& k, S& sys, std::uint64_t base) {
        const auto answer = [&](int e) { (void)resume(-static_cast<std::int64_t>(e)); return true; };
        if (base != dso::fixed_base() || !ig_table_ || !ig_table_->has_code() || !seccomp_ || !inguest::layout().ok)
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
    // w forked by itself, and is stopped at it: catch up with its fds.
    template <class K>
    void ig_forked(::pid_t w, K& k) {
        const ::pid_t keep = std::exchange(cur_, w);
        ig_before_dispatch(k);
        cur_ = keep;
    }
    // w has just exec'd (and is stopped at it), its loader our copy: leave
    // it what its process page is to hold, so that its start-up code needn't
    // stop to ask (struct lx_ig_mail). Where that can't be, it asks.
    template <class K, class S>
    void ig_mail(::pid_t w, K& k, S& sys) {
        const auto how = ig_exec_copy_.find(w);
        if (how == ig_exec_copy_.end()) return;
        const std::string copy = std::move(how->second);
        ig_exec_copy_.erase(how);
        const std::string& tpath = ig_table_ ? ig_table_->path() : copy;
        lx_ig_proc* const page = reinterpret_cast<lx_ig_proc*>(ig_mail_.proc);
        if (!ig_table_ || !ig_table_->has_code() || !seccomp_ || !inguest::layout().ok || ig_off_ ||
            tpath.size() >= sizeof page->boot_table || host_tgid_of(w) != w || ig_barred(w))
            return;
        const auto [entry, state] = dso::Cache::entry_and_state(copy);
        std::uint64_t pc = image_pc_ ? image_pc_ : exec_pc_;
        if (Regs r{}; !pc && Regs::fetch(w, r)) pc = r.pc();
        if (!state || !pc) return;
        const std::uint64_t at = pc - entry + state;
        struct { std::uint32_t state, pad; std::uint64_t magic; } there{};
        if (!ig_get(w, at, there) || there.state != 0 || there.magic != LX_IG_MAIL_MAGIC) return;
        const ::pid_t keep = std::exchange(cur_, w);
        const auto here = ig_as_everyone(k.files());   // (w is one of them: not barred)
        ig_sync(k, sys);
        const std::uint64_t base = dso::fixed_base();
        std::memset(&ig_mail_, 0, sizeof ig_mail_);
        ig_mail_.magic = LX_IG_MAIL_MAGIC;
        ig_mail_.base = base;
        ig_mailing_ = true;
        ig_mail_full_ = false;
        ig_note_cwd_of(k, w);
        page->boot_key[0] = inguest::key().k[0];
        page->boot_key[1] = inguest::key().k[1];
        std::memcpy(page->boot_table, tpath.data(), tpath.size());
        inguest::Region& reg = ig_region(w);
        ig_adopt(reg, w, base, k, sys);
        reg.self = true;
        ig_note_ident(reg, abi::Sysno::ioctl, sys);
        ig_mailing_ = false;
        ::iovec l{&ig_mail_, offsetof(lx_ig_mail, fds) + ig_mail_.n_fds * sizeof(lx_ig_fd)};
        ::iovec to{reinterpret_cast<void*>(at), l.iov_len};
        if (ig_mail_full_ || ::process_vm_writev(w, &l, 1, &to, 1, 0) != static_cast<ssize_t>(l.iov_len)) {
            ig_forget(w);
        } else {
            reg.mail = at;
            ++ig_mailed_n_;
            ig_table_->started();
        }
        cur_ = keep;
    }
private:
    // tg's first stop since: its start-up code has taken what was left, or
    // hasn't run yet, and will ask when it does (much can change till then).
    void ig_mail_read(::pid_t tg) {
        const auto it = ig_regions_.find(tg);
        if (it == ig_regions_.end() || !it->second.mail) return;
        const std::uint64_t at = std::exchange(it->second.mail, 0);
        --ig_mailed_n_;
        std::uint32_t state = 0;
        if (ig_get(tg, at, state) && state == 1) return;
        (void)ig_put(tg, at + offsetof(lx_ig_mail, base), std::uint64_t{0});
        ig_forget(tg);
    }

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
    //   * one in a namespace or a chroot of its own: the blob knows one tree
    //     and one set of pids, everybody else's. Barred for good, as are its
    //     children, though it may have come back. (Only that process: while
    //     any Flatpak app or browser was open, whose sandboxes are made of
    //     these, the blob used to be off for all, and a stat anywhere took
    //     8 us, not 0.5.)
    // Such a process is not given rewritten libraries at exec either, so
    // it runs the very code it would anywhere.
    [[nodiscard]] bool ig_barred(::pid_t tg) {
        if (ig_filtered_.count(tg) || ig_apart_.count(tg)) return true;
        for (const auto& [tid, tr] : gtr_) {
            (void)tr;
            if (host_tgid_of(tid) == tg) return true;
        }
        return false;
    }
    void ig_bar_changed(::pid_t tg) {
        const auto it = ig_regions_.find(tg);
        if (it == ig_regions_.end() || !it->second.base) return;
        // (one page for all in one memory: off until the last is out of it)
        const bool lent = ig_vm_shared(tg), off = ig_barred(tg) || (lent && ig_lent_off_);
        if (off && lent) ig_lent_off_ = true;
        (void)ig_put(tg, ig_proc_field(it->second.base, offsetof(lx_ig_proc, disabled)), std::uint32_t{off ? 1u : 0u});
    }
    void ig_set_apart(::pid_t tg) {
        if (ig_apart_.insert(tg).second) ig_bar_changed(tg);
    }
    // The files as a process that isn't apart sees them, for as long as what
    // this returns lives: whoever made the last call may be.
    template <class F>
    [[nodiscard]] static std::optional<typename F::AsInit> ig_as_everyone(F& fs) {
        if (fs.current_mnt_ns() == 0 && fs.root().empty()) return std::nullopt;
        return std::optional<typename F::AsInit>{std::in_place, fs, 0};
    }
    void ig_tracing_changed(::pid_t tg) {
        ig_bar_changed(tg);
        for (const auto& [tid, tr] : gtr_) ig_bar_wait(tr.tracer);
    }
    // tg's wait4 is ours from now on (see lx_ig_proc.no_wait)
    void ig_bar_wait(::pid_t tg) {
        if (!ig_no_wait_.insert(tg).second) return;
        if (const auto it = ig_regions_.find(tg); it != ig_regions_.end() && it->second.base)
            (void)ig_put(tg, ig_proc_field(it->second.base, offsetof(lx_ig_proc, no_wait)), std::uint32_t{1});
    }
    // A SIGCHLD for w, whose waits are ours now: one the blob has it in (or is
    // about to make) was from before that, and would sleep through what a
    // tracer is told. Send it round by the trap.
    void ig_wait_to_trap(::pid_t w) {
        const ::pid_t tg = host_tgid_of(w);
        if (!ig_no_wait_.count(tg)) return;
        const auto it = ig_regions_.find(tg);
        Regs r{};
        if (it == ig_regions_.end() || !it->second.base || !Regs::fetch(w, r)) return;
        const auto& L = inguest::layout();
        const std::uint64_t pc = r.pc() - it->second.base;
        if (pc < L.wait_start || pc > L.wait_done) return;
        const auto ret = static_cast<std::int64_t>(r.ret());
        if (pc == L.wait_done && !(ret <= -512 && ret >= -516)) return;   // it has its answer
        r.set_pc(it->second.base + L.wait_bail);
        r.skip_call();   // (nor does the kernel make the call again)
        (void)r.store(w);
    }
    [[nodiscard]] bool ig_wait_barred(::pid_t tg) {
        if (ig_no_wait_.count(tg)) return true;
        for (const auto& [tid, tr] : gtr_) if (tr.tracer == tg) return true;
        return false;
    }
    std::unordered_set<::pid_t> ig_no_wait_;
    std::unordered_set<::pid_t> ig_filtered_;
    std::unordered_set<::pid_t> ig_apart_;
    bool ig_ns_used_{false};   // some process made or joined a namespace
    bool ig_lent_off_{false};  // some process was barred in memory it shared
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
    std::vector<std::string> ig_meta_log_, ig_wo_log_, ig_link_log_;
    std::uint64_t ig_layout_seen_{~0ull}, ig_links_gone_{~0ull}, ig_dirs_seen_{0};
    std::size_t ig_socks_seen_{~std::size_t{0}};
    std::uint32_t ig_evsum_seen_{0};
    std::array<std::uint16_t, LX_IG_FDS> ig_last_{};   // ig_drain's: an fd's last event, + 1
    std::bitset<LX_IG_FDS> ig_again_;                  // and that it isn't the only one
    bool ig_off_{true}, ig_live_{false};
    const char* ig_why_{nullptr};   // what last turned it off
    // futimens: the blob's only call that changes a file it knows nothing of
    static constexpr std::uint32_t kIgOpFutimens = 1u << 21;
    // paths with an inode flag: they and what is under them are the dispatcher's
    std::unordered_set<std::string> ig_flagged_;
    // What the in-guest handler can't follow, or nothing.
    template <class F, class S>
    [[nodiscard]] const char* ig_off_why(F& fs, S& sys, bool no_mounts) const {
        if (sys.landlock_active()) return "a landlock domain";
        if (sys.fanotify_active()) return "a fanotify watch";
        if (no_mounts) return "a moved mount";
        if (ig_own_.exc_crowded()) return "too many records";
        return nullptr;
    }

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
        if (ig_mailing_) return ig_mail_put(at, &v, sizeof v);
        if (ig_mailed_n_) ig_mail_too(w, at, &v, sizeof v);
        ::iovec l{const_cast<T*>(&v), sizeof v}, r{reinterpret_cast<void*>(at), sizeof v};
        return ::process_vm_writev(w, &l, 1, &r, 1, 0) == static_cast<ssize_t>(sizeof v);
    }
    template <class T>
    bool ig_get(::pid_t w, std::uint64_t at, T& v) {
        ::iovec l{&v, sizeof v}, r{reinterpret_cast<void*>(at), sizeof v};
        return ::process_vm_readv(w, &l, 1, &r, 1, 0) == static_cast<ssize_t>(sizeof v);
    }
    static std::uint64_t ig_proc_field(std::uint64_t base, std::size_t off) { return base + LX_IG_PROC_OFF + off; }

    // Into what is being written for a new image (ig_mail).
    bool ig_mail_put(std::uint64_t at, const void* v, std::size_t n) {
        const std::uint64_t off = at - ig_proc_field(dso::fixed_base(), 0);
        if (off > sizeof ig_mail_.proc || n > sizeof ig_mail_.proc - off) return !(ig_mail_full_ = true);
        std::memcpy(ig_mail_.proc + off, v, n);
        return true;
    }
    // A change to the process page of a process that may not have taken what
    // was left for it: there first, then where it goes.
    void ig_mail_too(::pid_t tg, std::uint64_t at, const void* v, std::size_t n) {
        const auto it = ig_regions_.find(tg);
        if (it == ig_regions_.end() || !it->second.mail) return;
        const std::uint64_t off = at - ig_proc_field(it->second.base, 0);
        if (off > sizeof ig_mail_.proc || n > sizeof ig_mail_.proc - off) return;
        ::iovec l{const_cast<void*>(v), n}, r{reinterpret_cast<void*>(it->second.mail + offsetof(lx_ig_mail, proc) + off), n};
        (void)::process_vm_writev(tg, &l, 1, &r, 1, 0);
    }
    lx_ig_mail ig_mail_{};
    bool ig_mailing_{false}, ig_mail_full_{false};
    std::size_t ig_mailed_n_{0};                              // regions whose mail is unread, as far as we know
    std::unordered_map<::pid_t, std::string> ig_exec_copy_;   // the loader an exec under way starts

    void ig_set_owner(::pid_t w, std::uint64_t base, ::pid_t owner) {
        (void)ig_put(w, ig_proc_field(base, offsetof(lx_ig_proc, owner)), static_cast<std::int32_t>(owner));
    }
    std::vector<lx_ig_ev> ig_evs_;               // ig_drain's copy of the ring
    const inguest::Region* ig_draining_{nullptr};
    // A vfork child that shared `tg`'s memory has gone: `tg` owns its map again.
    void ig_unshare(::pid_t tg) {
        auto it = ig_regions_.find(tg);
        if (it == ig_regions_.end() || !it->second.base) return;
        it->second.owner = true;
        ig_set_owner(tg, it->second.base, tg);
        if (ig_lent_off_) ig_bar_changed(tg);
        // (see ig_note_privileged)
        if (int& priv = it->second.privileged; ig_lowered_ && priv == 1 &&
            !ig_put(tg, ig_proc_field(it->second.base, offsetof(lx_ig_proc, privileged)), std::uint32_t{1}))
            priv = -1;
        ig_look_again(tg);   // what it logged before it shared
    }
    bool ig_lowered_{false};   // some process has, on a page it shared
    void ig_note_privileged(inguest::Region& reg, bool priv) {
        if (!reg.base || reg.privileged == (priv ? 1 : 0)) return;
        // one page for two processes: privileged only if both are
        const bool both = ig_vm_shared(host_tgid_of(cur_));
        if (priv && both) return;
        if (both) ig_lowered_ = true;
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
            static_assert(offsetof(lx_ig_proc, sgid) == offsetof(lx_ig_proc, ids_ok) + 36);
            std::array<std::uint32_t, 10> now{};
            using S2 = abi::Sysno;
            const bool moving = sc == S2::unshare || sc == S2::setns || sc == S2::execve || sc == S2::execveat;
            if (reg.owner && !moving)
                if (const auto c = sys.caller_ident())
                    now = {1u, static_cast<std::uint32_t>(c->pid), c->uid, c->euid, c->gid, c->egid, c->fsuid, c->fsgid,
                           c->suid, c->sgid};
            if (now == reg.ident) return;
            if (ig_put(cur_, ig_proc_field(reg.base, offsetof(lx_ig_proc, ids_ok)), now)) reg.ident = now;
        }
    }

    // What uname answers, for the blob. While a file that sets the names is
    // open for writing (/proc/sys/kernel/hostname) the dispatcher is asked,
    // which then looks at what was written.
    template <class S>
    void ig_note_uts(S& sys, bool set) {
        if constexpr (requires { sys.uts_of(0); }) {
            const bool ok = sys.uts_settled();
            if (!set && ok == ig_uts_ok_) return;
            ig_uts_ok_ = ok;
            if (!ok) return ig_own_.set_uts({});
            const auto u = sys.uts_of(0);
            ig_own_.set_uts(std::as_bytes(std::span{&u, 1}));
        }
    }
    bool ig_uts_ok_{false};

    // Seqlock write of one entry into the current task's memory. What an
    // event that left it so would say (lx_ig_ev.at), 0 if it wasn't written.
    std::uint32_t ig_write_fd(std::uint64_t base, int fd, lx_ig_fd e) {
        if (fd < 0 || fd >= static_cast<int>(LX_IG_FDS)) return 0;
        if (ig_mailing_) {
            if (ig_mail_.n_fds == LX_IG_MAIL_FDS) { ig_mail_full_ = true; return 0; }
            e.flags |= LX_IG_FD_BYSUP;
            e.seq = static_cast<std::uint32_t>(fd);
            ig_mail_.fds[ig_mail_.n_fds++] = e;
            return 0;
        }
        const std::uint64_t at = base + LX_IG_FDMAP_OFF + static_cast<std::uint64_t>(fd) * sizeof(lx_ig_fd);
        std::uint32_t seq = 0;
        if (!ig_get(cur_, at, seq)) return 0;
        // even: nobody is writing it (the task is stopped, and a blob writer
        // in another thread would be mid-call: then leave the entry to it)
        if (seq & 1) return 0;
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
        if (!ig_put(cur_, at, seq + 1)) return 0;
        e.seq = seq + 1;
        ::iovec lb{reinterpret_cast<char*>(&e) + sizeof e.seq, sizeof e - sizeof e.seq};
        ::iovec rb{reinterpret_cast<void*>(at + sizeof e.seq), sizeof e - sizeof e.seq};
        (void)::process_vm_writev(cur_, &lb, 1, &rb, 1, 0);
        (void)ig_put(cur_, at, seq + 2);
#endif
        return (seq + 2) | 1u;
    }
    static void ig_note_at(inguest::Region& reg, int fd, std::uint32_t at) {
        if (!at) return;
        if (reg.fd_at.empty()) reg.fd_at.resize(LX_IG_FDS);
        reg.fd_at[static_cast<std::size_t>(fd)] = at;
    }
    void ig_clear_fd(inguest::Region& reg, int fd) {
        if (reg.base) ig_note_at(reg, fd, ig_write_fd(reg.base, fd, lx_ig_fd{}));
    }
    // The current task's descriptor `fd` is being closed by the kernel with
    // no call for it (an io_uring entry): as for a trapped close.
    void ig_fd_closed(int fd) {
        if (ig_regions_.empty() || fd < 0 || fd >= static_cast<int>(LX_IG_FDS)) return;
        const auto it = ig_regions_.find(host_tgid_of(cur_));
        if (it == ig_regions_.end() || !it->second.base) return;
        ig_mark_bound(it->second, fd);
        ig_clear_fd(it->second, fd);
    }
    void ig_clear_range(inguest::Region& reg, std::uint64_t lo, std::uint64_t hi) {
        if (!reg.base) return;
        for (std::uint64_t fd = lo; fd <= hi && fd < LX_IG_FDS; ++fd)
            ig_clear_fd(reg, static_cast<int>(fd));
    }

    // What fd map entry fd `fd` (bound to guest path `gp`) gets: a host
    // file or dir, and how its listing goes.
    template <class K>
    lx_ig_fd ig_entry_for(K& k, int fd, const std::string& gp, std::int32_t gpid) {
        lx_ig_fd e{};
        auto& fs = k.files();
        if (gp.empty() || gp.size() >= LX_IG_FD_PATH || gp.starts_with(kernel::FileNamespace::detached_dir())) return e;
        char link[64];
        std::snprintf(link, sizeof link, "/proc/%d/fd/%d", cur_, fd);
        struct ::stat st{};
        if (::stat(link, &st) != 0) return e;
        // a file on a FUSE mount: what was written goes to its daemon at the close
        if (gp[0] == '/' && kernel::fuse::shown(fs.classify(gp).host_path)) return e;
        if (gp[0] != '/' || !(S_ISDIR(st.st_mode) || S_ISREG(st.st_mode)) ||
            fs.classify(gp).realm != kernel::Realm2::host_backed) {
            // Not a host file or dir the blob can answer for. If the name is
            // all the dispatcher keeps for it, the blob can still close and
            // duplicate it.
            if (!fs.fd_only_named_in(gpid, fd)) return e;
            e.kind = LX_IG_FD_NAMED;
            if (S_ISREG(st.st_mode) && fs.made_up(gp)) e.ref = LX_IG_REF_SYNTH;
            e.len = static_cast<std::uint16_t>(gp.size());
            e.gen = ig_own_.fd_gen();
            e.dev = static_cast<std::uint64_t>(st.st_dev);
            e.ino = static_cast<std::uint64_t>(st.st_ino);
            std::memcpy(e.path, gp.data(), gp.size());
            return e;
        }
        e.kind = LX_IG_FD_HOST;
        if (S_ISREG(st.st_mode) && ig_dso_.original_of(static_cast<std::uint64_t>(st.st_dev),
                                                      static_cast<std::uint64_t>(st.st_ino)))
            e.flags |= LX_IG_FD_COPY;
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
        e.gen = ig_own_.fd_gen();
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

    // Does blob event `idx` say something older of fd `fd` than what is on
    // record? By what the entry was when each was done; where that isn't
    // known, was it reserved before the dispatcher's own last (un)bind?
    static bool ig_older(const inguest::Region& reg, int fd, std::uint32_t idx, std::uint32_t at) {
        if (at && !reg.fd_at.empty())
            if (const std::uint32_t last = reg.fd_at[static_cast<std::size_t>(fd)]) return static_cast<std::int32_t>(at - last) <= 0;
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

    // Apply process tg's logged fd events to the dispatcher's table.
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
        std::array<std::uint64_t, LX_IG_FDS / 64> dropped{};   // bits the blob has cleared itself
        ig_draining_ = &reg;
        const std::int32_t g = gpid_of(tg);
        auto& fs = k.files();
        // Replay in reservation order. One another thread hasn't finished
        // writing is waited for a little (that thread is mid-call in the
        // blob), but it may be off the CPU for long, and the rest can't be
        // left: the caller's own are among them, and a listing the blob
        // began would be served a second time from here. What is done ahead
        // of it is marked, so that it isn't done again, nor undone by it.
        std::uint32_t done = rd;
        bool whole = true;
        int spins = 0;
        // Of several about one fd only the last says anything, when all are
        // there: a program that opens and closes has one number for it all.
        ig_last_.fill(0);
        ig_again_.reset();
        bool all = true;
        for (std::uint32_t i = rd; all && i - rd < n; ++i) all = ig_evs_[i - rd].seq == i + 1;
        for (std::uint32_t i = rd; all && i - rd < n; ++i)
            if (const lx_ig_ev& ev = ig_evs_[i - rd]; ev.op != LX_IG_EV_NOOP && ev.op != LX_IG_EV_CHDIR && ev.fd >= 0 && ev.fd < static_cast<int>(LX_IG_FDS)) {
                auto& last = ig_last_[static_cast<std::size_t>(ev.fd)];
                if (last) {
                    ig_again_.set(static_cast<std::size_t>(ev.fd));
                    const std::uint32_t was = ig_evs_[last - 1u].at;
                    if (was && ev.at && static_cast<std::int32_t>(ev.at - was) < 0) continue;
                }
                last = static_cast<std::uint16_t>(i - rd + 1);
            }
        for (std::uint32_t i = rd; i - rd < n; ++i) {
            lx_ig_ev& ev = ig_evs_[i - rd];
            while (ev.seq != i + 1 && ++spins <= 2000 && ig_get(tg, slot(i), ev)) {}
            if (ev.seq != i + 1) { whole = false; continue; }
            if (ev.op == LX_IG_EV_CHDIR) {
                // where it is now, so once more does no harm; a process whose
                // record is still to be made from its parent's comes later
                if (const std::string at = ig_own_.cwd_of(tg); !at.empty() && !fs.moved_to(g, at)) whole = false;
            }
            if (whole) done = i + 1;
            if (ev.op == LX_IG_EV_NOOP || ev.op == LX_IG_EV_CHDIR || ev.fd < 0 || ev.fd >= static_cast<int>(LX_IG_FDS)) continue;
            if (ev.op == LX_IG_EV_CLOSE) dropped[static_cast<std::size_t>(ev.fd) / 64] |= std::uint64_t{1} << (ev.fd % 64);
            if (all && ig_last_[static_cast<std::size_t>(ev.fd)] != i - rd + 1) continue;
            if (ig_older(reg, ev.fd, i, ev.at)) continue;   // it was rebound since, or it is done
            ig_note_at(reg, ev.fd, ev.at);
            if (!whole) reg.fd_mark[ev.fd] = i + 1;
            if (ev.op == LX_IG_EV_CLOSE) {
                fs.apply_guest_fd(g, ev.fd, nullptr, false);
                continue;
            }
            if (ev.len >= LX_IG_FD_PATH) continue;
            const std::string p(ev.path, ev.len);
            const bool lazy = (ev.flags & LX_IG_FD_DIR) && !(ev.flags & LX_IG_FD_NATIVE);
            // the decision to list natively, for an fd the dispatcher already
            // has bound to this path: drop just its unbuilt stream (not where
            // it was closed in between: that is a listing from the start)
            // (nor where a close may still be to come: all)
            const bool same = (all || !lazy) && !ig_again_.test(static_cast<std::size_t>(ev.fd)) && fs.path_of_fd_in(g, ev.fd) == p &&
                              (fs.dir_state_in(g, ev.fd) != 0) == lazy;
            if (!same) fs.apply_guest_fd(g, ev.fd, &p, lazy);
        }
        ig_draining_ = nullptr;
        // An fd opened and closed since the last look leaves held[] as it
        // was; one closed and opened, without the bit it is to have.
        for (std::size_t w = 0; reg.held_ok && w < reg.held.size(); ++w)
            if (reg.held[w] != held_before[w] || (reg.held[w] & dropped[w])) ig_write_held(reg, tg, w);
        if (done != rd) (void)ig_put(tg, pb + offsetof(lx_ig_proc, ev_rd), done);
        if (done != wr) {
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

    // What is on record for guest path `p` now: an owner and a mode the
    // handler can read, or something (a device, a link count, inode flags)
    // only the dispatcher answers.
    template <class F>
    void ig_note_record(F& fs, const std::string& key) {
        using R = kernel::MetaRecord;
        // (a record of linuxity's own /tmp is kept under another name)
        const std::string p = fs.record_path(key);
        if (p.empty()) return;
        const R* r = fs.meta().peek(p);
        const unsigned have = r ? r->have : 0u;
        const bool simple = (have & ~static_cast<unsigned>(R::kMode | R::kUid | R::kGid)) == 0;
        if (!simple || !ig_own_.set_own(p, have & R::kUid ? r->uid : 0u, have & R::kGid ? r->gid : 0u,
                                        have & R::kMode ? r->mode : LX_IG_OWN_HOST_MODE))
            ig_own_.add_leaf(p);
        // immutable, append-only: what may be done to it, and made or removed
        // in it, is for abi/inode_flags.inc to say
        if (have & R::kFlags) {
            if (ig_flagged_.insert(p).second) ig_own_.add_tree(p);
        } else if (ig_flagged_.erase(p) && !fs.is_whiteout(p)) {
            ig_own_.drop_whiteout(p);
        }
    }

    // Which of host_node()'s files (src/inguest/handler.c, in its order) are
    // the host's own under their usual names. (/proc/filesystems too where the
    // host's can't be read, as on Android: then one that is kept for it.)
    template <class F>
    [[nodiscard]] std::uint32_t ig_host_nodes(F& fs) {
        static constexpr std::array<std::pair<const char*, unsigned>, LX_IG_HOST_NODES> kNodes{
            {{"/dev/null", 3}, {"/dev/zero", 5}, {"/dev/random", 8}, {"/dev/urandom", 9}, {"/proc/filesystems", 0}}};
        std::uint32_t bits = 0;
        for (std::size_t i = 0; i < kNodes.size(); ++i) {
            const auto pc = fs.classify(kNodes[i].first);
            struct ::stat st{};
            if (pc.realm == kernel::Realm2::host_backed && pc.host_path == kNodes[i].first &&
                ::lstat(pc.host_path.c_str(), &st) == 0 &&
                (kNodes[i].second ? S_ISCHR(st.st_mode) && st.st_rdev == makedev(1, kNodes[i].second) : S_ISREG(st.st_mode)))
                bits |= 1u << i;
            else if (!kNodes[i].second && pc.realm == kernel::Realm2::virtual_file &&
                     (pc.virtual_path.empty() || pc.virtual_path == kNodes[i].first))
                if (const auto vf = fs.produce(kNodes[i].first); vf && !vf->is_dir && vf->redirect_host.empty() &&
                                                                  ig_own_.keep_fs_list(vf->bytes))
                    bits |= 1u << i;
        }
        if (const auto pc = fs.classify("/sys/fs/selinux"); pc.realm == kernel::Realm2::absent && pc.error == Errno::enoent)
            bits |= LX_IG_NO_SELINUX;
        if (fs.classify("/proc/self/maps").realm == kernel::Realm2::virtual_file) bits |= LX_IG_OWN_MAPS;
        return bits;
    }

    // The mounts as the table has them, and what of the upper layers is
    // mounted in another namespace.
    struct IgMounts {
        std::vector<inguest::Mount> all;
        std::vector<std::string> elsewhere;
    };
    IgMounts ig_mounts_;
    template <class F>
    [[nodiscard]] static IgMounts ig_gather_mounts(F& fs) {
        IgMounts r;
        bool describable = true;
        fs.for_each_shared_mount([&](const std::string& prefix, const std::string& base,
                                     const std::string& upper, bool is_virtual, bool ro,
                                     bool moved, std::uint64_t id) {
            if (moved && !is_virtual) describable = false;
            // the handler knows nothing of read-only: it leaves such a mount alone
            r.all.push_back({prefix, base, upper, is_virtual || ro, static_cast<std::uint32_t>(id)});
        });
        if (!describable) r.all.clear();
        // (trees only an fd or a current directory knows, which have names no
        // guest gives: left alone, as what is virtual is)
        else r.all.push_back({std::string{F::detached_dir()}, {}, {}, true, 0});
        r.elsewhere = fs.mounted_elsewhere();
        return r;
    }

    // Whoever is in a tree of mounts only it knows (an fd of open_tree's, or
    // what it was in when that was unmounted: every bubblewrap, for a moment)
    // has names of its own for it, and is kept from the blob for that. (It
    // was off for everybody: GIMP has its pictures loaded in such a sandbox.)
    template <class F>
    void ig_mounts_changed(F& fs) {
        const std::uint64_t now = fs.layout_version();
        if (now == ig_layout_seen_) return;
        ig_layout_seen_ = now;
        if (!fs.has_detached_mounts()) return;
        fs.for_each_use(F::detached_dir(), [&](std::int32_t pid, int) {
            if (const ::pid_t h = host_tid_of(pid); h > 0) ig_set_apart(host_tgid_of(h));
        });
    }

    // Are the mounts of the first namespace what the table has? What others
    // show besides is added to it here. (Not from scratch: with the 70,000
    // records of a Flatpak that took 50 ms, for each of the hundred mounts an
    // app's sandbox is made of. One that is gone is left to the dispatcher
    // still.)
    template <class F>
    [[nodiscard]] bool ig_mounts_same(F& fs) {
        IgMounts now = ig_gather_mounts(fs);
        if (now.all != ig_mounts_.all) return false;
        for (const auto& b : now.elsewhere)
            if (!std::binary_search(ig_mounts_.elsewhere.begin(), ig_mounts_.elsewhere.end(), b)) ig_own_.add_mounted(b);
        ig_mounts_.elsewhere = std::move(now.elsewhere);
        return true;
    }

    // Everything from scratch: mounts, exceptions, dirs.
    template <class K, class S>
    void ig_rebuild(K& k, S& sys) {
        auto& fs = k.files();
        const auto here = ig_as_everyone(fs);
        ig_mounts_ = ig_gather_mounts(fs);
        const std::vector<inguest::Mount>& ms = ig_mounts_.all;
        ig_own_.set_mounts(ms);
        ig_own_.set_host_owners(fs.host_owners());
        ig_own_.set_host_nodes(ig_host_nodes(fs));
        ig_own_.set_maps_names(host::exec_stub(), ig_dso_ok() ? ig_dso_.dir() : std::string{});
        ig_note_uts(sys, true);
        ig_own_.clear_exc_begin();
        ig_flagged_.clear();
        fs.meta().for_each_path([&](const std::string& p) { ig_note_record(fs, p); });
        fs.for_each_whiteout([&](const std::string& p) { ig_own_.add_whiteout(p); });
        fs.links().for_each_path([&](const std::string& p) { ig_own_.add_leaf(p); });
        // (a file that is mounted somewhere is not the blob's to remove: keep_mounted)
        for (const auto& m : ms) {
            if (!m.base.empty()) ig_own_.add_mounted(m.base);
            if (!m.upper.empty()) ig_own_.add_mounted(m.upper);
        }
        for (const auto& b : ig_mounts_.elsewhere) ig_own_.add_mounted(b);
        sys.for_each_sock_placeholder([&](const std::string& p) { ig_own_.add_leaf(p); });
        ig_own_.clear_exc_end();
        ig_meta_log_.clear();
        ig_wo_log_.clear();
        ig_link_log_.clear();
        ig_mounts_changed(fs);
        ig_links_gone_ = fs.links().gone();
        ig_dirs_seen_ = fs.dirs_version();
        ig_socks_seen_ = sys.sock_placeholders_version();
        const char* const why = ig_off_why(fs, sys, ms.empty());
        const bool off = why != nullptr;
        ig_own_.set_off_op(kIgOpFutimens, fs.meta().any_flags());
        if (off) ig_why_ = why;
        ig_off_ = off;
        ig_live_ = !off;
        ig_own_.set_enabled(!off);
    }

    // -- mapping a region and patching a site ----------------------------------

    template <class K, class S>
    [[nodiscard]] bool ig_try_patch(const abi::Regs& ar, std::uint64_t pc, K& k, S& sys) {
        if (!ig_on()) return ig_skip("off", pc);
        Task& t = tasks_[cur_];
        if (t.banned) return false;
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
        reg.fd_at.clear();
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
#if !defined(__ANDROID__)
            // No huge page for it: the blob written below would otherwise have
            // the kernel clear two megabytes first (see entry_x86_64.S).
            (void)ig_run1(Sn::madvise, {base, sz, 15 /*MADV_NOHUGEPAGE*/, 0, 0, 0});
#endif
            const std::int64_t m = ig_run1(Sn::mmap, {base + LX_IG_TABLE_OFF, LX_IG_TABLE_SIZE, PROT_READ,
                                                      MAP_SHARED | MAP_FIXED, fd, 0});
            const std::int64_t s = ig_run1(Sn::mmap, {base + LX_IG_STATS_OFF, LX_IG_STATS_SIZE, PROT_READ | PROT_WRITE,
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
        if (good) good = ig_run1(Sn::mprotect, {base, LX_IG_CODE_MAX, PROT_READ | PROT_EXEC, 0, 0, 0}) == 0;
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
        reg.fd_at.clear();
        reg.base = base;
        reg.verified = true;
        reg.owner = true;
        reg.ev_seen = ig_own_.ev_count(tg);
        ig_set_owner(cur_, base, ig_vm_shared(tg) ? 0 : tg);
        ig_note_privileged(reg, sys.caller_privileged());
        reg.limits = 0;
        ig_note_limits(tg, sys);
        if constexpr (requires { sys.caller_exe(); }) {
            const std::string exe = sys.caller_exe();
            struct { std::uint32_t len, pad; char path[sizeof(lx_ig_proc{}.exe)]; } at{};
            if (exe.size() <= sizeof at.path) {
                at.len = static_cast<std::uint32_t>(exe.size());
                std::memcpy(at.path, exe.data(), exe.size());
            }
            (void)ig_put(cur_, ig_proc_field(base, offsetof(lx_ig_proc, exe_len)), at);
        }
        // what the dispatcher already knows of this process's fds
        const std::int32_t gp = gpid_of(tg);
        k.files().for_each_fd_path_in(gp, [&](int fd, const std::string& p) {
            if (fd >= 0 && fd < static_cast<int>(LX_IG_FDS)) ig_write_fd(base, fd, ig_entry_for(k, fd, p, gp));
        });
        ig_seed_held(k, reg, tg);
        if (ig_wait_barred(tg)) (void)ig_put(cur_, ig_proc_field(base, offsetof(lx_ig_proc, no_wait)), std::uint32_t{1});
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
        return calls.empty() || !seccomp_ || step_to_filter(cur_);
    }
    // From a call's entry stop on to the stop our filter makes of it, where the
    // task was found. The kernel asks the filter after the entry stop: a call
    // answered there (its number made -1, see resume()) was judged as call -1,
    // and that is ENOSYS. A site that could not be patched after all ended so:
    // GIMP on Void read an empty directory and found none of its formats.
    bool step_to_filter(::pid_t w) {
        siginfo_t si{};
        if (::ptrace(PTRACE_GETSIGINFO, w, 0, &si) == 0 && si.si_code == (SIGTRAP | (PTRACE_EVENT_SECCOMP << 8))) return true;
        return step_to_entry(w);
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
