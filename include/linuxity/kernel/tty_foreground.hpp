// linuxity/kernel/tty_foreground.hpp
//
// Which process group owns each terminal: the half of job control that is a
// TERMINAL's state rather than a process's (groups and sessions live in
// ProcessTable). Every backend answers TIOCGPGRP / TIOCSPGRP from here.
//
// Why one place: bash, zsh, fish and busybox ash all start interactive mode
// with "loop until tcgetpgrp(tty) == getpgrp()". getpgrp comes from the
// ProcessTable, so tcgetpgrp must be derived from the SAME table by the SAME
// rules, or the loop never converges, the shell prints "no job control in
// background" and turns off line editing (arrow keys echo as ^[[A). That bug
// was fixed on Linux, then Android, then shipped again on Windows, whose
// console answered the bare pid while getpgrp answered pid 1's inherited
// group. The rules are written down once, here.
//
// Terminals are keyed by number: the pty slave n on the POSIX hosts, a fixed
// number for the Windows console.
#pragma once

#include "linuxity/kernel/process_table.hpp"

#include <cstdint>
#include <unordered_map>

namespace lx::kernel {

class TtyForeground {
public:
    // TIOCGPGRP by `caller` on its controlling terminal `tty` (-1: none).
    //
    // Whoever TIOCSPGRP last handed the terminal to; until then the group of
    // the session that claimed it. Not the caller's own group: a job asking
    // before its shell handed the terminal over must not think it owns it.
    // pid 1's inherited group (the sentinel; getpgrp reports it too) maps to
    // the caller's own group, so the two always agree at a fresh prompt.
    [[nodiscard]] std::int32_t of(const ProcessTable& p, std::int32_t tty, std::int32_t caller) {
        auto it = fg_.find(tty);
        // A gone group (a pts number reused by a new session) would make a
        // shell wait on it forever: forget it.
        if (it != fg_.end() && !alive(p, it->second, p.sid_of(caller), caller)) {
            fg_.erase(it);
            it = fg_.end();
        }
        std::int32_t fg;
        if (it != fg_.end())  fg = it->second;
        else if (tty >= 0)    fg = p.pgid_of(p.sid_of(caller));
        else                  fg = p.pgid_of(caller);
        if (fg == ProcessTable::kInheritedPgid) fg = p.pgid_of(caller);
        return fg;
    }

    // TIOCGPGRP on a pty MASTER: the slave's foreground, which need not be
    // in the caller's session. 0 when nothing is known.
    [[nodiscard]] std::int32_t of_master(const ProcessTable& p, std::int32_t slave, std::int32_t caller) {
        auto it = fg_.find(slave);
        if (it != fg_.end() && !alive(p, it->second, 0, caller)) { fg_.erase(it); it = fg_.end(); }
        if (it != fg_.end()) return it->second;
        for (const std::int32_t pid : p.pids())
            if (const auto* pi = p.find(pid); pi && pi->ctty == slave && p.sid_of(pid) == pid)
                return p.pgid_of(pid);
        return 0;
    }

    // The group a terminal-generated signal (^C, ^\, ^Z) is for, with no
    // caller to ask on behalf of: the recorded foreground, else the group
    // of `fallback` (the session the terminal was opened for).
    [[nodiscard]] std::int32_t signal_target(const ProcessTable& p, std::int32_t tty, std::int32_t fallback) {
        return of(p, tty, fallback);
    }

    // TIOCSPGRP: what `caller` handing the terminal to `want` means.
    enum class Handoff {
        take,      // `want` becomes the foreground: commit with set()
        unclaim,   // the sentinel handed back -- "my own group": forget()
        einval,
        eperm,     // no such group in the caller's session
    };
    [[nodiscard]] static Handoff vet(const ProcessTable& p, std::int32_t caller, std::int32_t want) {
        // A shell reads tcgetpgrp and hands the value straight back, so the
        // sentinel arriving here must not be stored and re-served forever.
        if (want == ProcessTable::kInheritedPgid) return Handoff::unclaim;
        if (want <= 0) return Handoff::einval;
        const std::int32_t sess = p.sid_of(caller);
        for (const std::int32_t pid : p.pids())
            if (p.pgid_of(pid) == want && p.sid_of(pid) == sess) return Handoff::take;
        return Handoff::eperm;
    }

    void set(std::int32_t tty, std::int32_t pg) { fg_[tty] = pg; }
    // TIOCSCTTY (a terminal a session just took has no foreground yet), or
    // the sentinel handed back.
    void forget(std::int32_t tty) { fg_.erase(tty); }

private:
    // Does group `pg` still have a live member (in session `sid`, if > 0)?
    // The caller's own group always counts.
    [[nodiscard]] static bool alive(const ProcessTable& p, std::int32_t pg, std::int32_t sid,
                                    std::int32_t caller) {
        if (pg <= 0 || pg == p.pgid_of(caller)) return true;
        for (const std::int32_t m : p.members_of(pg))
            if (sid <= 0 || p.sid_of(m) == sid) return true;
        return false;
    }

    std::unordered_map<std::int32_t, std::int32_t> fg_;
};

}  // namespace lx::kernel
