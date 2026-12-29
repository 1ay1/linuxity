// linuxity/kernel/link_table.hpp
//
// Hardlinks on a host that refuses link(2).
//
// Android denies the SELinux `link` permission on /data to every process, so
// a guest's link() can never be forwarded there. Copying the file is not a
// hardlink: the two names stop sharing data the moment either is written,
// and anything that writes through one name and reads through the other gets
// the wrong answer.
//
// So the FIRST name keeps the real file (the "backing"), and every later name
// is an alias: a placeholder on disk, so readdir and lstat still find the
// name, with every open/stat of it redirected to the backing. All names then
// share one inode -- data, size, st_ino and st_nlink agree, as on Linux.
// When the backing's own name goes away (unlink, or rename over it), the file
// is moved onto one of the aliases instead of being lost.
//
// All paths here are HOST paths, already translated. The table is journaled
// beside the overlay upper so it survives restarts; entries whose files no
// longer exist are dropped on replay. In the journal a path in the upper is
// written relative to it, so an environment can be moved: with absolute ones
// (which older journals have, see relocated) every linked program came back as
// an empty file, and the record of what it was got dropped.
#pragma once

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unordered_map>
#include <vector>

#include "linuxity/host/stdio.hpp"       // rename over an existing file on Win32
#include "linuxity/host/win_posix.hpp"   // lstat on Win32

namespace lx::kernel {

class LinkTable {
public:
    // The journal's file name inside the upper layer. Hidden from listings.
    [[nodiscard]] static constexpr std::string_view journal_leaf() noexcept {
        return ".linuxity-links";
    }

    void attach(const std::string& upper) {
        upper_ = upper;
        journal_ = upper + "/" + std::string{journal_leaf()};
        replay();
    }

    [[nodiscard]] bool empty() const noexcept { return alias_.empty(); }

    // Bumped on every change.
    [[nodiscard]] std::uint64_t version() const noexcept { return version_; }
    // Every path that comes to be an alias or a backing goes here too: what
    // the in-guest handler leaves to the dispatcher. (It used to read the
    // whole table again for each change. Flatpak links every file it puts
    // on, and with 4000 of them one more took 6 ms.) gone(): how many ceased
    // to be one.
    void set_change_log(std::vector<std::string>* log) { changed_ = log; }
    [[nodiscard]] std::uint64_t gone() const noexcept { return gone_; }
    // Every entry of a sorted table for `p` or something beneath it.
    template <class M, class F> static void each_under(M& m, const std::string& p, F&& f) {
        if (const auto it = m.find(p); it != m.end()) f(*it);
        const std::string dir = p + "/";
        for (auto it = m.lower_bound(dir); it != m.end() && it->first.starts_with(dir); ++it) f(*it);
    }
    // Every host path that is an alias or a backing.
    template <class F> void for_each_path(F&& f) const {
        for (const auto& [a, b] : alias_) { f(a); f(b); }
    }

    // The backing for `p` if it is an alias, else nullptr.
    [[nodiscard]] const std::string* backing_of(const std::string& p) const {
        const auto it = alias_.find(p);
        return it == alias_.end() ? nullptr : &it->second;
    }

    // `p` itself if it is not an alias.
    [[nodiscard]] const std::string& resolve(const std::string& p) const {
        const std::string* b = backing_of(p);
        return b != nullptr ? *b : p;
    }

    // st_nlink for the inode whose backing is `backing`.
    [[nodiscard]] std::uint32_t count(const std::string& backing) const {
        const auto it = names_.find(backing);
        return it == names_.end() ? 1u
                                  : 1u + static_cast<std::uint32_t>(it->second.size());
    }

    [[nodiscard]] bool has_aliases(const std::string& backing) const {
        const auto it = names_.find(backing);
        return it != names_.end() && !it->second.empty();
    }

    // `alias` is a new name for the inode at `backing` (already resolved).
    void add(const std::string& alias, const std::string& backing) {
        ++version_;
        alias_[alias] = backing;
        names_[backing].push_back(alias);
        log('+', alias, backing);
        if (changed_) { changed_->push_back(alias); changed_->push_back(backing); }
    }

    // An alias name was removed.
    void drop(const std::string& alias) {
        ++version_;
        const auto it = alias_.find(alias);
        if (it == alias_.end()) return;
        erase_name(it->second, alias);
        alias_.erase(it);
        ++gone_;
        log('-', alias, {});
    }

    // The backing's own name is about to disappear. Returns the alias the
    // caller must move the file onto, and re-points the other aliases at it.
    // nullopt when there are no aliases (the file simply goes).
    [[nodiscard]] std::optional<std::string> promote(const std::string& backing) {
        ++version_;
        const auto it = names_.find(backing);
        if (it == names_.end() || it->second.empty()) return std::nullopt;
        ++gone_;
        std::vector<std::string> rest = std::move(it->second);
        names_.erase(it);
        std::string heir = rest.front();
        rest.erase(rest.begin());
        alias_.erase(heir);
        log('-', heir, {});
        for (const std::string& a : rest) {
            alias_[a] = heir;
            names_[heir].push_back(a);
            log('+', a, heir);
        }
        return heir;
    }

    // A rename moved `from` to `to`. Rewrites every entry naming `from`
    // itself or anything beneath it (a directory rename carries its
    // contents' links along).
    void rename_prefix(const std::string& from, const std::string& to) {
        auto moved = [&](const std::string& p) -> std::optional<std::string> {
            if (p == from) return to;
            if (p.size() > from.size() && p.compare(0, from.size(), from) == 0 &&
                p[from.size()] == '/')
                return to + p.substr(from.size());
            return std::nullopt;
        };
        // Collect first, then apply: rewriting while iterating would rehash
        // under the loop. Only entries that actually move are logged, so a
        // rename touching one link costs one journal line, not the table.
        std::vector<std::pair<std::string, std::string>> before, after;
        each_under(alias_, from, [&](const auto& e) { before.emplace_back(e.first, e.second); });
        each_under(names_, from, [&](const auto& e) {
            for (const std::string& a : e.second) if (!moved(a)) before.emplace_back(a, e.first);
        });
        gone_ += before.size();
        for (const auto& [a, b] : before) {
            const auto na = moved(a), nb = moved(b);
            after.emplace_back(na ? *na : a, nb ? *nb : b);
        }
        for (const auto& [a, b] : before) {
            erase_name(b, a);
            alias_.erase(a);
            log('-', a, {});
        }
        for (const auto& [a, b] : after) add(a, b);
    }

    // Does a rename of `p` touch any entry?
    [[nodiscard]] bool touches(const std::string& p) const {
        const std::string dir = p + "/";
        const auto in = [&](const auto& m) {
            if (m.contains(p)) return true;
            const auto it = m.lower_bound(dir);
            return it != m.end() && it->first.starts_with(dir);
        };
        return in(alias_) || in(names_);
    }

private:
    std::map<std::string, std::string> alias_;                 // alias -> backing
    std::map<std::string, std::vector<std::string>> names_;    // backing -> aliases
    std::vector<std::string>* changed_{nullptr};
    std::uint64_t gone_{0};
    std::string upper_, journal_;
    std::uint64_t version_{0};

    // As the journal has it: "usr/bin/gcc" under the upper, else the path.
    [[nodiscard]] std::string_view stored(const std::string& p) const {
        const bool in = p.size() > upper_.size() + 1 && p.starts_with(upper_) && p[upper_.size()] == '/';
        return in ? std::string_view{p}.substr(upper_.size() + 1) : std::string_view{p};
    }
    [[nodiscard]] std::string loaded(const std::string& s) const {
        return s.empty() || s.front() == '/' ? s : upper_ + "/" + s;
    }
    [[nodiscard]] static bool there(const std::string& p) {
        struct ::stat st{};
        return ::lstat(p.c_str(), &st) == 0;
    }
    // Absolute names from an older journal whose environment has moved since:
    // both are in the upper under one tail of what they were, past the same
    // old prefix. False if there is no such prefix.
    [[nodiscard]] bool relocated(std::string& a, std::string& b) const {
        for (std::size_t cut = a.find('/', 1); cut != std::string::npos; cut = a.find('/', cut + 1)) {
            if (b.size() <= cut || b.compare(0, cut + 1, a, 0, cut + 1) != 0) return false;
            std::string na = upper_ + a.substr(cut), nb = upper_ + b.substr(cut);
            if (there(na) && there(nb)) { a = std::move(na); b = std::move(nb); return true; }
        }
        return false;
    }

    void erase_name(const std::string& backing, const std::string& alias) {
        const auto it = names_.find(backing);
        if (it == names_.end()) return;
        auto& v = it->second;
        v.erase(std::remove(v.begin(), v.end(), alias), v.end());
        if (v.empty()) names_.erase(it);
    }

    // One line per change: "+\talias\tbacking" or "-\talias". Append-only, so
    // a crash mid-write loses at most the last line.
    void log(char op, const std::string& alias, const std::string& backing) const {
        if (journal_.empty()) return;
        std::FILE* f = std::fopen(journal_.c_str(), "a");
        if (f == nullptr) return;
        write(f, op, alias, backing);
        std::fclose(f);
    }

    void write(std::FILE* f, char op, const std::string& alias, const std::string& backing) const {
        const std::string_view a = stored(alias), b = stored(backing);
        if (op == '+') std::fprintf(f, "+\t%.*s\t%.*s\n", static_cast<int>(a.size()), a.data(), static_cast<int>(b.size()), b.data());
        else           std::fprintf(f, "-\t%.*s\n", static_cast<int>(a.size()), a.data());
    }

    void replay() {
        std::FILE* f = std::fopen(journal_.c_str(), "r");
        if (f == nullptr) return;
        std::unordered_map<std::string, std::string> state;
        char line[8192];
        while (std::fgets(line, sizeof line, f) != nullptr) {
            std::string s{line};
            if (!s.empty() && s.back() == '\n') s.pop_back();
            if (s.size() < 3 || s[1] != '\t') continue;
            const std::string rest = s.substr(2);
            if (s[0] == '-') { state.erase(loaded(rest)); continue; }
            const auto tab = rest.find('\t');
            if (s[0] != '+' || tab == std::string::npos) continue;
            state[loaded(rest.substr(0, tab))] = loaded(rest.substr(tab + 1));
        }
        std::fclose(f);
        // Keep only entries whose files are both still there, then rewrite
        // the journal compactly so it does not grow without bound.
        ++version_;
        alias_.clear();
        names_.clear();
        for (const auto& [from, to] : state) {
            std::string a = from, b = to;
            // an environment's old absolute names: its own files first, or a
            // copy would go on using (and writing) the original's
            const bool old = a.find("/upper/") != std::string::npos && !a.starts_with(upper_ + "/");
            if ((old && relocated(a, b)) || (there(a) && there(b)) || relocated(a, b)) {
                names_[b].push_back(a);
                alias_[a] = std::move(b);
            }
        }
        // whole or not at all: a crash halfway must not lose the links
        const std::string tmp = journal_ + ".tmp";
        std::FILE* w = std::fopen(tmp.c_str(), "w");
        if (w == nullptr) return;
        for (const auto& [a, b] : alias_) write(w, '+', a, b);
        if (host::close_synced(w)) (void)host::rename(tmp.c_str(), journal_.c_str());
        else (void)std::remove(tmp.c_str());
    }
};

}  // namespace lx::kernel
