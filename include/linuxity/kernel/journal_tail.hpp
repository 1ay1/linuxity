// linuxity/kernel/journal_tail.hpp
//
// Following an append-only journal that OTHER processes also append to.
//
// The overlay keeps two journals beside the upper layer: metadata (owners,
// modes) and whiteouts (deleted lower files). Each linuxity process caches
// them in memory. Where every guest process is its own linuxity (macOS:
// fork = a new process), each cache must catch up on what the others
// appended -- or `rm f; stat f` from the next process still finds f (dpkg
// then refused to rename over a file that no longer existed).
//
// One follower for both, so the rules are spelled once:
//   - one stat(2) when nothing changed;
//   - a REPLACED journal (compaction: new inode, or shorter) is re-read whole;
//   - only COMPLETE lines are consumed, so a line another process is half-way
//     through appending is read on the next call;
//   - our own appends advance the position only if the journal grew by just
//     them (wrote()): another process may have appended before us, and
//     skipping to the end would lose its line. The next follow() then replays
//     ours again, which is harmless (last line wins).
#pragma once

#include <sys/stat.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <string>
#include <string_view>
#include <system_error>

#include "linuxity/kernel/call_clock.hpp"

namespace lx::kernel {

class JournalTail {
public:
    void set_path(std::string p) { path_ = std::move(p); pos_ = 0; ino_ = 0; }
    [[nodiscard]] const std::string& path() const noexcept { return path_; }

    // Fold in what was appended since the last call. `reset()` is called
    // first when the journal was replaced; `line(sv)` for each new complete
    // line (without its newline). Returns the lines read.
    template <class Reset, class Line>
    std::size_t follow(Reset&& reset, Line&& line) {
        if (path_.empty() || CallClock::current(looked_)) return 0;
        looked_ = CallClock::now();
        struct ::stat st{};
        if (::stat(path_.c_str(), &st) != 0) return 0;
        const auto size = static_cast<long long>(st.st_size);
        const auto ino = static_cast<std::uint64_t>(st.st_ino);
        if (size == pos_ && ino == ino_) return 0;
        if (ino != ino_ || size < pos_) { reset(); pos_ = 0; }
        ino_ = ino;
        std::FILE* fp = std::fopen(path_.c_str(), "r");
        if (!fp) return 0;
        if (pos_ > 0 && std::fseek(fp, static_cast<long>(pos_), SEEK_SET) != 0) { std::fclose(fp); return 0; }
        std::size_t n = 0;
        char buf[8192];
        while (std::fgets(buf, sizeof buf, fp)) {
            std::size_t len = std::strlen(buf);
            if (len == 0 || buf[len - 1] != '\n') break;      // torn tail: not yet
            pos_ += static_cast<long long>(len);
            ++n;
            while (len && (buf[len - 1] == '\n' || buf[len - 1] == '\r')) --len;
            line(std::string_view{buf, len});
        }
        std::fclose(fp);
        return n;
    }

    // Read from the start (at load time).
    template <class Reset, class Line>
    std::size_t reload(Reset&& reset, Line&& line) {
        pos_ = 0; ino_ = 0; looked_ = 0;
        return follow(std::forward<Reset>(reset), std::forward<Line>(line));
    }

    // Cut off what a power cut or a full disk left after the last whole line:
    // half a line, or zeroes. Left there, the next line written is glued to
    // the half (another path altogether), and nothing after a zero is ever
    // read: files deleted since would be back. Only before anybody appends.
    static void mend(const std::string& path) {
        std::FILE* f = std::fopen(path.c_str(), "rb");
        if (!f) return;
        char buf[4096];
        long long size = 0, whole = 0, zero = -1;
        for (std::size_t n; (n = std::fread(buf, 1, sizeof buf, f)) > 0; size += static_cast<long long>(n))
            for (std::size_t k = 0; k < n && zero < 0; ++k) {
                const long long at = size + static_cast<long long>(k);
                if (buf[k] == '\0') zero = at;
                else if (buf[k] == '\n') whole = at + 1;
            }
        std::fclose(f);
        if (whole == size) return;
        std::error_code ec;
        std::filesystem::resize_file(path, static_cast<std::uintmax_t>(whole), ec);
    }

    // We just appended `bytes`, which our own table has already.
    void wrote(long long bytes) {
        struct ::stat st{};
        if (::stat(path_.c_str(), &st) == 0 && static_cast<std::uint64_t>(st.st_ino) == ino_ &&
            static_cast<long long>(st.st_size) == pos_ + bytes)
            pos_ += bytes;
    }

    // We just rewrote the journal from our own table (compaction): it is
    // already folded in, so don't read it back as someone else's.
    void adopt() {
        struct ::stat st{};
        if (::stat(path_.c_str(), &st) == 0) {
            pos_ = static_cast<long long>(st.st_size);
            ino_ = static_cast<std::uint64_t>(st.st_ino);
        }
    }

private:
    std::string path_;
    long long pos_{0};          // journal bytes already folded in
    std::uint64_t ino_{0};      // ...of this inode
    std::uint64_t looked_{0};   // the call (CallClock) it was last looked at in
};

}  // namespace lx::kernel
