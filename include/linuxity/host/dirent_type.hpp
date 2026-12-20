// linuxity/host/dirent_type.hpp
//
// `struct dirent::d_type`, portably.
//
// d_type is a BSD/Linux extension, not POSIX. Linux and Darwin have it (it is
// the fast path that avoids an lstat per directory entry); MinGW's struct
// dirent does not. Rather than #ifdef the readdir loop -- which is hot, and
// which already has a correct DT_UNKNOWN fallback for filesystems that do not
// report a type -- detect the member and report DT_UNKNOWN when it is absent.
//
// That routes Windows down the lstat path the loop ALREADY implements for
// XFS/NFS, so there is one code path instead of two, and no behavior to
// re-verify: a host without d_type looks exactly like a filesystem without
// d_type.
#pragma once

#include <dirent.h>
#include <sys/stat.h>
#include <string>
#include <string_view>
#include <type_traits>

#include "linuxity/host/win_posix.hpp"

namespace lx::host {

template <class D>
concept HasDType = requires(const D& d) { d.d_type; };

// The entry's type, or DT_UNKNOWN when the host cannot say.
template <class D>
[[nodiscard]] inline int dirent_type_of(const D* e) noexcept {
    if constexpr (HasDType<D>) return int(e->d_type);
    else                       { (void)e; return DT_UNKNOWN; }
}

// The entry's type, ASKING the host when readdir can't say. For a listing
// that reports types without a stat fallback of its own: comparing
// dirent_type() == DT_DIR directly misfiles every directory as a file on a
// host or filesystem without d_type (Windows; XFS without ftype; NFS).
template <class D>
[[nodiscard]] inline int dirent_type_in(std::string_view dir, const D* e) {
    const int t = dirent_type_of(e);
    if (t != DT_UNKNOWN) return t;
    std::string p{dir};
    if (p.empty() || p.back() != '/') p += '/';
    p += e->d_name;
    struct ::stat st{};
    if (::lstat(p.c_str(), &st) != 0) return DT_UNKNOWN;
    if (S_ISDIR(st.st_mode)) return DT_DIR;
    if (S_ISLNK(st.st_mode)) return DT_LNK;
    if (S_ISREG(st.st_mode)) return DT_REG;
    if (S_ISCHR(st.st_mode)) return DT_CHR;
    if (S_ISBLK(st.st_mode)) return DT_BLK;
    if (S_ISFIFO(st.st_mode)) return DT_FIFO;
    if (S_ISSOCK(st.st_mode)) return DT_SOCK;
    return DT_UNKNOWN;
}

} // namespace lx::host

// Unqualified spelling for the core's readdir loops.
template <class D>
[[nodiscard]] inline int dirent_type(const D* e) noexcept {
    return ::lx::host::dirent_type_of(e);
}
