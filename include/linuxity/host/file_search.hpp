// linuxity/host/file_search.hpp
//
// Does a host file contain a byte string? Without reading it into memory.
//
// guest_env.hpp asks this of a rootfs's locale-archive (a NUL-delimited name
// table that can be hundreds of MiB) to learn whether the guest's libc can
// load a locale. It mapped the file and ran memmem -- neither of which the
// Win32 CRT has, so the one environment policy every host shares could not
// compile on Windows and that runner hardcoded its own environment instead.
// The search is host policy over a host file, so it lives here, once: mmap
// where the host has it, a bounded streaming scan where it does not.
#pragma once

#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

#if !defined(_WIN32)
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace lx::host {

[[nodiscard]] inline bool file_contains(const std::string& path, std::string_view needle) {
    if (needle.empty()) return true;
#if !defined(_WIN32)
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    bool hit = false;
    struct ::stat st{};
    if (::fstat(fd, &st) == 0 && st.st_size > 0) {
        void* m = ::mmap(nullptr, static_cast<std::size_t>(st.st_size), PROT_READ, MAP_PRIVATE, fd, 0);
        if (m != MAP_FAILED) {
            hit = ::memmem(m, static_cast<std::size_t>(st.st_size), needle.data(), needle.size()) != nullptr;
            ::munmap(m, static_cast<std::size_t>(st.st_size));
        }
    }
    ::close(fd);
    return hit;
#else
    std::FILE* f = std::fopen(path.c_str(), "rb");
    if (!f) return false;
    // Chunks that overlap by needle.size()-1, so a match across a chunk
    // boundary is still seen.
    std::vector<char> buf(std::size_t{1} << 20);
    const std::size_t keep = needle.size() - 1;
    std::size_t have = 0;
    bool hit = false;
    for (;;) {
        const std::size_t n = std::fread(buf.data() + have, 1, buf.size() - have, f);
        if (n == 0) break;
        have += n;
        if (std::string_view{buf.data(), have}.find(needle) != std::string_view::npos) { hit = true; break; }
        if (have > keep) {
            std::memmove(buf.data(), buf.data() + have - keep, keep);
            have = keep;
        }
    }
    std::fclose(f);
    return hit;
#endif
}

}  // namespace lx::host
