// linuxity/host/entropy.hpp
//
// Cryptographic random bytes, one call, every host.
//
// WHY THIS FILE EXISTS. Entropy was fetched five different ways:
//
//   vfs/procfs.hpp          ::arc4random_buf     <-- in a PORTABLE header
//   runtime/darwin/load.hpp ::arc4random_buf
//   runtime/darwin/trap.hpp ::arc4random_buf
//   runtime/windows/api.hpp whp_random_bytes (RtlGenRandom)
//   runtime/posix_hostcalls ::getentropy
//
// The first one broke the Windows build. `arc4random_buf` is BSD/glibc-only
// and mingw has no such symbol, so `/proc/sys/kernel/random/uuid` -- a
// perfectly portable piece of procfs synthesis -- could not compile on
// Windows at all. CI had been failing on it before this work started.
//
// That is the duplication biting in its most ordinary form: the portable
// layer reached for whatever the author's host happened to provide.
//
// SECURITY, not convenience. This must be the real host CSPRNG. The guest's
// AT_RANDOM seeds its stack-protector canary and pointer guard, and
// /proc/sys/kernel/random/uuid is read by systemd tooling and Python's uuid
// module. A fixed or rand()-derived value would make every guest's canary
// identical, silently destroying the mitigation the guest believes it has --
// and it would look like it worked.
#pragma once

#include <cstddef>
#include <cstdint>

#if !defined(_WIN32)
#  include <cerrno>
#  include <unistd.h>
// getentropy's declaration moved around: glibc puts it in <unistd.h>, but
// Darwin and musl declare it in <sys/random.h>. Including both is the only
// spelling that compiles on all three (CI's macOS job caught this -- the
// Linux build was perfectly happy with <unistd.h> alone).
#  if defined(__APPLE__) || defined(__linux__)
#    include <sys/random.h>
#  endif
#endif

namespace lx::host {

#if defined(_WIN32)
namespace win {
// RtlGenRandom; src/host/win_entropy.cpp (out of line to keep <windows.h>
// out of portable headers -- see host/win_posix.hpp).
[[nodiscard]] bool random_bytes(void* buf, std::size_t len) noexcept;
}  // namespace win
#endif

// Fill `buf` with `len` cryptographically random bytes. Returns false only if
// the host CSPRNG is genuinely unavailable -- callers must treat that as an
// error rather than falling back to something weaker.
[[nodiscard]] inline bool random_bytes(void* buf, std::size_t len) noexcept {
    if (len == 0) return true;
#if defined(_WIN32)
    return win::random_bytes(buf, len);
#else
    // getentropy() is the portable spelling on glibc, musl and Darwin alike,
    // and unlike arc4random_buf it is declared everywhere we target. It caps
    // at 256 bytes per call, hence the loop.
    auto* p = static_cast<unsigned char*>(buf);
    while (len > 0) {
        const std::size_t chunk = len < 256 ? len : 256;
        if (::getentropy(p, chunk) != 0) {
            if (errno == EINTR) continue;
            return false;
        }
        p += chunk;
        len -= chunk;
    }
    return true;
#endif
}

} // namespace lx::host
