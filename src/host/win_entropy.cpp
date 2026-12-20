// src/host/win_entropy.cpp
//
// The Win32 half of host/entropy.hpp: the host CSPRNG. Out of line so that
// <windows.h> stays out of the portable headers that ask for random bytes
// (procfs's /proc/sys/kernel/random/uuid, the loader's AT_RANDOM).
#if defined(_WIN32)

#include "linuxity/host/entropy.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN 1
#endif
#include <windows.h>

bool lx::host::win::random_bytes(void* buf, std::size_t len) noexcept {
    // RtlGenRandom, exposed as SystemFunction036. It is what the Windows CRT
    // uses underneath and needs no CryptoAPI handle; resolved dynamically
    // because it has no public header declaration.
    using RtlGenRandomFn = BOOLEAN(WINAPI*)(PVOID, ULONG);
    static const RtlGenRandomFn gen = [] {
        HMODULE m = ::LoadLibraryW(L"advapi32.dll");
        return m ? reinterpret_cast<RtlGenRandomFn>(
                       reinterpret_cast<void*>(
                           ::GetProcAddress(m, "SystemFunction036")))
                 : nullptr;
    }();
    if (!gen) return false;
    // ULONG is 32-bit, so a huge request has to be chunked.
    auto* p = static_cast<unsigned char*>(buf);
    while (len > 0) {
        const ULONG chunk = static_cast<ULONG>(len > 0x1000'0000u ? 0x1000'0000u : len);
        if (gen(p, chunk) == FALSE) return false;
        p += chunk;
        len -= chunk;
    }
    return true;
}

#endif  // _WIN32
