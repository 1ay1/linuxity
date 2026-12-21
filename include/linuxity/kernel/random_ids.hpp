// linuxity/kernel/random_ids.hpp
//
// /proc/sys/kernel/random/{uuid,boot_id}: a fresh v4 UUID per read, and one
// fixed for the life of the machine. systemd expands %b from boot_id
// (systemd-tmpfiles skipped every rule naming it on Windows, which had no
// such file), Python's uuid and login profiles read uuid. Shared by the
// procfs synthesizer (vfs/procfs.hpp) and the WHP backend's /proc.
#pragma once

#include "linuxity/host/entropy.hpp"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <optional>
#include <string>

namespace lx::kernel {

// The text of a v4 UUID file: `boot` picks this machine's fixed boot id.
// nullopt when the host has no entropy to give.
[[nodiscard]] inline std::optional<std::string> random_uuid_text(bool boot) {
    static std::uint8_t boot_id[16];
    static const bool seeded = host::random_bytes(boot_id, sizeof boot_id);
    std::uint8_t b[16];
    if (boot) {
        if (!seeded) return std::nullopt;
        std::memcpy(b, boot_id, sizeof b);
    } else if (!host::random_bytes(b, sizeof b)) {
        return std::nullopt;
    }
    b[6] = static_cast<std::uint8_t>((b[6] & 0x0f) | 0x40);   // version 4
    b[8] = static_cast<std::uint8_t>((b[8] & 0x3f) | 0x80);   // RFC 4122 variant
    char s[40];
    std::snprintf(s, sizeof s, "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x\n",
                  b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14],
                  b[15]);
    return std::string{s};
}

}  // namespace lx::kernel
