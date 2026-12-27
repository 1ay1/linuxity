// src/display/core/us_keys.hpp -- which key of a US keyboard types a
// character, for text that has to reach an app as key presses.
#pragma once

#include <cstdint>
#include <optional>

namespace lx::display {

struct UsKey { std::uint32_t code; bool shift; };   // code: evdev

[[nodiscard]] constexpr std::optional<UsKey> us_key(char32_t c) noexcept {
    // each row starts at `first`, plain and shifted
    struct Row { std::uint32_t first; const char* plain; const char* shifted; };
    constexpr Row rows[] = {{2, "1234567890-=", "!@#$%^&*()_+"},
                            {16, "qwertyuiop[]", "QWERTYUIOP{}"},
                            {30, "asdfghjkl;'`", "ASDFGHJKL:\"~"},
                            {43, "\\zxcvbnm,./", "|ZXCVBNM<>?"}};
    switch (c) {
        case U'\n': case U'\r': return UsKey{28, false};
        case U'\t': return UsKey{15, false};
        case U'\b': return UsKey{14, false};
        case U' ': return UsKey{57, false};
        case 0x1b: return UsKey{1, false};
        default: break;
    }
    if (c >= 0x7f) return std::nullopt;
    for (const Row& r : rows)
        for (std::uint32_t k = 0; r.plain[k]; ++k) {
            if (static_cast<char32_t>(r.plain[k]) == c) return UsKey{r.first + k, false};
            if (static_cast<char32_t>(r.shifted[k]) == c) return UsKey{r.first + k, true};
        }
    return std::nullopt;
}

static_assert(us_key(U'a')->code == 30 && us_key(U'Z')->code == 44 && us_key(U'?')->code == 53 &&
              us_key(U'~')->code == 41 && us_key(U'|')->code == 43 && us_key(U'=')->code == 13);

}  // namespace lx::display
