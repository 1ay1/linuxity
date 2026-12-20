// src/host/win_symlink.cpp -- the Cygwin/MSYS2 symlink format on NTFS.
// See include/linuxity/host/win_symlink.hpp for why this format.
#if defined(_WIN32)

#include "linuxity/host/win_symlink.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN 1
#endif
#include <windows.h>

#include <cstring>

namespace lx::host::winlink {

namespace {
constexpr char kMagic[] = "!<symlink>";
constexpr std::size_t kMagicLen = sizeof kMagic - 1;
// No target is longer than PATH_MAX; a larger "link" is a regular file that
// happens to start with the magic, not a link.
constexpr DWORD kMaxLinkFile = kMagicLen + 2 + 2 * 4096 + 2;
}  // namespace

std::string utf8_of(std::wstring_view w) {
    if (w.empty()) return {};
    const int n = ::WideCharToMultiByte(CP_UTF8, 0, w.data(), int(w.size()), nullptr, 0, nullptr, nullptr);
    std::string s(std::size_t(n > 0 ? n : 0), '\0');
    if (n > 0) ::WideCharToMultiByte(CP_UTF8, 0, w.data(), int(w.size()), s.data(), n, nullptr, nullptr);
    return s;
}

std::wstring wide_of(std::string_view s, unsigned cp) {
    if (s.empty()) return {};
    const int n = ::MultiByteToWideChar(cp, 0, s.data(), int(s.size()), nullptr, 0);
    std::wstring w(std::size_t(n > 0 ? n : 0), L'\0');
    if (n > 0) ::MultiByteToWideChar(cp, 0, s.data(), int(s.size()), w.data(), n);
    return w;
}

bool may_be_link(std::uint32_t attrs) noexcept {
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_SYSTEM) != 0 &&
           (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

std::optional<std::string> decode(std::string_view bytes) {
    if (bytes.size() <= kMagicLen || bytes.substr(0, kMagicLen) != kMagic) return std::nullopt;
    std::string_view body = bytes.substr(kMagicLen);
    if (body.size() >= 2 && static_cast<unsigned char>(body[0]) == 0xFF &&
        static_cast<unsigned char>(body[1]) == 0xFE) {
        body.remove_prefix(2);
        std::wstring w(body.size() / 2, L'\0');
        std::memcpy(w.data(), body.data(), w.size() * 2);
        if (const auto z = w.find(L'\0'); z != std::wstring::npos) w.resize(z);
        if (w.empty()) return std::nullopt;
        return utf8_of(w);
    }
    if (const auto z = body.find('\0'); z != std::string_view::npos) body = body.substr(0, z);
    if (body.empty()) return std::nullopt;
    return std::string{body};
}

std::string encode(std::string_view target) {
    const std::wstring w = wide_of(target);
    std::string out{kMagic, kMagicLen};
    out += "\xFF\xFE";
    out.append(reinterpret_cast<const char*>(w.data()), w.size() * 2);
    out.append(2, '\0');
    return out;
}

std::optional<std::string> read(const std::wstring& path, std::uint32_t attrs) {
    if (attrs == kNoAttrs) attrs = ::GetFileAttributesW(path.c_str());
    if (!may_be_link(attrs)) return std::nullopt;
    HANDLE h = ::CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return std::nullopt;
    char buf[kMaxLinkFile];
    DWORD got = 0;
    const BOOL ok = ::ReadFile(h, buf, sizeof buf, &got, nullptr);
    ::CloseHandle(h);
    if (!ok || got == sizeof buf) return std::nullopt;
    return decode(std::string_view{buf, got});
}

bool create(std::string_view target, const std::wstring& path) {
    HANDLE h = ::CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_SYSTEM, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    const std::string bytes = encode(target);
    DWORD put = 0;
    const BOOL ok = ::WriteFile(h, bytes.data(), DWORD(bytes.size()), &put, nullptr);
    ::CloseHandle(h);
    if (!ok || put != bytes.size()) {
        const DWORD e = ::GetLastError();
        ::DeleteFileW(path.c_str());
        ::SetLastError(e);
        return false;
    }
    return true;
}

}  // namespace lx::host::winlink

#endif  // _WIN32
