#pragma once

// Native access to files shared with the current DST client save.
// Lua uses the engine's relative unsafedata paths. The install marker and boot
// log are owned by InjectorBootstrap and have a separate installation path.

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>

namespace ds::unsafedata {

std::filesystem::path client_dir(std::uint32_t account_id);

inline std::filesystem::path sentinel_path(const std::filesystem::path &base) {
    return base.empty() ? std::filesystem::path() : base / "luajit_crash.json";
}

inline std::filesystem::path config_path(const std::filesystem::path &client_save) {
    if (client_save.empty()) {
        return {};
    }
    return client_save / "unsafedata" / "luajit_config.json";
}

// --- crash sentinel ---------------------------------------------------------
// Armed ("{1}") right before the injector takes over the Lua VM and cleared by
// the mod once the game reaches post-init, so a boot that never gets there
// leaves the record behind.

// Arm record: injection is in flight this boot.
inline constexpr const char *kArmed = "{1}";
// Skip record: the previous armed boot never signalled success.
inline constexpr const char *kSkipped = "{2}";

inline std::string read_sentinel(const std::filesystem::path &path) {
    if (path.empty()) {
        return {};
    }
    std::ifstream fp(path, std::ios::binary);
    if (!fp) {
        return {};
    }
    char buf[32] = {};
    fp.read(buf, 16);
    return std::string{buf, static_cast<size_t>(fp.gcount())};
}

inline void write_sentinel(const std::filesystem::path &path, std::string_view content) {
    if (path.empty()) {
        return;
    }
    std::error_code ec;
    std::filesystem::create_directories(path.parent_path(), ec);
    std::ofstream fp(path, std::ios::binary | std::ios::trunc);
    fp.write(content.data(), static_cast<std::streamsize>(content.size()));
}

// true: injection may proceed, and the sentinel is armed for this boot.
// A recorded crash skips exactly one boot; the next launch retries, so a stale
// record can never disable the injector for good.
inline bool allow_inject(const std::filesystem::path &path) {
    if (path.empty()) {
        return true;
    }
    if (read_sentinel(path) == kArmed) {
        write_sentinel(path, kSkipped);
        return false;
    }
    write_sentinel(path, kArmed);
    return true;
}

} // namespace ds::unsafedata
