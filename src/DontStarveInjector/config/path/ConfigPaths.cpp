#include "ConfigPaths.hpp"

#include "config/InjectorHostConfig.hpp"
#include "config/path/OwnerDirs.hpp"
#include "game_info.hpp"
#include "util/PathText.hpp"

#include <algorithm>
#include <cstdlib>
#include <spdlog/fmt/std.h>
#include <spdlog/spdlog.h>
#include <string_view>

#ifdef _WIN32
#define NOMINMAX
#include <Windows.h>
#include <KnownFolders.h>
#include <ShlObj.h>
#pragma comment(lib, "Shell32.lib")
#endif

namespace ds::config::path {
namespace {

using namespace std::string_view_literals;

std::filesystem::path GetHomeDir() {
    auto home = std::getenv("HOME");
    if (home == nullptr) {
        home = std::getenv("USERPROFILE");
    }
    if (home == nullptr) {
        return {};
    }
    return std::filesystem::path{home};
}

std::filesystem::path GetUserDocumentsDir() {
#ifdef _WIN32
    PWSTR documents_path = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_Documents, KF_FLAG_DEFAULT, nullptr, &documents_path))) {
        std::filesystem::path documents_dir = documents_path;
        CoTaskMemFree(documents_path);
        return documents_dir;
    }
#endif
    const auto home_dir = GetHomeDir();
    if (home_dir.empty()) {
        return {};
    }
    return home_dir / "Documents";
}

std::filesystem::path GetPlatformKleiRootDir() {
#if defined(__linux__)
    const auto home_dir = GetHomeDir();
    if (home_dir.empty()) {
        return {};
    }
    return home_dir / ".klei";
#else
    const auto documents_dir = GetUserDocumentsDir();
    if (documents_dir.empty()) {
        return {};
    }
    return documents_dir / "Klei";
#endif
}

std::filesystem::path GetAppStorageBaseDir(std::string_view relative_path = {}) {
#if defined(__linux__)
    const auto home_dir = GetHomeDir();
    if (home_dir.empty()) {
        return {};
    }
    if (relative_path.empty()) {
        return home_dir;
    }
    std::string normalized{relative_path};
    std::replace(normalized.begin(), normalized.end(), '\\', '/');
    if (normalized == "Klei") {
        return home_dir / ".klei";
    }
    if (std::string_view{normalized}.starts_with("Klei/"sv)) {
        return home_dir / util::path_from_utf8(
                              std::string{".klei/"}.append(normalized.substr(sizeof("Klei/") - 1)));
    }
    return home_dir / util::path_from_utf8(relative_path);
#else
    const auto documents_dir = GetUserDocumentsDir();
    if (documents_dir.empty()) {
        return {};
    }
    if (relative_path.empty()) {
        return documents_dir;
    }
    return documents_dir / util::path_from_utf8(relative_path);
#endif
}

std::string_view GetDefaultPersistentStorageRoot() {
#if defined(_WIN32) || defined(__APPLE__)
    return "APP:Klei/"sv;
#else
    return ".klei/"sv;
#endif
}

std::filesystem::path GetKleiSaveDataDir(std::string_view ownid) {
    const auto klei_root = GetPlatformKleiRootDir();
    if (klei_root.empty()) {
        return {};
    }
    auto save_dir = klei_root / "DoNotStarveTogether";
    if (!ownid.empty()) {
        save_dir /= util::path_from_utf8(ownid);
    }
    spdlog::info("resolved Klei save data dir for ownid '{}' to {}", ownid,
                 save_dir);
    return save_dir;
}

std::filesystem::path GetPersistentStorageRootDir(std::string_view persist_root) {
    if (persist_root.empty()) {
        return {};
    }
    auto normalized = std::string{persist_root};
    constexpr auto app_prefix = "APP:"sv;
    if (std::string_view{normalized}.starts_with(app_prefix)) {
        normalized.erase(0, app_prefix.size());
        const auto resolved_root = GetAppStorageBaseDir(normalized);
        spdlog::info("resolved persistent storage root '{}' to {}", persist_root,
                     resolved_root);
        return resolved_root;
    }
    const auto root = util::path_from_utf8(normalized);
    if (root.is_absolute()) {
        spdlog::info("using absolute persistent storage root {}", root);
        return root;
    }
    const auto base = GetHomeDir();
    if (base.empty()) {
        return {};
    }
    const auto resolved_root = base / root;
    spdlog::info("resolved relative persistent storage root '{}' to {}", persist_root,
                 resolved_root);
    return resolved_root;
}

void add_path_candidate(std::vector<std::filesystem::path> &candidates,
                        const std::filesystem::path &candidate) {
    if (candidate.empty()) {
        return;
    }
    if (std::find(candidates.begin(), candidates.end(), candidate) == candidates.end()) {
        candidates.push_back(candidate);
    }
}

} // namespace

std::filesystem::path GetModConfigDataDir(std::string_view ownid,
                                         const std::filesystem::path &cluster_name) {
    auto save_dir = GetKleiSaveDataDir(ownid);
    if (save_dir.empty()) {
        return {};
    }
    return save_dir / cluster_name / "mod_config_data";
}

std::filesystem::path GetClientSaveDir(std::string_view ownid) {
    const auto klei_root = GetPlatformKleiRootDir();
    if (klei_root.empty()) {
        return {};
    }
    const auto game_root = klei_root / "DoNotStarveTogether";
    if (!ownid.empty()) {
        return game_root / util::path_from_utf8(ownid) / "client_save";
    }
    std::error_code ec;
    std::filesystem::path newest;
    std::filesystem::file_time_type newest_time{};
    for (const auto &entry : std::filesystem::directory_iterator(game_root, ec)) {
        if (ec) {
            break;
        }
        const auto candidate = entry.path() / "client_save";
        if (!std::filesystem::is_directory(candidate, ec)) {
            continue;
        }
        const auto written = std::filesystem::last_write_time(candidate, ec);
        if (ec) {
            continue;
        }
        if (newest.empty() || written > newest_time) {
            newest = candidate;
            newest_time = written;
        }
    }
    return newest;
}

std::filesystem::path GetModConfigDataFileName(std::string_view modname) {
    std::string_view ext = InjectorConfig::instance()->AppVersionDevPatch ? "_dev" : "";
    return std::string("modconfiguration_").append(modname).append(ext);
}

std::string read_env_or_cmd_value(const char *key) {
    char buffer[256] = {};
    InjectorConfig::getEnvOrCmdValue(key, buffer, sizeof(buffer));
    return buffer;
}

GameInfo GetServerGameInfo() {
    GameInfo game_info;
    if (auto runtime_info = readGameInfo()) {
        game_info = *runtime_info;
    }
    if (auto value = read_env_or_cmd_value("persistent_storage_root"); !value.empty()) {
        game_info.persist_root = value;
    }
    // Overrides are UTF-8 text (see getEnvOrCmdValue): decode once, here.
    if (auto value = read_env_or_cmd_value("conf_dir"); !value.empty()) {
        game_info.config_dir = util::path_from_utf8(value);
    } else if (auto value = read_env_or_cmd_value("config_dir"); !value.empty()) {
        game_info.config_dir = util::path_from_utf8(value);
    }
    if (auto value = read_env_or_cmd_value("cluster"); !value.empty()) {
        game_info.cluster_name = util::path_from_utf8(value);
    }
    if (auto value = read_env_or_cmd_value("shard"); !value.empty()) {
        game_info.shared_name = util::path_from_utf8(value);
    }
    if (game_info.persist_root.empty()) {
        game_info.persist_root = std::string{GetDefaultPersistentStorageRoot()};
    }
    if (game_info.config_dir.empty()) {
        game_info.config_dir = std::filesystem::path{"DoNotStarveTogether"};
    }
    if (game_info.cluster_name.empty()) {
        game_info.cluster_name = std::filesystem::path{"Cluster_1"};
    }
    if (game_info.shared_name.empty()) {
        game_info.shared_name = std::filesystem::path{"Master"};
    }
    return game_info;
}

std::vector<std::filesystem::path>
GetServerModOverridesPaths(const GameInfo &game_info,
                           const std::optional<std::string> &ownerdir_hint) {
    std::vector<std::filesystem::path> candidates;
    const auto persist_root = GetPersistentStorageRootDir(game_info.persist_root);
    if (persist_root.empty()) {
        return candidates;
    }
    const auto config_root = persist_root / game_info.config_dir;
    const auto shard_suffix =
        game_info.cluster_name / game_info.shared_name / "modoverrides.lua";

    if (ownerdir_hint && !ownerdir_hint->empty()) {
        add_path_candidate(candidates, config_root / util::path_from_utf8(*ownerdir_hint) /
                                          shard_suffix);
    }

    std::error_code ec;
    if (std::filesystem::exists(config_root, ec) && std::filesystem::is_directory(config_root, ec)) {
        // Owner dir names come from the save root: the scan compares path
        // components and never narrows them, so a folder the ANSI code page
        // cannot represent cannot throw here.
        std::string scan_stop_reason;
        for (const auto &ownerdir :
             list_owner_dirs(config_root, game_info.cluster_name, &scan_stop_reason)) {
            add_path_candidate(candidates, ownerdir / shard_suffix);
        }
        if (!scan_stop_reason.empty()) {
            spdlog::warn("owner dir scan under {} stopped: {}", config_root,
                         scan_stop_reason);
        }
    }
    add_path_candidate(candidates, config_root / shard_suffix);
    return candidates;
}

bool is_supported_lua_vm_type(std::string_view value) {
    return value == "jit"sv || value == "game"sv || value == "lua51"sv || value == "51"sv ||
           value == "5.1"sv || value == "jit_gen"sv || value == "_51"sv;
}

namespace {

// A first-level directory name made only of ASCII digits is a client account
// save root, never a dedicated-server owner.
bool is_account_component(const std::filesystem::path &component) {
    const auto name = component.native();
    if (name.empty()) {
        return false;
    }
    for (const auto c : name) {
        if (c < static_cast<std::decay_t<decltype(c)>>('0') ||
            c > static_cast<std::decay_t<decltype(c)>>('9')) {
            return false;
        }
    }
    return true;
}

} // namespace

std::filesystem::path GetServerModOverridesForAdmission(
    const GameInfo &game_info, const std::optional<std::string> &ownerdir_hint,
    std::string *reason) {
    if (reason != nullptr) {
        reason->clear();
    }
    const auto persist_root = GetPersistentStorageRootDir(game_info.persist_root);
    if (persist_root.empty()) {
        if (reason != nullptr) {
            *reason = "no_persistent_root";
        }
        return {};
    }
    const auto config_root = persist_root / game_info.config_dir;
    const auto shard_suffix = game_info.cluster_name / game_info.shared_name / "modoverrides.lua";

    std::error_code ec;
    auto is_file = [&](const std::filesystem::path &candidate) {
        ec.clear();
        return std::filesystem::is_regular_file(candidate, ec) && !ec;
    };

    if (ownerdir_hint && !ownerdir_hint->empty()) {
        auto candidate = config_root / util::path_from_utf8(*ownerdir_hint) / shard_suffix;
        if (is_file(candidate)) {
            return candidate;
        }
    }
    // Standard shard path first: an un-owned dedicated server writes here and
    // must not be shadowed by a client's numeric account directory.
    auto standard = config_root / shard_suffix;
    if (is_file(standard)) {
        return standard;
    }
    auto cluster_level = config_root / game_info.cluster_name / "modoverrides.lua";
    if (is_file(cluster_level)) {
        return cluster_level;
    }

    std::vector<std::filesystem::path> matches;
    std::string scan_stop;
    for (const auto &owner :
         list_owner_dirs(config_root, game_info.cluster_name, &scan_stop)) {
        if (is_account_component(owner.filename())) {
            continue;
        }
        auto candidate = owner / shard_suffix;
        if (is_file(candidate)) {
            matches.push_back(candidate);
        }
    }
    if (matches.size() == 1) {
        return matches.front();
    }
    if (matches.size() > 1) {
        if (reason != nullptr) {
            *reason = "ambiguous_owner";
        }
        return {};
    }
    if (reason != nullptr) {
        *reason = "not_found";
    }
    return {};
}

std::filesystem::path GetClientSaveDirForAccount(std::uint32_t account_id) {
    if (account_id == 0) {
        return {};
    }
    // Same platform root resolution as the server paths (persistent_storage_root
    // default, -conf_dir override), so a client profile is found even when the
    // server binds a different conf_dir without an explicit persistent root.
    const auto game_info = GetServerGameInfo();
    const auto root = GetPersistentStorageRootDir(game_info.persist_root);
    if (root.empty()) {
        return {};
    }
    return root / game_info.config_dir / std::to_string(account_id) / "client_save";
}

} // namespace ds::config::path
