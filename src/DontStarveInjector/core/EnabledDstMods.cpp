#include "EnabledDstMods.hpp"

#include "ExternalPackFs.hpp"
#include "PluginModinfo.hpp"
#include "config/InjectorHostConfig.hpp"
#include "config/path/ConfigPaths.hpp"
#include "sdk/steam/Workshop.hpp"
#include "util/GamePaths.hpp"
#include "util/PathText.hpp"
#include "util/PersistentString.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <optional>
#include <string_view>
#include <unordered_set>

#if defined(_WIN32)
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <Windows.h>
#endif

namespace ds::plugin {
namespace {

using namespace ds::config::path;

std::string env_text(const char *name) {
#if defined(_WIN32)
    const std::wstring key(name, name + std::char_traits<char>::length(name));
    const wchar_t *value = ::_wgetenv(key.c_str());
    return value != nullptr ? util::path_to_utf8(std::filesystem::path(value)) : std::string{};
#else
    const char *value = std::getenv(name);
    return value != nullptr ? std::string{value} : std::string{};
#endif
}

std::filesystem::path env_path(const char *name) {
    const auto text = env_text(name);
    return text.empty() ? std::filesystem::path{} : util::path_from_utf8(text);
}

bool env_flag(const char *name) {
    const auto text = env_text(name);
    return !text.empty() && text != "0";
}

void push_unique(std::vector<std::filesystem::path> &roots, const std::filesystem::path &root) {
    if (root.empty()) {
        return;
    }
    for (const auto &existing : roots) {
        if (existing == root) {
            return;
        }
    }
    roots.push_back(root);
}

std::filesystem::path canonical_directory(const std::filesystem::path &candidate) {
    if (candidate.empty()) {
        return {};
    }
    std::error_code ec;
    if (!std::filesystem::is_directory(candidate, ec) || ec) {
        return {};
    }
    auto canonical = std::filesystem::weakly_canonical(candidate, ec);
    if (ec) {
        ec.clear();
        canonical = candidate.lexically_normal();
        if (ec) {
            return {};
        }
    }
    return canonical;
}

bool is_workshop_name(std::string_view name) {
    constexpr std::string_view prefix = "workshop-";
    if (name.size() <= prefix.size() || name.substr(0, prefix.size()) != prefix) {
        return false;
    }
    for (const char c : name.substr(prefix.size())) {
        if (c < '0' || c > '9') {
            return false;
        }
    }
    return true;
}

std::uint32_t steam_account_id_for_admission() {
    const auto seam = env_text("DS_LUAJIT_TEST_STEAM_ACCOUNT_ID");
    if (!seam.empty()) {
        return static_cast<std::uint32_t>(std::strtoul(seam.c_str(), nullptr, 10));
    }
#if defined(DS_PLUGIN_HOST_STATIC)
    return 0;
#else
    return InjectorCtx::instance()->steam_account_id;
#endif
}

// The engine branch patch (AppVersionDevPatch) forces GetBuildType to "dev"; the
// unpatched accessor reports the shipped branch. Client profiles are named after
// the effective branch: modindex_dev on dev, modindex otherwise.
bool engine_reports_dev_build() {
    if (env_flag("DS_LUAJIT_TEST_ENGINE_DEV_BUILD")) {
        return true;
    }
    // getEnvOrCmdValue is not cached (unlike InjectorConfig::AppVersionDevPatch),
    // so a caller that flips the flag is observed on the next admission.
    char value[16] = {};
    InjectorConfig::getEnvOrCmdValue("AppVersionDevPatch", value, sizeof(value));
    if (value[0] != '\0') {
        return true;
    }
#if defined(DS_PLUGIN_HOST_STATIC)
    return false;
#else
#  if defined(_WIN32)
    ds::sig::ResolveReport report{};
    if (!ds::sig::host_resolve("core.vm.build_type", &report) || report.target_va == 0) {
        return false;
    }
    using GetBuildTypeFn = const char *(*)(void *);
    const auto getter = reinterpret_cast<GetBuildTypeFn>(report.target_va);
    const char *engine_value = getter(nullptr);
    return engine_value != nullptr && std::string_view{engine_value} == "dev";
#  else
    return false;
#  endif
#endif
}

std::string client_modindex_name() {
    return engine_reports_dev_build() ? "modindex_dev" : "modindex";
}

// The profile file this role's enablement is read from. Empty when the role has no
// attributable owner (no Steam identity, no shard overrides).
std::filesystem::path client_profile_path() {
    std::filesystem::path profile = env_path("DS_LUAJIT_TEST_CLIENT_MODINDEX_PATH");
    if (profile.empty()) {
        const auto account = steam_account_id_for_admission();
        if (account == 0) {
            // No Steam identity: a client profile cannot be attributed to the
            // signed-in user, so no native external mod is authorised.
            std::fprintf(stderr,
                         "[plugin-discover] client profile unavailable reason=no_steam_identity\n");
            return {};
        }
        const auto save = GetClientSaveDirForAccount(account);
        if (save.empty()) {
            std::fprintf(stderr,
                         "[plugin-discover] client profile unavailable reason=no_save_dir "
                         "account=%u\n",
                         account);
            return {};
        }
        profile = save / client_modindex_name();
    }
    return profile;
}

std::vector<std::string> client_enabled_mod_names() {
    const auto profile = client_profile_path();
    if (profile.empty()) {
        return {};
    }
    // modindex is a Klei persistent string; GetPersistentString decodes it.
    const auto text = GetPersistentString(profile);
    if (!text) {
        std::fprintf(stderr, "[plugin-discover] client profile unreadable path=%s reason=%s\n",
                     util::path_to_utf8(profile).c_str(), text.error().c_str());
        return {};
    }
    std::string error;
    auto names = parse_enabled_mod_table(*text, util::path_to_utf8(profile),
                                         EnabledEntryFilter::ClientIndexEntry, &error);
    if (!error.empty()) {
        // "Read it but got nothing" must be distinguishable from "no mods enabled".
        const std::string tail = text->size() > 60 ? text->substr(text->size() - 60) : *text;
        std::fprintf(stderr,
                     "[plugin-discover] client profile unparsed path=%s bytes=%zu tail=%s "
                     "reason=%s\n",
                     util::path_to_utf8(profile).c_str(), text->size(), tail.c_str(),
                     error.c_str());
    }
    return names;
}

std::filesystem::path server_profile_path() {
    std::filesystem::path profile = env_path("DS_LUAJIT_TEST_MODOVERRIDES_PATH");
    if (profile.empty()) {
        const auto game_info = GetServerGameInfo();
        std::optional<std::string> ownerdir;
        const auto ownerdir_value = read_env_or_cmd_value("ownerdir");
        if (!ownerdir_value.empty()) {
            ownerdir = ownerdir_value;
        }
        std::string reason;
        profile = GetServerModOverridesForAdmission(game_info, ownerdir, &reason);
    }
    return profile;
}

std::vector<std::string> server_enabled_mod_names() {
    const auto profile = server_profile_path();
    if (profile.empty()) {
        return {};
    }
    return parse_modoverrides_enabled_names(profile);
}

} // namespace

DstModRoots default_dst_mod_roots(bool is_client) {
    DstModRoots roots;
    roots.game_install = env_path("DS_LUAJIT_TEST_GAME_INSTALL");
    if (roots.game_install.empty()) {
        const auto exe_dir = util::executable_dir();
        if (!exe_dir.empty()) {
            roots.game_install = exe_dir.parent_path();
        }
    }
    if (!roots.game_install.empty()) {
        roots.local_mods = roots.game_install / "mods";
    }

    const auto seam_roots = env_text("DS_LUAJIT_TEST_WORKSHOP_CONTENT");
    if (!seam_roots.empty()) {
        std::size_t start = 0;
        while (start <= seam_roots.size()) {
            const std::size_t end = seam_roots.find_first_of(";|", start);
            const auto part = seam_roots.substr(
                start, end == std::string::npos ? std::string::npos : end - start);
            if (!part.empty()) {
                push_unique(roots.workshop_roots, util::path_from_utf8(part));
            }
            if (end == std::string::npos) {
                break;
            }
            start = end + 1;
        }
    }
    if (is_client) {
        push_unique(roots.workshop_roots, util::workshop_content_root());
    } else {
        const auto game_info = GetServerGameInfo();
        if (!roots.game_install.empty()) {
            push_unique(roots.workshop_roots,
                        roots.game_install / "ugc_mods" / game_info.cluster_name /
                            game_info.shared_name / "content" / "322330");
        }
        if (const auto &captured = ds::sdk::steam::GetWorkshopDirectory()) {
            push_unique(roots.workshop_roots, *captured);
        }
    }
    return roots;
}

std::filesystem::path resolve_dst_mod_root(const std::string &mod_name,
                                           const DstModRoots &roots,
                                           std::string *reason) {
    if (reason != nullptr) {
        reason->clear();
    }
    if (!external_pack_name_is_single_component(mod_name) ||
        mod_name.find("..") != std::string::npos) {
        if (reason != nullptr) {
            *reason = "unsafe_name";
        }
        return {};
    }

    if (is_workshop_name(mod_name)) {
        const std::string id = mod_name.substr(std::string("workshop-").size());
        std::vector<std::filesystem::path> found;
        const auto add_unique = [&found](const std::filesystem::path &candidate) {
            const auto canonical = canonical_directory(candidate);
            if (canonical.empty()) {
                return;
            }
            for (const auto &existing : found) {
                if (existing == canonical) {
                    return;
                }
            }
            found.push_back(canonical);
        };
        // Steam and kLei content roots name the item by its numeric id; a local
        // mods entry keeps the "workshop-<id>" name (link or copy).
        for (const auto &workshop_root : roots.workshop_roots) {
            add_unique(workshop_root / id);
            add_unique(workshop_root / mod_name);
        }
        if (!roots.local_mods.empty()) {
            add_unique(roots.local_mods / mod_name);
        }
        if (found.size() == 1) {
            return found.front();
        }
        if (found.size() > 1) {
            if (reason != nullptr) {
                *reason = "ambiguous_root";
            }
            return {};
        }
        if (reason != nullptr) {
            *reason = "no_root";
        }
        return {};
    }

    if (roots.local_mods.empty()) {
        if (reason != nullptr) {
            *reason = "no_local_mods";
        }
        return {};
    }
    const auto canonical = canonical_directory(roots.local_mods / mod_name);
    if (canonical.empty()) {
        if (reason != nullptr) {
            *reason = "no_root";
        }
        return {};
    }
    return canonical;
}

std::vector<std::string> parse_modoverrides_enabled_names(const std::filesystem::path &path) {
    std::string bytes;
    {
        std::ifstream in(path, std::ios::binary);
        if (!in) {
            return {};
        }
        bytes.assign(std::istreambuf_iterator<char>{in}, std::istreambuf_iterator<char>{});
    }
    if (bytes.size() > kPluginModinfoMaxBytes) {
        return {};
    }
    std::string error;
    return parse_enabled_mod_table(bytes, util::path_to_utf8(path),
                                   EnabledEntryFilter::ProfileEntry, &error);
}

std::uint32_t enabled_mod_account_id() {
    return steam_account_id_for_admission();
}

std::filesystem::path enabled_mod_profile_path(bool is_client) {
    return is_client ? client_profile_path() : server_profile_path();
}

std::vector<EnabledDstMod> enumerate_enabled_dst_mods(bool is_client) {
    auto names = is_client ? client_enabled_mod_names() : server_enabled_mod_names();
    if (names.empty()) {
        return {};
    }
    std::sort(names.begin(), names.end(), [](const std::string &a, const std::string &b) {
        return std::string_view{a} < std::string_view{b};
    });
    names.erase(std::unique(names.begin(), names.end()), names.end());

    const auto roots = default_dst_mod_roots(is_client);

    std::vector<EnabledDstMod> out;
    std::unordered_set<std::string> seen_roots;
    for (const auto &name : names) {
        std::string reason;
        const auto root = resolve_dst_mod_root(name, roots, &reason);
        if (root.empty()) {
            std::fprintf(stderr, "[plugin-discover] skip mod=%s reason=root:%s\n", name.c_str(),
                         reason.c_str());
            continue;
        }
        if (!seen_roots.insert(util::path_to_utf8_generic(root)).second) {
            std::fprintf(stderr, "[plugin-discover] skip mod=%s reason=duplicate_root\n",
                         name.c_str());
            continue;
        }
        out.push_back(EnabledDstMod{name, root});
    }
    return out;
}

} // namespace ds::plugin
