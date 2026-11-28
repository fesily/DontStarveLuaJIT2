#include "ExternalOwnerConfig.hpp"

#include "EnabledDstMods.hpp"
#include "PluginPackages.hpp"
#include "config/CascadeEngine.hpp"
#include "config/path/ConfigPaths.hpp"
#include "config/sources/SaveParse.hpp"
#include "util/PathText.hpp"

#include <cstdio>
#include <filesystem>
#include <system_error>

namespace ds::plugin {
namespace {

std::filesystem::path g_owner_config_dir_for_test;

std::filesystem::path client_config_dir() {
    if (!g_owner_config_dir_for_test.empty()) {
        return g_owner_config_dir_for_test;
    }
    const auto account = enabled_mod_account_id();
    if (account == 0) {
        return {}; // no attributable owner: nothing may authorise its options
    }
    return ::ds::config::path::GetModConfigDataDir(std::to_string(account));
}

} // namespace

void set_external_owner_config_dir_for_test(const std::filesystem::path &dir) {
    g_owner_config_dir_for_test = dir;
}

bool read_external_owner_config(bool is_client, const std::string &modname,
                               const PluginModinfo &info, ConfigView *out) {
    if (out == nullptr) {
        return false;
    }
    out->clear();
    const auto schema = owner_option_schema(info);
    if (schema.size() == 0) {
        return true; // no options to override
    }

    namespace sp = ::ds::config::save_parse;
    namespace path = ::ds::config::path;
    ConfigView partial;
    if (is_client) {
        const auto dir = client_config_dir();
        if (dir.empty()) {
            return false;
        }
        const auto file = dir / path::GetModConfigDataFileName(modname);
        std::error_code ec;
        if (!std::filesystem::is_regular_file(file, ec)) {
            return false;
        }
        if (!sp::read_save_file(file, schema, partial)) {
            std::fprintf(stderr, "[plugin-discover] owner config unreadable mod=%s path=%s\n",
                         modname.c_str(), util::path_to_utf8(file).c_str());
            return false;
        }
    } else {
        const auto profile = enabled_mod_profile_path(false);
        if (profile.empty()) {
            return false;
        }
        if (!sp::read_modoverrides(profile, {modname}, schema, partial)) {
            return false;
        }
    }

    *out = std::move(partial);
    return true;
}

} // namespace ds::plugin
