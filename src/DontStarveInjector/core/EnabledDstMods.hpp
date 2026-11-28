#pragma once
#include "config/InjectorHostConfig.hpp" // DS_INJECTOR_CXX_API

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace ds::plugin {

struct EnabledDstMod {
    std::string name; // folder name as the game/profiles use it
    std::filesystem::path root;
};

// Directories a mod name may resolve into. Built from the process (game install,
// Workshop content roots); never from an enabled-name list.
struct DstModRoots {
    std::filesystem::path game_install;                // <game> (contains mods/)
    std::filesystem::path local_mods;                  // <game_install>/mods
    std::vector<std::filesystem::path> workshop_roots; // each .../content/322330
};

// is_client selects the Workshop roots: client = -ugc_directory/Steam default;
// server = <game_install>/ugc_mods/<cluster>/<shard>/content/322330 plus the UGC
// root captured by the Steam hook. Test seams: DS_LUAJIT_TEST_GAME_INSTALL,
// DS_LUAJIT_TEST_WORKSHOP_CONTENT.
DS_INJECTOR_CXX_API DstModRoots default_dst_mod_roots(bool is_client);

// Stateless mod-name -> canonical root mapping. workshop-<digits> names resolve
// under Workshop content roots; every other name under <game_install>/mods.
// `reason` on failure: "unsafe_name" | "no_local_mods" | "no_root" |
// "ambiguous_root".
DS_INJECTOR_CXX_API std::filesystem::path
resolve_dst_mod_root(const std::string &mod_name, const DstModRoots &roots,
                     std::string *reason = nullptr);

// Parse a DST profile (modoverrides.lua) and collect names whose entry has
// enabled == true. Restricted sandbox, never the game VM.
DS_INJECTOR_CXX_API std::vector<std::string>
parse_modoverrides_enabled_names(const std::filesystem::path &path);

// Role-aware startup enablement:
//  client: <client_save>/modindex(_dev) of the current Steam account (explicit
//          -persistent_storage_root/-conf_dir or the platform Klei root).
//  server: the one modoverrides.lua selected by
//          GetServerModOverridesForAdmission.
// Unresolved names are omitted. Test seams:
// DS_LUAJIT_TEST_STEAM_ACCOUNT_ID, DS_LUAJIT_TEST_CLIENT_MODINDEX_PATH,
// DS_LUAJIT_TEST_MODOVERRIDES_PATH, DS_LUAJIT_TEST_ENGINE_DEV_BUILD.
DS_INJECTOR_CXX_API std::vector<EnabledDstMod> enumerate_enabled_dst_mods(bool is_client);

// The one profile file that role's enablement came from (client modindex / server
// modoverrides.lua). Empty when the role has no attributable owner. The same file
// supplies the external packs' own configuration_options overrides.
DS_INJECTOR_CXX_API std::filesystem::path enabled_mod_profile_path(bool is_client);

// Steam account id this process attributes client profiles / mod config data to
// (0 when no identity is available; always 0 in the host-static tests).
DS_INJECTOR_CXX_API std::uint32_t enabled_mod_account_id();

} // namespace ds::plugin
