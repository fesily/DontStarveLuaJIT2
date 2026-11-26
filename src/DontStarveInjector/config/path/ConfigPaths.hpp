#pragma once
// Path candidates and env helpers for config cascade (CF-S3).
#include "ModIdentity.hpp"
#include "game_info.hpp"

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ds::config::path {

std::filesystem::path GetModConfigDataDir(
    std::string_view ownid, const std::filesystem::path &cluster_name = std::filesystem::path{"client_save"});

// <klei>/DoNotStarveTogether/<ownid>/client_save - the client's working "save"
// root and the root DST's mod io sandbox uses for relative mod paths. With an
// empty ownid the most recently written client_save is used (Steam identity
// unavailable); empty when nothing matches.
std::filesystem::path GetClientSaveDir(std::string_view ownid);
std::filesystem::path GetModConfigDataFileName(std::string_view modname);

GameInfo GetServerGameInfo();
std::vector<std::filesystem::path>
GetServerModOverridesPaths(const GameInfo &game_info,
                           const std::optional<std::string> &ownerdir_hint);

// External-pack native admission: the one modoverrides.lua that authorises
// native loads for this shard.
//  1) explicit -ownerdir hint
//  2) standard <conf_dir>/<cluster>/<shard>/modoverrides.lua
//  3) cluster-level <conf_dir>/<cluster>/modoverrides.lua
//  4) exactly one non-account owner directory with a shard file
// Numeric client account directories never count as a dedicated-server owner.
// `reason` on failure: "no_persistent_root" | "not_found" | "ambiguous_owner".
std::filesystem::path
GetServerModOverridesForAdmission(const GameInfo &game_info,
                                  const std::optional<std::string> &ownerdir_hint,
                                  std::string *reason);

// Client save root for one Steam account. An explicit
// -persistent_storage_root / -conf_dir wins; otherwise the platform Klei root.
// Never falls back to the newest account directory (empty account_id → empty).
std::filesystem::path GetClientSaveDirForAccount(std::uint32_t account_id);

std::string read_env_or_cmd_value(const char *key);

bool is_supported_lua_vm_type(std::string_view value);

} // namespace ds::config::path
