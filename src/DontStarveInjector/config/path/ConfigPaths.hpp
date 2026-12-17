#pragma once
// Path candidates and env helpers for config cascade (CF-S3).
#include "ModIdentity.hpp"
#include "game_info.hpp"

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>

namespace ds::config::path {

std::filesystem::path GetModConfigDataFileName(std::string_view modname);

GameInfo GetServerGameInfo();

// Plugin admission and configuration loading use the same dedicated server modoverrides.lua
// With explicit -ownerdir, only the owned shard is eligible
// Without an explicit owner, check in order
//  1) standard <conf_dir>/<cluster>/<shard>/modoverrides.lua
//  2) cluster-level <conf_dir>/<cluster>/modoverrides.lua
//  3) exactly one non-account owner directory with a shard file
// Numeric account directories require an explicit owner
// `reason` on failure: "no_persistent_root" | "not_found" | "ambiguous_owner".
std::filesystem::path
GetServerModOverridesPath(const GameInfo &game_info,
                          const std::optional<std::string> &ownerdir_hint,
                          std::string *reason);

// Client save root for one Steam account. An explicit
// -persistent_storage_root / -conf_dir wins; otherwise the platform Klei root.
// Never falls back to the newest account directory (empty account_id → empty).
std::filesystem::path GetClientSaveDirForAccount(std::uint32_t account_id);

// Only an explicit numeric owner links a server to a client's profile.
std::filesystem::path GetClientSaveDirForOwner(std::string_view owner);

// Startup save selection for this process: the ownerdir hint that scopes the
// server modoverrides lookup, and the client_save root the injector reads its own
// config from. Only an explicit startup -ownerdir is a hint: a logged-in Steam
// account id never selects a server save, and a client never takes one.
struct ProcessSaveSelection {
    std::optional<std::string> ownerdir_hint;
    std::filesystem::path client_save;
};

ProcessSaveSelection ResolveProcessSaveSelection(bool is_client, std::uint32_t steam_account_id,
                                                 std::string_view explicit_ownerdir);

std::string read_env_or_cmd_value(const char *key);

bool is_supported_lua_vm_type(std::string_view value);

} // namespace ds::config::path
