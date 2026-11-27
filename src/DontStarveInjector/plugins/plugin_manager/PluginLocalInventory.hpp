#pragma once

#include "PluginPinConfig.hpp"
#include "core/PluginPath.hpp"

#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace ds::plugin {

// On-disk plugin, identified by the package's own modinfo.lua.
struct LocalPluginEntry {
    std::string id;                           // plugin_id from modinfo.lua
    std::string version;                      // package version ("X.Y.Z" when released)
    std::string module;                       // filename (e.g. plugin_dummy.dll)
    std::optional<std::string> build_config;  // plugin_build_config stamp; absent = unstamped
    std::filesystem::path path;               // the package's module file
    bool has_module = false;
};

// Scan plugins_dir for packages carrying a current-platform module plus a valid
// modinfo.lua with a native face. A package whose manifest is missing/unreadable,
// or whose id another package also declares, is not offered as updatable.
// Pure filesystem — takes an explicit path so unit tests can use a temp dir.
std::vector<LocalPluginEntry> scan_local_inventory(const std::filesystem::path &plugins_dir);

// The single plugin root from default_plugin_search_dirs(); empty when the
// runtime has no root (broken override / no plugins/ sibling). No module-relative
// fallback: the manager must never operate on a tree the loader refuses.
// Uses Injector's process-wide PluginPath state.
std::filesystem::path resolve_plugins_dir();

// Channel cache: plugin id → version from last fetched remote manifest (empty offline).
using ChannelVersionCache = std::unordered_map<std::string, std::string>;

// Status row for one plugin id.
struct PluginStatusEntry {
    std::string id;
    std::optional<std::string> local_version;
    std::optional<std::string> desired_version;
    std::optional<std::string> channel_version;
    std::optional<std::string> pin_source; // "override" | "channel"
    std::string state;                     // ok | missing | update_available | unknown
    std::string module;
    std::optional<std::string> build_config;      // local package's modinfo stamp
    bool build_mismatch = false;                  // local stamp differs from this build
};

// Build full status rows from config + local inventory (+ optional channel cache).
// No network. Without channel cache, desired comes from override pins only.
std::vector<PluginStatusEntry> build_plugin_status(
    const PluginPinConfig &cfg,
    const std::vector<LocalPluginEntry> &inventory,
    const ChannelVersionCache &channel_cache = {});

// Apply plan entries: {id, from, to, reason} for version mismatches / missing preferred.
struct PlanAction {
    std::string id;
    std::optional<std::string> from; // local version or nullopt if missing
    std::string to;
    std::string reason; // version_mismatch | missing | prefer_present
};

std::vector<PlanAction> build_plan_actions(
    const PluginPinConfig &cfg,
    const std::vector<LocalPluginEntry> &inventory,
    const ChannelVersionCache &channel_cache = {});

} // namespace ds::plugin
