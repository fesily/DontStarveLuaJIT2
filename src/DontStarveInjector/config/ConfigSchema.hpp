#pragma once
#include "core/PluginTypes.hpp"
#include "config/ConfigSource.hpp"

#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace ds::plugin {

struct OptionSchemaEntry {
    std::string key;
    ConfigValueType type = ConfigValueType::None;
    ConfigValue default_value{};
    std::vector<std::string> allowed; // empty = any
    ds::config::ConfigSourceMask allowed_sources = ds::config::kConfigSourceAll;
};

// Forward-declared; defined below.
class ConfigSchemaRegistry;

// Pure coerce of a typed raw value into ConfigValue per schema (C-S6).
// Bool accepts bool or 0/1 number; String checks allowed when non-empty;
// Number accepts number. Returns false without writing on failure.
bool TryCoerceSavedBool(bool raw, const OptionSchemaEntry &schema, ConfigValue &out);
bool TryCoerceSavedNumber(double raw, const OptionSchemaEntry &schema, ConfigValue &out);
bool TryCoerceSavedString(std::string_view raw, const OptionSchemaEntry &schema, ConfigValue &out);

// Register L0 base option schema: identity string keys
// (modmain_path, modname, modid, save_file) with normative allowed_sources.
// L0 identity only. Idempotent on conflict-free re-add.
void RegisterCoreOptionSchema(ConfigSchemaRegistry &r);

// L0 seed of the VM domain keys (LuaVmType, EnabledGenGC, DisableJITWhenServer).
// These are the one part of the VM domain the cascade owns itself; a package row of
// the same name never overrides them.
void RegisterCoreVmOptionSchema(ConfigSchemaRegistry &r);

// Business keys are the packages' own `configuration_options` rows, projected by
// core/PluginModinfo.cpp and registered through register_package_options() before
// any module is mapped. The preset entries built here therefore win over package
// rows, and no module_init contributes schema any more.

class ConfigSchemaRegistry {
public:
    // returns false on conflict (same key, different type/default/allowed)
    bool add(OptionSchemaEntry e);
    // Rollback of a staged entry (external module registration window).
    bool remove(std::string_view key);
    const OptionSchemaEntry *find(std::string_view key) const;
    std::vector<const OptionSchemaEntry *> all() const;
    size_t size() const { return entries_.size(); }

private:
    std::unordered_map<std::string, OptionSchemaEntry> entries_;
};

// Cascade schema for ds::config::resolve(): L0 identity keys, the VM trio, and the
// Mod/ modinfo widget keys that no package owns (AngleBackend).
// The VM keys must be present even when plugin_core_vm's ds_plugin_module_init
// never runs: DynamicPluginLoader can skip that module (load_failed /
// abi_mismatch / missing_init / init_failed / duplicate_stem) while
// CoreVmBootstrap still maps the DLL by path and calls only
// ds_core_vm_run_signature_and_replace. apply_partial() drops unknown keys, so
// without the seed LuaVmType is lost from the `lua_vm_type` env/cmd, the modinfo
// default and modoverrides alike; get_lua_vm_type() then returns
// GameLuaType::unknown, no VM library can be picked, the injector degrades to the
// game VM and the mod asks for a restart — one extra full vanilla-Lua boot.
// refresh_cascade_for_plugins() resolves against this schema plus the packages' rows.
ConfigSchemaRegistry BuildCascadeSchema();

} // namespace ds::plugin
