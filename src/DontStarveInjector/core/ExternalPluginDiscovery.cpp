#include "ExternalPluginDiscovery.hpp"

#include "EnabledDstMods.hpp"
#include "PluginServiceManifest.hpp"
#include "config/sources/SaveParse.hpp"
#include "util/PathText.hpp"

#include <map>

namespace ds::plugin {
namespace {

std::filesystem::path find_native_module(const PluginPackageSpec &spec) {
#if defined(_WIN32)
    constexpr const char *extensions[] = {".dll"};
#elif defined(__APPLE__)
    constexpr const char *extensions[] = {".dylib", ".so"};
#else
    constexpr const char *extensions[] = {".so"};
#endif
    for (const auto *extension : extensions) {
        const auto name = spec.stem + extension;
        for (const auto &file : {name, name + ".pkg"}) {
            if (external_pack_file_is_regular(spec.root, file, nullptr, &spec.root_id)) {
                return spec.root / util::path_from_utf8(file);
            }
        }
    }
    return {};
}

ConfigView owner_config(const PluginPackageSpec &spec, bool is_client,
                        const std::filesystem::path &profile) {
    ConfigSchemaRegistry schema;
    ConfigView view;
    for (const auto &row : spec.info.configuration) {
        schema.add(row);
        view.emplace(row.key, row.default_value);
    }
    if (schema.size() == 0 || profile.empty()) {
        return view;
    }
    ConfigView saved;
    namespace sp = ds::config::save_parse;
    if (is_client) {
        const auto suffix = profile.filename() == "modindex_dev" ? "_dev" : "";
        const auto file = profile.parent_path() / "mod_config_data" /
            util::path_from_utf8("modconfiguration_" + spec.owner_modname + suffix +
                                 (spec.info.client_only_mod ? "" : "_CLIENT"));
        std::error_code ec;
        if (std::filesystem::is_regular_file(file, ec)) {
            sp::read_save_file(file, schema, saved);
        }
    } else {
        sp::read_modoverrides(profile, {spec.owner_modname}, schema, saved);
    }
    for (auto &[key, value] : saved) {
        view.insert_or_assign(key, std::move(value));
    }
    return view;
}

} // namespace

ExternalPluginScan scan_external_native_plugins(
    bool is_client, const std::set<std::string> &builtin_ids) {
    ExternalPluginScan scan;
    const auto profile = enabled_mod_profile_path(is_client);
    const auto mods = enumerate_enabled_dst_mods(is_client);
    std::map<std::string, PluginPackageSpec> candidates;
    std::set<std::string> duplicate_ids;
    for (const auto &mod : mods) {
        PluginPackageSpec spec;
        spec.root = mod.root;
        spec.owner_modname = mod.name;
        spec.external = true;
        spec.root_id = external_pack_root_identity(mod.root);
        if (!spec.root_id.valid) {
            continue;
        }
        const auto reject = [&](const std::string &reason) {
            scan.rejected.push_back(mod.name + ": " + reason);
        };
        const auto file = external_pack_read_file(mod.root, "plugin.json",
                                                  kPluginModinfoMaxBytes, &spec.root_id);
        if (file.status != PackFileStatus::Ok) {
            continue;
        }
        // Lua-only packages are discovered later, from the actual DST environments.
        const auto json = nlohmann::json::parse(file.bytes, nullptr, false);
        if (json.is_discarded()) {
            reject("invalid plugin.json");
            continue;
        }
        if (!json.contains("native")) {
            continue;
        }
        const auto modinfo = external_pack_read_file(mod.root, "modinfo.lua",
                                                     kPluginModinfoMaxBytes, &spec.root_id);
        if (modinfo.status != PackFileStatus::Ok) {
            reject("modinfo.lua unavailable");
            continue;
        }
        spec.info = parse_plugin_modinfo_bytes(modinfo.bytes, mod.name);
        if (!spec.info.ok) {
            reject("modinfo: " + spec.info.parse_error);
            continue;
        }
        PluginServiceManifest manifest;
        std::string error;
        if (!parse_service_manifest(file.bytes, spec.info, manifest, error) ||
            !manifest.native_entry) {
            reject("invalid plugin.json: " + error);
            continue;
        }
        const auto id = spec.info.plugin_id;
        if (id == "core.vm" || builtin_ids.contains(id)) {
            reject("reserved package ID: " + id);
            continue;
        }
        spec.stem = *manifest.native_entry;
        spec.module = find_native_module(spec);
        if (manifest.lua_entry) {
            if (!external_pack_file_is_regular(mod.root, *manifest.lua_entry,
                                                nullptr, &spec.root_id)) {
                reject("missing Lua entry: " + *manifest.lua_entry);
                continue;
            }
            spec.lua_entry = mod.root / util::path_from_utf8(*manifest.lua_entry);
        }
        if (spec.module.empty() && spec.lua_entry.empty()) {
            continue;
        }
        spec.config = owner_config(spec, is_client, profile);
        if (!candidates.try_emplace(id, std::move(spec)).second) {
            duplicate_ids.insert(id);
        }
    }
    for (auto &[id, spec] : candidates) {
        if (duplicate_ids.contains(id)) {
            scan.rejected.push_back(id + ": duplicate external package ID");
        } else {
            scan.packages.push_back(std::move(spec));
        }
    }
    return scan;
}

} // namespace ds::plugin
