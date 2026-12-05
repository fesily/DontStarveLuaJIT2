#include "PluginPackages.hpp"

#include "PluginPath.hpp"
#include "PluginServiceManifest.hpp"
#include "util/PathText.hpp"

#include <algorithm>
#include <cstdio>
#include <string_view>
#include <unordered_set>

namespace ds::plugin {
namespace {

const char *platform_module_extension() {
#if defined(_WIN32)
    return ".dll";
#elif defined(__APPLE__)
    return ".dylib";
#else
    return ".so";
#endif
}

// Current-platform module for a package directory: `<root>/<stem><ext>`, or the
// packaged twin the loader materializes on first use. Nothing is materialized here:
// the scan only answers "can this package activate a native face on this platform".
bool find_module(const std::filesystem::path &root, const std::string &stem,
                 std::filesystem::path *out) {
    std::filesystem::path name = root.filename();
    name += platform_module_extension();
    std::error_code ec;
    auto candidate = root / name;
    if (std::filesystem::is_regular_file(candidate, ec)) {
        *out = std::move(candidate);
        return true;
    }
#if defined(__APPLE__)
    std::filesystem::path so_name = root.filename();
    so_name += ".so";
    candidate = root / so_name;
    if (std::filesystem::is_regular_file(candidate, ec)) {
        *out = std::move(candidate);
        return true;
    }
#endif
    candidate += ".pkg";
    if (std::filesystem::is_regular_file(candidate, ec)) {
        *out = std::move(candidate);
        return true;
    }
    (void)stem;
    return false;
}

} // namespace

PluginPackageScan scan_builtin_plugin_packages() {
    PluginPackageScan scan;
    std::unordered_set<std::string> seen_stems;
    for (const auto &plugins_root : default_plugin_search_dirs()) {
        std::error_code ec;
        if (!std::filesystem::is_directory(plugins_root, ec)) {
            continue;
        }
        for (std::filesystem::directory_iterator it(plugins_root, ec), end; it != end;
             it.increment(ec)) {
            if (ec) {
                break;
            }
            std::error_code entry_ec;
            if (!it->is_directory(entry_ec) || entry_ec) {
                continue;
            }
            const std::string stem = util::path_to_utf8(it->path().filename());
            if (stem.rfind("plugin_", 0) != 0) {
                continue;
            }
            const auto root = it->path();
            std::error_code probe_ec;
            if (!std::filesystem::is_regular_file(root / "modinfo.lua", probe_ec)) {
                continue;
            }
            // First root wins per stem, exactly like DynamicPluginLoader.
            if (!seen_stems.insert(stem).second) {
                continue;
            }

            PluginPackage package;
            package.root = root;
            package.stem = stem;
            const auto json_path = root / "plugin.json";
            const bool has_service_manifest = std::filesystem::is_regular_file(json_path, probe_ec);
            if (!has_service_manifest) {
                scan.rejected.push_back(stem + ": missing plugin.json");
                continue;
            }
            package.info = parse_plugin_modinfo(root / "modinfo.lua");
            if (!package.info.ok) {
                scan.rejected.push_back(stem + ": modinfo:" + package.info.parse_error);
                continue;
            }
            PluginServiceManifest service_manifest;
            {
                std::ifstream input(json_path, std::ios::binary);
                std::string bytes(kPluginModinfoMaxBytes + 1, '\0');
                input.read(bytes.data(), static_cast<std::streamsize>(bytes.size()));
                bytes.resize(static_cast<std::size_t>(input.gcount()));
                std::string error;
                if (bytes.size() > kPluginModinfoMaxBytes ||
                    !parse_service_manifest(bytes, package.info, service_manifest, error) ||
                    (service_manifest.native_entry && *service_manifest.native_entry != stem) ||
                    ((package.info.plugin_id == "core.vm") != (stem == "plugin_core_vm"))) {
                    scan.rejected.push_back(stem + ": invalid plugin.json: " + error);
                    continue;
                }
            }
            const auto lua_entry = root / service_manifest.lua_entry.value_or("modmain.lua");
            const bool has_lua_entry = service_manifest.lua_entry &&
                std::filesystem::is_regular_file(lua_entry, probe_ec);
            if (service_manifest.lua_entry && !has_lua_entry) {
                scan.rejected.push_back(stem + ": missing Lua entry " + *service_manifest.lua_entry);
                continue;
            }
            if (has_lua_entry) {
                package.lua_entry = lua_entry;
            }
            const bool has_module = service_manifest.native_entry &&
                find_module(root, stem, &package.module);
            if (!has_module && !has_lua_entry) {
                scan.no_face.push_back(stem + ": no executable face on this platform");
                continue;
            }
            scan.packages.push_back(std::move(package));
        }
    }
    std::sort(scan.packages.begin(), scan.packages.end(),
              [](const PluginPackage &a, const PluginPackage &b) { return a.stem < b.stem; });
    return scan;
}

bool register_package_options(ConfigSchemaRegistry &into, const ConfigSchemaRegistry &preset,
                              const PluginModinfo &info, std::string *conflict) {
    // The mask every business key had while its module owned the schema.
    constexpr auto kLegacySources =
        static_cast<::ds::config::ConfigSourceMask>(::ds::config::ConfigSource::ModinfoDefault) |
        static_cast<::ds::config::ConfigSourceMask>(::ds::config::ConfigSource::SaveFile) |
        static_cast<::ds::config::ConfigSourceMask>(::ds::config::ConfigSource::EnvOrCmd);
    std::vector<std::string> added;
    auto rollback = [&]() {
        for (const auto &key : added) {
            (void)into.remove(key);
        }
    };
    for (const auto &row : info.configuration) {
        if (preset.find(row.key) != nullptr) {
            continue; // a preset key (L0 identity, VM trio, AngleBackend) wins
        }
        OptionSchemaEntry entry = row;
        entry.allowed_sources = kLegacySources;
        const bool existed = into.find(entry.key) != nullptr;
        if (!into.add(std::move(entry))) {
            rollback();
            if (conflict != nullptr) {
                *conflict = "configuration_options: '" + row.key +
                            "' differs from an earlier package's definition";
            }
            return false;
        }
        if (!existed) {
            added.push_back(row.key);
        }
    }
    return true;
}

} // namespace ds::plugin
