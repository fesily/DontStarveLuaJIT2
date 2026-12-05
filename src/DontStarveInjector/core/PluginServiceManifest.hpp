#pragma once

#include "PluginModinfo.hpp"

#include <nlohmann/json.hpp>
#include <algorithm>
#include <fstream>
#include <set>

namespace ds::plugin {

inline constexpr char kLuaIo2ServiceId[] = "io2";

struct PluginServiceManifest {
    std::optional<std::string> native_entry;
    std::optional<std::string> lua_entry;
};

inline bool parse_service_manifest(std::string_view bytes, PluginModinfo &info,
                                  PluginServiceManifest &manifest, std::string &error,
                                  bool allow_native = true) {
    using Json = nlohmann::json;
    try {
        const auto root = Json::parse(bytes);
        const auto id = root.at("id").get<std::string>();
        if (!plugin_id_is_safe(id) || (id == "core.vm" && !allow_native)) {
            error = "invalid or reserved package ID: " + id;
            return false;
        }
        const auto service_ids = [](const Json &entry, const char *key) {
            std::vector<std::string> ids;
            const auto rows = entry.value(key, Json::array());
            if (!rows.is_array()) {
                throw std::invalid_argument{key};
            }
            std::set<std::string> seen;
            for (const auto &row : rows) {
                auto id = (row.is_object() ? row.at("id") : row).get<std::string>();
                if (!plugin_id_is_safe(id) || !seen.insert(id).second) {
                    throw std::invalid_argument{"invalid or repeated service ID: " + id};
                }
                if (std::string_view{key} == "provides" &&
                    (id == "vm.luajit" || id == kLuaIo2ServiceId)) {
                    throw std::invalid_argument{"reserved service ID: " + id};
                }
                ids.push_back(std::move(id));
            }
            return ids;
        };
        const auto entry_name = [](const Json &entry) {
            auto name = entry.at("entry").get<std::string>();
            if (!plugin_id_is_safe(name) || name == ".") {
                throw std::invalid_argument{"invalid entry filename"};
            }
            return name;
        };
        if (allow_native && root.contains("native")) {
            const auto &native = root.at("native");
            manifest.native_entry = entry_name(native);
            if (!info.native.has_value()) {
                info.native.emplace();
            }
            info.native->requires_services = service_ids(native, "requires");
            info.native->provides_services = service_ids(native, "provides");
            for (const auto &row : native.value("provides", Json::array())) {
                if (row.is_object() && row.value("expose_to_lua", false)) {
                    info.native->provides_lua_services.push_back(row.at("id").get<std::string>());
                }
            }
            if (root.contains("lua") && !native.contains("enabled_by")) {
                throw std::invalid_argument{"dual-entry package requires enabled_by"};
            }
            if (native.contains("enabled_by")) {
                auto key = native.at("enabled_by").get<std::string>();
                const auto option = std::find_if(info.configuration.begin(), info.configuration.end(),
                    [&](const auto &row) {
                        return row.key == key && row.default_value.type == ConfigValueType::Bool;
                    });
                if (option == info.configuration.end()) {
                    throw std::invalid_argument{"enabled_by must name a boolean mod option"};
                }
                info.native->enabled_by = std::move(key);
            }
        }
        if (root.contains("lua")) {
            const auto &lua = root.at("lua");
            manifest.lua_entry = entry_name(lua);
            info.lua_services_provided = service_ids(lua, "provides");
            info.lua_services_required = service_ids(lua, "requires");
        }
        if (!manifest.native_entry && !manifest.lua_entry) {
            throw std::invalid_argument{"no entry"};
        }
        info.plugin_id = id;
    } catch (const std::exception &ex) {
        error = ex.what();
        return false;
    }
    return true;
}

} // namespace ds::plugin
