#include "LuajitConfigFile.hpp"
#include "config/BaseOptionKeys.hpp"
#include "plugins/plugin_core_vm/VmOptionKeys.hpp"
#include <nlohmann/json.hpp>
#include <fstream>

namespace nlohmann {
    void to_json(json& j, const luajit_config& s) {
        using ds::config::keys::kDisableJITWhenServer;
        using ds::config::keys::kModmainPath;
        j = json{{std::string{kModmainPath}, s.modmain_path},
                  {std::string{kDisableJITWhenServer}, s.server_disable_luajit}};
    }

    void from_json(const json& j, luajit_config& s) {
        using ds::config::keys::kDisableJITWhenServer;
        using ds::config::keys::kModmainPath;
        if (auto path = j.find(std::string{kModmainPath}); path != j.end() && path->is_string()) {
            path->get_to(s.modmain_path);
        }

        if (j.contains(std::string{kDisableJITWhenServer})) {
            j.at(std::string{kDisableJITWhenServer}).get_to(s.server_disable_luajit);
        } else if (j.contains("server_disable_luajit")) {
            j.at("server_disable_luajit").get_to(s.server_disable_luajit);
        }
    }
}

std::optional<luajit_config> luajit_config::read_from_file(const std::filesystem::path &path) {
    if (path.empty())
        return std::nullopt;
    std::ifstream sf(path);
    if (!sf.is_open())
        return std::nullopt;
    try {
        nlohmann::json j;
        sf >> j;
        return j.get<luajit_config>();
    } catch (...) {
        return std::nullopt;
    }
}
