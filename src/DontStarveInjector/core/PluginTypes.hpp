#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace ds::plugin {

enum class PluginStatus : uint8_t { Registered, Disabled, Failed, Loaded };
enum class ConfigValueType : uint8_t { None, Bool, String, Number };

struct ConfigValue {
    ConfigValueType type = ConfigValueType::None;
    bool b = false;
    double n = 0;
    std::string s;

    static ConfigValue boolean(bool v) {
        return {.type = ConfigValueType::Bool, .b = v};
    }
    static ConfigValue string(std::string v) {
        return {.type = ConfigValueType::String, .s = std::move(v)};
    }
    static ConfigValue number(double v) {
        return {.type = ConfigValueType::Number, .n = v};
    }
};

using ConfigView = std::unordered_map<std::string, ConfigValue>;

struct PluginContext {
    bool is_client = true;
    const ConfigView *config = nullptr;
    const std::vector<std::string> *required_services = nullptr;
};

struct PluginManifest {
    std::optional<std::string> enabled_by;
    std::vector<std::string> requires_services;
    std::vector<std::string> provides_services;
    std::vector<std::string> provides_lua_services;
    std::vector<std::string> providers;
};

} // namespace ds::plugin
