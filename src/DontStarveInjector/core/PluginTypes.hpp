#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace ds::plugin {

enum class PluginPhase : uint32_t {
    None           = 0,
    EarlyNative    = 1u << 0,
    AfterLuaBridge = 1u << 1,
    AfterModMain   = 1u << 2,
    OnDemand       = 1u << 3,
};

inline constexpr PluginPhase operator|(PluginPhase a, PluginPhase b) {
    return static_cast<PluginPhase>(static_cast<uint32_t>(a) | static_cast<uint32_t>(b));
}
inline constexpr PluginPhase operator&(PluginPhase a, PluginPhase b) {
    return static_cast<PluginPhase>(static_cast<uint32_t>(a) & static_cast<uint32_t>(b));
}
inline constexpr bool has_phase(PluginPhase set, PluginPhase bit) {
    return (static_cast<uint32_t>(set) & static_cast<uint32_t>(bit)) != 0;
}

enum class PluginStatus : uint8_t {
    Registered = 0,
    Disabled,
    Failed,
    Loaded,
};

enum class PluginFailReason : uint8_t {
    None = 0,
    MissingHardDep,
    MissingService,
    Conflict,
    Cycle,
    LoadThrew,
};

struct PluginEvent {
    std::string plugin_id;
    PluginPhase phase = PluginPhase::None;
    PluginStatus status = PluginStatus::Registered;
    PluginFailReason reason = PluginFailReason::None;
    std::string detail;
};

enum class ConfigValueType : uint8_t {
    None = 0,
    Bool,
    String,
    Number,
};

struct ConfigValue {
    ConfigValueType type = ConfigValueType::None;
    bool b = false;
    double n = 0;
    std::string s;

    static ConfigValue boolean(bool v) {
        ConfigValue c;
        c.type = ConfigValueType::Bool;
        c.b = v;
        return c;
    }
    static ConfigValue string(std::string v) {
        ConfigValue c;
        c.type = ConfigValueType::String;
        c.s = std::move(v);
        return c;
    }
    static ConfigValue number(double v) {
        ConfigValue c;
        c.type = ConfigValueType::Number;
        c.n = v;
        return c;
    }
};

using ConfigView = std::unordered_map<std::string, ConfigValue>;

enum class OptionRuleKind : uint8_t {
    AlwaysOn = 0, // no options gate (still subject to can_load)
    AllOf,
    AnyOf,
    StringNeq, // key != expected
    StringEq,  // key == expected
};

struct OptionRule {
    OptionRuleKind kind = OptionRuleKind::AlwaysOn;
    std::vector<std::string> keys; // AllOf / AnyOf
    std::string pred_key;          // StringNeq / StringEq
    std::string pred_expected;
};

struct PluginContext {
    void *injector = nullptr;
    bool is_client = true;
    // Host-filled role facts the manifest's `requires` is evaluated against.
    bool is_windows = false;
    bool has_luajit = false;
    // State phases only: TheWorld.ismastersim. A state without a world reads
    // false, exactly like the Lua host's `TheWorld ~= nil and ... or false`.
    bool is_mastersim = false;
    const ConfigView *config = nullptr;
    // Host-filled before load(): requires_services (hard) + soft_requires present only.
    std::unordered_map<std::string, void *> services;
};

// Declarative gate shared by both hosts (`requires` in the package manifest).
// A value of -1 means "not constrained"; 0/1 mean "must be false/true".
struct PluginRequires {
    int8_t is_client = -1;
    int8_t is_windows = -1;
    int8_t has_luajit = -1;
    // Only a state phase can evaluate this (TheWorld exists); a process phase
    // (EarlyNative) cannot, so a package that declares it needs a state phase.
    int8_t is_mastersim = -1;

    bool satisfied_by(const PluginContext &ctx) const {
        return matches(is_client, ctx.is_client) && matches(is_windows, ctx.is_windows) &&
               matches(has_luajit, ctx.has_luajit) && matches(is_mastersim, ctx.is_mastersim);
    }
    bool constrains_state_phase() const { return is_mastersim >= 0; }

private:
    static bool matches(int8_t want, bool actual) {
        return want < 0 || (want != 0) == actual;
    }
};

struct PluginManifest {
    std::string id;
    std::string version;
    std::vector<std::string> depends;
    std::vector<std::string> soft_depends;
    std::vector<std::string> conflicts;
    // Service deps (names registered via PluginHost::register_service in module_init).
    std::vector<std::string> requires_services;       // hard — missing => MissingService
    std::vector<std::string> soft_requires_services;  // soft — inject if present
    PluginPhase phases = PluginPhase::AfterModMain;
    bool support_reload = false;
    int priority = 100; // lower first within phase when topo-tied
    OptionRule options{};
    // `requires` in the manifest; `requires` itself is a C++ keyword.
    PluginRequires role{};
};

// Plugin object committed by a module. Identity, phases, dependencies, priority,
// the option gate and the declarative `requires` all come from the package manifest
// (`modinfo.lua`) the loader hands to PluginHost::begin_module_registration; the
// object carries behavior only. Override `can_load` for a condition no manifest
// field can express (e.g. an instruction-set requirement).
struct IPlugin {
    virtual ~IPlugin() = default;
    virtual bool can_load(const PluginContext &) const { return true; }
    virtual void load(PluginContext &) = 0;
    virtual void unload(PluginContext &) = 0;
};

} // namespace ds::plugin
