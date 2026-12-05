// test_config_view_build — ConfigView SSOT merge (BuildConfigView).
// CF-S4: BuildConfigView(schema, resolved) fills late schema defaults only;
// ResolvedConfig.view is Host SSOT (no GameJitModConfig dual bag for gates).
#include "config/ConfigSchema.hpp"
#include "core/PluginConfigBridge.hpp"
#include "core/PluginTypes.hpp"

#include <algorithm>
#include <string>
#include <doctest/doctest.h>

using namespace ds::plugin;

// Production-like schema defaults (matches plugins after C-S1).
static ConfigSchemaRegistry make_production_schema() {
    ConfigSchemaRegistry schema;
    {
        OptionSchemaEntry e;
        e.key = "NetworkOpt";
        e.type = ConfigValueType::Bool;
        e.default_value = ConfigValue::boolean(true);
        REQUIRE(schema.add(std::move(e)));
    }
    {
        OptionSchemaEntry e;
        e.key = "EnableNetSim";
        e.type = ConfigValueType::Bool;
        e.default_value = ConfigValue::boolean(false);
        REQUIRE(schema.add(std::move(e)));
    }
    {
        OptionSchemaEntry e;
        e.key = "EnableVBPool";
        e.type = ConfigValueType::Bool;
        e.default_value = ConfigValue::boolean(false);
        REQUIRE(schema.add(std::move(e)));
    }
    {
        OptionSchemaEntry e;
        e.key = "AngleBackend";
        e.type = ConfigValueType::String;
        e.default_value = ConfigValue::string("auto");
        e.allowed = {"auto", "vulkan", "d3d11", "d3d9"};
        REQUIRE(schema.add(std::move(e)));
    }
    return schema;
}

// Build a cascade-like resolved view (core + business keys).
static ConfigView make_resolved(std::initializer_list<std::pair<const char *, ConfigValue>> entries = {}) {
    ConfigView view;
    // Core keys always present after cascade (modinfo defaults at minimum).
    view["DisableJITWhenServer"] = ConfigValue::boolean(false);
    view["LuaVmType"] = ConfigValue::string("");
    view["EnabledGenGC"] = ConfigValue::boolean(false);
    for (const auto &p : entries) {
        view[p.first] = p.second;
    }
    return view;
}

TEST_CASE("test_config_view_build/vbpool_true_maps_to_config_key") {
    ConfigView resolved = make_resolved({
        {"EnableVBPool", ConfigValue::boolean(true)},
        {"AngleBackend", ConfigValue::string("auto")},
        {"DisableJITWhenServer", ConfigValue::boolean(true)},
    });

    ConfigView view = BuildConfigView(make_production_schema(), resolved);
    auto it = view.find("EnableVBPool");
    REQUIRE_NE(it, view.end());
    REQUIRE(it->second.type == ConfigValueType::Bool);
    REQUIRE(it->second.b == true);
}

TEST_CASE("test_config_view_build/vbpool_false_maps_to_config_key") {
    ConfigView resolved = make_resolved({
        {"EnableVBPool", ConfigValue::boolean(false)},
        {"AngleBackend", ConfigValue::string("vulkan")},
        {"DisableJITWhenServer", ConfigValue::boolean(false)},
    });

    ConfigView view = BuildConfigView(make_production_schema(), resolved);
    auto it = view.find("EnableVBPool");
    REQUIRE_NE(it, view.end());
    REQUIRE(it->second.type == ConfigValueType::Bool);
    REQUIRE(it->second.b == false);

    auto angle = view.find("AngleBackend");
    REQUIRE_NE(angle, view.end());
    REQUIRE(angle->second.type == ConfigValueType::String);
    REQUIRE(angle->second.s == "vulkan");

    auto server_disabled = view.find("DisableJITWhenServer");
    REQUIRE_NE(server_disabled, view.end());
    REQUIRE(server_disabled->second.type == ConfigValueType::Bool);
    REQUIRE(server_disabled->second.b == false);

    auto net = view.find("NetworkOpt");
    REQUIRE_NE(net, view.end());
    REQUIRE(net->second.type == ConfigValueType::Bool);
    REQUIRE(net->second.b == true); // late schema default
}

TEST_CASE("test_config_view_build/build_config_view_schema_defaults_and_overlay") {
    ConfigSchemaRegistry schema = make_production_schema();
    ConfigView resolved = make_resolved({
        {"EnableVBPool", ConfigValue::boolean(true)}, // overlay over schema default false
        {"AngleBackend", ConfigValue::string("d3d11")},
        {"DisableJITWhenServer", ConfigValue::boolean(true)},
        {"LuaVmType", ConfigValue::string("jit")},
        {"EnabledGenGC", ConfigValue::boolean(true)},
    });

    ConfigView view = BuildConfigView(schema, resolved);

    // Schema defaults for keys cascade did not set.
    REQUIRE_EQ(view.at("NetworkOpt").type, ConfigValueType::Bool);
    REQUIRE_EQ(view.at("NetworkOpt").b, true);
    REQUIRE_EQ(view.at("EnableNetSim").type, ConfigValueType::Bool);
    REQUIRE_EQ(view.at("EnableNetSim").b, false);

    // Cascade-resolved overlays preserved.
    REQUIRE_EQ(view.at("EnableVBPool").b, true);
    REQUIRE_EQ(view.at("AngleBackend").s, "d3d11");

    // Core from resolved.
    REQUIRE_EQ(view.at("DisableJITWhenServer").b, true);
    REQUIRE_EQ(view.at("LuaVmType").s, "jit");
    REQUIRE_EQ(view.at("EnabledGenGC").b, true);
}

TEST_CASE("test_config_view_build/resolved_values_not_overwritten_by_schema_defaults") {
    ConfigSchemaRegistry schema = make_production_schema();
    ConfigView resolved = make_resolved({
        {"EnableVBPool", ConfigValue::boolean(false)},
        {"AngleBackend", ConfigValue::string("auto")},
        {"NetworkOpt", ConfigValue::boolean(false)},
        {"EnableNetSim", ConfigValue::boolean(true)},
    });

    ConfigView view = BuildConfigView(schema, resolved);
    // Cascade values win; schema defaults must not clobber.
    REQUIRE_EQ(view.at("EnableVBPool").b, false);
    REQUIRE_EQ(view.at("AngleBackend").s, "auto");
    REQUIRE_EQ(view.at("NetworkOpt").b, false);
    REQUIRE_EQ(view.at("EnableNetSim").b, true);
}

TEST_CASE("test_config_view_build/late_schema_defaults_for_missing_keys") {
    ConfigSchemaRegistry schema = make_production_schema();
    ConfigView resolved = make_resolved(); // no business keys

    ConfigView view = BuildConfigView(schema, resolved);

    auto it = view.find("EnableNetSim");
    REQUIRE_NE(it, view.end());
    REQUIRE(it->second.type == ConfigValueType::Bool);
    REQUIRE(it->second.b == false);

    // Empty schema must not invent EnableNetSim or NetworkOpt.
    ConfigSchemaRegistry empty;
    ConfigView legacy = BuildConfigView(empty, resolved);
    REQUIRE_EQ(legacy.find("EnableNetSim"), legacy.end());
    REQUIRE_EQ(legacy.find("NetworkOpt"), legacy.end());
    // Resolved VM keys still present.
    REQUIRE_NE(legacy.find("DisableJITWhenServer"), legacy.end());
}

TEST_CASE("test_config_view_build/network_opt_not_forced_when_schema_has_false") {
    ConfigSchemaRegistry schema;
    {
        OptionSchemaEntry e;
        e.key = "NetworkOpt";
        e.type = ConfigValueType::Bool;
        e.default_value = ConfigValue::boolean(false);
        REQUIRE(schema.add(std::move(e)));
    }
    ConfigView resolved = make_resolved();
    ConfigView view = BuildConfigView(schema, resolved);
    REQUIRE_EQ(view.at("NetworkOpt").b, false);
}
