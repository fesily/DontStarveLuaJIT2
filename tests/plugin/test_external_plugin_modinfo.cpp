#include "core/PluginModinfo.hpp"
#include "core/PluginPackages.hpp"
#include "core/PluginServiceManifest.hpp"
#include "config/ConfigSchema.hpp"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <string>
#include <doctest/doctest.h>

namespace fs = std::filesystem;
using namespace ds::plugin;

namespace {

fs::path make_temp_dir(const char *name) {
    auto d = fs::temp_directory_path() / name;
    std::error_code ec;
    fs::remove_all(d, ec);
    fs::create_directories(d);
    return d;
}

fs::path write_modinfo(const fs::path &mod_root, const std::string &body) {
    fs::create_directories(mod_root);
    auto p = mod_root / "modinfo.lua";
    std::ofstream out(p, std::ios::binary);
    out << body;
    out.close();
    REQUIRE(fs::exists(p));
    return p;
}

PluginModinfo parse_body(const char *dir, const std::string &body) {
    auto root = make_temp_dir(dir);
    return parse_plugin_modinfo(write_modinfo(root, body));
}

} // namespace

TEST_CASE("test_external_plugin_modinfo/missing_file") {
    auto missing = fs::temp_directory_path() / "ds_external_modinfo_missing" / "modinfo.lua";
    std::error_code ec;
    fs::remove_all(missing.parent_path(), ec);
    auto info = parse_plugin_modinfo(missing);
    REQUIRE_FALSE(info.ok);
    REQUIRE(info.plugin_id.empty());
    REQUIRE_EQ(info.parse_error, "open_failed");
}

TEST_CASE("test_external_plugin_modinfo/throw_in_modinfo") {
    auto info = parse_body("ds_external_modinfo_throw", R"lua(
error("boom from modinfo")
luajit_plugin_pack = true
plugin_id = "never.reached"
)lua");
    REQUIRE_FALSE(info.ok);
    REQUIRE_FALSE(info.parse_error.empty());
}

TEST_CASE("test_external_plugin_modinfo/engine_global_reference_rejected") {
    auto info = parse_body("ds_external_modinfo_thenet", R"lua(
luajit_plugin_pack = true
plugin_id = "vendor.thenet"
TheNet:GetIsServer()
)lua");
    REQUIRE_FALSE(info.ok);
}

TEST_CASE("test_external_plugin_modinfo/pure_helpers_allowed") {
    auto info = parse_body("ds_external_modinfo_helpers", R"lua(
local parts = {}
table.insert(parts, "vendor")
table.insert(parts, string.format("%s", "feature"))
luajit_plugin_pack = true
version = "1.0.0"
plugin_id = parts[1] .. "." .. parts[2]
configuration_options = {
  { name = "sample", default = plugin_id .. "." .. math.floor(2.5) },
}
)lua");
    REQUIRE(info.ok);
    REQUIRE(info.plugin_id.empty());
    REQUIRE_EQ(info.configuration.at(0).default_value.s, "vendor.feature.2");
}

TEST_CASE("test_external_plugin_modinfo/string_dump_and_pcall_unavailable") {
    auto dump = parse_body("ds_external_modinfo_dump", R"lua(
luajit_plugin_pack = true
plugin_id = "vendor.x"
version = "1.0.0"
if string.dump ~= nil then error("string.dump available") end
)lua");
    REQUIRE(dump.ok);
    REQUIRE(dump.plugin_id.empty());

    // pcall/xpcall must not exist, so a budget overrun cannot be swallowed.
    auto pcall = parse_body("ds_external_modinfo_pcall", R"lua(
luajit_plugin_pack = true
plugin_id = "vendor.x"
local ok = pcall(function() while true do end end)
if ok then plugin_id = "vendor.swallowed" end
)lua");
    REQUIRE_FALSE(pcall.ok);
    REQUIRE_FALSE(pcall.parse_error.empty());
}

TEST_CASE("test_external_plugin_modinfo/instruction_budget_rejected") {
    auto info = parse_body("ds_external_modinfo_budget", R"lua(
luajit_plugin_pack = true
while true do end
)lua");
    REQUIRE_FALSE(info.ok);
    REQUIRE_FALSE(info.parse_error.empty());
}

TEST_CASE("test_external_plugin_modinfo/memory_budget_rejected") {
    auto info = parse_body("ds_external_modinfo_memory", R"lua(
luajit_plugin_pack = true
local t = {}
for i = 1, 100000000 do
  t[i] = "chunk" .. i
end
)lua");
    REQUIRE_FALSE(info.ok);
    REQUIRE_FALSE(info.parse_error.empty());
}

TEST_CASE("test_external_plugin_modinfo/binary_chunk_rejected") {
    auto info = parse_body("ds_external_modinfo_binary", std::string("\x1bLua\x51\x00 ..binary.."));
    REQUIRE_FALSE(info.ok);
    REQUIRE_EQ(info.parse_error, "binary_chunk");
}

TEST_CASE("test_external_plugin_modinfo/no_file_side_effects") {
    auto root = make_temp_dir("ds_external_modinfo_sentinel");
    auto sentinel = root / "executed.txt";
    auto payload = root / "payload.lua";
    {
        std::ofstream out(payload, std::ios::binary);
        out << "local f = io.open([[" << sentinel.generic_string() << "]], 'w')\n"
               "if f then f:write('x'); f:close() end\n";
    }
    auto info = parse_plugin_modinfo(
        write_modinfo(root, "dofile([[" + payload.generic_string() + "]])\n"));
    REQUIRE_FALSE(info.ok);
    REQUIRE_FALSE(fs::exists(sentinel));
}

TEST_CASE("test_external_plugin_modinfo/folder_name_available") {
    auto info = parse_body("ds_external_modinfo_folder", R"lua(
luajit_plugin_pack = true
configuration_options = { { name = "sample", default = folder_name } }
version = "1.0.0"
)lua");
    REQUIRE(info.ok);
    REQUIRE_EQ(info.configuration.at(0).default_value.s, "ds_external_modinfo_folder");
}

TEST_CASE("test_external_plugin_modinfo/enabled_mod_table_filters") {
    const std::string body = R"lua(
return {
  ["enabled"] = { enabled = true },
  ["disabled"] = { enabled = false },
  ["temp"] = { enabled = true, temp_disabled = true },
  ["bad"] = { enabled = true, disabled_bad = true },
  ["incompatible"] = { enabled = true, disabled_incompatible_with_mode = true },
  ["nested"] = { enabled = true, configuration_options = { temp_config_options = { { a = 1 } } } },
  ["plain"] = true,
}
)lua";
    std::string error;
    auto client = parse_enabled_mod_table(body, "modindex", EnabledEntryFilter::ClientIndexEntry,
                                          &error);
    REQUIRE(error.empty());
    REQUIRE_EQ(client.size(), 2);
    REQUIRE(std::find(client.begin(), client.end(), "enabled") != client.end());
    REQUIRE(std::find(client.begin(), client.end(), "nested") != client.end());

    auto server = parse_enabled_mod_table(body, "modoverrides.lua",
                                          EnabledEntryFilter::ProfileEntry, &error);
    REQUIRE(error.empty());
    REQUIRE_EQ(server.size(), 5); // enabled, temp, bad, incompatible, nested
}

TEST_CASE("test_external_plugin_modinfo/client_modindex_known_mods_wrapper") {
    // Real DST client modindex shape: entries live under known_mods, alongside
    // unrelated scalars (the wrapper must be unwrapped, not treated as a mod).
    const std::string body = R"lua(
return {
  disable_special_event_warning = false,
  known_api_version = 10,
  known_mods = {
    ["enabled_mod"] = { enabled = true, temp_enabled = false, temp_disabled = false },
    ["temp_mod"] = { enabled = true, temp_disabled = true },
    ["off_mod"] = { enabled = false },
  },
}
)lua";
    std::string error;
    auto names = parse_enabled_mod_table(body, "modindex", EnabledEntryFilter::ClientIndexEntry,
                                         &error);
    REQUIRE(error.empty());
    REQUIRE_EQ(names.size(), 1);
    REQUIRE_EQ(names[0], "enabled_mod");
}

TEST_CASE("test_external_plugin_modinfo/enabled_mod_table_rejects_bad_chunks") {
    std::string error;
    auto binary = parse_enabled_mod_table(std::string("\x1bLua...", 7), "modindex",
                                          EnabledEntryFilter::ClientIndexEntry, &error);
    REQUIRE(binary.empty());
    REQUIRE_EQ(error, "binary_chunk");

    auto not_a_table = parse_enabled_mod_table("return 1\n", "modindex",
                                              EnabledEntryFilter::ClientIndexEntry, &error);
    REQUIRE(not_a_table.empty());
    REQUIRE_EQ(error, "result_not_table");
}

// --- Shared manifest contract: identity, native face, one gate, one role gate -----

TEST_CASE("test_external_plugin_modinfo/native_providers_valid") {
    {
        PluginModinfo info;
        PluginServiceManifest manifest;
        std::string error;
        REQUIRE(parse_service_manifest(
            R"({"id":"example.p","native":{"entry":"plugin_x"}})", info, manifest, error));
        REQUIRE(info.native.has_value());
        CHECK(info.native->providers.empty());
    }
    {
        PluginModinfo info;
        PluginServiceManifest manifest;
        std::string error;
        REQUIRE(parse_service_manifest(
            R"({"id":"example.p","native":{"entry":"plugin_x","providers":[]}})",
            info, manifest, error));
        REQUIRE(info.native.has_value());
        CHECK(info.native->providers.empty());
    }
    {
        PluginModinfo info;
        PluginServiceManifest manifest;
        std::string error;
        REQUIRE(parse_service_manifest(
            R"({"id":"example.p","native":{"entry":"plugin_x","providers":["sdk_core_vm"]}})",
            info, manifest, error));
        REQUIRE(info.native.has_value());
        REQUIRE_EQ(info.native->providers.size(), 1);
        CHECK_EQ(info.native->providers[0], "sdk_core_vm");
    }
    {
        PluginModinfo info;
        PluginServiceManifest manifest;
        std::string error;
        REQUIRE(parse_service_manifest(
            R"({"id":"example.p","native":{"entry":"plugin_x","providers":["sdk_a","sdk_b"]}})",
            info, manifest, error));
        REQUIRE(info.native.has_value());
        REQUIRE_EQ(info.native->providers.size(), 2);
        CHECK_EQ(info.native->providers[0], "sdk_a");
        CHECK_EQ(info.native->providers[1], "sdk_b");
    }
}

TEST_CASE("test_external_plugin_modinfo/native_providers_rejected") {
    const auto reject = [](const std::string &providers, const std::string &needle) {
        PluginModinfo info;
        PluginServiceManifest manifest;
        std::string error;
        const std::string json = R"({"id":"example.bad","native":{"entry":"plugin_x","providers":)" +
                                 providers + "}}";
        CHECK_MESSAGE(!parse_service_manifest(json, info, manifest, error),
                      "accepted providers: " << providers);
        CHECK_MESSAGE(error.find(needle) != std::string::npos,
                      "providers " << providers << " error: " << error);
    };
    reject(R"("sdk_x")", "must be an array");
    reject(R"([1])", "must be strings");
    reject(R"(["sdk_a","sdk_a"])", "duplicate");
    reject(R"(["plugin_x"])", "must not equal native.entry");
    reject(R"(["../x"])", "invalid provider module name");
    reject(R"(["/abs"])", "invalid provider module name");
    reject(R"(["a/b"])", "invalid provider module name");
    reject(R"(["a\\b"])", "invalid provider module name");
    reject(R"(["C:x"])", "invalid provider module name");
    reject(R"(["sdk_x.dll"])", "invalid provider module name");
    reject(R"(["sdk_x.so"])", "invalid provider module name");
    reject(R"(["sdk_x.dylib"])", "invalid provider module name");
    reject(R"(["sdk_x.pkg"])", "invalid provider module name");
    reject(R"(["sdk_x.DLL"])", "invalid provider module name");
    reject(R"([""])", "invalid provider module name");
    reject(R"(["sdk_x."])", "invalid provider module name");
    reject(R"(["."])", "invalid provider module name");
}

TEST_CASE("test_external_plugin_modinfo/native_providers_skipped_when_native_disallowed") {
    PluginModinfo lua_only;
    PluginServiceManifest lua_manifest;
    std::string error;
    REQUIRE(parse_service_manifest(
        R"({"id":"example.lua","lua":{"entry":"main.lua"}})", lua_only, lua_manifest, error));
    CHECK_FALSE(lua_only.native.has_value());

    PluginModinfo info;
    PluginServiceManifest manifest;
    REQUIRE(parse_service_manifest(
        R"({"id":"example.dual","native":{"entry":"plugin_x","providers":["../bad"]},"lua":{"entry":"main.lua"}})",
        info, manifest, error, false));
    CHECK_FALSE(info.native.has_value());
    REQUIRE(manifest.lua_entry.has_value());
    CHECK_EQ(*manifest.lua_entry, "main.lua");
}

TEST_CASE("test_external_plugin_modinfo/io2_is_reserved_for_the_host") {
    PluginModinfo info;
    PluginServiceManifest manifest;
    std::string error;
    CHECK_FALSE(parse_service_manifest(R"({
        "id": "example.io", "lua": { "entry": "main.lua", "provides": ["io2"] }
    })", info, manifest, error));
    CHECK_EQ(error, "reserved service ID: io2");
    CHECK(parse_service_manifest(R"({
        "id": "example.io", "lua": { "entry": "main.lua", "requires": ["io2"] }
    })", info, manifest, error));
}

TEST_CASE("test_external_plugin_modinfo/options_project_scalar_rows") {
    auto info = parse_body("ds_modinfo_options_scalar", R"lua(
plugin_id = "example.options"
version = "1.0.0"
phases = { "EarlyNative" }
configuration_options = {
    AddSection(translate({ en = "Options" })),
    {
        name = "ExampleToggle",
        default = false,
        options = {
            { description = "Off", data = false },
            { description = "On", data = true },
        },
    },
    {
        name = "ExampleScale",
        default = 1.0,
        options = { { data = 0.5 }, { data = 1.0 }, { data = 2.0 } },
    },
    {
        name = "ExampleMode",
        default = "north",
        options = { { data = "north" }, { data = "south" } },
    },
}
native = {}
)lua");
    REQUIRE(info.ok);
    REQUIRE_EQ(info.configuration.size(), 3);
    // Declaration order, `false` kept as false.
    REQUIRE_EQ(info.configuration[0].key, "ExampleToggle");
    REQUIRE(info.configuration[0].type == ConfigValueType::Bool);
    REQUIRE_FALSE(info.configuration[0].default_value.b);
    // Non-string `data` adds no allowed value: the client keeps its numeric index.
    REQUIRE(info.configuration[0].allowed.empty());
    REQUIRE_EQ(info.configuration[1].key, "ExampleScale");
    REQUIRE(info.configuration[1].type == ConfigValueType::Number);
    REQUIRE_EQ(info.configuration[1].default_value.n, 1.0);
    REQUIRE(info.configuration[1].allowed.empty());
    // String `data` is the allowed set, in declaration order.
    REQUIRE_EQ(info.configuration[2].key, "ExampleMode");
    REQUIRE(info.configuration[2].type == ConfigValueType::String);
    REQUIRE_EQ(info.configuration[2].default_value.s, "north");
    REQUIRE_EQ(info.configuration[2].allowed.size(), 2);
    REQUIRE_EQ(info.configuration[2].allowed[0], "north");
    REQUIRE_EQ(info.configuration[2].allowed[1], "south");
}

TEST_CASE("test_external_plugin_modinfo/builtin_manifest_helpers_available") {
    // The manifests shipped in src/DontStarveInjector/plugins use the DST helper
    // set at top level; the parser env must provide it.
    auto info = parse_body("ds_modinfo_helpers", R"lua(
plugin_id = "network.stats"
version = "1.0.0"
phases = { "AfterModMain" }
configuration_options = {
    AddSection(translate({ en = "Network" }), translate({ en = "hover" })),
    {
        name = "EnableClientPing",
        label = translate({ en = "Client ping", zh = "客户端延迟" }),
        options = toggle,
        default = true,
        disabled_by = disable_by_non_x64,
        host_gate = true,
    },
}
)lua");
    REQUIRE_MESSAGE(info.ok, info.parse_error);
    REQUIRE_FALSE(info.native.has_value());   // Lua-only package
}

TEST_CASE("test_external_plugin_modinfo/package_options_register_with_preset_priority") {
    ConfigSchemaRegistry preset;
    {
        OptionSchemaEntry e;
        e.key = "LuaVmType";
        e.type = ConfigValueType::String;
        e.default_value = ConfigValue::string("jit");
        REQUIRE(preset.add(std::move(e)));
    }
    ConfigSchemaRegistry into = preset;

    auto first = parse_body("ds_pkg_options_first", R"lua(
plugin_id = "vendor.options.a"
version = "1.0.0"
phases = { "AfterModMain" }
configuration_options = {
    { name = "LuaVmType", default = "game" },
    { name = "EnableX", default = false },
    { name = "Mode", default = "fast", options = { { data = "fast" }, { data = "slow" } } },
}
)lua");
    REQUIRE(first.ok);
    REQUIRE_EQ(first.configuration.size(), 3);
    std::string conflict;
    REQUIRE(register_package_options(into, preset, first, &conflict));
    // A preset key wins: the VM trio is never overridden by a package row.
    REQUIRE_EQ(into.find("LuaVmType")->default_value.s, std::string{"jit"});
    REQUIRE_FALSE(into.find("EnableX")->default_value.b);
    REQUIRE_EQ(into.find("Mode")->allowed.size(), 2);
    // The legacy business-key mask: modinfo default + save file + env/cmd.
    const auto mask = into.find("Mode")->allowed_sources;
    REQUIRE(ds::config::source_allowed(mask, ds::config::ConfigSource::ModinfoDefault));
    REQUIRE(ds::config::source_allowed(mask, ds::config::ConfigSource::SaveFile));
    REQUIRE(ds::config::source_allowed(mask, ds::config::ConfigSource::EnvOrCmd));
    REQUIRE_FALSE(ds::config::source_allowed(mask, ds::config::ConfigSource::LuajitConfig));

    // Two packages may share a key only with an identical definition.
    auto same = parse_body("ds_pkg_options_same", R"lua(
plugin_id = "vendor.options.b"
version = "1.0.0"
phases = { "AfterModMain" }
configuration_options = { { name = "EnableX", default = false } }
)lua");
    REQUIRE(same.ok);
    REQUIRE(register_package_options(into, preset, same, &conflict));

    // A differing definition rejects the whole package: nothing it declared lands,
    // not even the keys that did not conflict.
    auto differing = parse_body("ds_pkg_options_differing", R"lua(
plugin_id = "vendor.options.c"
version = "1.0.0"
phases = { "AfterModMain" }
configuration_options = {
    { name = "OnlyHere", default = 3 },
    { name = "EnableX", default = true },
}
)lua");
    REQUIRE(differing.ok);
    REQUIRE_FALSE(register_package_options(into, preset, differing, &conflict));
    REQUIRE_EQ(conflict, "configuration_options: 'EnableX' differs from an earlier package's definition");
    REQUIRE_EQ(into.find("OnlyHere"), nullptr);
    // The surviving definition is the first package's.
    REQUIRE_FALSE(into.find("EnableX")->default_value.b);
}

TEST_CASE("test_external_plugin_modinfo/builtin_package_scan_resolves_plans") {
    // The scan is the same parser the runtime uses; with no installed tree it simply
    // reports nothing instead of guessing.
    const auto scan = scan_builtin_plugin_packages();
    for (const auto &package : scan.packages) {
        REQUIRE(package.info.ok);
        REQUIRE((!package.module.empty() || !package.lua_entry.empty()));
        REQUIRE_FALSE(package.stem.empty());
    }
    for (const auto &line : scan.rejected) {
        CAPTURE(line);
        REQUIRE(false);
    }
}
