#include "core/PluginModinfo.hpp"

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
    REQUIRE_FALSE(info.luajit_plugin_pack);
    REQUIRE(info.plugin_id.empty());
    REQUIRE_EQ(info.parse_error, "open_failed");
    REQUIRE_FALSE(plugin_pack_trust_ok(info));
}

TEST_CASE("test_external_plugin_modinfo/no_marker") {
    auto info = parse_body("ds_external_modinfo_nomarker", R"lua(
name = "Plain Mod"
description = "no pack marker"
)lua");
    REQUIRE(info.ok);
    REQUIRE_FALSE(info.luajit_plugin_pack);
    REQUIRE(info.plugin_id.empty());
    REQUIRE(info.parse_error.empty());
    REQUIRE_FALSE(plugin_pack_trust_ok(info));
}

TEST_CASE("test_external_plugin_modinfo/valid_marker_and_id") {
    auto info = parse_body("ds_external_modinfo_ok", R"lua(
luajit_plugin_pack = true
plugin_id = "vendor.x"
client_only_mod = true
version = "1.0.0"
name = "Trusted Pack"
)lua");
    REQUIRE(info.ok);
    REQUIRE(info.luajit_plugin_pack);
    REQUIRE_EQ(info.plugin_id, "vendor.x");
    REQUIRE(info.client_only_mod);
    REQUIRE(info.parse_error.empty());
    REQUIRE(plugin_pack_trust_ok(info));
    REQUIRE_EQ(external_pack_stem(info.plugin_id), "vendor_x");
}

TEST_CASE("test_external_plugin_modinfo/string_marker_is_not_opt_in") {
    auto info = parse_body("ds_external_modinfo_fakemarker", R"lua(
luajit_plugin_pack = "true"
plugin_id = "vendor.x"
version = "1.0.0"
)lua");
    REQUIRE(info.ok);
    REQUIRE_FALSE(info.luajit_plugin_pack);
    REQUIRE_FALSE(plugin_pack_trust_ok(info));
}

TEST_CASE("test_external_plugin_modinfo/client_only_defaults_false") {
    auto info = parse_body("ds_external_modinfo_clientonly", R"lua(
luajit_plugin_pack = true
plugin_id = "vendor.shared"
version = "1.0.0"
)lua");
    REQUIRE(info.ok);
    REQUIRE_FALSE(info.client_only_mod);
    REQUIRE(plugin_pack_trust_ok(info));
    REQUIRE_FALSE(plugin_id_is_safe(std::string(97, 'a')));
}

TEST_CASE("test_external_plugin_modinfo/unsafe_ids") {
    for (const char *id : {"", "a/b", "a\\b", "a:b", "..", "a..b", "a b", "a\tb",
                           "a\nb", "a\x7f" "b"}) {
        CAPTURE(id);
        REQUIRE_FALSE(plugin_id_is_safe(id));
    }
    REQUIRE(plugin_id_is_safe("vendor.feature"));
    REQUIRE(plugin_id_is_safe("Ünïcode.插件"));
    REQUIRE_FALSE(plugin_id_is_safe("broken.\xff"));
}

TEST_CASE("test_external_plugin_modinfo/non_string_plugin_id_ignored") {
    auto info = parse_body("ds_external_modinfo_badid", R"lua(
luajit_plugin_pack = true
plugin_id = 12345
)lua");
    // The marker declares "this is a plugin package", so the shared identity must
    // be complete: an absent id rejects the manifest.
    REQUIRE_FALSE(info.ok);
    REQUIRE(info.luajit_plugin_pack);
    REQUIRE(info.plugin_id.empty());
    REQUIRE_EQ(info.parse_error, "plugin_id: missing");
    REQUIRE_FALSE(plugin_pack_trust_ok(info));
}

TEST_CASE("test_external_plugin_modinfo/throw_in_modinfo") {
    auto info = parse_body("ds_external_modinfo_throw", R"lua(
error("boom from modinfo")
luajit_plugin_pack = true
plugin_id = "never.reached"
)lua");
    REQUIRE_FALSE(info.ok);
    REQUIRE_FALSE(plugin_pack_trust_ok(info));
    REQUIRE_FALSE(info.parse_error.empty());
}

TEST_CASE("test_external_plugin_modinfo/engine_global_reference_rejected") {
    auto info = parse_body("ds_external_modinfo_thenet", R"lua(
luajit_plugin_pack = true
plugin_id = "vendor.thenet"
TheNet:GetIsServer()
)lua");
    REQUIRE_FALSE(info.ok);
    REQUIRE_FALSE(plugin_pack_trust_ok(info));
}

TEST_CASE("test_external_plugin_modinfo/pure_helpers_allowed") {
    auto info = parse_body("ds_external_modinfo_helpers", R"lua(
local parts = {}
table.insert(parts, "vendor")
table.insert(parts, string.format("%s", "feature"))
luajit_plugin_pack = true
version = "1.0.0"
plugin_id = parts[1] .. "." .. parts[2]
if math.floor(2.5) ~= 2 then plugin_id = "bad.math" end
)lua");
    REQUIRE(info.ok);
    REQUIRE(info.luajit_plugin_pack);
    REQUIRE_EQ(info.plugin_id, "vendor.feature");
    REQUIRE(plugin_pack_trust_ok(info));
}

TEST_CASE("test_external_plugin_modinfo/string_dump_and_pcall_unavailable") {
    auto dump = parse_body("ds_external_modinfo_dump", R"lua(
luajit_plugin_pack = true
plugin_id = "vendor.x"
version = "1.0.0"
if string.dump ~= nil then
  plugin_id = "vendor.leak"
end
)lua");
    REQUIRE(dump.ok);
    REQUIRE_EQ(dump.plugin_id, "vendor.x");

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
plugin_id = "vendor." .. tostring(folder_name)
version = "1.0.0"
)lua");
    REQUIRE(info.ok);
    REQUIRE_EQ(info.plugin_id.find("vendor."), 0);
    REQUIRE(plugin_pack_trust_ok(info));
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

// --- Shared manifest contract: identity, native face, option gate ---------------

TEST_CASE("test_external_plugin_modinfo/identity_requires_version") {
    auto no_version = parse_body("ds_modinfo_no_version", R"lua(
plugin_id = "vendor.noversion"
)lua");
    REQUIRE_FALSE(no_version.ok);
    REQUIRE_EQ(no_version.parse_error, "version: missing");

    // A plain DST mod may carry only a version: it declares no plugin identity.
    auto plain = parse_body("ds_modinfo_plain_version", R"lua(
name = "Plain Mod"
version = "2.1.0"
)lua");
    REQUIRE(plain.ok);
    REQUIRE(plain.plugin_id.empty());
    REQUIRE_EQ(plain.version, "2.1.0");
    REQUIRE_FALSE(plain.native.has_value());
    REQUIRE_FALSE(plugin_pack_trust_ok(plain));
}

TEST_CASE("test_external_plugin_modinfo/native_face_projected") {
    auto info = parse_body("ds_modinfo_native", R"lua(
plugin_id = "network.sim"
version = "1.0.0"
priority = 60
support_reload = true
native = {
    phases = "EarlyNative",
    depends = { "core.vm" },
    soft_depends = { "network.rpc" },
    conflicts = { "network.legacy" },
    requires_services = { "ds_core_vm_get_game_lua_context" },
    soft_requires_services = { "ds_register_lua_event_listener" },
}
)lua");
    REQUIRE(info.ok);
    REQUIRE(info.native.has_value());
    const auto &man = *info.native;
    // Identity comes from the shared top-level fields, never from the native table.
    REQUIRE_EQ(man.id, "network.sim");
    REQUIRE_EQ(man.version, "1.0.0");
    REQUIRE(man.phases == PluginPhase::EarlyNative);
    REQUIRE(man.support_reload);
    REQUIRE_EQ(man.priority, 60);
    REQUIRE_EQ(man.depends.size(), 1);
    REQUIRE_EQ(man.depends[0], "core.vm");
    REQUIRE_EQ(man.soft_depends[0], "network.rpc");
    REQUIRE_EQ(man.conflicts[0], "network.legacy");
    REQUIRE_EQ(man.requires_services[0], "ds_core_vm_get_game_lua_context");
    REQUIRE_EQ(man.soft_requires_services[0], "ds_register_lua_event_listener");
    REQUIRE(man.options.kind == OptionRuleKind::AlwaysOn);
}

TEST_CASE("test_external_plugin_modinfo/native_phase_must_be_early_native") {
    auto info = parse_body("ds_modinfo_native_phase", R"lua(
plugin_id = "render.vbpool"
version = "1.0.0"
native = { phases = "AfterModMain" }
)lua");
    REQUIRE_FALSE(info.ok);
    REQUIRE_EQ(info.parse_error, "native.phases: unsupported native phase");
    REQUIRE_FALSE(info.native.has_value());
}

TEST_CASE("test_external_plugin_modinfo/native_priority_inheritance") {
    // DST's own `priority = 2e53` cannot be an int: fall back to 100.
    auto huge = parse_body("ds_modinfo_native_prio_huge", R"lua(
plugin_id = "render.shadow"
version = "1.0.0"
priority = 2e53
native = { phases = "EarlyNative" }
)lua");
    REQUIRE(huge.ok);
    REQUIRE_EQ(huge.native->priority, 100);

    auto inherited = parse_body("ds_modinfo_native_prio_inherit", R"lua(
plugin_id = "render.shadow"
version = "1.0.0"
priority = 50
native = { phases = "EarlyNative" }
)lua");
    REQUIRE(inherited.ok);
    REQUIRE_EQ(inherited.native->priority, 50);

    auto overridden = parse_body("ds_modinfo_native_prio_override", R"lua(
plugin_id = "render.shadow"
version = "1.0.0"
priority = 50
native = { phases = "EarlyNative", priority = 35 }
)lua");
    REQUIRE(overridden.ok);
    REQUIRE_EQ(overridden.native->priority, 35);
}

TEST_CASE("test_external_plugin_modinfo/native_option_rule_from_host_gate_rows") {
    auto info = parse_body("ds_modinfo_native_gate_rows", R"lua(
plugin_id = "network.rpc"
version = "1.0.0"
configuration_options = {
    AddSection(translate({ en = "Network" })),
    { name = "NetworkOpt", host_gate = true },
    { name = "OtherOpt" },
    { name = "ClientPing", host_gate = "all_of" },
}
native = { phases = "EarlyNative", option_rule = "host_gate" }
)lua");
    REQUIRE(info.ok);
    const auto &rule = info.native->options;
    REQUIRE(rule.kind == OptionRuleKind::AllOf);
    REQUIRE_EQ(rule.keys.size(), 2);
    REQUIRE_EQ(rule.keys[0], "NetworkOpt");
    REQUIRE_EQ(rule.keys[1], "ClientPing");
}

TEST_CASE("test_external_plugin_modinfo/native_option_rule_rejections") {
    auto no_gate = parse_body("ds_modinfo_native_gate_none", R"lua(
plugin_id = "save.fork"
version = "1.0.0"
configuration_options = { { name = "EnableForkSave" } }
native = { phases = "EarlyNative", option_rule = "host_gate" }
)lua");
    REQUIRE_FALSE(no_gate.ok);
    REQUIRE_EQ(no_gate.parse_error, "native.option_rule: host_gate without gated option");

    auto mixed = parse_body("ds_modinfo_native_gate_mixed", R"lua(
plugin_id = "save.fork"
version = "1.0.0"
configuration_options = {
    { name = "A", host_gate = true },
    { name = "B", host_gate = "any_of" },
}
native = { phases = "EarlyNative", option_rule = "host_gate" }
)lua");
    REQUIRE_FALSE(mixed.ok);
    REQUIRE_EQ(mixed.parse_error, "native.option_rule: host_gate mixes all_of and any_of");
}

TEST_CASE("test_external_plugin_modinfo/native_option_rule_explicit") {
    auto all_of = parse_body("ds_modinfo_native_rule_allof", R"lua(
plugin_id = "render.vbpool"
version = "1.0.0"
native = { phases = "EarlyNative", option_rule = { all_of = { "EnableVBPool" } } }
)lua");
    REQUIRE(all_of.ok);
    REQUIRE(all_of.native->options.kind == OptionRuleKind::AllOf);
    REQUIRE_EQ(all_of.native->options.keys[0], "EnableVBPool");

    auto any_of = parse_body("ds_modinfo_native_rule_anyof", R"lua(
plugin_id = "debug.profiler"
version = "1.0.0"
native = { phases = "EarlyNative", option_rule = { any_of = { "EnableProfiler", "EnableTracy" } } }
)lua");
    REQUIRE(any_of.ok);
    REQUIRE(any_of.native->options.kind == OptionRuleKind::AnyOf);
    REQUIRE_EQ(any_of.native->options.keys.size(), 2);

    auto string_eq = parse_body("ds_modinfo_native_rule_eq", R"lua(
plugin_id = "custom.eq"
version = "1.0.0"
native = {
    phases = "EarlyNative",
    option_rule = { string_eq = { key = "LuaVmType", value = "lua51" } },
}
)lua");
    REQUIRE(string_eq.ok);
    REQUIRE(string_eq.native->options.kind == OptionRuleKind::StringEq);
    REQUIRE_EQ(string_eq.native->options.pred_key, "LuaVmType");
    REQUIRE_EQ(string_eq.native->options.pred_expected, "lua51");

    auto two_conditions = parse_body("ds_modinfo_native_rule_two", R"lua(
plugin_id = "custom.two"
version = "1.0.0"
native = {
    phases = "EarlyNative",
    option_rule = { all_of = { "A" }, any_of = { "B" } },
}
)lua");
    REQUIRE_FALSE(two_conditions.ok);
    REQUIRE_EQ(two_conditions.parse_error, "native.option_rule: exactly one condition required");
}

TEST_CASE("test_external_plugin_modinfo/native_arrays_must_be_dense") {
    auto hole = parse_body("ds_modinfo_native_hole", R"lua(
plugin_id = "custom.hole"
version = "1.0.0"
-- holes and non-sequence keys are not "an array of strings"
native = { phases = "EarlyNative", depends = { [1] = "a", [3] = "c" } }
)lua");
    REQUIRE_FALSE(hole.ok);
    REQUIRE_EQ(hole.parse_error, "native.depends: expected dense array of strings");

    auto not_array = parse_body("ds_modinfo_native_notarray", R"lua(
plugin_id = "custom.notarray"
version = "1.0.0"
native = { phases = "EarlyNative", depends = "core.vm" }
)lua");
    REQUIRE_FALSE(not_array.ok);
    REQUIRE_EQ(not_array.parse_error, "native.depends: expected array of strings");
}

TEST_CASE("test_external_plugin_modinfo/builtin_manifest_helpers_available") {
    // The manifests shipped in src/DontStarveInjector/plugins use the DST helper
    // set at top level; the parser env must provide it.
    auto info = parse_body("ds_modinfo_helpers", R"lua(
plugin_id = "network.stats"
version = "1.0.0"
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
    REQUIRE(info.ok);
    REQUIRE(info.native.has_value() == false);   // no native table in this manifest
}

TEST_CASE("test_external_plugin_modinfo/build_config_captured") {
    auto info = parse_body("ds_modinfo_build_config", R"lua(
plugin_id = "core.vm"
version = "0.2.0"
native = { phases = "EarlyNative" }
plugin_build_config = "RelWithDebInfo"
)lua");
    REQUIRE(info.ok);
    REQUIRE(info.build_config.has_value());
    REQUIRE_EQ(*info.build_config, "RelWithDebInfo");
}
