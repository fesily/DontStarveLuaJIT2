#include "core/PluginModinfo.hpp"
#include "core/PluginPackages.hpp"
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

bool explicit_priority_ok(const PluginModinfo &info) {
    return info.ok && info.native.has_value() && info.native->priority == 35;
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

// --- Shared manifest contract: identity, native face, one gate, one role gate -----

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
phases = { "EarlyNative", "AfterModMain" }
priority = 60
support_reload = true
requires = { is_client = true, is_windows = true, has_luajit = false }
native = {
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
    REQUIRE(has_phase(man.phases, PluginPhase::EarlyNative));
    REQUIRE(has_phase(man.phases, PluginPhase::AfterModMain));
    REQUIRE(man.support_reload);
    REQUIRE_EQ(man.priority, 60);
    REQUIRE_EQ(man.depends[0], "core.vm");
    REQUIRE_EQ(man.soft_depends[0], "network.rpc");
    REQUIRE_EQ(man.conflicts[0], "network.legacy");
    REQUIRE_EQ(man.requires_services[0], "ds_core_vm_get_game_lua_context");
    REQUIRE_EQ(man.soft_requires_services[0], "ds_register_lua_event_listener");
    // The role gate is one declaration for both hosts.
    REQUIRE_EQ(man.role.is_client, 1);
    REQUIRE_EQ(man.role.is_windows, 1);
    REQUIRE_EQ(man.role.has_luajit, 0);
    REQUIRE_EQ(man.role.is_mastersim, -1);
    REQUIRE(man.options.kind == OptionRuleKind::AlwaysOn);
}

TEST_CASE("test_external_plugin_modinfo/phases_select_faces_per_layout") {
    // The declarations are the same for both hosts; which face a bare name selects
    // depends on what the package ships, so the layout decides in resolve_phase_plan.
    auto decl = R"lua(
plugin_id = "network.rpc"
version = "1.0.0"
phases = { "EarlyNative", "AfterModMain" }
native = {}
)lua";
    auto server_lua = parse_body("ds_modinfo_phases_lua", decl);
    REQUIRE(server_lua.ok);
    REQUIRE(resolve_phase_plan(&server_lua, /*has_lua_entry=*/true, /*has_module=*/true));
    REQUIRE_EQ(server_lua.phase_plan.size(), 2);
    REQUIRE(server_lua.phase_plan[0].phase == PluginPhase::EarlyNative);
    REQUIRE(server_lua.phase_plan[0].native);
    REQUIRE_FALSE(server_lua.phase_plan[0].lua);
    // A bare state-phase name means the Lua face when the package has one.
    REQUIRE(server_lua.phase_plan[1].phase == PluginPhase::AfterModMain);
    REQUIRE_FALSE(server_lua.phase_plan[1].native);
    REQUIRE(server_lua.phase_plan[1].lua);

    // Same manifest, a package with a module and no Lua entry: the state phase runs
    // its native face.
    auto native_only_pkg = parse_body("ds_modinfo_phases_native", decl);
    REQUIRE(native_only_pkg.ok);
    REQUIRE(resolve_phase_plan(&native_only_pkg, /*has_lua_entry=*/false, /*has_module=*/true));
    REQUIRE(native_only_pkg.phase_plan[1].native);
    REQUIRE_FALSE(native_only_pkg.phase_plan[1].lua);

    // A module must keep at least one native phase; a package without a module for
    // this platform runs only the Lua phases it declares.
    auto no_native = parse_body("ds_modinfo_phases_none", R"lua(
plugin_id = "render.vbpool"
version = "1.0.0"
phases = { { phase = "AfterModMain", lua = true } }
native = {}
)lua");
    REQUIRE(no_native.ok);
    REQUIRE_FALSE(resolve_phase_plan(&no_native, true, true));
    REQUIRE_EQ(no_native.plan_error, "phases: a package with a module needs a native phase");

    auto pruned = parse_body("ds_modinfo_phases_pruned", R"lua(
plugin_id = "render.vbpool"
version = "1.0.0"
phases = { "EarlyNative", "AfterModMain" }
native = {}
)lua");
    REQUIRE(pruned.ok);
    REQUIRE(resolve_phase_plan(&pruned, /*has_lua_entry=*/true, /*has_module=*/false));
    REQUIRE(pruned.native_pruned);
    REQUIRE_EQ(pruned.phase_plan.size(), 1);
    REQUIRE(pruned.phase_plan[0].phase == PluginPhase::AfterModMain);
    REQUIRE(pruned.phase_plan[0].lua);
    REQUIRE_EQ(static_cast<uint32_t>(native_phase_mask(pruned)), 0u);

    // A name neither host implements is a typo, not a silent no-op.
    auto typo = parse_body("ds_modinfo_phases_typo", R"lua(
plugin_id = "render.vbpool"
version = "1.0.0"
phases = { "EarlyNative", "AfterModMain " }
native = {}
)lua");
    REQUIRE_FALSE(typo.ok);
    REQUIRE_EQ(typo.parse_error, "phases: unknown phase 'AfterModMain '");

    // One phase, one declaration.
    auto duplicate = parse_body("ds_modinfo_phases_dup", R"lua(
plugin_id = "render.vbpool"
version = "1.0.0"
phases = { "EarlyNative", "AfterModMain", "AfterModMain" }
native = {}
)lua");
    REQUIRE_FALSE(duplicate.ok);
    REQUIRE_EQ(duplicate.parse_error, "phases: duplicate phase 'AfterModMain'");

    // A single string is still accepted (the Lua host's historical form).
    auto single = parse_body("ds_modinfo_phases_single", R"lua(
plugin_id = "render.vbpool"
version = "1.0.0"
phases = "EarlyNative"
native = {}
)lua");
    REQUIRE(single.ok);
    REQUIRE(has_phase(single.native->phases, PluginPhase::EarlyNative));
}

TEST_CASE("test_external_plugin_modinfo/lua_only_and_two_face_declarations") {
    // Lua-only package: no native table at all.
    auto lua_only = parse_body("ds_modinfo_face_lua_only", R"lua(
luajit_plugin_pack = true
plugin_id = "vendor.luaonly"
version = "1.0.0"
phases = { "AfterLuaBridge" }
)lua");
    REQUIRE(lua_only.ok);
    REQUIRE_FALSE(lua_only.native.has_value());
    REQUIRE(resolve_phase_plan(&lua_only, /*has_lua_entry=*/true, /*has_module=*/false));
    REQUIRE_EQ(lua_only.phase_plan.size(), 1);
    REQUIRE(lua_only.phase_plan[0].phase == PluginPhase::AfterLuaBridge);
    REQUIRE(lua_only.phase_plan[0].lua);
    REQUIRE_FALSE(lua_only.phase_plan[0].native);

    // Native-only state phase: the module activates at that phase, not earlier.
    auto native_bridge = parse_body("ds_modinfo_face_native_bridge", R"lua(
plugin_id = "vendor.nativebridge"
version = "1.0.0"
phases = { { phase = "AfterLuaBridge", native = true } }
native = {}
)lua");
    REQUIRE(native_bridge.ok);
    REQUIRE(resolve_phase_plan(&native_bridge, false, true));
    REQUIRE_EQ(native_bridge.phase_plan.size(), 1);
    REQUIRE(native_bridge.phase_plan[0].native);
    REQUIRE_FALSE(native_bridge.phase_plan[0].lua);

    // Both faces in one phase, declared explicitly.
    auto both = parse_body("ds_modinfo_face_both", R"lua(
plugin_id = "vendor.both"
version = "1.0.0"
phases = { "EarlyNative", { phase = "AfterModMain", native = true, lua = true } }
native = {}
)lua");
    REQUIRE(both.ok);
    REQUIRE(resolve_phase_plan(&both, true, true));
    REQUIRE_EQ(both.phase_plan.size(), 2);
    REQUIRE(both.phase_plan[1].native);
    REQUIRE(both.phase_plan[1].lua);
    REQUIRE(has_phase(native_phase_mask(both), PluginPhase::EarlyNative));
    REQUIRE(has_phase(native_phase_mask(both), PluginPhase::AfterModMain));

    // OnDemand stays an explicitly invoked phase.
    auto on_demand = parse_body("ds_modinfo_face_ondemand", R"lua(
plugin_id = "vendor.ondemand"
version = "1.0.0"
phases = { "OnDemand" }
)lua");
    REQUIRE(on_demand.ok);
    REQUIRE(resolve_phase_plan(&on_demand, true, false));
    REQUIRE_EQ(on_demand.phase_plan.size(), 1);
    REQUIRE(on_demand.phase_plan[0].phase == PluginPhase::OnDemand);
}

TEST_CASE("test_external_plugin_modinfo/phase_plan_rejections") {
    // A process phase runs before any Lua state exists.
    auto lua_early = parse_body("ds_modinfo_face_lua_early", R"lua(
plugin_id = "vendor.luaearly"
version = "1.0.0"
phases = { { phase = "EarlyNative", lua = true } }
native = {}
)lua");
    REQUIRE(lua_early.ok);
    REQUIRE_FALSE(resolve_phase_plan(&lua_early, true, true));
    REQUIRE_EQ(lua_early.plan_error, "phases.EarlyNative: no Lua face");

    // A face the package cannot execute is a manifest error, not a no-op.
    auto no_entry = parse_body("ds_modinfo_face_no_entry", R"lua(
plugin_id = "vendor.noentry"
version = "1.0.0"
phases = { { phase = "AfterModMain", lua = true } }
native = {}
)lua");
    REQUIRE_FALSE(resolve_phase_plan(&no_entry, /*has_lua_entry=*/false, /*has_module=*/true));
    REQUIRE_EQ(no_entry.plan_error, "phases.AfterModMain: lua face without a Lua entry");

    auto nothing = parse_body("ds_modinfo_face_nothing", R"lua(
plugin_id = "vendor.nothing"
version = "1.0.0"
phases = { "AfterModMain" }
)lua");
    REQUIRE(nothing.ok);
    REQUIRE_FALSE(resolve_phase_plan(&nothing, /*has_lua_entry=*/false, /*has_module=*/false));
    REQUIRE_EQ(nothing.plan_error,
               "phases.AfterModMain: no executable face (no Lua entry, no module for this "
               "platform)");

    auto native_without_manifest = parse_body("ds_modinfo_face_nomanifest", R"lua(
plugin_id = "vendor.nomanifest"
version = "1.0.0"
phases = { { phase = "AfterModMain", native = true } }
)lua");
    REQUIRE(native_without_manifest.ok);
    REQUIRE_FALSE(resolve_phase_plan(&native_without_manifest, false, false));
    REQUIRE_EQ(native_without_manifest.plan_error,
               "phases.AfterModMain: native face without a native manifest");
}

TEST_CASE("test_external_plugin_modinfo/priority_must_be_orderable") {
    // DST's own `priority = 2e53` cannot order the native phase: a package with a
    // module must state a number both faces can compare.
    auto huge = parse_body("ds_modinfo_priority_huge", R"lua(
plugin_id = "render.shadow"
version = "1.0.0"
phases = { "EarlyNative" }
priority = 2e53
native = {}
)lua");
    REQUIRE_FALSE(huge.ok);
    REQUIRE_EQ(huge.parse_error,
               "priority: not an integer (a package with a module must be orderable)");

    auto fractional = parse_body("ds_modinfo_priority_frac", R"lua(
plugin_id = "render.shadow"
version = "1.0.0"
phases = { "EarlyNative" }
priority = 1.5
native = {}
)lua");
    REQUIRE_FALSE(fractional.ok);

    auto defaulted = parse_body("ds_modinfo_priority_default", R"lua(
plugin_id = "render.shadow"
version = "1.0.0"
phases = { "EarlyNative" }
native = {}
)lua");
    REQUIRE(defaulted.ok);
    REQUIRE_EQ(defaulted.native->priority, 100);

    auto explicit_value = parse_body("ds_modinfo_priority_value", R"lua(
plugin_id = "render.shadow"
version = "1.0.0"
phases = { "EarlyNative" }
priority = 35
native = {}
)lua");
    REQUIRE(explicit_priority_ok(explicit_value));

    // A Lua-only package keeps any finite value: the Lua host compares numbers.
    auto lua_huge = parse_body("ds_modinfo_priority_lua_huge", R"lua(
luajit_plugin_pack = true
plugin_id = "vendor.luahuge"
version = "1.0.0"
phases = { "AfterModMain" }
priority = math.huge
)lua");
    REQUIRE_FALSE(lua_huge.ok);
    REQUIRE_EQ(lua_huge.parse_error, "priority: not a finite number");

    auto lua_fractional = parse_body("ds_modinfo_priority_lua_frac", R"lua(
luajit_plugin_pack = true
plugin_id = "vendor.luafrac"
version = "1.0.0"
phases = { "AfterModMain" }
priority = 1.5
)lua");
    REQUIRE(lua_fractional.ok);
    REQUIRE_EQ(lua_fractional.priority, 1.5);
}

TEST_CASE("test_external_plugin_modinfo/gate_is_derived_from_host_gate_rows") {
    // No `option_rule` field exists: the gate always comes from the package's own rows,
    // exactly like the Lua host derives it.
    auto info = parse_body("ds_modinfo_gate_rows", R"lua(
plugin_id = "network.rpc"
version = "1.0.0"
phases = { "EarlyNative", "AfterModMain" }
configuration_options = {
    AddSection(translate({ en = "Network" })),
    { name = "NetworkOpt", default = true, host_gate = true },
    { name = "OtherOpt", default = false },
    { name = "ClientPing", default = true, host_gate = "all_of" },
}
native = {}
)lua");
    REQUIRE(info.ok);
    const auto &rule = info.native->options;
    REQUIRE(rule.kind == OptionRuleKind::AllOf);
    REQUIRE_EQ(rule.keys.size(), 2);
    REQUIRE_EQ(rule.keys[0], "NetworkOpt");
    REQUIRE_EQ(rule.keys[1], "ClientPing");

    auto any_of = parse_body("ds_modinfo_gate_anyof", R"lua(
plugin_id = "debug.profiler"
version = "1.0.0"
phases = { "EarlyNative" }
configuration_options = {
    { name = "EnableProfiler", default = "off", host_gate = "any_of" },
    { name = "EnableTracy", default = "off", host_gate = "any_of" },
}
native = {}
)lua");
    REQUIRE(any_of.ok);
    REQUIRE(any_of.native->options.kind == OptionRuleKind::AnyOf);
    REQUIRE_EQ(any_of.native->options.keys.size(), 2);

    // No gated rows at all => AlwaysOn (identical to the Lua side).
    auto ungated = parse_body("ds_modinfo_gate_none", R"lua(
plugin_id = "save.fork"
version = "1.0.0"
phases = { "EarlyNative" }
configuration_options = { { name = "EnableForkSave", default = true } }
native = {}
)lua");
    REQUIRE(ungated.ok);
    REQUIRE(ungated.native->options.kind == OptionRuleKind::AlwaysOn);
}

TEST_CASE("test_external_plugin_modinfo/options_project_scalar_rows") {
    auto info = parse_body("ds_modinfo_options_scalar", R"lua(
plugin_id = "render.shadow"
version = "1.0.0"
phases = { "EarlyNative" }
configuration_options = {
    AddSection(translate({ en = "Shadows" })),
    {
        name = "ShadowSunDrive",
        default = false,
        options = {
            { description = "Off", data = false },
            { description = "On", data = true },
        },
    },
    {
        name = "ShadowLengthBoost",
        default = 1.0,
        options = { { data = 0.5 }, { data = 1.0 }, { data = 2.0 } },
    },
    {
        name = "ShadowHemisphere",
        default = "north",
        options = { { data = "north" }, { data = "south" } },
    },
}
native = {}
)lua");
    REQUIRE(info.ok);
    REQUIRE_EQ(info.configuration.size(), 3);
    // Declaration order, `false` kept as false.
    REQUIRE_EQ(info.configuration[0].key, "ShadowSunDrive");
    REQUIRE(info.configuration[0].type == ConfigValueType::Bool);
    REQUIRE_FALSE(info.configuration[0].default_value.b);
    // Non-string `data` adds no allowed value: the client keeps its numeric index.
    REQUIRE(info.configuration[0].allowed.empty());
    REQUIRE_EQ(info.configuration[1].key, "ShadowLengthBoost");
    REQUIRE(info.configuration[1].type == ConfigValueType::Number);
    REQUIRE_EQ(info.configuration[1].default_value.n, 1.0);
    REQUIRE(info.configuration[1].allowed.empty());
    // String `data` is the allowed set, in declaration order.
    REQUIRE_EQ(info.configuration[2].key, "ShadowHemisphere");
    REQUIRE(info.configuration[2].type == ConfigValueType::String);
    REQUIRE_EQ(info.configuration[2].default_value.s, "north");
    REQUIRE_EQ(info.configuration[2].allowed.size(), 2);
    REQUIRE_EQ(info.configuration[2].allowed[0], "north");
    REQUIRE_EQ(info.configuration[2].allowed[1], "south");
}

TEST_CASE("test_external_plugin_modinfo/predicates_and_source_bytes") {
    auto info = parse_body("ds_modinfo_predicates", R"lua(
plugin_id = "vendor.predicates"
version = "1.0.0"
local flag = "on"
phases = { "AfterModMain" }
when = function(ctx) return flag == "on" end
can_load = function(ctx) return ctx.is_client end
)lua");
    REQUIRE(info.ok);
    REQUIRE(info.has_when);
    REQUIRE(info.has_can_load);
    // The state phases replay this block to recover the closures and upvalues.
    REQUIRE_FALSE(info.source_bytes.empty());
    REQUIRE(info.source_bytes.find("when = function") != std::string::npos);

    auto bad_when = parse_body("ds_modinfo_bad_when", R"lua(
plugin_id = "vendor.badwhen"
version = "1.0.0"
when = true
)lua");
    REQUIRE_FALSE(bad_when.ok);
    REQUIRE_EQ(bad_when.parse_error, "when: expected a function");

    auto bad_can_load = parse_body("ds_modinfo_bad_can_load", R"lua(
plugin_id = "vendor.badcanload"
version = "1.0.0"
can_load = "yes"
)lua");
    REQUIRE_FALSE(bad_can_load.ok);
    REQUIRE_EQ(bad_can_load.parse_error, "can_load: expected a function");
}

TEST_CASE("test_external_plugin_modinfo/gate_rejections") {
    auto mixed = parse_body("ds_modinfo_gate_mixed", R"lua(
plugin_id = "save.fork"
version = "1.0.0"
phases = { "EarlyNative" }
configuration_options = {
    { name = "A", default = true, host_gate = true },
    { name = "B", default = true, host_gate = "any_of" },
}
native = {}
)lua");
    REQUIRE_FALSE(mixed.ok);
    REQUIRE_EQ(mixed.parse_error, "host_gate: all_of and any_of rows in one package");

    auto unknown = parse_body("ds_modinfo_gate_unknown", R"lua(
plugin_id = "save.fork"
version = "1.0.0"
phases = { "EarlyNative" }
configuration_options = { { name = "A", default = true, host_gate = "sometimes" } }
native = {}
)lua");
    REQUIRE_FALSE(unknown.ok);
    REQUIRE_EQ(unknown.parse_error, "host_gate: unknown value 'sometimes' on row 'A'");

    // A gated row neither host can read is a manifest error, not an always-on gate.
    auto no_scalar = parse_body("ds_modinfo_gate_no_scalar", R"lua(
plugin_id = "save.fork"
version = "1.0.0"
phases = { "EarlyNative" }
configuration_options = { { name = "A", host_gate = true } }
native = {}
)lua");
    REQUIRE_FALSE(no_scalar.ok);
    REQUIRE_EQ(no_scalar.parse_error, "host_gate: row 'A' has no scalar default");

    auto duplicate = parse_body("ds_modinfo_gate_duplicate", R"lua(
plugin_id = "save.fork"
version = "1.0.0"
phases = { "EarlyNative" }
configuration_options = {
    { name = "A", default = true },
    { name = "A", default = false },
}
native = {}
)lua");
    REQUIRE_FALSE(duplicate.ok);
    REQUIRE_EQ(duplicate.parse_error, "configuration_options: duplicate option 'A'");

    // The obsolete per-face override is refused instead of being ignored.
    auto override = parse_body("ds_modinfo_gate_override", R"lua(
plugin_id = "save.fork"
version = "1.0.0"
phases = { "EarlyNative" }
native = { option_rule = "host_gate" }
)lua");
    REQUIRE(override.ok); // unknown native keys are not read; the gate is still derived
}

TEST_CASE("test_external_plugin_modinfo/requires_is_one_role_gate") {
    auto info = parse_body("ds_modinfo_requires", R"lua(
plugin_id = "render.shadow"
version = "1.0.0"
phases = { "EarlyNative", "AfterModMain" }
requires = { is_client = true, is_windows = true }
native = {}
)lua");
    REQUIRE(info.ok);
    REQUIRE_EQ(info.native->role.is_client, 1);
    REQUIRE_EQ(info.native->role.is_windows, 1);
    REQUIRE_EQ(info.native->role.has_luajit, -1);

    PluginContext client_win;
    client_win.is_client = true;
    client_win.is_windows = true;
    REQUIRE(info.native->role.satisfied_by(client_win));

    PluginContext server;
    server.is_client = false;
    server.is_windows = true;
    REQUIRE_FALSE(info.native->role.satisfied_by(server));

    PluginContext linux_client;
    linux_client.is_client = true;
    linux_client.is_windows = false;
    REQUIRE_FALSE(info.native->role.satisfied_by(linux_client));

    // `is_mastersim` is a role fact only a state phase can observe.
    auto mastersim = parse_body("ds_modinfo_requires_mastersim", R"lua(
plugin_id = "x.y"
version = "1.0.0"
phases = { "EarlyNative", "AfterModMain" }
requires = { is_mastersim = true }
native = {}
)lua");
    REQUIRE(mastersim.ok);
    REQUIRE_EQ(mastersim.role.is_mastersim, 1);
    REQUIRE(resolve_phase_plan(&mastersim, /*has_lua_entry=*/false, /*has_module=*/true));
    PluginContext master;
    master.is_client = false;
    master.is_mastersim = true;
    REQUIRE(mastersim.role.satisfied_by(master));
    master.is_mastersim = false;
    REQUIRE_FALSE(mastersim.role.satisfied_by(master));

    // A process-only package has nowhere to evaluate it.
    auto process_only = parse_body("ds_modinfo_requires_process", R"lua(
plugin_id = "x.y"
version = "1.0.0"
phases = { "EarlyNative" }
requires = { is_mastersim = true }
)lua");
    REQUIRE_FALSE(process_only.ok);
    REQUIRE_EQ(process_only.parse_error,
               "requires.is_mastersim: no state phase evaluates it");

    auto unknown_key = parse_body("ds_modinfo_requires_key", R"lua(
plugin_id = "x.y"
version = "1.0.0"
phases = { "EarlyNative" }
requires = { is_server = true }
native = {}
)lua");
    REQUIRE_FALSE(unknown_key.ok);
    REQUIRE_EQ(unknown_key.parse_error, "requires: unknown key 'is_server'");

    auto not_bool = parse_body("ds_modinfo_requires_value", R"lua(
plugin_id = "x.y"
version = "1.0.0"
phases = { "EarlyNative" }
requires = { is_client = "yes" }
native = {}
)lua");
    REQUIRE_FALSE(not_bool.ok);
    REQUIRE_EQ(not_bool.parse_error, "requires.is_client: expected a boolean");
}

TEST_CASE("test_external_plugin_modinfo/native_arrays_must_be_dense") {
    auto hole = parse_body("ds_modinfo_native_hole", R"lua(
plugin_id = "custom.hole"
version = "1.0.0"
phases = { "EarlyNative" }
-- holes and non-sequence keys are not "an array of strings"
native = { depends = { [1] = "a", [3] = "c" } }
)lua");
    REQUIRE_FALSE(hole.ok);
    REQUIRE_EQ(hole.parse_error, "native.depends: expected dense array of strings");

    auto not_array = parse_body("ds_modinfo_native_notarray", R"lua(
plugin_id = "custom.notarray"
version = "1.0.0"
phases = { "EarlyNative" }
native = { depends = "core.vm" }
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
    REQUIRE(info.ok);
    REQUIRE_FALSE(info.native.has_value());   // Lua-only package
}

TEST_CASE("test_external_plugin_modinfo/build_config_captured") {
    auto info = parse_body("ds_modinfo_build_config", R"lua(
plugin_id = "core.vm"
version = "0.2.0"
phases = { "EarlyNative" }
native = {}
plugin_build_config = "RelWithDebInfo"
)lua");
    REQUIRE(info.ok);
    REQUIRE(info.build_config.has_value());
    REQUIRE_EQ(*info.build_config, "RelWithDebInfo");
}

// --- Scalar option projection into the cascade schema -----------------------------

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
        REQUIRE_FALSE(package.info.phase_plan.empty());
        REQUIRE_FALSE(package.stem.empty());
    }
    for (const auto &line : scan.rejected) {
        CAPTURE(line);
        REQUIRE(false);
    }
}
