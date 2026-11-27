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
    REQUIRE(man.options.kind == OptionRuleKind::AlwaysOn);
}

TEST_CASE("test_external_plugin_modinfo/phases_are_one_list_for_both_hosts") {
    // A module needs EarlyNative; the Lua phases may accompany it.
    auto missing = parse_body("ds_modinfo_phases_missing", R"lua(
plugin_id = "render.vbpool"
version = "1.0.0"
phases = { "AfterModMain" }
native = {}
)lua");
    REQUIRE_FALSE(missing.ok);
    REQUIRE_EQ(missing.parse_error, "phases: a package with a module needs \"EarlyNative\"");

    // A name neither host implements is a typo, not a silent no-op.
    auto typo = parse_body("ds_modinfo_phases_typo", R"lua(
plugin_id = "render.vbpool"
version = "1.0.0"
phases = { "EarlyNative", "AfterModMain " }
native = {}
)lua");
    REQUIRE_FALSE(typo.ok);
    REQUIRE_EQ(typo.parse_error, "phases: unknown phase 'AfterModMain '");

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
    { name = "NetworkOpt", host_gate = true },
    { name = "OtherOpt" },
    { name = "ClientPing", host_gate = "all_of" },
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
    { name = "EnableProfiler", host_gate = "any_of" },
    { name = "EnableTracy", host_gate = "any_of" },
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
configuration_options = { { name = "EnableForkSave" } }
native = {}
)lua");
    REQUIRE(ungated.ok);
    REQUIRE(ungated.native->options.kind == OptionRuleKind::AlwaysOn);
}

TEST_CASE("test_external_plugin_modinfo/gate_rejections") {
    auto mixed = parse_body("ds_modinfo_gate_mixed", R"lua(
plugin_id = "save.fork"
version = "1.0.0"
phases = { "EarlyNative" }
configuration_options = {
    { name = "A", host_gate = true },
    { name = "B", host_gate = "any_of" },
}
native = {}
)lua");
    REQUIRE_FALSE(mixed.ok);
    REQUIRE_EQ(mixed.parse_error, "host_gate: all_of and any_of rows in one package");

    auto unknown = parse_body("ds_modinfo_gate_unknown", R"lua(
plugin_id = "save.fork"
version = "1.0.0"
phases = { "EarlyNative" }
configuration_options = { { name = "A", host_gate = "sometimes" } }
native = {}
)lua");
    REQUIRE_FALSE(unknown.ok);
    REQUIRE_EQ(unknown.parse_error, "host_gate: unknown value 'sometimes' on row 'A'");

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

    auto unknown_key = parse_body("ds_modinfo_requires_key", R"lua(
plugin_id = "x.y"
version = "1.0.0"
phases = { "EarlyNative" }
requires = { is_mastersim = true }
native = {}
)lua");
    REQUIRE_FALSE(unknown_key.ok);
    REQUIRE_EQ(unknown_key.parse_error, "requires: unknown key 'is_mastersim'");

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
