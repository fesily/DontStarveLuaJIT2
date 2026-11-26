#include "core/ExternalPluginModinfo.hpp"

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

ExternalPluginModinfo parse_body(const char *dir, const std::string &body) {
    auto root = make_temp_dir(dir);
    return parse_external_plugin_modinfo(write_modinfo(root, body));
}

} // namespace

TEST_CASE("test_external_plugin_modinfo/missing_file") {
    auto missing = fs::temp_directory_path() / "ds_external_modinfo_missing" / "modinfo.lua";
    std::error_code ec;
    fs::remove_all(missing.parent_path(), ec);
    auto info = parse_external_plugin_modinfo(missing);
    REQUIRE_FALSE(info.ok);
    REQUIRE_FALSE(info.luajit_plugin_pack);
    REQUIRE(info.plugin_id.empty());
    REQUIRE_EQ(info.parse_error, "open_failed");
    REQUIRE_FALSE(external_plugin_trust_ok(info));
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
    REQUIRE_FALSE(external_plugin_trust_ok(info));
}

TEST_CASE("test_external_plugin_modinfo/valid_marker_and_id") {
    auto info = parse_body("ds_external_modinfo_ok", R"lua(
luajit_plugin_pack = true
plugin_id = "vendor.x"
client_only_mod = true
name = "Trusted Pack"
)lua");
    REQUIRE(info.ok);
    REQUIRE(info.luajit_plugin_pack);
    REQUIRE_EQ(info.plugin_id, "vendor.x");
    REQUIRE(info.client_only_mod);
    REQUIRE(info.parse_error.empty());
    REQUIRE(external_plugin_trust_ok(info));
    REQUIRE_EQ(external_pack_stem(info.plugin_id), "vendor_x");
}

TEST_CASE("test_external_plugin_modinfo/string_marker_is_not_opt_in") {
    auto info = parse_body("ds_external_modinfo_fakemarker", R"lua(
luajit_plugin_pack = "true"
plugin_id = "vendor.x"
)lua");
    REQUIRE(info.ok);
    REQUIRE_FALSE(info.luajit_plugin_pack);
    REQUIRE_FALSE(external_plugin_trust_ok(info));
}

TEST_CASE("test_external_plugin_modinfo/client_only_defaults_false") {
    auto info = parse_body("ds_external_modinfo_clientonly", R"lua(
luajit_plugin_pack = true
plugin_id = "vendor.shared"
)lua");
    REQUIRE(info.ok);
    REQUIRE_FALSE(info.client_only_mod);
    REQUIRE(external_plugin_trust_ok(info));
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
    REQUIRE(info.ok);
    REQUIRE(info.luajit_plugin_pack);
    REQUIRE(info.plugin_id.empty());
    REQUIRE_FALSE(external_plugin_trust_ok(info));
}

TEST_CASE("test_external_plugin_modinfo/throw_in_modinfo") {
    auto info = parse_body("ds_external_modinfo_throw", R"lua(
error("boom from modinfo")
luajit_plugin_pack = true
plugin_id = "never.reached"
)lua");
    REQUIRE_FALSE(info.ok);
    REQUIRE_FALSE(external_plugin_trust_ok(info));
    REQUIRE_FALSE(info.parse_error.empty());
}

TEST_CASE("test_external_plugin_modinfo/engine_global_reference_rejected") {
    auto info = parse_body("ds_external_modinfo_thenet", R"lua(
luajit_plugin_pack = true
plugin_id = "vendor.thenet"
TheNet:GetIsServer()
)lua");
    REQUIRE_FALSE(info.ok);
    REQUIRE_FALSE(external_plugin_trust_ok(info));
}

TEST_CASE("test_external_plugin_modinfo/pure_helpers_allowed") {
    auto info = parse_body("ds_external_modinfo_helpers", R"lua(
local parts = {}
table.insert(parts, "vendor")
table.insert(parts, string.format("%s", "feature"))
luajit_plugin_pack = true
plugin_id = parts[1] .. "." .. parts[2]
if math.floor(2.5) ~= 2 then plugin_id = "bad.math" end
)lua");
    REQUIRE(info.ok);
    REQUIRE(info.luajit_plugin_pack);
    REQUIRE_EQ(info.plugin_id, "vendor.feature");
    REQUIRE(external_plugin_trust_ok(info));
}

TEST_CASE("test_external_plugin_modinfo/string_dump_and_pcall_unavailable") {
    auto dump = parse_body("ds_external_modinfo_dump", R"lua(
luajit_plugin_pack = true
plugin_id = "vendor.x"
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
    auto info = parse_external_plugin_modinfo(
        write_modinfo(root, "dofile([[" + payload.generic_string() + "]])\n"));
    REQUIRE_FALSE(info.ok);
    REQUIRE_FALSE(fs::exists(sentinel));
}

TEST_CASE("test_external_plugin_modinfo/folder_name_available") {
    auto info = parse_body("ds_external_modinfo_folder", R"lua(
luajit_plugin_pack = true
plugin_id = "vendor." .. tostring(folder_name)
)lua");
    REQUIRE(info.ok);
    REQUIRE_EQ(info.plugin_id.find("vendor."), 0);
    REQUIRE(external_plugin_trust_ok(info));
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
