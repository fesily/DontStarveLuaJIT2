#include "core/ExternalOwnerConfig.hpp"
#include "core/ExternalPluginAdmission.hpp"
#include "core/ExternalPluginDiscovery.hpp"
#include "core/PluginTypes.hpp"
#include "util/PersistentString.hpp"

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <string>
#include <utility>
#include <vector>
#include <doctest/doctest.h>

#if defined(_WIN32)
#  include <Windows.h>
#endif

namespace fs = std::filesystem;
using namespace ds::plugin;

namespace {

#if defined(_WIN32)
constexpr const char *kExt = ".dll";
#elif defined(__APPLE__)
constexpr const char *kExt = ".dylib";
#else
constexpr const char *kExt = ".so";
#endif

void set_env(const char *k, const char *v) {
#if defined(_WIN32)
    _putenv_s(k, v ? v : "");
#else
    if (v) {
        setenv(k, v, 1);
    } else {
        unsetenv(k);
    }
#endif
}

class EnvGuard {
public:
    explicit EnvGuard(std::initializer_list<const char *> names) {
        for (const char *n : names) {
            Entry e;
            e.name = n;
            if (const char *prev = std::getenv(n)) {
                e.had = true;
                e.value = prev;
            }
            saved_.push_back(std::move(e));
        }
    }
    ~EnvGuard() {
        for (const auto &e : saved_) {
            set_env(e.name.c_str(), e.had ? e.value.c_str() : nullptr);
        }
    }
    EnvGuard(const EnvGuard &) = delete;
    EnvGuard &operator=(const EnvGuard &) = delete;

private:
    struct Entry {
        std::string name;
        bool had = false;
        std::string value;
    };
    std::vector<Entry> saved_;
};

fs::path make_temp_dir(const char *name) {
    auto d = fs::temp_directory_path() / name;
    std::error_code ec;
    fs::remove_all(d, ec);
    fs::create_directories(d);
    return d;
}

void write_file(const fs::path &p, const std::string &body) {
    fs::create_directories(p.parent_path());
    std::ofstream(p, std::ios::binary) << body;
}

void write_persistent_string(const fs::path &p, const std::string &body) {
    fs::create_directories(p.parent_path());
    REQUIRE(SetPersistentString(p, body, /*encode=*/true));
}

const char *const kSeams[] = {
    "DS_LUAJIT_TEST_GAME_INSTALL",         "DS_LUAJIT_TEST_WORKSHOP_CONTENT",
    "DS_LUAJIT_TEST_CLIENT_MODINDEX_PATH", "DS_LUAJIT_TEST_MODOVERRIDES_PATH",
    "DS_LUAJIT_TEST_STEAM_ACCOUNT_ID",     "persistent_storage_root",
    "DS_LUAJIT_TEST_ENGINE_DEV_BUILD",
};

EnvGuard guard_seams() {
    return EnvGuard({kSeams[0], kSeams[1], kSeams[2], kSeams[3], kSeams[4], kSeams[5], kSeams[6]});
}

void clear_seams() {
    for (const char *name : kSeams) {
        set_env(name, nullptr);
    }
    set_external_owner_config_dir_for_test({});
}

struct Sandbox {
    fs::path root;
    fs::path install;
    fs::path workshop;
    fs::path persist;
    fs::path owner_config;
};

Sandbox make_sandbox(const char *name) {
    Sandbox box;
    box.root = make_temp_dir(name);
    box.install = box.root / "game";
    box.workshop = box.root / "workshop" / "content" / "322330";
    box.persist = box.root / "persist";
    box.owner_config = box.root / "owner_mod_config";
    fs::create_directories(box.install / "mods");
    fs::create_directories(box.workshop);
    set_env("DS_LUAJIT_TEST_GAME_INSTALL", box.install.string().c_str());
    set_env("DS_LUAJIT_TEST_WORKSHOP_CONTENT", box.workshop.string().c_str());
    set_external_owner_config_dir_for_test(box.owner_config);
    return box;
}

void enable_client_mod(const Sandbox &box, const std::string &name, const std::string &account = "123") {
    const auto profile = box.persist / "DoNotStarveTogether" / account / "client_save" / "modindex";
    write_persistent_string(profile,
                            "return { [\"" + name + "\"] = { enabled = true } }\n");
    set_env("persistent_storage_root", box.persist.string().c_str());
    set_env("DS_LUAJIT_TEST_STEAM_ACCOUNT_ID", account.c_str());
}

void enable_client_mods(const Sandbox &box, const std::vector<std::string> &names) {
    std::string profile = "return {\n";
    for (const auto &name : names) {
        profile += "  [\"" + name + "\"] = { enabled = true },\n";
    }
    profile += "}\n";
    const auto path = box.persist / "DoNotStarveTogether" / "123" / "client_save" / "modindex";
    write_persistent_string(path, profile);
    set_env("persistent_storage_root", box.persist.string().c_str());
    set_env("DS_LUAJIT_TEST_STEAM_ACCOUNT_ID", "123");
}

void enable_server_mod(const Sandbox &box, const std::string &name) {
    const auto profile = box.persist / "DoNotStarveTogether" / "Cluster_1" / "Master" /
                         "modoverrides.lua";
    write_file(profile, "return { [\"" + name + "\"] = { enabled = true } }\n");
    set_env("persistent_storage_root", box.persist.string().c_str());
}

fs::path make_mod(const Sandbox &box, const std::string &name, const std::string &modinfo) {
    auto mod = box.install / "mods" / name;
    fs::create_directories(mod);
    write_file(mod / "modinfo.lua", modinfo);
    return mod;
}

// A complete external pack manifest. Every package carries the shared identity
// (plugin_id + version); a pack that ships a module also declares its native face,
// because the manifest is the module's only identity.
std::string pack_manifest(const char *plugin_id, bool client_only, bool with_native = true,
                          const std::string &extra = {}) {
    std::string text = "luajit_plugin_pack = true\n";
    text += "plugin_id = \"" + std::string(plugin_id) + "\"\n";
    text += "version = \"1.0.0\"\n";
    text += std::string("client_only_mod = ") + (client_only ? "true" : "false") + "\n";
    text += "name = \"x\"\n";
    if (with_native) {
        text += "phases = { \"EarlyNative\" }\n";
        text += "native = {}\n";
    }
    text += extra;
    return text;
}

const ExternalPluginCandidate *find_candidate(const ExternalDiscoverReport &rep,
                                              const std::string &modname) {
    for (const auto &candidate : rep.candidates) {
        if (candidate.modname == modname) {
            return &candidate;
        }
    }
    return nullptr;
}

bool skipped_mentions(const ExternalDiscoverReport &rep, const std::string &needle) {
    for (const auto &line : rep.skipped) {
        if (line.find(needle) != std::string::npos) {
            return true;
        }
    }
    return false;
}

} // namespace

TEST_CASE("test_external_discover_gate/unmarked_never_admitted") {
    auto guard = guard_seams();
    clear_seams();
    clear_external_review_cache_for_test();
    auto box = make_sandbox("ds_ext_gate_unmarked");
    auto mod = make_mod(box, "evil_mod", "name = \"x\"\n");
    write_file(mod / (std::string("plugin_x") + kExt), "x");
    enable_client_mod(box, "evil_mod");

    auto rep = discover_enabled_external_plugins(true, {});
    REQUIRE_EQ(rep.plugins_accepted, 0);
    REQUIRE(rep.candidates.empty());
}

TEST_CASE("test_external_discover_gate/marked_single_root_module_is_a_candidate") {
    auto guard = guard_seams();
    clear_seams();
    clear_external_review_cache_for_test();
    auto box = make_sandbox("ds_ext_gate_marked");
    auto mod = make_mod(box, "good_mod", pack_manifest("vendor.feature", true));
    // Module file name deliberately differs from the stem.
    auto module = mod / (std::string("plugin_whatever") + kExt);
    write_file(module, "x");
    enable_client_mod(box, "good_mod");

    auto rep = discover_enabled_external_plugins(true, {});
    REQUIRE_EQ(rep.plugins_accepted, 1);
    const auto *candidate = find_candidate(rep, "good_mod");
    REQUIRE_NE(candidate, nullptr);
    REQUIRE_EQ(candidate->stem, "vendor_feature");
    REQUIRE_EQ(candidate->plugin_id, "vendor.feature");
    REQUIRE_EQ(fs::weakly_canonical(candidate->module), fs::weakly_canonical(module));
    REQUIRE(candidate->lua_entry.empty());
    REQUIRE(candidate->root_id.valid);
    // The reviewed bytes are frozen with the candidate.
    REQUIRE(candidate->modinfo_bytes.find("vendor.feature") != std::string::npos);
    REQUIRE(candidate->info.native.has_value());
    REQUIRE_EQ(candidate->info.phase_plan.size(), 1);
    REQUIRE(candidate->info.phase_plan[0].native);
    for (const auto &row : candidate->info.phase_plan) {
        REQUIRE_FALSE(row.lua);
    }

    // The candidate is the whole admission record: nothing else is recorded, and the
    // identity it won is the one later phases use.
    REQUIRE_EQ(rep.candidates.size(), 1);
}

TEST_CASE("test_external_discover_gate/missing_or_unsafe_plugin_id_skips") {
    auto guard = guard_seams();
    clear_seams();
    clear_external_review_cache_for_test();
    auto box = make_sandbox("ds_ext_gate_noid");

    auto missing = make_mod(box, "noid_mod",
                            "luajit_plugin_pack = true\nversion = \"1.0.0\"\nclient_only_mod = true\n");
    write_file(missing / (std::string("plugin_x") + kExt), "x");
    auto unsafe = make_mod(box, "unsafe_mod",
                           "luajit_plugin_pack = true\nplugin_id = \"a/b\"\nversion = \"1.0.0\"\nclient_only_mod = true\n");
    write_file(unsafe / (std::string("plugin_x") + kExt), "x");
    enable_client_mods(box, {"noid_mod", "unsafe_mod"});

    auto rep = discover_enabled_external_plugins(true, {});
    REQUIRE(rep.candidates.empty());
    REQUIRE_EQ(rep.plugins_accepted, 0);
}

TEST_CASE("test_external_discover_gate/client_only_required_for_native_packs") {
    auto guard = guard_seams();
    clear_seams();
    clear_external_review_cache_for_test();
    auto box = make_sandbox("ds_ext_gate_clientonly");
    auto mod = make_mod(box, "shared_mod", pack_manifest("vendor.shared", false, true));
    write_file(mod / (std::string("plugin_x") + kExt), "x");
    enable_client_mod(box, "shared_mod");

    auto rep = discover_enabled_external_plugins(true, {});
    REQUIRE(rep.candidates.empty());
    REQUIRE(skipped_mentions(rep, "client_only_required"));

    // A Lua-only pack carries no native module, so the client accepts it: the owner
    // environment decides at its state phase instead.
    clear_external_review_cache_for_test();
    auto box2 = make_sandbox("ds_ext_gate_luaonly");
    auto lua_mod = make_mod(box2, "lua_mod",
                            "luajit_plugin_pack = true\nplugin_id = \"vendor.luaonly\"\n"
                            "version = \"1.0.0\"\nclient_only_mod = false\n"
                            "phases = { \"AfterLuaBridge\" }\n");
    write_file(lua_mod / "plugin_main.lua", "return {}\n");
    enable_client_mod(box2, "lua_mod");

    auto rep2 = discover_enabled_external_plugins(true, {});
    REQUIRE_EQ(rep2.plugins_accepted, 1);
    const auto *candidate = find_candidate(rep2, "lua_mod");
    REQUIRE_NE(candidate, nullptr);
    REQUIRE(candidate->module.empty());
    REQUIRE_EQ(candidate->info.phase_plan.size(), 1);
    REQUIRE(candidate->info.phase_plan[0].lua);
    REQUIRE_FALSE(candidate->info.phase_plan[0].native);
}

TEST_CASE("test_external_discover_gate/server_modoverrides_grants_native") {
    auto guard = guard_seams();
    clear_seams();
    clear_external_review_cache_for_test();
    auto box = make_sandbox("ds_ext_gate_server");
    auto mod = make_mod(box, "srv_mod", pack_manifest("vendor.server", false));
    write_file(mod / (std::string("plugin_srv") + kExt), "x");
    enable_server_mod(box, "srv_mod");

    auto rep = discover_enabled_external_plugins(false, {});
    REQUIRE_EQ(rep.plugins_accepted, 1);
    const auto *candidate = find_candidate(rep, "srv_mod");
    REQUIRE_NE(candidate, nullptr);
    REQUIRE_FALSE(candidate->module.empty());
}

// A pack that ships a module but declares no native face cannot be initialized, and
// must not silently degrade to its Lua face.
TEST_CASE("test_external_discover_gate/native_candidate_without_native_face_rejected") {
    auto guard = guard_seams();
    clear_seams();
    clear_external_review_cache_for_test();
    auto box = make_sandbox("ds_ext_gate_no_native_face");
    auto mod = make_mod(box, "bare_mod", pack_manifest("vendor.bare", true, false));
    write_file(mod / (std::string("plugin_bare") + kExt), "x");
    write_file(mod / "plugin_main.lua", "-- lua face\n");
    enable_client_mod(box, "bare_mod");

    auto rep = discover_enabled_external_plugins(true, {});
    REQUIRE(rep.candidates.empty());
    REQUIRE(skipped_mentions(rep, "no_native_manifest"));
}

TEST_CASE("test_external_discover_gate/ambiguous_module_rejected") {
    auto guard = guard_seams();
    clear_seams();
    clear_external_review_cache_for_test();
    auto box = make_sandbox("ds_ext_gate_amb");
    auto mod = make_mod(box, "amb_mod", pack_manifest("vendor.amb", true));
    write_file(mod / (std::string("plugin_a") + kExt), "x");
    write_file(mod / (std::string("plugin_b") + kExt), "x");
    enable_client_mod(box, "amb_mod");

    auto rep = discover_enabled_external_plugins(true, {});
    REQUIRE(rep.candidates.empty());
    REQUIRE(skipped_mentions(rep, "ambiguous_module"));
}

TEST_CASE("test_external_discover_gate/pack_without_any_face_is_no_entry") {
    auto guard = guard_seams();
    clear_seams();
    clear_external_review_cache_for_test();
    auto box = make_sandbox("ds_ext_gate_no_entry");
    // Declares a native phase but ships neither a module nor a Lua entry.
    make_mod(box, "empty_mod", pack_manifest("vendor.empty", false, true));
    enable_client_mod(box, "empty_mod");

    auto rep = discover_enabled_external_plugins(true, {});
    REQUIRE(rep.candidates.empty());
    REQUIRE(skipped_mentions(rep, "no_entry"));
}

#if !defined(_WIN32)
TEST_CASE("test_external_discover_gate/rejected_candidate_rejects_pack") {
    auto guard = guard_seams();
    clear_seams();
    clear_external_review_cache_for_test();
    auto box = make_sandbox("ds_ext_gate_rejected_module");
    auto mod = make_mod(box, "link_mod", pack_manifest("vendor.link", true));
    write_file(mod / "plugin_main.lua", "return {}\n");
    auto real = mod / (std::string("real_module") + kExt);
    write_file(real, "x");
    std::error_code ec;
    fs::create_symlink(real, mod / (std::string("plugin_link") + kExt), ec);
    REQUIRE_FALSE(static_cast<bool>(ec));
    enable_client_mod(box, "link_mod");

    auto rep = discover_enabled_external_plugins(true, {});
    // A rejected plugin_* file invalidates the pack instead of degrading it to
    // its Lua face.
    REQUIRE(rep.candidates.empty());
    REQUIRE(skipped_mentions(rep, "module_rejected:"));
}
#endif

#if defined(__APPLE__)
TEST_CASE("test_external_discover_gate/macos_dylib_and_so_rejected") {
    auto guard = guard_seams();
    clear_seams();
    clear_external_review_cache_for_test();
    auto box = make_sandbox("ds_ext_gate_mac");
    auto mod = make_mod(box, "mac_mod", pack_manifest("vendor.mac", true));
    write_file(mod / "plugin_a.dylib", "x");
    write_file(mod / "plugin_a.so", "x");
    enable_client_mod(box, "mac_mod");
    auto rep = discover_enabled_external_plugins(true, {});
    REQUIRE(rep.candidates.empty());
}
#endif

TEST_CASE("test_external_discover_gate/owner_options_are_per_pack") {
    auto guard = guard_seams();
    clear_seams();
    clear_external_review_cache_for_test();
    auto box = make_sandbox("ds_ext_gate_owner_options");

    const std::string options = std::string(
        "configuration_options = {\n"
        "    { name = \"Mode\", default = \"fast\", options = { { data = \"fast\" }, { data = \"slow\" } } },\n"
        "    { name = \"EnableX\", default = false },\n"
        "}\n");
    auto alpha = make_mod(box, "alpha_mod",
                          pack_manifest("vendor.alpha", true, true, options));
    write_file(alpha / (std::string("plugin_a") + kExt), "x");
    auto beta = make_mod(box, "beta_mod",
                         pack_manifest("vendor.beta", true, true, options));
    write_file(beta / (std::string("plugin_b") + kExt), "x");
    enable_client_mods(box, {"alpha_mod", "beta_mod"});

    // The same option name, a different saved value per owner.
    write_persistent_string(
        box.owner_config / "modconfiguration_alpha_mod",
        "return { Mode = { name = \"Mode\", saved = \"slow\" }, "
        "EnableX = { name = \"EnableX\", saved = true } }\n");
    write_persistent_string(
        box.owner_config / "modconfiguration_beta_mod",
        "return { Mode = { name = \"Mode\", saved = 1 } }\n");

    auto rep = discover_enabled_external_plugins(true, {});
    REQUIRE_EQ(rep.plugins_accepted, 2);
    const auto *alpha_candidate = find_candidate(rep, "alpha_mod");
    const auto *beta_candidate = find_candidate(rep, "beta_mod");
    REQUIRE_NE(alpha_candidate, nullptr);
    REQUIRE_NE(beta_candidate, nullptr);
    REQUIRE_EQ(alpha_candidate->config.at("Mode").s, "slow");
    REQUIRE(alpha_candidate->config.at("EnableX").b);
    // The numeric saved value keeps the client's index interpretation: 1 -> second
    // choice of the string options.
    REQUIRE_EQ(beta_candidate->config.at("Mode").s, "slow");
    // beta_mod saved nothing for EnableX: the package default stands.
    REQUIRE_FALSE(beta_candidate->config.at("EnableX").b);
}

TEST_CASE("test_external_discover_gate/owner_options_ignore_installer_env") {
    auto guard = guard_seams();
    clear_seams();
    clear_external_review_cache_for_test();
    auto box = make_sandbox("ds_ext_gate_env_isolation");
    const std::string options =
        "configuration_options = { { name = \"EnableX\", default = false } }\n";
    auto mod = make_mod(box, "env_mod", pack_manifest("vendor.env", true, true, options));
    write_file(mod / (std::string("plugin_e") + kExt), "x");
    enable_client_mod(box, "env_mod");
    // An installer-side override must not reach an external owner's gate.
    set_env("EnableX", "1");

    auto rep = discover_enabled_external_plugins(true, {});
    const auto *candidate = find_candidate(rep, "env_mod");
    REQUIRE_NE(candidate, nullptr);
    REQUIRE_FALSE(candidate->config.at("EnableX").b);
}

TEST_CASE("test_external_discover_gate/reviewed_snapshot_is_frozen") {
    auto guard = guard_seams();
    clear_seams();
    clear_external_review_cache_for_test();
    auto box = make_sandbox("ds_ext_gate_frozen");
    auto mod = make_mod(box, "frozen_mod", pack_manifest("vendor.frozen", true));
    write_file(mod / (std::string("plugin_f") + kExt), "x");
    enable_client_mod(box, "frozen_mod");

    auto first = discover_enabled_external_plugins(true, {});
    const auto *candidate = find_candidate(first, "frozen_mod");
    REQUIRE_NE(candidate, nullptr);
    const auto reviewed = candidate->modinfo_bytes;
    REQUIRE(reviewed.find("vendor.frozen") != std::string::npos);

    // Rewriting the manifest on disk must not change what this startup accepted: the
    // candidate keeps its own bytes and its pinned root identity.
    write_file(mod / "modinfo.lua", pack_manifest("vendor.rewritten", true));
    const auto *again = find_candidate(first, "frozen_mod");
    REQUIRE_EQ(again->plugin_id, "vendor.frozen");
    REQUIRE_EQ(again->modinfo_bytes, reviewed);

    // The next startup (a fresh discovery) sees the new bytes and the new id.
    clear_external_review_cache_for_test();
    auto second = discover_enabled_external_plugins(true, {});
    const auto *second_candidate = find_candidate(second, "frozen_mod");
    REQUIRE_NE(second_candidate, nullptr);
    REQUIRE_EQ(second_candidate->plugin_id, "vendor.rewritten");
}

TEST_CASE("test_external_discover_gate/duplicate_identity_smallest_modname_wins") {
    auto guard = guard_seams();
    clear_seams();
    clear_external_review_cache_for_test();
    auto box = make_sandbox("ds_ext_gate_duplicate");
    auto b = make_mod(box, "b_mod", pack_manifest("vendor.dup", true));
    write_file(b / (std::string("plugin_b") + kExt), "x");
    auto a = make_mod(box, "a_mod", pack_manifest("vendor.dup", true));
    write_file(a / (std::string("plugin_a") + kExt), "x");
    enable_client_mods(box, {"b_mod", "a_mod"});

    auto rep = discover_enabled_external_plugins(true, {});
    REQUIRE_EQ(rep.plugins_accepted, 1);
    REQUIRE_EQ(rep.candidates.front().modname, "a_mod");
    REQUIRE(skipped_mentions(rep, "duplicate_stem"));
}

TEST_CASE("test_external_discover_gate/builtin_identity_is_reserved") {
    auto guard = guard_seams();
    clear_seams();
    clear_external_review_cache_for_test();
    auto box = make_sandbox("ds_ext_gate_builtin");
    auto mod = make_mod(box, "impostor_mod", pack_manifest("core.vm", true));
    write_file(mod / (std::string("plugin_c") + kExt), "x");
    enable_client_mod(box, "impostor_mod");

    auto rep = discover_enabled_external_plugins(true, {});
    REQUIRE(rep.candidates.empty());
    REQUIRE(skipped_mentions(rep, "duplicate_stem"));
}

TEST_CASE("test_external_discover_gate/this_mod_is_never_external") {
    auto guard = guard_seams();
    clear_seams();
    clear_external_review_cache_for_test();
    auto box = make_sandbox("ds_ext_gate_this_mod");
    auto mod = make_mod(box, "own_mod", pack_manifest("vendor.own", true));
    write_file(mod / (std::string("plugin_o") + kExt), "x");
    enable_client_mod(box, "own_mod");

    auto rep = discover_enabled_external_plugins(true, mod);
    REQUIRE(rep.candidates.empty());
}
