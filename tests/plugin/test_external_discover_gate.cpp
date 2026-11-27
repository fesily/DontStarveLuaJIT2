#include "core/ExternalPluginAdmission.hpp"
#include "core/ExternalPluginDiscovery.hpp"
#include "core/PluginHost.hpp"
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
    "DS_LUAJIT_TEST_GAME_INSTALL",       "DS_LUAJIT_TEST_WORKSHOP_CONTENT",
    "DS_LUAJIT_TEST_CLIENT_MODINDEX_PATH", "DS_LUAJIT_TEST_MODOVERRIDES_PATH",
    "DS_LUAJIT_TEST_STEAM_ACCOUNT_ID",    "persistent_storage_root",
    "DS_LUAJIT_TEST_ENGINE_DEV_BUILD",
};

EnvGuard guard_seams() {
    return EnvGuard({kSeams[0], kSeams[1], kSeams[2], kSeams[3], kSeams[4], kSeams[5], kSeams[6]});
}

void clear_seams() {
    for (const char *name : kSeams) {
        set_env(name, nullptr);
    }
}

struct Sandbox {
    fs::path root;
    fs::path install;
    fs::path workshop;
    fs::path persist;
};

Sandbox make_sandbox(const char *name) {
    Sandbox box;
    box.root = make_temp_dir(name);
    box.install = box.root / "game";
    box.workshop = box.root / "workshop" / "content" / "322330";
    box.persist = box.root / "persist";
    fs::create_directories(box.install / "mods");
    fs::create_directories(box.workshop);
    set_env("DS_LUAJIT_TEST_GAME_INSTALL", box.install.string().c_str());
    set_env("DS_LUAJIT_TEST_WORKSHOP_CONTENT", box.workshop.string().c_str());
    return box;
}

void enable_client_mod(const Sandbox &box, const std::string &name, const std::string &account = "123") {
    const auto profile = box.persist / "DoNotStarveTogether" / account / "client_save" / "modindex";
    write_persistent_string(profile,
                            "return { [\"" + name + "\"] = { enabled = true } }\n");
    set_env("persistent_storage_root", box.persist.string().c_str());
    set_env("DS_LUAJIT_TEST_STEAM_ACCOUNT_ID", account.c_str());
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

struct LoadCall {
    fs::path path;
    std::string stem;
    std::string plugin_id;
};

// A complete external pack manifest. Every package carries the shared identity
// (plugin_id + version); a pack that ships a module also declares its native face,
// because the manifest is the module's only identity.
std::string pack_manifest(const char *plugin_id, bool client_only, bool with_native = true) {
    std::string text = "luajit_plugin_pack = true\n";
    text += "plugin_id = \"" + std::string(plugin_id) + "\"\n";
    text += "version = \"1.0.0\"\n";
    text += std::string("client_only_mod = ") + (client_only ? "true" : "false") + "\n";
    text += "name = \"x\"\n";
    if (with_native) {
        text += "phases = { \"EarlyNative\" }\n";
        text += "native = {}\n";
    }
    return text;
}

} // namespace

TEST_CASE("test_external_discover_gate/unmarked_never_loads") {
    auto guard = guard_seams();
    clear_seams();
    clear_external_admission_state_for_test();
    auto box = make_sandbox("ds_ext_gate_unmarked");
    auto mod = make_mod(box, "evil_mod", "name = \"x\"\n");
    write_file(mod / (std::string("plugin_x") + kExt), "x");
    enable_client_mod(box, "evil_mod");

    int loads = 0;
    PluginHost host;
    auto rep = discover_and_load_external_plugins(
        host, true, {},
        [&](const fs::path &, std::string_view, const PluginManifest &, std::string *) {
            ++loads;
            return true;
        });
    REQUIRE_EQ(loads, 0);
    REQUIRE_EQ(rep.plugins_accepted, 0);
}

TEST_CASE("test_external_discover_gate/marked_single_root_module_loads_with_c_stem") {
    auto guard = guard_seams();
    clear_seams();
    clear_external_admission_state_for_test();
    auto box = make_sandbox("ds_ext_gate_marked");
    auto id = std::string("vendor.feature");
    auto mod = make_mod(box, "good_mod", pack_manifest("vendor.feature", true));
    // Module file name deliberately differs from the stem.
    auto module = mod / (std::string("plugin_whatever") + kExt);
    write_file(module, "x");
    enable_client_mod(box, "good_mod");

    std::vector<LoadCall> calls;
    PluginHost host;
    auto rep = discover_and_load_external_plugins(
        host, true, {},
        [&](const fs::path &p, std::string_view stem, const PluginManifest &manifest, std::string *) {
            calls.push_back(LoadCall{p, std::string{stem}, manifest.id});
            return true;
        });
    REQUIRE_EQ(rep.plugins_accepted, 1);
    REQUIRE_EQ(rep.modules_loaded, 1);
    REQUIRE_EQ(calls.size(), 1);
    REQUIRE_EQ(calls[0].stem, "vendor_feature");
    REQUIRE_EQ(calls[0].plugin_id, "vendor.feature");
    REQUIRE_EQ(fs::weakly_canonical(calls[0].path), fs::weakly_canonical(module));

    const auto admissions = external_startup_admissions();
    REQUIRE_EQ(admissions.size(), 1);
    REQUIRE_EQ(admissions[0].modname, "good_mod");
    REQUIRE_EQ(admissions[0].plugin_id, "vendor.feature");
}

TEST_CASE("test_external_discover_gate/missing_or_unsafe_plugin_id_skips") {
    auto guard = guard_seams();
    clear_seams();
    clear_external_admission_state_for_test();
    auto box = make_sandbox("ds_ext_gate_noid");

    auto missing = make_mod(box, "noid_mod", "luajit_plugin_pack = true\nversion = \"1.0.0\"\nclient_only_mod = true\n");
    write_file(missing / (std::string("plugin_x") + kExt), "x");
    auto unsafe = make_mod(box, "unsafe_mod",
                           "luajit_plugin_pack = true\nplugin_id = \"a/b\"\nversion = \"1.0.0\"\nclient_only_mod = true\n");
    write_file(unsafe / (std::string("plugin_x") + kExt), "x");

    const auto profile = box.persist / "DoNotStarveTogether" / "123" / "client_save" / "modindex";
    write_persistent_string(
        profile,
        R"lua(return { ["noid_mod"] = { enabled = true }, ["unsafe_mod"] = { enabled = true } })lua");
    set_env("persistent_storage_root", box.persist.string().c_str());
    set_env("DS_LUAJIT_TEST_STEAM_ACCOUNT_ID", "123");

    int loads = 0;
    PluginHost host;
    auto rep = discover_and_load_external_plugins(
        host, true, {},
        [&](const fs::path &, std::string_view, const PluginManifest &, std::string *) {
            ++loads;
            return true;
        });
    REQUIRE_EQ(loads, 0);
    REQUIRE_EQ(rep.plugins_accepted, 0);
}

TEST_CASE("test_external_discover_gate/client_requires_client_only_mod") {
    auto guard = guard_seams();
    clear_seams();
    clear_external_admission_state_for_test();
    auto box = make_sandbox("ds_ext_gate_clientonly");
    auto mod = make_mod(box, "shared_mod", pack_manifest("vendor.shared", false, true));
    write_file(mod / (std::string("plugin_x") + kExt), "x");
    enable_client_mod(box, "shared_mod");

    PluginHost host;
    int loads = 0;
    auto rep = discover_and_load_external_plugins(
        host, true, {},
        [&](const fs::path &, std::string_view, const PluginManifest &, std::string *) {
            ++loads;
            return true;
        });
    REQUIRE_EQ(loads, 0);
    REQUIRE_EQ(rep.plugins_accepted, 0);
}

TEST_CASE("test_external_discover_gate/server_modoverrides_grants_native") {
    auto guard = guard_seams();
    clear_seams();
    clear_external_admission_state_for_test();
    auto box = make_sandbox("ds_ext_gate_server");
    auto mod = make_mod(box, "srv_mod", pack_manifest("vendor.server", false));
    write_file(mod / (std::string("plugin_srv") + kExt), "x");
    enable_server_mod(box, "srv_mod");

    PluginHost host;
    int loads = 0;
    auto rep = discover_and_load_external_plugins(
        host, false, {},
        [&](const fs::path &, std::string_view, const PluginManifest &, std::string *) {
            ++loads;
            return true;
        });
    REQUIRE_EQ(loads, 1);
    REQUIRE_EQ(rep.plugins_accepted, 1);
}

// A pack that ships a module but declares no native face cannot be initialized, and
// must not silently degrade to its Lua face.
TEST_CASE("test_external_discover_gate/native_candidate_without_native_face_rejected") {
    auto guard = guard_seams();
    clear_seams();
    clear_external_admission_state_for_test();
    auto box = make_sandbox("ds_ext_gate_no_native_face");
    auto mod = make_mod(box, "bare_mod", pack_manifest("vendor.bare", true, false));
    write_file(mod / (std::string("plugin_bare") + kExt), "x");
    write_file(mod / "plugin_main.lua", "-- lua face\n");
    enable_client_mod(box, "bare_mod");

    PluginHost host;
    int loads = 0;
    auto rep = discover_and_load_external_plugins(
        host, true, {},
        [&](const fs::path &, std::string_view, const PluginManifest &, std::string *) {
            ++loads;
            return true;
        });
    REQUIRE_EQ(loads, 0);
    REQUIRE_EQ(rep.plugins_accepted, 0);
    REQUIRE_EQ(rep.skipped.size(), 1);
    REQUIRE(rep.skipped.front().find("no_native_manifest") != std::string::npos);
}

TEST_CASE("test_external_discover_gate/ambiguous_module_rejected") {
    auto guard = guard_seams();
    clear_seams();
    clear_external_admission_state_for_test();
    auto box = make_sandbox("ds_ext_gate_amb");
    auto mod = make_mod(box, "amb_mod", pack_manifest("vendor.amb", true));
    write_file(mod / (std::string("plugin_a") + kExt), "x");
    write_file(mod / (std::string("plugin_b") + kExt), "x");
    enable_client_mod(box, "amb_mod");

    PluginHost host;
    int loads = 0;
    auto rep = discover_and_load_external_plugins(
        host, true, {},
        [&](const fs::path &, std::string_view, const PluginManifest &, std::string *) {
            ++loads;
            return true;
        });
    REQUIRE_EQ(loads, 0);
    REQUIRE_EQ(rep.plugins_accepted, 0);
}

#if !defined(_WIN32)
TEST_CASE("test_external_discover_gate/rejected_candidate_rejects_pack") {
    auto guard = guard_seams();
    clear_seams();
    clear_external_admission_state_for_test();
    auto box = make_sandbox("ds_ext_gate_rejected_module");
    auto mod = make_mod(box, "link_mod",
                        pack_manifest("vendor.link", true));
    write_file(mod / "plugin_main.lua", "return {}\n");
    auto real = mod / (std::string("real_module") + kExt);
    write_file(real, "x");
    std::error_code ec;
    fs::create_symlink(real, mod / (std::string("plugin_link") + kExt), ec);
    REQUIRE_FALSE(static_cast<bool>(ec));
    enable_client_mod(box, "link_mod");

    PluginHost host;
    int loads = 0;
    auto rep = discover_and_load_external_plugins(
        host, true, {},
        [&](const fs::path &, std::string_view, const PluginManifest &, std::string *) {
            ++loads;
            return true;
        });
    // A rejected plugin_* file invalidates the pack instead of degrading it to
    // its Lua face.
    REQUIRE_EQ(loads, 0);
    REQUIRE_EQ(rep.plugins_accepted, 0);
    REQUIRE_EQ(rep.skipped.size(), 1);
    REQUIRE(rep.skipped.front().find("module_rejected:") != std::string::npos);
}
#endif

#if defined(__APPLE__)
TEST_CASE("test_external_discover_gate/macos_dylib_and_so_rejected") {
    auto guard = guard_seams();
    clear_seams();
    clear_external_admission_state_for_test();
    auto box = make_sandbox("ds_ext_gate_mac");
    auto mod = make_mod(box, "mac_mod", pack_manifest("vendor.mac", true));
    write_file(mod / "plugin_a.dylib", "x");
    write_file(mod / "plugin_a.so", "x");
    enable_client_mod(box, "mac_mod");
    PluginHost host;
    int loads = 0;
    auto rep = discover_and_load_external_plugins(
        host, true, {},
        [&](const fs::path &, std::string_view, const PluginManifest &, std::string *) {
            ++loads;
            return true;
        });
    REQUIRE_EQ(loads, 0);
}
#endif

TEST_CASE("test_external_discover_gate/legacy_container_ignored_root_entry_loaded") {
    auto guard = guard_seams();
    clear_seams();
    clear_external_admission_state_for_test();
    auto box = make_sandbox("ds_ext_gate_legacy");
    auto mod = make_mod(box, "legacy_mod", pack_manifest("vendor.legacy", true));
    write_file(mod / (std::string("plugin_root") + kExt), "x");
    write_file(mod / "plugins" / "plugin_nested" / (std::string("plugin_nested") + kExt), "x");
    enable_client_mod(box, "legacy_mod");

    PluginHost host;
    std::vector<LoadCall> calls;
    auto rep = discover_and_load_external_plugins(
        host, true, {},
        [&](const fs::path &p, std::string_view stem, const PluginManifest &manifest, std::string *) {
            calls.push_back(LoadCall{p, std::string{stem}, manifest.id});
            return true;
        });
    REQUIRE_EQ(calls.size(), 1);
    REQUIRE_EQ(calls[0].path.filename().string(), std::string("plugin_root") + kExt);
    REQUIRE_EQ(rep.plugins_accepted, 1);
}

TEST_CASE("test_external_discover_gate/builtin_identity_wins") {
    auto guard = guard_seams();
    clear_seams();
    clear_external_admission_state_for_test();
    auto box = make_sandbox("ds_ext_gate_builtin");
    auto mod = make_mod(box, "dummy_mod", pack_manifest("debug.dummy", true));
    write_file(mod / (std::string("plugin_x") + kExt), "x");
    enable_client_mod(box, "dummy_mod");

    PluginHost host;
    int loads = 0;
    auto rep = discover_and_load_external_plugins(
        host, true, {},
        [&](const fs::path &, std::string_view, const PluginManifest &, std::string *) {
            ++loads;
            return true;
        });
    REQUIRE_EQ(loads, 0);
    REQUIRE_EQ(rep.plugins_accepted, 0);
}

TEST_CASE("test_external_discover_gate/load_failure_not_admitted") {
    auto guard = guard_seams();
    clear_seams();
    clear_external_admission_state_for_test();
    auto box = make_sandbox("ds_ext_gate_loadfail");
    auto mod = make_mod(box, "fail_mod", pack_manifest("vendor.fail", true));
    write_file(mod / (std::string("plugin_f") + kExt), "x");
    enable_client_mod(box, "fail_mod");

    PluginHost host;
    auto rep = discover_and_load_external_plugins(
        host, true, {},
        [&](const fs::path &, std::string_view, const PluginManifest &, std::string *skip) {
            *skip = "load_failed(err=1)";
            return false;
        });
    REQUIRE_EQ(rep.plugins_accepted, 0);
    REQUIRE(external_startup_admissions().empty());
}
