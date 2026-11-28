// test_dynamic_plugin_loader — on-demand mapping.
//
// The package plan belongs to PluginHost: a module is mapped exactly when the host
// reaches the package's first native phase. These cases drive the REAL loader with the
// real fixture modules in loader_fixtures/, so "mapped" is observed through the
// fixture's exported counters (constructor / init / state-phase hook), never guessed.
#include "core/DynamicPluginLoader.hpp"
#include "core/PluginHost.hpp"
#include "core/PluginPackages.hpp"
#include "core/PluginPath.hpp"
#include "core/PluginServices.hpp"
#include "core/GameInjectorLuaRegistry.hpp"

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <unordered_map>
#include <doctest/doctest.h>

#if defined(_WIN32)
#  include <Windows.h>
#else
#  include <dlfcn.h>
#endif

using namespace ds::plugin;
namespace fs = std::filesystem;

namespace {

constexpr std::uint64_t kRegistryA = 1;
constexpr std::uint64_t kRegistryB = 2;

#if defined(_WIN32)
constexpr const char *kExt = ".dll";
#else
constexpr const char *kExt = ".so";
#endif

fs::path temp_dir(const char *name) {
    auto d = fs::temp_directory_path() / name;
    std::error_code ec;
    fs::remove_all(d, ec);
    fs::create_directories(d);
    return d;
}

// Removes the scratch tree even when an assertion unwinds the case.
struct TempDirGuard {
    fs::path dir;
    explicit TempDirGuard(const fs::path &d) : dir(d) {}
    ~TempDirGuard() {
        std::error_code ec;
        fs::remove_all(dir, ec);
    }
};

class EnvGuard {
public:
    EnvGuard() {
        if (const char *prev = std::getenv("DS_LUAJIT_PLUGIN_DIR")) {
            had_ = true;
            value_ = prev;
        }
    }
    ~EnvGuard() {
#if defined(_WIN32)
        _putenv_s("DS_LUAJIT_PLUGIN_DIR", had_ ? value_.c_str() : "");
#else
        if (had_) {
            setenv("DS_LUAJIT_PLUGIN_DIR", value_.c_str(), 1);
        } else {
            unsetenv("DS_LUAJIT_PLUGIN_DIR");
        }
#endif
    }

private:
    bool had_ = false;
    std::string value_;
};

void point_at_plugins_root(const fs::path &root) {
#if defined(_WIN32)
    _putenv_s("DS_LUAJIT_PLUGIN_DIR", root.string().c_str());
#else
    setenv("DS_LUAJIT_PLUGIN_DIR", root.string().c_str(), 1);
#endif
}

// The fixture modules live next to the test binary.
fs::path fixture_module(const char *stem) {
    const auto exe_dir = fs::path(ds::plugin::injector_module_dir());
    return exe_dir / "loader_fixtures" / (std::string{stem} + kExt);
}

void write_file(const fs::path &path, const std::string &bytes) {
    fs::create_directories(path.parent_path());
    std::ofstream(path, std::ios::binary) << bytes;
}

// Package directory with the fixture module copied to <stem><ext> and a manifest.
fs::path make_package(const fs::path &plugins_root, const std::string &stem,
                      const char *fixture, const std::string &manifest) {
    const auto dir = plugins_root / stem;
    fs::create_directories(dir);
    std::error_code ec;
    fs::copy_file(fixture_module(fixture), dir / (stem + kExt),
                  fs::copy_options::overwrite_existing, ec);
    REQUIRE_FALSE(static_cast<bool>(ec));
    write_file(dir / "modinfo.lua", manifest);
    return dir;
}

template <class Fn>
Fn symbol(void *handle, const char *name) {
#if defined(_WIN32)
    return reinterpret_cast<Fn>(GetProcAddress(static_cast<HMODULE>(handle), name));
#else
    return reinterpret_cast<Fn>(dlsym(handle, name));
#endif
}

using CountFn = int (*)();

struct Bridge {
    PluginHost *host = nullptr;
    DynamicPluginLoader *loader = nullptr;
    std::unordered_map<std::string, void *> handles;
};

Bridge *g_bridge = nullptr;

bool bridge_load(PluginHost &host, const fs::path &module, std::string_view stem,
                 const PluginManifest &manifest, bool external, std::string *reason) {
    if (g_bridge == nullptr) {
        if (reason) {
            *reason = "no_bridge";
        }
        return false;
    }
    void *handle = nullptr;
    if (!g_bridge->loader->load_module_path(host, module, stem, manifest, external, reason,
                                            &handle)) {
        return false;
    }
    g_bridge->handles[std::string{stem}] = handle;
    return true;
}

int counter(const Bridge &bridge, const std::string &stem, const char *name) {
    const auto hit = bridge.handles.find(stem);
    if (hit == bridge.handles.end()) {
        return -1; // not mapped
    }
    const auto fn = symbol<CountFn>(hit->second, name);
    return fn != nullptr ? fn() : -2;
}

struct Fixture {
    EnvGuard env;
    fs::path root;
    TempDirGuard guard;
    PluginHost host;
    DynamicPluginLoader loader;
    Bridge bridge;

    explicit Fixture(const char *name)
        : root(temp_dir(name)), guard(root) {
        point_at_plugins_root(root);
        bridge.host = &host;
        bridge.loader = &loader;
        g_bridge = &bridge;
        host.set_native_module_loader(&bridge_load);
    }
    ~Fixture() { g_bridge = nullptr; }
};

std::string late_bridge_manifest(const char *plugin_id, const char *extra = "") {
    return std::string{"luajit_plugin_pack = true\n"
                       "plugin_id = \""} +
           plugin_id + "\"\nversion = \"1.0.0\"\n" +
           "phases = { { phase = \"AfterLuaBridge\", native = true } }\n"
           "native = {}\n" +
           extra;
}

std::string early_manifest(const char *plugin_id, const char *extra = "") {
    return std::string{"luajit_plugin_pack = true\n"
                       "plugin_id = \""} +
           plugin_id + "\"\nversion = \"1.0.0\"\n" +
           "phases = { \"EarlyNative\", { phase = \"AfterLuaBridge\", native = true } }\n"
           "native = {}\n" +
           extra;
}

} // namespace

TEST_CASE("test_dynamic_plugin_loader/late_module_is_not_mapped_before_its_phase") {
    Fixture fx("ds_loader_late");
    make_package(fx.root, "plugin_late", "loader_late_bridge",
                 late_bridge_manifest("vendor.late"));

    const auto scan = scan_builtin_plugin_packages();
    REQUIRE_EQ(scan.rejected.size(), 0);
    REQUIRE_EQ(scan.packages.size(), 1);
    PluginPackageSpec spec;
    spec.info = scan.packages[0].info;
    spec.root = scan.packages[0].root;
    spec.stem = scan.packages[0].stem;
    spec.module = scan.packages[0].module;
    spec.lua_entry = scan.packages[0].lua_entry;
    REQUIRE(fx.host.register_package(std::move(spec)));

    (void)fx.host.resolve_startup(true, false, false);
    (void)fx.host.activate_native(PluginPhase::EarlyNative);

    // Nothing was mapped: no handle, therefore no constructor, no init.
    REQUIRE_EQ(counter(fx.bridge, "plugin_late", "ds_fixture_ctor_calls"), -1);
    REQUIRE_EQ(fx.host.status("vendor.late"), PluginStatus::Registered);

    const auto bridge = fx.host.dispatch_lua_phase(PluginPhase::AfterLuaBridge, nullptr,
                                                   kRegistryA);
    REQUIRE(bridge.ok);
    REQUIRE_EQ(bridge.loaded_order.size(), 1);
    REQUIRE_EQ(bridge.loaded_order[0], "vendor.late");
    // Mapped once, initialized once, hook ran once.
    REQUIRE_EQ(counter(fx.bridge, "plugin_late", "ds_fixture_ctor_calls"), 1);
    REQUIRE_EQ(counter(fx.bridge, "plugin_late", "ds_fixture_init_calls"), 1);
    REQUIRE_EQ(counter(fx.bridge, "plugin_late", "ds_fixture_phase_calls"), 1);
    REQUIRE_EQ(fx.host.status("vendor.late"), PluginStatus::Loaded);
}

TEST_CASE("test_dynamic_plugin_loader/second_registry_reruns_the_hook_only") {
    Fixture fx("ds_loader_second_state");
    make_package(fx.root, "plugin_late", "loader_late_bridge",
                 late_bridge_manifest("vendor.late"));
    const auto scan = scan_builtin_plugin_packages();
    REQUIRE_EQ(scan.packages.size(), 1);
    PluginPackageSpec spec;
    spec.info = scan.packages[0].info;
    spec.root = scan.packages[0].root;
    spec.stem = scan.packages[0].stem;
    spec.module = scan.packages[0].module;
    spec.external = true; // exercises the external (staged) transaction
    REQUIRE(fx.host.register_package(std::move(spec)));
    (void)fx.host.resolve_startup(true, false, false);

    REQUIRE(fx.host.dispatch_lua_phase(PluginPhase::AfterLuaBridge, nullptr, kRegistryA).ok);
    REQUIRE(fx.host.dispatch_lua_phase(PluginPhase::AfterLuaBridge, nullptr, kRegistryB).ok);
    // The module stays mapped and initialized once; only the per-state hook re-runs.
    REQUIRE_EQ(counter(fx.bridge, "plugin_late", "ds_fixture_ctor_calls"), 1);
    REQUIRE_EQ(counter(fx.bridge, "plugin_late", "ds_fixture_init_calls"), 1);
    REQUIRE_EQ(counter(fx.bridge, "plugin_late", "ds_fixture_phase_calls"), 2);

    // Re-entering the same registry/phase is a no-op.
    const auto again = fx.host.dispatch_lua_phase(PluginPhase::AfterLuaBridge, nullptr,
                                                  kRegistryA);
    REQUIRE_EQ(again.loaded_order.size(), 1);
    REQUIRE_EQ(counter(fx.bridge, "plugin_late", "ds_fixture_phase_calls"), 2);
}

TEST_CASE("test_dynamic_plugin_loader/disabled_package_is_never_mapped") {
    Fixture fx("ds_loader_disabled");
    make_package(fx.root, "plugin_late", "loader_late_bridge",
                 late_bridge_manifest("vendor.late",
                                      "configuration_options = { { name = \"Gate\", default = "
                                      "false, host_gate = true } }\n"));
    const auto scan = scan_builtin_plugin_packages();
    REQUIRE_EQ(scan.packages.size(), 1);
    PluginPackageSpec spec;
    spec.info = scan.packages[0].info;
    spec.root = scan.packages[0].root;
    spec.stem = scan.packages[0].stem;
    spec.module = scan.packages[0].module;
    REQUIRE(fx.host.register_package(std::move(spec)));
    (void)fx.host.resolve_startup(true, false, false);
    REQUIRE_EQ(fx.host.status("vendor.late"), PluginStatus::Disabled);

    const auto bridge = fx.host.dispatch_lua_phase(PluginPhase::AfterLuaBridge, nullptr,
                                                   kRegistryA);
    REQUIRE(bridge.loaded_order.empty());
    REQUIRE_EQ(counter(fx.bridge, "plugin_late", "ds_fixture_ctor_calls"), -1);
}

TEST_CASE("test_dynamic_plugin_loader/hard_dep_failure_blocks_mapping") {
    Fixture fx("ds_loader_hard_dep");
    make_package(fx.root, "plugin_late", "loader_late_bridge",
                 late_bridge_manifest("vendor.late", "depends = { \"vendor.absent\" }\n"));
    const auto scan = scan_builtin_plugin_packages();
    REQUIRE_EQ(scan.packages.size(), 1);
    PluginPackageSpec spec;
    spec.info = scan.packages[0].info;
    spec.root = scan.packages[0].root;
    spec.stem = scan.packages[0].stem;
    spec.module = scan.packages[0].module;
    REQUIRE(fx.host.register_package(std::move(spec)));
    const auto resolved = fx.host.resolve_startup(true, false, false);
    REQUIRE_EQ(resolved.failed.size(), 1);
    REQUIRE_EQ(fx.host.fail_reason("vendor.late"), PluginFailReason::MissingHardDep);

    const auto bridge = fx.host.dispatch_lua_phase(PluginPhase::AfterLuaBridge, nullptr,
                                                   kRegistryA);
    REQUIRE(bridge.loaded_order.empty());
    REQUIRE_EQ(counter(fx.bridge, "plugin_late", "ds_fixture_ctor_calls"), -1);
}

TEST_CASE("test_dynamic_plugin_loader/early_phase_maps_at_early_phase") {
    Fixture fx("ds_loader_early");
    make_package(fx.root, "plugin_early", "loader_late_bridge",
                 early_manifest("vendor.early"));
    const auto scan = scan_builtin_plugin_packages();
    REQUIRE_EQ(scan.packages.size(), 1);
    PluginPackageSpec spec;
    spec.info = scan.packages[0].info;
    spec.root = scan.packages[0].root;
    spec.stem = scan.packages[0].stem;
    spec.module = scan.packages[0].module;
    REQUIRE(fx.host.register_package(std::move(spec)));
    (void)fx.host.resolve_startup(true, false, false);

    const auto early = fx.host.activate_native(PluginPhase::EarlyNative);
    REQUIRE_EQ(early.loaded_order.size(), 1);
    REQUIRE_EQ(counter(fx.bridge, "plugin_early", "ds_fixture_init_calls"), 1);
    // The state phase still runs its own hook, without re-mapping.
    REQUIRE(fx.host.dispatch_lua_phase(PluginPhase::AfterLuaBridge, nullptr, kRegistryA).ok);
    REQUIRE_EQ(counter(fx.bridge, "plugin_early", "ds_fixture_ctor_calls"), 1);
    REQUIRE_EQ(counter(fx.bridge, "plugin_early", "ds_fixture_init_calls"), 1);
    REQUIRE_EQ(counter(fx.bridge, "plugin_early", "ds_fixture_phase_calls"), 1);
}

TEST_CASE("test_dynamic_plugin_loader/abi_mismatch_never_publishes") {
    Fixture fx("ds_loader_abi1");
    make_package(fx.root, "plugin_abi1", "loader_abi1",
                 late_bridge_manifest("vendor.abi1"));
    const auto scan = scan_builtin_plugin_packages();
    REQUIRE_EQ(scan.packages.size(), 1);
    PluginPackageSpec spec;
    spec.info = scan.packages[0].info;
    spec.root = scan.packages[0].root;
    spec.stem = scan.packages[0].stem;
    spec.module = scan.packages[0].module;
    REQUIRE(fx.host.register_package(std::move(spec)));
    (void)fx.host.resolve_startup(true, false, false);

    const auto bridge = fx.host.dispatch_lua_phase(PluginPhase::AfterLuaBridge, nullptr,
                                                   kRegistryA);
    REQUIRE_FALSE(bridge.ok);
    REQUIRE_EQ(fx.host.status("vendor.abi1"), PluginStatus::Failed);
    REQUIRE_EQ(fx.host.fail_reason("vendor.abi1"), PluginFailReason::LoadThrew);
}

TEST_CASE("test_dynamic_plugin_loader/init_failure_never_publishes") {
    Fixture fx("ds_loader_init_fail");
    make_package(fx.root, "plugin_initfail", "loader_abi_current",
                 late_bridge_manifest("vendor.initfail"));
    const auto scan = scan_builtin_plugin_packages();
    REQUIRE_EQ(scan.packages.size(), 1);
    PluginPackageSpec spec;
    spec.info = scan.packages[0].info;
    spec.root = scan.packages[0].root;
    spec.stem = scan.packages[0].stem;
    spec.module = scan.packages[0].module;
    REQUIRE(fx.host.register_package(std::move(spec)));
    (void)fx.host.resolve_startup(true, false, false);

    const auto bridge = fx.host.dispatch_lua_phase(PluginPhase::AfterLuaBridge, nullptr,
                                                   kRegistryA);
    REQUIRE_FALSE(bridge.ok);
    REQUIRE_EQ(fx.host.status("vendor.initfail"), PluginStatus::Failed);
}

TEST_CASE("test_dynamic_plugin_loader/packaged_twin_materialized_at_activation") {
    Fixture fx("ds_loader_twin");
    // Workshop layout: only "<module>.pkg" is shipped.
    const auto dir = fx.root / "plugin_twin";
    fs::create_directories(dir);
    write_file(dir / (std::string{"plugin_twin"} + kExt + ".pkg"), "not a pe/elf");
    write_file(dir / "modinfo.lua", late_bridge_manifest("vendor.twin"));
    const auto canonical = dir / (std::string{"plugin_twin"} + kExt);
    REQUIRE_FALSE(fs::exists(canonical));

    const auto scan = scan_builtin_plugin_packages();
    REQUIRE_EQ(scan.packages.size(), 1);
    PluginPackageSpec spec;
    spec.info = scan.packages[0].info;
    spec.root = scan.packages[0].root;
    spec.stem = scan.packages[0].stem;
    spec.module = scan.packages[0].module;
    REQUIRE(fx.host.register_package(std::move(spec)));
    (void)fx.host.resolve_startup(true, false, false);

    const auto bridge = fx.host.dispatch_lua_phase(PluginPhase::AfterLuaBridge, nullptr,
                                                   kRegistryA);
    // Materialized on first scheduling, then refused: garbage payload.
    REQUIRE(fs::exists(canonical));
    REQUIRE_FALSE(bridge.ok);
    REQUIRE_EQ(fx.host.status("vendor.twin"), PluginStatus::Failed);
}

TEST_CASE("test_dynamic_plugin_loader/missing_module_fails_without_mapping") {
    Fixture fx("ds_loader_missing");
    const auto dir = fx.root / "plugin_missing";
    fs::create_directories(dir);
    // The manifest declares a native face but no module and no Lua entry exists, so the
    // plan itself refuses the package before any mapping is attempted.
    write_file(dir / "modinfo.lua", late_bridge_manifest("vendor.missing"));
    const auto scan = scan_builtin_plugin_packages();
    REQUIRE_EQ(scan.packages.size(), 0);
    REQUIRE_EQ(scan.no_face.size(), 1);
}
