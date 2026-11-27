#include "core/DynamicPluginLoader.hpp"
#include "core/PluginHost.hpp"
#include "core/PluginServices.hpp"
#include "core/GameInjectorLuaRegistry.hpp"

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <doctest/doctest.h>

using namespace ds::plugin;
namespace fs = std::filesystem;

static fs::path temp_dir(const char *name) {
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

TEST_CASE("test_dynamic_plugin_loader/empty_dir") {
    PluginHost host;
    DynamicPluginLoader loader;
    auto dir = temp_dir("ds_plugin_loader_empty");
    TempDirGuard guard{dir};
    auto r = loader.load_directory(host, dir);
    REQUIRE(r.loaded_modules.empty());
    REQUIRE(r.skipped.empty());
}

TEST_CASE("test_dynamic_plugin_loader/non_plugin_file_ignored") {
    PluginHost host;
    DynamicPluginLoader loader;
    auto dir = temp_dir("ds_plugin_loader_noise");
    TempDirGuard guard{dir};
    std::ofstream(dir / "readme.txt") << "x";
    auto r = loader.load_directory(host, dir);
    REQUIRE(r.loaded_modules.empty());
}

TEST_CASE("test_dynamic_plugin_loader/flat_module_ignored") {
    // Flat plugin modules are unsupported: never attempted, and never reported as a load
    // failure (they are simply not candidates). Files must live in plugins/<stem>/.
    PluginHost host;
    DynamicPluginLoader loader;
    auto dir = temp_dir("ds_plugin_loader_flat");
    TempDirGuard guard{dir};
#if defined(_WIN32)
    auto bad = dir / "plugin_notalib.dll";
#else
    auto bad = dir / "plugin_notalib.so";
#endif
    std::ofstream(bad, std::ios::binary) << "not a pe/elf";
    auto r = loader.load_directory(host, dir);
    REQUIRE(r.loaded_modules.empty());
    REQUIRE(r.skipped.empty());
}

TEST_CASE("test_dynamic_plugin_loader/package_subdir_bad_library_skipped") {
    PluginHost host;
    DynamicPluginLoader loader;
    auto dir = temp_dir("ds_plugin_loader_pkg");
    TempDirGuard guard{dir};
    auto pkg = dir / "plugin_notalib";
    fs::create_directories(pkg);
#if defined(_WIN32)
    auto bad = pkg / "plugin_notalib.dll";
#else
    auto bad = pkg / "plugin_notalib.so";
#endif
    std::ofstream(bad, std::ios::binary) << "not a pe/elf";
    std::ofstream(pkg / "modinfo.lua") << "name='x'\n";
    auto r = loader.load_directory(host, dir);
    REQUIRE(r.loaded_modules.empty());
    REQUIRE_FALSE(r.skipped.empty());
}


// Workshop layout: the item ships "<module>.pkg" only. The candidate must be materialized
// (canonical name) before the load attempt — the loader never opens the twin itself.
TEST_CASE("test_dynamic_plugin_loader/packaged_twin_materialized_before_load") {
    PluginHost host;
    DynamicPluginLoader loader;
    auto dir = temp_dir("ds_plugin_loader_twin");
    TempDirGuard guard{dir};
#if defined(_WIN32)
    const char *ext = ".dll";
#else
    const char *ext = ".so";
#endif
    auto pkg = dir / "plugin_pkgonly";
    fs::create_directories(pkg);
    const auto canonical = pkg / (std::string("plugin_pkgonly") + ext);
    std::ofstream(canonical.string() + ".pkg", std::ios::binary) << "not a pe/elf";
    REQUIRE_FALSE(fs::exists(canonical));

    auto r = loader.load_directory(host, dir);
    REQUIRE(fs::exists(canonical));      // materialized from the twin
    REQUIRE(r.loaded_modules.empty());   // garbage payload: attempted and refused
    REQUIRE_FALSE(r.skipped.empty());
}

// A stale canonical must not shadow a replaced twin: the replacement is compared and
// materialized before the load attempt instead of mapping the previous build's derivative.
TEST_CASE("test_dynamic_plugin_loader/packaged_twin_refreshes_stale_canonical") {
    PluginHost host;
    DynamicPluginLoader loader;
    auto dir = temp_dir("ds_plugin_loader_twin_stale");
    TempDirGuard guard{dir};
#if defined(_WIN32)
    const char *ext = ".dll";
#else
    const char *ext = ".so";
#endif
    auto pkg = dir / "plugin_pkgswap";
    fs::create_directories(pkg);
    const auto canonical = pkg / (std::string("plugin_pkgswap") + ext);
    std::ofstream(canonical, std::ios::binary) << "stale derivative";
    std::ofstream(canonical.string() + ".pkg", std::ios::binary) << "replaced item payload";

    auto r = loader.load_directory(host, dir);
    std::ifstream in(canonical, std::ios::binary);
    const std::string materialized((std::istreambuf_iterator<char>(in)),
                                   std::istreambuf_iterator<char>());
    REQUIRE_EQ(materialized, "replaced item payload");
    REQUIRE(r.loaded_modules.empty()); // garbage payload: attempted and refused
    REQUIRE_FALSE(r.skipped.empty());
}

// Package dir + flat module for one stem: the flat copy is not a candidate at all, so
// only the package copy is attempted (one stemming from the folder layout only).
TEST_CASE("test_dynamic_plugin_loader/flat_ignored_beside_package") {
    PluginHost host;
    DynamicPluginLoader loader;
    auto dir = temp_dir("ds_plugin_loader_pref");
    TempDirGuard guard{dir};
#if defined(_WIN32)
    const char *ext = ".dll";
#else
    const char *ext = ".so";
#endif
    auto pkg = dir / "plugin_notalib";
    fs::create_directories(pkg);
    std::ofstream(pkg / (std::string("plugin_notalib") + ext), std::ios::binary) << "not a pe/elf";
    std::ofstream(dir / (std::string("plugin_notalib") + ext), std::ios::binary) << "not a pe/elf";

    auto r = loader.load_directory(host, dir);
    REQUIRE(r.loaded_modules.empty());
    const std::string flat = (dir / (std::string("plugin_notalib") + ext)).string();
    const std::string packaged = (pkg / (std::string("plugin_notalib") + ext)).string();
    bool package_attempted = false;
    for (const auto &entry : r.skipped) {
        if (entry.find(flat) != std::string::npos) {
            FAIL("flat module must never be attempted");
        }
        if (entry.find(packaged) != std::string::npos) {
            package_attempted = true;
        }
    }
    REQUIRE(package_attempted);
}

// Two plugins roots can carry the same package (mod-local tree + the
// injector_module_dir() migration fallback). Initializing the second copy
// re-registers the plugin's services; the loader must handle one copy per stem,
// first root wins, and still pick up stems the first root did not have.
TEST_CASE("test_dynamic_plugin_loader/duplicate_stem_across_roots") {
    PluginHost host;
    DynamicPluginLoader loader;
    auto root1 = temp_dir("ds_plugin_loader_root1");
    TempDirGuard guard1{root1};
    auto root2 = temp_dir("ds_plugin_loader_root2");
    TempDirGuard guard2{root2};
#if defined(_WIN32)
    const char *ext = ".dll";
#else
    const char *ext = ".so";
#endif
    auto make_pkg = [ext](const fs::path &root, const char *stem) {
        auto pkg = root / stem;
        fs::create_directories(pkg);
        std::ofstream(pkg / (std::string(stem) + ext), std::ios::binary) << "not a pe/elf";
    };
    make_pkg(root1, "plugin_dupe");
    make_pkg(root2, "plugin_dupe");
    make_pkg(root2, "plugin_only2");

    auto r1 = loader.load_directory(host, root1);
    REQUIRE(r1.loaded_modules.empty());
    REQUIRE_FALSE(r1.skipped.empty()); // garbage payload: attempted and refused

    auto r2 = loader.load_directory(host, root2);
    REQUIRE(r2.loaded_modules.empty());
    const std::string dupe2 = (root2 / "plugin_dupe" / (std::string("plugin_dupe") + ext)).string();
    const std::string only2 = (root2 / "plugin_only2" / (std::string("plugin_only2") + ext)).string();
    bool dupe_skipped = false;
    bool only2_attempted = false;
    for (const auto &entry : r2.skipped) {
        if (entry.find(dupe2) != std::string::npos) {
            REQUIRE_NE(entry.find("duplicate_stem"), std::string::npos);
            dupe_skipped = true;
        }
        if (entry.find(only2) != std::string::npos) {
            REQUIRE_EQ(entry.find("duplicate_stem"), std::string::npos);
            only2_attempted = true;
        }
    }
    REQUIRE(dupe_skipped);
    REQUIRE(only2_attempted);
}

// Real plugin_dummy load is skipped here: MODULE imports Injector.dll
// (and its transitive deps). Under Inject() Injector is already mapped so
// LoadLibrary binds cleanly; a bare unit EXE cannot satisfy that graph.

// --- External module registration window (staged, all-or-nothing) ---------------
namespace {

// The loader hands the projection it read out of the package's modinfo.lua to the
// registration window; the plugin object carries behavior only.
PluginManifest window_manifest(std::string id) {
    PluginManifest man;
    man.id = std::move(id);
    man.version = "1.0.0";
    man.phases = PluginPhase::EarlyNative;
    man.options.kind = OptionRuleKind::AlwaysOn;
    return man;
}

struct WindowFixturePlugin : IPlugin {
    bool can_load(const PluginContext &) const override { return true; }
    void load(PluginContext &) override {}
    void unload(PluginContext &) override {}
};

int window_service_fn() {
    return 7;
}

bool export_present(const char *name) {
    ds::plugin::GameInjectorExport exports[256]{};
    const int count = ds::plugin::copy_game_injector_exports(exports, 256);
    for (int i = 0; i < count && i < 256; ++i) {
        if (std::strcmp(exports[i].name, name) == 0) {
            return true;
        }
    }
    return false;
}

size_t resolve_occurrences(PluginHost &host, const std::string &id) {
    const ConfigView config;
    PluginContext ctx{};
    const auto resolved = host.resolve(config, ctx);
    return static_cast<size_t>(std::count(resolved.enabled.begin(), resolved.enabled.end(), id)) +
           static_cast<size_t>(std::count(resolved.disabled.begin(), resolved.disabled.end(), id)) +
           static_cast<size_t>(std::count(resolved.failed.begin(), resolved.failed.end(), id));
}

bool resolve_has(PluginHost &host, const std::string &id) {
    const ConfigView config;
    PluginContext ctx{};
    const auto resolved = host.resolve(config, ctx);
    return std::find(resolved.enabled.begin(), resolved.enabled.end(), id) !=
           resolved.enabled.end();
}

} // namespace

TEST_CASE("test_dynamic_plugin_loader/external_window_accepts_projected_identity") {
    PluginHost host;
    WindowFixturePlugin plugin;
    REQUIRE(host.begin_module_registration(window_manifest("vendor.window.ok"), true));
    host.register_plugin(&plugin);
    REQUIRE(host.register_service("window.ok.service", &window_service_fn));
    const ds::plugin::GiType export_types[] = {ds::plugin::GiType::I32};
    REQUIRE(host.register_game_injector_export(
        "DS_WINDOW_OK_EXPORT", export_types, 1,
        reinterpret_cast<void *>(&window_service_fn)));
    ds::plugin::OptionSchemaEntry schema{};
    schema.key = "window_ok_key";
    schema.type = ds::plugin::ConfigValueType::Bool;
    REQUIRE(host.register_option_schema(std::move(schema)));
    host.end_module_registration();
    REQUIRE(host.publish_module_registration());
    REQUIRE(resolve_has(host, "vendor.window.ok"));
    REQUIRE(ds::plugin::lookup_service("window.ok.service") != nullptr);
    REQUIRE(export_present("DS_WINDOW_OK_EXPORT"));
    REQUIRE(host.option_schema().find("window_ok_key") != nullptr);
}

// Two packages projecting the same id: the second window never opens, so the
// module's init does not run and the first registration is never overwritten.
TEST_CASE("test_dynamic_plugin_loader/duplicate_projection_id_rejects_second_window") {
    PluginHost host;
    WindowFixturePlugin first;
    REQUIRE(host.begin_module_registration(window_manifest("vendor.window.expected"), true));
    host.register_plugin(&first);
    host.end_module_registration();
    REQUIRE(host.publish_module_registration());
    REQUIRE(resolve_has(host, "vendor.window.expected"));

    WindowFixturePlugin second;
    REQUIRE_FALSE(host.begin_module_registration(window_manifest("vendor.window.expected"), true));
    // begin_module_registration closed the window: the second commit is ignored.
    host.register_plugin(&second);
    host.end_module_registration();
    REQUIRE(host.publish_module_registration());

    REQUIRE_EQ(resolve_occurrences(host, "vendor.window.expected"), 1u);
    REQUIRE(resolve_has(host, "vendor.window.expected"));
}

TEST_CASE("test_dynamic_plugin_loader/external_window_requires_exactly_one_plugin") {
    PluginHost host;
    WindowFixturePlugin first;
    WindowFixturePlugin second;
    REQUIRE(host.begin_module_registration(window_manifest("vendor.window.one"), true));
    host.register_plugin(&first);
    host.register_plugin(&second); // two commits -> conflict
    REQUIRE(host.register_service("window.two.service", &window_service_fn));
    host.end_module_registration();
    REQUIRE_FALSE(host.publish_module_registration());
    REQUIRE_FALSE(resolve_has(host, "vendor.window.one"));
    REQUIRE(ds::plugin::lookup_service("window.two.service") == nullptr);

    REQUIRE(host.begin_module_registration(window_manifest("vendor.window.one"), true));
    host.register_plugin(&first);
    host.end_module_registration();
    REQUIRE(host.publish_module_registration());
    REQUIRE(resolve_has(host, "vendor.window.one"));
}

TEST_CASE("test_dynamic_plugin_loader/external_window_zero_plugins_rolls_back") {
    PluginHost host;
    REQUIRE(host.begin_module_registration(window_manifest("vendor.window.none"), true));
    REQUIRE(host.register_service("window.none.service", &window_service_fn));
    host.end_module_registration();
    REQUIRE_FALSE(host.publish_module_registration());
    REQUIRE(ds::plugin::lookup_service("window.none.service") == nullptr);
}

TEST_CASE("test_dynamic_plugin_loader/external_window_conflict_keeps_previous_owner") {
    PluginHost host;
    // A built-in module already owns this service (published outside any window).
    REQUIRE(ds::plugin::register_service("window.builtin.service", &window_service_fn));

    WindowFixturePlugin plugin;
    REQUIRE(host.begin_module_registration(window_manifest("vendor.window.conflict"), true));
    host.register_plugin(&plugin);
    REQUIRE_FALSE(host.register_service("window.builtin.service", &window_service_fn));
    host.end_module_registration();
    REQUIRE_FALSE(host.publish_module_registration());
    // The rollback must not touch the pre-existing owner.
    REQUIRE(ds::plugin::lookup_service("window.builtin.service") != nullptr);
    REQUIRE_FALSE(resolve_has(host, "vendor.window.conflict"));
}

TEST_CASE("test_dynamic_plugin_loader/builtin_window_keeps_immediate_registration") {
    PluginHost host;
    WindowFixturePlugin plugin;
    REQUIRE(host.begin_module_registration(window_manifest("vendor.builtin.direct"), false));
    host.register_plugin(&plugin);
    // Built-in semantics: schemas/services/exports are live during init ...
    REQUIRE(host.register_service("window.builtin.direct.service", &window_service_fn));
    REQUIRE(ds::plugin::lookup_service("window.builtin.direct.service") != nullptr);
    // ... while the plugin entry appears only when the module commits successfully.
    REQUIRE_FALSE(resolve_has(host, "vendor.builtin.direct"));
    host.end_module_registration();
    REQUIRE(host.publish_module_registration());
    REQUIRE(resolve_has(host, "vendor.builtin.direct"));
}

TEST_CASE("test_dynamic_plugin_loader/external_window_discard_leaves_nothing") {
    PluginHost host;
    WindowFixturePlugin plugin;
    REQUIRE(host.begin_module_registration(window_manifest("vendor.window.discard"), true));
    host.register_plugin(&plugin);
    REQUIRE(host.register_service("window.discard.service", &window_service_fn));
    host.end_module_registration();
    host.discard_module_registration();
    REQUIRE_FALSE(resolve_has(host, "vendor.window.discard"));
    REQUIRE(ds::plugin::lookup_service("window.discard.service") == nullptr);
}

// --- Loader gates over real module files ---------------------------------------

namespace {

const char *fixture_env(const char *name) {
    const char *value = std::getenv(name);
    if (value == nullptr || value[0] == '\0') {
        FAIL("missing fixture module env var " << name << " (see tests/CMakeLists.txt)");
        return "";
    }
    return value;
}

// package dir + module copy + manifest text; the module keeps the package stem as
// its file name, exactly like a real package.
fs::path make_package(const fs::path &root, const char *stem, const char *module_path,
                      const std::string &modinfo) {
    auto pkg = root / stem;
    fs::create_directories(pkg);
    const fs::path source(module_path);
    auto module_name = fs::path(stem);
    module_name += source.extension();
    std::error_code ec;
    fs::copy_file(source, pkg / module_name, fs::copy_options::overwrite_existing, ec);
    REQUIRE_FALSE(ec);
    std::ofstream(pkg / "modinfo.lua") << modinfo;
    return pkg;
}

const char *kMinimalManifest = R"LUA(plugin_id = "loader.fixture.gate"
version = "1.0.0"
)LUA";

const char *kAbi1Manifest = R"LUA(plugin_id = "loader.fixture.abi1"
version = "1.0.0"
native = { phases = "EarlyNative", priority = 10 }
)LUA";

const char *kCurrentAbiManifest = R"LUA(plugin_id = "loader.fixture.abi2"
version = "1.0.0"
native = { phases = "EarlyNative", priority = 10 }
)LUA";

bool skipped_with(const DynamicLoadReport &report, const char *reason) {
    for (const auto &line : report.skipped) {
        if (line.find(reason) != std::string::npos) {
            return true;
        }
    }
    return false;
}

} // namespace

TEST_CASE("test_dynamic_plugin_loader/abi_mismatch_refuses_before_init") {
    // The fixture declares ABI "1"; its init returns false, so `abi_mismatch`
    // (not `init_failed`) proves the module never ran.
    PluginHost host;
    DynamicPluginLoader loader;
    auto dir = temp_dir("ds_plugin_loader_abi1");
    TempDirGuard guard{dir};
    make_package(dir, "plugin_fixture_abi1", fixture_env("DS_LOADER_FIXTURE_ABI1"), kAbi1Manifest);
    auto report = loader.load_directory(host, dir);
    REQUIRE(report.loaded_modules.empty());
    REQUIRE(skipped_with(report, "abi_mismatch"));
    REQUIRE_FALSE(skipped_with(report, "init_failed"));
}

TEST_CASE("test_dynamic_plugin_loader/current_abi_runs_init") {
    // Teeth for the case above: the same failing init with the current ABI does run.
    PluginHost host;
    DynamicPluginLoader loader;
    auto dir = temp_dir("ds_plugin_loader_abi2");
    TempDirGuard guard{dir};
    make_package(dir, "plugin_fixture_abi2", fixture_env("DS_LOADER_FIXTURE_ABI2"),
                 kCurrentAbiManifest);
    auto report = loader.load_directory(host, dir);
    REQUIRE(report.loaded_modules.empty());
    REQUIRE(skipped_with(report, "init_failed"));
    REQUIRE_FALSE(skipped_with(report, "abi_mismatch"));
}

TEST_CASE("test_dynamic_plugin_loader/manifest_without_native_is_not_mapped") {
    PluginHost host;
    DynamicPluginLoader loader;
    auto dir = temp_dir("ds_plugin_loader_no_native");
    TempDirGuard guard{dir};
    make_package(dir, "plugin_fixture_gate", fixture_env("DS_LOADER_FIXTURE_ABI2"),
                 kMinimalManifest);
    auto report = loader.load_directory(host, dir);
    REQUIRE(report.loaded_modules.empty());
    REQUIRE(skipped_with(report, "modinfo:missing_native"));
    REQUIRE_FALSE(skipped_with(report, "init_failed"));
}

TEST_CASE("test_dynamic_plugin_loader/duplicate_id_is_rejected_before_init") {
    // A package whose projected id is already registered must not run its init and
    // must not touch what the existing owner registered.
    PluginHost host;
    WindowFixturePlugin owner;
    REQUIRE(host.begin_module_registration(window_manifest("loader.fixture.abi2"), false));
    host.register_plugin(&owner);
    REQUIRE(host.register_service("loader.fixture.owner.service", &window_service_fn));
    host.end_module_registration();
    REQUIRE(host.publish_module_registration());
    REQUIRE(resolve_has(host, "loader.fixture.abi2"));

    DynamicPluginLoader loader;
    auto dir = temp_dir("ds_plugin_loader_dup_id");
    TempDirGuard guard{dir};
    const auto module = make_package(dir, "plugin_fixture_dup",
                                     fixture_env("DS_LOADER_FIXTURE_ABI2"), kCurrentAbiManifest);
    std::string reason;
    const auto module_name = module / (std::string("plugin_fixture_dup") +
#if defined(_WIN32)
                                       ".dll"
#else
                                       ".so"
#endif
    );
    REQUIRE_FALSE(loader.load_module_path(host, module_name, "plugin_fixture_dup",
                                          window_manifest("loader.fixture.abi2"), false, &reason));
    // The fixture's init returns false, so anything but registration_rejected would
    // mean the module ran.
    REQUIRE_EQ(reason, "registration_rejected");
    REQUIRE(ds::plugin::lookup_service("loader.fixture.owner.service") != nullptr);
    REQUIRE_EQ(resolve_occurrences(host, "loader.fixture.abi2"), 1u);
}

