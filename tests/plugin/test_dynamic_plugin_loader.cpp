#include "core/DynamicPluginLoader.hpp"
#include "core/ExternalPluginDiscovery.hpp"
#include "core/PluginPackages.hpp"
#include "core/PluginPath.hpp"
#include "core/PluginServices.hpp"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <doctest/doctest.h>

using namespace ds::plugin;
namespace fs = std::filesystem;

namespace {

#ifdef _WIN32
constexpr auto kExtension = ".dll";
#elif defined(__APPLE__)
constexpr auto kExtension = ".so";
#else
constexpr auto kExtension = ".so";
#endif

void set_env(const char *key, const char *value) {
#ifdef _WIN32
    _putenv_s(key, value);
#else
    if (*value) {
        setenv(key, value, 1);
    } else {
        unsetenv(key);
    }
#endif
}

struct ScopedEnv {
    const char *key;
    std::string previous;
    ScopedEnv(const char *name, const std::string &value) : key(name) {
        if (const char *old = std::getenv(key)) {
            previous = old;
        }
        set_env(key, value.c_str());
    }
    ~ScopedEnv() { set_env(key, previous.c_str()); }
};

struct Fixture {
    const char *id = "fixture.sdk";
    const char *stem = "plugin_sdk";
    fs::path root;
    PluginHost host;
    DynamicPluginLoader loader;

    explicit Fixture(const char *name) : root(fs::temp_directory_path() / name) {
        fs::remove_all(root);
        fs::create_directories(root / stem);
        set_env("DS_LUAJIT_PLUGIN_DIR", root.string().c_str());
    }

    ~Fixture() {
        set_env("DS_LUAJIT_PLUGIN_DIR", "");
        set_env("DS_TEST_PLUGIN_SDK_START", "");
        std::error_code ec;
        fs::remove_all(root, ec);
    }

    PluginPackageSpec package(const char *module_name = "loader_sdk", bool packaged = false) const {
        const auto dir = root / stem;
        const auto fixture = fs::path(injector_module_dir()) / "loader_fixtures" /
                             (std::string{module_name} + kExtension);
        const auto module = dir / (std::string{stem} + kExtension + (packaged ? ".pkg" : ""));
        fs::copy_file(fixture, module);
        std::ofstream(dir / "modinfo.lua") << R"(
            version = "1"
            configuration_options = {
                {name = "EnableProbe", default = true, options = {
                    {description = "On", data = true},
                    {description = "Off", data = false},
                }}
            }
        )";
        std::ofstream(dir / "plugin.json") << R"({
            "id": "fixture.sdk",
            "native": {
                "entry": "plugin_sdk",
                "enabled_by": "EnableProbe",
                "provides": [{"id": "fixture.sdk.answer", "expose_to_lua": true}]
            }
        })";
        const auto scan = scan_builtin_plugin_packages();
        if (!scan.rejected.empty()) {
            INFO(scan.rejected.front());
            REQUIRE(scan.rejected.empty());
        }
        REQUIRE(scan.rejected.empty());
        REQUIRE_EQ(scan.packages.size(), 1);
        const auto &candidate = scan.packages.front();
        PluginPackageSpec spec;
        spec.info = candidate.info;
        spec.root = candidate.root;
        spec.stem = candidate.stem;
        spec.module = candidate.module;
        spec.config["EnableProbe"] = candidate.info.configuration.front().default_value;
        return spec;
    }

    LoadResult start() {
        return host.activate_native(true, [&](const auto &spec, auto &error) {
            return loader.load_module_path(host, spec, &error);
        });
    }
};

} // namespace

TEST_CASE("test_dynamic_plugin_loader/external_client_package_starts_from_owner_root") {
    Fixture fixture("ds_loader_external_client");
    const auto deployed = fixture.package();
    const auto game = fixture.root / "game";
    const auto mod = game / "mods" / "external";
    fs::create_directories(mod.parent_path());
    fs::rename(deployed.root, mod);
    fs::copy(mod, mod.parent_path() / "disabled", fs::copy_options::recursive);
    std::ofstream(mod / "modinfo.lua") << R"lua(
        client_only_mod = false
        configuration_options = {
            {name = "EnableProbe", default = false, options = {
                {description = "On", data = true},
                {description = "Off", data = false},
            }}
        }
    )lua";
    const auto save = fixture.root / "client_save";
    fs::create_directories(save / "mod_config_data");
    const auto profile = save / "modindex";
    std::ofstream(profile) << "KLEI     1return {external={enabled=true},disabled={enabled=false}}";
    std::ofstream(save / "mod_config_data" / "modconfiguration_external_CLIENT")
        << "KLEI     1return {{name='EnableProbe',saved=true}}";
    ScopedEnv game_env("DS_LUAJIT_TEST_GAME_INSTALL", game.string());
    ScopedEnv profile_env("DS_LUAJIT_TEST_CLIENT_MODINDEX_PATH", profile.string());
    auto scan = scan_external_native_plugins(true, {});
    REQUIRE(scan.rejected.empty());
    REQUIRE_EQ(scan.packages.size(), 1);
    REQUIRE_EQ(scan.packages.front().root, fs::weakly_canonical(mod));
    REQUIRE(fixture.host.register_package(std::move(scan.packages.front())));
    REQUIRE(fixture.start().ok);
    REQUIRE_EQ(fixture.host.status("fixture.sdk"), PluginStatus::Loaded);
    const auto answer = request_service<int (*)()>("fixture.sdk.answer");
    REQUIRE(answer);
    CHECK_EQ(answer(), 42);
    CHECK(unregister_service("fixture.sdk.answer"));
    CHECK(unregister_game_injector_export("fixture.sdk.answer"));
}

TEST_CASE("test_dynamic_plugin_loader/sdk_publishes_only_on_success") {
    Fixture fixture("ds_loader_sdk");
    auto spec = fixture.package();
    REQUIRE(fixture.host.register_package(spec));
    REQUIRE(fixture.loader.load_module_path(fixture.host, spec));
    CHECK(lookup_service("fixture.sdk.answer") == nullptr);
    CHECK_FALSE(game_injector_export_exists("fixture.sdk.answer"));
    REQUIRE(fixture.start().ok);
    const auto answer = request_service<int (*)()>("fixture.sdk.answer");
    REQUIRE(answer);
    CHECK_EQ(answer(), 42);
    CHECK(request_service<double (*)()>("fixture.sdk.answer") == nullptr);
    CHECK(game_injector_export_exists("fixture.sdk.answer"));
    CHECK(unregister_service("fixture.sdk.answer"));
    CHECK(unregister_game_injector_export("fixture.sdk.answer"));
}

TEST_CASE("test_dynamic_plugin_loader/sdk_failure_does_not_publish") {
    Fixture fixture("ds_loader_sdk_fail");
    REQUIRE(fixture.host.register_package(fixture.package()));
    set_env("DS_TEST_PLUGIN_SDK_START", "failed");
    CHECK_FALSE(fixture.start().ok);
    CHECK(lookup_service("fixture.sdk.answer") == nullptr);
    CHECK_FALSE(game_injector_export_exists("fixture.sdk.answer"));
}

TEST_CASE("test_dynamic_plugin_loader/sdk_rejects_legacy_abi") {
    Fixture fixture("ds_loader_sdk_old");
    const auto spec = fixture.package("loader_abi_current");
    REQUIRE(fixture.host.register_package(spec));
    std::string reason;
    CHECK_FALSE(fixture.loader.load_module_path(fixture.host, spec, &reason));
    CHECK_EQ(reason, "abi_mismatch");
}

TEST_CASE("test_dynamic_plugin_loader/sdk_partial_exits") {
    Fixture fixture("ds_loader_sdk_partial");
    REQUIRE(fixture.host.register_package(fixture.package()));
    set_env("DS_TEST_PLUGIN_SDK_START", "partial");
    (void)fixture.start();
    FAIL("host did not exit after partial initialization");
}

TEST_CASE("test_dynamic_plugin_loader/mapping_requires_gate_and_dependencies") {
    Fixture fixture("ds_loader_sdk_unmapped");
    auto spec = fixture.package("loader_sdk", true);
    auto canonical = spec.module;
    canonical.replace_extension();
    SUBCASE("native option disabled") {
        spec.config["EnableProbe"].b = false;
    }
    SUBCASE("required service missing") {
        spec.info.native->requires_services = {"fixture.missing"};
    }
    REQUIRE(fixture.host.register_package(std::move(spec)));
    CHECK(fixture.start().loaded_order.empty());
    CHECK_FALSE(fs::exists(canonical));
}
