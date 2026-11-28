// Auto-deduced GiType[] from function pointer types.
#include "core/PluginHost.hpp"
#include "core/PluginServices.hpp"

#include <doctest/doctest.h>

namespace {

int add_one(int x) { return x + 1; }
const char *hello() { return "ok"; }

constexpr ds::plugin::ServiceDesc<int (*)(int)> kAddOne{"test.add_one"};
constexpr ds::plugin::ServiceDesc<const char *(*)()> kHello{"test.hello"};

// The manifest projection is what the loader read out of the package's
// modinfo.lua; the plugin object carries behavior only.
ds::plugin::PluginManifest window_manifest(const char *id) {
    ds::plugin::PluginManifest man;
    man.id = id;
    man.version = "1.0.0";
    man.phases = ds::plugin::PluginPhase::EarlyNative;
    man.priority = 10;
    man.options.kind = ds::plugin::OptionRuleKind::AlwaysOn;
    return man;
}

} // namespace

// Lifecycle order matters: registration, duplicate rejection and the export
// table all build on state left by the earlier steps, and the services registry
// has no reset API. Each step keeps the PluginHost fixture it had as a separate
// scenario, so every host lifetime stays exactly what the original main() ran.
TEST_CASE("test_plugin_services/all") {
    REQUIRE_EQ(ds::plugin::lookup_service("missing.service"), nullptr);
    REQUIRE(ds::plugin::request_service<int (*)(int)>("missing.service") == nullptr);
    REQUIRE_EQ(kAddOne.request(), nullptr);

    {
        ds::plugin::PluginHost host;
        REQUIRE(host.register_service("test.add_one", &add_one));
        auto *fn = ds::plugin::request_service<int (*)(int)>("test.add_one");
        REQUIRE_NE(fn, nullptr);
        REQUIRE_EQ(fn(41), 42);
        REQUIRE_EQ(kAddOne.request(), fn);
    }

    {
        // Registered as int(int); request as const char*(void) must fail.
        auto *wrong = ds::plugin::request_service<const char *(*)()>("test.add_one");
        REQUIRE_EQ(wrong, nullptr);
        REQUIRE(ds::plugin::request_service<int (*)(int)>("test.add_one") != nullptr);
    }

    {
        ds::plugin::PluginHost host;
        REQUIRE_FALSE(host.register_service("test.add_one", &add_one));
        REQUIRE_EQ(kAddOne.request()(1), 2);
    }

    {
        ds::plugin::PluginHost host;
        host.end_module_registration();
        REQUIRE_FALSE(host.register_service("test.hello", &hello));
        REQUIRE_EQ(kHello.request(), nullptr);
        REQUIRE(host.register_test_package(window_manifest("test.hello.module")));
        REQUIRE(host.begin_module_registration(window_manifest("test.hello.module"), false));
        REQUIRE(host.register_service("test.hello", &hello));
        REQUIRE_NE(kHello.request(), nullptr);
        REQUIRE_EQ(kHello.request()()[0], 'o');
    }

    {
        ds::plugin::PluginHost host;
        REQUIRE(host.register_game_injector_export("test.add_one_gi", &add_one));
        // presence in export table
        ds::plugin::GameInjectorExport buf[8];
        int n = ds::plugin::copy_game_injector_exports(buf, 8);
        bool found = false;
        for (int i = 0; i < n && i < 8; ++i) {
            if (buf[i].name && std::string_view(buf[i].name) == "test.add_one_gi") {
                found = true;
                // I32, I32
                REQUIRE_EQ(buf[i].ntypes, 2);
                REQUIRE_EQ(buf[i].types[0], ds::plugin::GiType::I32);
                REQUIRE_EQ(buf[i].types[1], ds::plugin::GiType::I32);
            }
        }
        REQUIRE(found);
    }
}

namespace {

struct ExternalWindowPlugin final : ds::plugin::IPlugin {
    bool can_load(const ds::plugin::PluginContext &) const override { return true; }
    void load(ds::plugin::PluginContext &) override {}
    void unload(ds::plugin::PluginContext &) override {}
};

} // namespace

TEST_CASE("test_plugin_services/external_window_is_invisible_until_publish") {
    ds::plugin::PluginHost host;
    ExternalWindowPlugin plugin;
    REQUIRE(host.register_test_package(window_manifest("ext.staged")));
    host.begin_module_registration(window_manifest("ext.staged"), true);
    REQUIRE(host.register_service("test.ext_window_service", &add_one));
    REQUIRE(host.register_game_injector_export("test.ext_window_export", &add_one));
    host.register_plugin(&plugin);

    // Nothing is published before the transaction commits.
    REQUIRE_EQ(ds::plugin::lookup_service("test.ext_window_service"), nullptr);
    REQUIRE_FALSE(ds::plugin::game_injector_export_exists("test.ext_window_export"));

    host.end_module_registration();
    REQUIRE(host.publish_module_registration());
    REQUIRE_NE(ds::plugin::lookup_service("test.ext_window_service"), nullptr);
    REQUIRE(ds::plugin::game_injector_export_exists("test.ext_window_export"));

    ds::plugin::ConfigView cfg;
    cfg["A"] = ds::plugin::ConfigValue::boolean(true);
    ds::plugin::PluginContext ctx;
    ctx.is_client = true;
    host.set_startup_config_for_test(cfg);
    auto resolved = host.resolve_startup(ctx.is_client, ctx.is_windows, ctx.has_luajit);
    bool enabled = false;
    for (const auto &id : resolved.enabled) {
        enabled = enabled || id == "ext.staged";
    }
    REQUIRE(enabled);
}

TEST_CASE("test_plugin_services/external_window_conflict_never_removes_existing_service") {
    ds::plugin::PluginHost host;
    // A service the process already published (e.g. this mod's own early native
    // registration) must survive a rejected external window untouched.
    REQUIRE(ds::plugin::register_service("test.shared_service", &add_one));

    ExternalWindowPlugin plugin;
    REQUIRE(host.register_test_package(window_manifest("ext.rejected")));
    host.begin_module_registration(window_manifest("ext.rejected"), true);
    // Registering a name that already exists is a conflict: this window did not
    // create the entry and must not be able to remove it on rollback.
    REQUIRE_FALSE(host.register_service("test.shared_service", &add_one));
    REQUIRE(host.register_service("test.rejected_window_service", &add_one));
    host.register_plugin(&plugin);
    host.end_module_registration();
    REQUIRE_FALSE(host.publish_module_registration());

    REQUIRE_NE(ds::plugin::lookup_service("test.shared_service"), nullptr);
    REQUIRE_EQ(ds::plugin::lookup_service("test.rejected_window_service"), nullptr);
    (void)ds::plugin::unregister_service("test.shared_service");

    // The package stays in the plan but never gets an object: when its phase runs, the
    // activation fails and nothing it declared is reachable.
    ds::plugin::ConfigView cfg;
    ds::plugin::PluginContext ctx;
    host.set_startup_config_for_test(cfg);
    (void)host.resolve_startup(ctx.is_client, ctx.is_windows, ctx.has_luajit);
    const auto lr = host.dispatch_lua_phase(ds::plugin::PluginPhase::AfterModMain, nullptr, 1);
    REQUIRE(lr.loaded_order.empty());
    REQUIRE_EQ(ds::plugin::lookup_service("test.rejected_window_service"), nullptr);
}
