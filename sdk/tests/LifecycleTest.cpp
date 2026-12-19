#include "ModuleLifecycle.hpp"
#include "BindingRuntime.hpp"

#include <algorithm>
#include <iostream>

using namespace ds::plugin;
using namespace dst::sdk;

static void check(bool condition, const char *message) {
    if (!condition) throw std::runtime_error(message);
}

static void rejects(auto action) {
    try {
        action();
    } catch (const std::logic_error &) {
        return;
    }
    throw std::runtime_error("unexpected acceptance");
}

int main() try {
    BindingTable table;
    table["Value()"] = {{Kind::Function, "int", {}}, {}, {}, "value"};
    Providers sources;
    sources.compiled["core"] = {{"value"}, [](auto, const auto &) { return ProviderCheck::Verified; }};
    const std::string_view imports[]{"value"};
    const auto links = make_link_plan(plan_providers(table, imports, "mock", {}, sources), "plugin");

    // The plugin consumes a core export, but core startup needs a service published by the plugin.
    std::map<std::string, PluginManifest> manifests;
    manifests["core"].requires_services = {"config"};
    manifests["plugin"].provides_services = {"config"};
    manifests["plugin"].requires_services = {"log"};
    manifests["unused"].provides_services = {"config"};
    rejects([&] { ModuleLifecycle session(links, manifests); });
    rejects([&] { ModuleLifecycle session(links, manifests, {"log", "config"}); });
    auto cycle = manifests;
    cycle["core"].provides_services = {"log"};
    rejects([&] { ModuleLifecycle session(links, cycle); });
    auto missing = manifests;
    missing.erase("core");
    rejects([&] { ModuleLifecycle session(links, missing, {"log"}); });

    std::vector<std::string> events;
    std::string fail_at;
    auto record = [&](std::string event) {
        events.push_back(event);
        if (event == fail_at) throw std::runtime_error("fixture failure");
    };
    ModuleOperations ops{
            [&](const auto &id) { record("load:" + id); },
            [&](const ModuleLinks &module) {
                if (module.consumer == "plugin")
                    check(std::get<ExportTarget>(module.imports.at("value").target).module_id == "core", "incorrect edge");
                record("link:" + module.consumer);
            },
            [&](const auto &id) { record("register:" + id); },
            [&](const auto &id) { record("start:" + id); }};
    ModuleLifecycle session(links, manifests, {"log"});
    check(session.startup_order() == std::vector<std::string>{"plugin", "core"}, "service order");
    rejects([&] { session.activate({}); });
    check(session.activate(ops) && !session.failure() && session.phase("core") == ModulePhase::Running &&
                  session.phase("plugin") == ModulePhase::Running,
          "activation");
    const std::vector<std::string> expected{"load:core", "load:plugin", "link:core", "link:plugin",
                                            "register:plugin", "start:plugin", "register:core", "start:core"};
    check(events == expected, "all links must precede registration");
    rejects([&] { session.activate(ops); });

    auto failure = [&](const std::string &event, ModulePhase attempted, ModulePhase previous) {
        events.clear();
        fail_at = event;
        ModuleLifecycle failed(links, manifests, {"log"});
        check(!failed.activate(ops) && failed.failure().has_value(), "operation should fail");
        const auto &detail = *failed.failure();
        check(detail.id == "core" && detail.attempted == attempted && detail.detail == "fixture failure" &&
                      failed.phase("core") == previous && events.back() == event,
              "failure must preserve progress and stop execution");
        if (attempted == ModulePhase::Running)
            check(failed.phase("plugin") == ModulePhase::Running, "already started module must remain resident");
        rejects([&] { failed.activate(ops); });
    };
    failure("load:core", ModulePhase::Loaded, ModulePhase::Planned);
    failure("link:core", ModulePhase::Linked, ModulePhase::Loaded);
    failure("register:core", ModulePhase::Registered, ModulePhase::Linked);
    failure("start:core", ModulePhase::Running, ModulePhase::Registered);

    events.clear();
    fail_at.clear();
    ModuleSet modules;
    auto batch = [&] { return plan_modules(table, modules, "mock", {}, sources); };
    rejects([&] { batch(); });
    modules.plugins["core"] = {};
    rejects([&] { batch(); });
    modules.plugins.clear();
    modules.active_providers = {"core", "metrics"};
    rejects([&] { batch(); });
    sources.compiled["metrics"].imports = {"value"};
    modules.plugins["plugin"] = {"value"};
    modules.plugins["other"] = {"value"};
    manifests["metrics"] = {};
    manifests["other"] = {};
    auto multi = make_link_plan(batch());
    check(multi.modules.size() == 4 && multi.roots.size() == 4, "active provider also used by other roots");
    ModuleLifecycle process(std::move(multi), manifests, {"log"});
    check(process.activate(ops) && events.size() == 16 && std::ranges::count(events, "load:core") == 1 &&
                  std::ranges::count(events, "start:core") == 1 && std::ranges::count(events, "start:metrics") == 1,
          "shared provider activated once, unreferenced active provider started");
    sources.compiled.at("core").imports = {"value"};
    check(!batch().ready(), "active provider self-import must still be rejected");
    return 0;
} catch (const std::exception &e) {
    std::cerr << e.what() << '\n';
    return 1;
}
