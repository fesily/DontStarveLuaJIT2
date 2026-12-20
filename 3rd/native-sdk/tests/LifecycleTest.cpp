#include "ModuleLifecycle.hpp"
#include "BindingRuntime.hpp"

#include <algorithm>
#include <iostream>

using namespace native_sdk::host;
using namespace native_sdk;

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
    std::map<std::string, ModuleManifest> manifests;
    manifests["core"].requires_services = {"config"};
    manifests["plugin"].provides_services = {"config"};
    manifests["plugin"].requires_services = {"log"};
    rejects([&] { ModuleLifecycle session(links, manifests, {"log"}); });
    manifests["core"].sdk_exports_require_start = false;
    auto reversed = links;
    std::ranges::reverse(reversed.modules);
    rejects([&] { ModulePlan::from_links(reversed, manifests, {"log"}); });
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
            [&](const auto &id) {
                record("start:" + id);
                return true;
            }};
    auto execution = ModulePlan::from_links(links, manifests, {"log"});
    check(execution.initial() == ModulePlan::Closure{"core", "plugin"} && execution.requests().empty(),
          "external links should activate every module without optional requests");
    ModuleLifecycle session(std::move(execution));
    auto stop = [&](const std::string &id) { record("stop:" + id); };
    rejects([&] { session.shutdown(stop); });
    check(session.startup_order() == std::vector<std::string>{"plugin", "core"}, "service order");
    rejects([&] { session.activate({}); });
    check(session.activate(ops) && !session.failure() && session.phase("core") == ModulePhase::Running &&
                  session.phase("plugin") == ModulePhase::Running,
          "activation");
    const std::vector<std::string> expected{"load:core", "load:plugin", "link:core", "link:plugin",
                                            "start:plugin", "start:core"};
    check(events == expected, "all links must precede initialization");
    fail_at = "stop:core";
    check(!session.shutdown(stop) && session.shutdown_failure()->id == "core" &&
                  session.phase("plugin") == ModulePhase::Running && events.size() == expected.size() + 1,
          "retain dependencies after stop failure");
    rejects([&] { session.shutdown(stop); });
    fail_at.clear();
    rejects([&] { session.activate(ops); });

    events.clear();
    rejects([&] { ModuleLifecycle mixed(links, manifests, {"log"}, {"core"}); });
    rejects([&] { ModuleLifecycle mixed(links, missing, {}, {"core"}); });
    ModuleLifecycle mixed(links, missing, {"log"}, {"core"});
    ModuleOperations link_ops{ops.load, ops.link, {}};
    rejects([&] { mixed.activate(link_ops); });
    check(mixed.activate(ops) && mixed.phase("core") == ModulePhase::Linked &&
                  mixed.phase("plugin") == ModulePhase::Running &&
                  events == std::vector<std::string>(expected.begin(), expected.begin() + 5),
          "only plugins participate in startup");

    events.clear();
    ModuleLifecycle libraries(links, {}, {}, {"core", "plugin"});
    check(libraries.startup_order().empty() && libraries.activate(link_ops) &&
                  events == std::vector<std::string>(expected.begin(), expected.begin() + 4),
          "link-only closure needs no plugin operations");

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
        events.clear();
        check(failed.shutdown(stop) && failed.failure() && !failed.shutdown_failure(), "partial shutdown");
        if (attempted == ModulePhase::Running)
            check(events == std::vector<std::string>{"stop:plugin"} && failed.phase("plugin") == ModulePhase::Stopped,
                  "stop only successfully started modules");
        else
            check(events.empty(), "stop before startup");
    };
    failure("load:core", ModulePhase::Loaded, ModulePhase::Planned);
    failure("link:core", ModulePhase::Linked, ModulePhase::Loaded);
    failure("start:core", ModulePhase::Running, ModulePhase::Linked);
    ModuleLifecycle refused(links, manifests, {"log"});
    check(!refused.activate({ops.load, ops.link, [](const auto &id) { return id != "core"; }}) &&
                  refused.failure()->detail == "NativeModuleInitialize returned false" &&
                  refused.phase("core") == ModulePhase::Linked,
          "initialization refusal must not mark module running");
    events.clear();
    check(refused.shutdown(stop) && events == std::vector<std::string>{"stop:plugin"}, "shutdown after refusal");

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
    check(process.activate(ops) && events.size() == 12 && std::ranges::count(events, "load:core") == 1 &&
                  std::ranges::count(events, "start:core") == 1 && std::ranges::count(events, "start:metrics") == 1,
          "shared provider activated once, unreferenced active provider started");
    sources.compiled.at("core").imports = {"value"};
    check(!batch().ready(), "active provider self-import must still be rejected");
    return 0;
} catch (const std::exception &e) {
    std::cerr << e.what() << '\n';
    return 1;
}
