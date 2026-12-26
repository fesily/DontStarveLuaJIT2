#include "ModuleDiscovery.hpp"
#include "ModuleLifecycle.hpp"
#include "LinkPlan.hpp"

#include <algorithm>
#include <iostream>

using namespace native_sdk::host;
using namespace native_sdk;

static void check(bool ok, const char *detail) {
    if (!ok) throw std::runtime_error(detail);
}

int main() try {
    const ModuleContract contract{PluginFormat::Pe, ModuleArch::X64, {{"DstSDK", std::string(64, 'a')}}};
    auto module = [&](std::string id, std::set<std::string> imports, std::set<std::string> exports = {}) {
        return DiscoveredModule{{}, {}, contract.format, contract.architecture, id, "1", contract.digests, exports.empty(), {imports, exports}};
    };
    BindingTable table;
    for (std::string name: {"shared", "lost", "nested", "unused", "a", "b", "bad", "ambiguous"})
        table[name + "()"] = {{Kind::Function, "int", {}}, {}, {}, name};
    auto old = module("old", {}, {"lost"});
    old.contracts["DstSDK"] = std::string(64, 'b');
    auto wrong = module("wrong", {});
    wrong.architecture = ModuleArch::Arm64;
    auto duplicate = module("duplicate", {}, {"shared"});
    std::vector<DiscoveredModule> files{
            old, wrong, duplicate, duplicate, module("common", {}, {"shared"}),
            module("one", {"shared"}), module("two", {"shared"}), module("empty", {}),
            module("middle", {"lost"}, {"nested"}), module("orphan", {}, {"unused"}),
            module("blocked", {"nested", "shared", "unused"}), module("stale", {"unknown"}),
            module("cycleA", {"b"}, {"a"}), module("cycleB", {"a"}, {"b"}), module("cycleRoot", {"a"}),
            module("badProvider", {"unknown"}, {"bad"}), module("badRoot", {"bad"}),
            module("left", {}, {"ambiguous"}), module("right", {}, {"ambiguous"}), module("tie", {"ambiguous"})};
    int shared_checks = 0;
    auto authorize = [&](const DiscoveredModule &m) -> decltype(CompiledProvider::check) {
        check(m.id != "old" && m.id != "duplicate", "excluded file reached provider authorization");
        return [&](std::string_view key, const auto &) {
            if (key == "shared()") ++shared_checks;
            return ProviderCheck::Verified;
        };
    };
    auto mixed = module("mixed", {});
    mixed.contracts["profiler"] = std::string(64, 'b');
    auto expected = contract;
    expected.digests["profiler"] = std::string(64, 'c');
    for (const auto &target: {contract, expected}) {
        auto partial = prepare_modules({mixed, module("healthy", {})}, target, {"mixed", "healthy"}, authorize);
        check(partial.excluded.at("mixed").reason == AdmissionFailure::Incompatible &&
                      partial.roots.plugins.size() == 1 && partial.roots.plugins.contains("healthy"),
              "unknown or stale second contract must only exclude its consumer");
    }
    auto inputs = prepare_modules(files, contract,
                                  {"old", "wrong", "duplicate", "absent", "one", "two", "empty", "blocked", "stale",
                                   "cycleRoot", "badProvider", "badRoot", "tie"},
                                  authorize);
    auto result = plan_available_modules(table, inputs, "mock", {});
    check(result.bindings && result.bindings->ready(), "healthy roots lost");
    const auto links = make_link_plan(*result.bindings);
    check(links.roots == std::set<std::string>{"one", "two", "empty"} && links.modules.size() == 4 &&
                  result.link_only == std::set<std::string>{"common"} && shared_checks == 1,
          "only the reachable shared provider should be linked and checked once");
    check(result.bindings->direct == std::set<std::string>{"shared()"} && result.bindings->required.size() == 1,
          "failed requests leaked into successful plan");
    for (auto id: {"old", "wrong"})
        check(result.excluded.at(id).reason == AdmissionFailure::Incompatible, "contract mismatch");
    for (auto id: {"duplicate", "absent"})
        check(result.excluded.at(id).reason == AdmissionFailure::Rejected, "invalid identity");
    for (auto id: {"middle", "blocked", "stale", "cycleA", "cycleB", "cycleRoot", "badProvider", "badRoot", "tie"})
        check(result.excluded.at(id).reason == AdmissionFailure::Unsatisfied, "missing dependency rejection");
    check(result.excluded.at("blocked").detail.find("middle") != std::string::npos, "indirect failure cause lost");

    for (auto id: {"old", "blocked", "stale", "cycleRoot"}) {
        auto failed = plan_available_modules(table, prepare_modules(files, contract, {id}, authorize), "mock", {});
        check(!failed.bindings && failed.link_only.empty() && failed.excluded.contains(id), "empty plan was admitted");
    }
    auto active = plan_available_modules(table, prepare_modules(files, contract, {"common", "one"}, authorize), "mock", {});
    check(active.bindings && make_link_plan(*active.bindings).roots.size() == 2 && active.bindings->provider_order.size() == 2,
          "shared active root must appear once");

    auto app = module("app", {});
    app.startup = StartupPolicy::Automatic;
    auto config = module("config", {"shared"});
    auto engine = module("engine", {}, {"shared"});
    engine.plugin_lifecycle = true;
    auto log = module("logger", {});
    auto spare = module("spare", {});
    spare.startup = StartupPolicy::Automatic;
    // Named dependencies are supplied by the host, not by SDK descriptors.
    ModuleManifest config_manifest, engine_manifest;
    config_manifest.provides_services = {"config"};
    engine_manifest.requires_services = {"log"};
    auto prepare = [&](const std::map<std::string, ModulePolicy> &policies) {
        auto candidates = prepare_modules({app, config, engine, log, spare}, contract, {}, authorize, policies);
        candidates.manifests.at("app").requires_services = {"config"};
        candidates.manifests.at("config").provides_services = config_manifest.provides_services;
        candidates.manifests.at("config").requires_services = config_manifest.requires_services;
        candidates.manifests.at("engine").requires_services = engine_manifest.requires_services;
        if (candidates.manifests.contains("logger")) candidates.manifests.at("logger").provides_services = {"log"};
        return candidates;
    };
    auto services = [&](std::map<std::string, ModulePolicy> policies = {}, std::set<std::string> external = {}) {
        auto candidates = prepare(policies);
        candidates.available_services = std::move(external);
        return plan_available_modules(table, candidates, "mock", {});
    };
    shared_checks = 0;
    auto chain = services();
    check(chain.bindings && make_link_plan(*chain.bindings).modules.size() == 5 && shared_checks == 1 &&
                  chain.startup_order == std::vector<std::string>{"logger", "engine", "config", "app", "spare"},
          "service -> symbol -> service expansion");
    auto disabled = services({{"logger", {false, StartupPolicy::Automatic}}});
    check(disabled.bindings && disabled.bindings->roots == std::set<std::string>{"spare"} &&
                  disabled.excluded.contains("app") && disabled.excluded.contains("engine") &&
                  disabled.excluded.contains("config"),
          "cross-graph failure isolation");
    auto external = services({}, {"log"});
    check(external.bindings && !external.bindings->module_imports.contains("logger"), "external service pulled a module");
    auto idle = services({{"app", {true, StartupPolicy::OnDemand}}});
    check(idle.bindings && idle.bindings->module_imports.size() == 1 && shared_checks == 3, "unused service resolved");
    config_manifest.provides_services.push_back("log");
    auto ambiguous = services();
    check(ambiguous.bindings && ambiguous.bindings->module_imports.size() == 1 && ambiguous.excluded.contains("engine"),
          "ambiguous service was selected");
    config_manifest.provides_services.pop_back();
    engine_manifest.requires_services = {"config"};
    auto blocked = services();
    check(blocked.bindings && blocked.bindings->roots == std::set<std::string>{"spare"} &&
                  blocked.excluded.contains("config") && blocked.excluded.contains("engine"),
          "stateful import and reverse service dependency must block each other");
    auto opposite_inputs = prepare({{"engine", {.sdk_exports_require_start = false}}});
    auto opposite = plan_available_modules(table, opposite_inputs, "mock", {});
    check(opposite.bindings &&
                  opposite.startup_order == std::vector<std::string>{"config", "app", "engine", "spare"} &&
                  make_link_plan(*opposite.bindings).modules.size() == 4,
          "opposite ordering treated as cycle");
    ContractCatalog catalog(contract.format, contract.architecture);
    catalog.add("DstSDK", contract.digests.at("DstSDK"), table);
    auto execution = ModulePlan::build(catalog, std::move(opposite_inputs), "mock", {});
    check(execution.startup_order() == opposite.startup_order && execution.initial().size() == 4,
          "plan lost the admitted startup order or activation-only dependencies");
    ModuleLifecycle lifecycle(std::move(execution));
    std::vector<std::string> loaded, started;
    auto initialize = [&](const auto &id) {
        started.push_back(id);
        return true;
    };
    check(lifecycle.activate({[&](const auto &id) { loaded.push_back(id); }, [](const auto &) {}, initialize}) &&
                  std::ranges::find(loaded, "engine") < std::ranges::find(loaded, "config") &&
                  started == opposite.startup_order && loaded.size() == 4,
          "link and service orders must be independent");
    auto client = module("client", {"nested"});
    auto bridge = module("bridge", {"shared"}, {"nested"});
    auto native = prepare_modules({client, bridge, engine}, contract, {"client"}, authorize);
    auto admitted = plan_available_modules(table, native, "mock", {});
    check(admitted.bindings && admitted.startup_order == std::vector<std::string>{"engine", "client"},
          "SDK imports alone must propagate readiness through a link-only library");
    ModuleLifecycle sdk(make_link_plan(*admitted.bindings), native.manifests, {}, admitted.link_only);
    started.clear();
    check(sdk.activate({[](const auto &) {}, [](const auto &) {}, initialize}) && started == admitted.startup_order,
          "SDK activation differs from admission");
    std::vector<std::string> stopped;
    check(sdk.shutdown([&](const auto &id) { stopped.push_back(id); }) &&
                  stopped == std::vector<std::string>{"client", "engine"} && sdk.phase("bridge") == ModulePhase::Linked,
          "reverse shutdown without unloading libraries");
    config_manifest.requires_services = {"config"};
    auto cycle = services();
    check(cycle.bindings && cycle.bindings->module_imports.size() == 1 && cycle.excluded.contains("app"), "service cycle");
    config_manifest.requires_services.clear();
    config.startup = StartupPolicy::Automatic;
    config.symbols.imports = {"unknown"};
    auto stale = services();
    check(stale.bindings && stale.bindings->module_imports.size() == 1 && stale.excluded.contains("app"), "stale service root");
    return 0;
} catch (const std::exception &error) {
    std::cerr << error.what() << '\n';
    return 1;
}
