#include "ModuleSession.hpp"

#include <algorithm>
#include <iostream>

using namespace native_sdk::host;
using namespace native_sdk;

static void check(bool ok, const char *message) {
    if (!ok) throw std::runtime_error(message);
}

int main() try {
    ContractCatalog catalog{PluginFormat::Pe, ModuleArch::X64};
    ModuleInputs inputs;
    int checks = 0;
    auto verify = [&](auto, const auto &) {
        ++checks;
        return ProviderCheck::Verified;
    };
    const std::string digest(64, 'a');
    catalog.add("plain", digest, {{"plain()", {{Kind::Function, "int", {}}, {}, {}, "plain"}}});
    inputs.providers.compiled["utility"] = {{"plain"}, verify};
    inputs.link_only.insert("utility");
    auto idle = ModulePlan::build(catalog, inputs, "mock", {});
    check(!checks && idle.links().modules.empty() && idle.requests().empty() && idle.unavailable().empty() &&
                  idle.excluded().empty(), "ordinary SDK export caused an implicit request");
    auto strong = inputs;
    strong.roots.plugins["client"] = {"plain"};
    strong.manifests["client"] = {};
    auto direct = ModulePlan::build(catalog, std::move(strong), "mock", {});
    check(checks == 1 && direct.initial() == ModulePlan::Closure{"client", "utility"} && direct.requests().empty(),
          "ordinary SDK import did not activate its provider");
    checks = 0;
    for (std::string id: {"logger", "metrics", "bad", "dependent", "other", "missing", "lib", "ambiguous"}) {
        catalog.add(id, digest, {{id + "()", {{Kind::Function, "IService*", {}}, {}, {}, id, id + "::IService"}}});
        if (id == "missing") continue;
        inputs.providers.compiled[id] = {{id}, verify};
        if (id == "lib") inputs.link_only.insert(id);
        else inputs.manifests[id] = {};
    }
    inputs.providers.compiled["second"] = {{"ambiguous"}, verify};
    inputs.link_only.insert("second");
    inputs.providers.compiled.at("metrics").imports = {"logger", "lib"};
    inputs.providers.compiled.at("other").imports = {"logger"};
    inputs.providers.compiled.at("dependent").imports = {"bad"};
    inputs.roots.plugins["startup"] = {"logger"};
    inputs.manifests["startup"] = {};
    inputs.roots.on_demand_plugins["config"] = {};
    inputs.manifests["config"].provides_services = {"settings"};
    inputs.manifests["metrics"].requires_services = {"settings"};

    std::vector<std::string> loaded, linked, started, stopped;
    auto lookup = [&](const std::string &id, ServiceMode mode = ServiceMode::Query) {
        ServiceAccessor out{};
        return native_sdk::LookupService(id.c_str(), digest.c_str(), (id + "::IService").c_str(),
                                  static_cast<unsigned>(mode), &out) && (mode == ServiceMode::Available || out);
    };
    auto accessor = [](const auto &id, const auto &name) -> ServiceAccessor {
        check(id == name, "incorrect service provider");
        return +[] {};
    };
    bool reentry = false;
    ModuleOperations ops{
            [&](const auto &id) { loaded.push_back(id); },
            [&](const auto &module) { linked.push_back(module.consumer); },
            [&](const auto &id) {
                started.push_back(id);
                if (id == "metrics")
                    reentry = lookup("logger") && !lookup("metrics") && !lookup("other");
                return id != "bad";
            }, accessor};
    auto plan = ModulePlan::build(catalog, inputs, "mock", {});
    const int planned = checks;
    check(plan.initial() == ModulePlan::Closure{"logger", "startup"} &&
                  plan.requests().at({"metrics", "metrics::IService"}).needed ==
                          ModulePlan::Closure{"metrics", "logger", "config", "lib"} &&
                  plan.link_only() == ModulePlan::Closure{"lib"} && plan.excluded().empty() &&
                  plan.unavailable().contains({"missing", "missing::IService"}) &&
                  plan.unavailable().contains({"ambiguous", "ambiguous::IService"}),
          "incorrect initial, optional or excluded closure");
    for (const auto &module: plan.links().modules)
        check(!module.consumer.starts_with("query:"), "virtual request leaked into physical links");
    for (const auto &id: plan.links().roots)
        check(!id.starts_with("query:"), "virtual request leaked into physical roots");

    ModuleSession session(std::move(plan), ops);
    check(checks == planned && loaded.empty(), "session construction repeated planning or loaded a module");
    check(planned && !lookup("metrics") && loaded.empty(), "planning executed operations");
    check(session.start() && started == std::vector<std::string>{"logger", "startup"} && lookup("logger", ServiceMode::Find) &&
                  lookup("metrics", ServiceMode::Available) && !lookup("missing", ServiceMode::Available) &&
                  !lookup("ambiguous", ServiceMode::Available) && !lookup("metrics", ServiceMode::Find) &&
                  !lookup("unknown") && loaded.size() == 2, "unexpected eager activation");
    ModuleSession overlapping(catalog, {}, {}, "mock", {});
    try {
        overlapping.start();
        throw std::runtime_error("overlapping session accepted");
    } catch (const std::logic_error &) {
    }
    check(lookup("metrics") && lookup("metrics", ServiceMode::Find) && lookup("metrics") && reentry &&
                  started == std::vector<std::string>{"logger", "startup", "config", "metrics"} &&
                  lookup("lib", ServiceMode::Find) && loaded.size() == 5, "incremental activation or reentry");
    check(!lookup("bad") && !lookup("bad", ServiceMode::Available) && !lookup("bad") && !lookup("dependent") &&
                  session.failures().at("bad").attempted == ModulePhase::Running && loaded.size() == 6,
          "failed service retried or dependent loaded");
    check(lookup("other") && lookup("metrics", ServiceMode::Find) && loaded.size() == 7 && linked == loaded &&
                  std::ranges::count(loaded, "logger") == 1 && checks == planned, "replanned or reloaded a shared provider");
    check(session.shutdown([&](const auto &id) { stopped.push_back(id); }) &&
                  stopped == std::vector<std::string>{"other", "metrics", "config", "startup", "logger"} &&
                  !lookup("metrics") && !lookup("metrics", ServiceMode::Available), "shutdown did not follow actual start order");
    for (auto phase: {ModulePhase::Loaded, ModulePhase::Linked}) {
        int attempts = 0;
        auto fail = [&](const std::string &id, ModulePhase next) {
            if (id == "bad" && next == phase) {
                ++attempts;
                throw std::runtime_error("host failure");
            }
        };
        ModuleSession failed(catalog, inputs,
                             {[&](const auto &id) { fail(id, ModulePhase::Loaded); },
                              [&](const auto &module) { fail(module.consumer, ModulePhase::Linked); },
                              [](const auto &) { return true; }, accessor},
                             "mock", {});
        check(failed.start() && !lookup("dependent") && !lookup("bad") && !lookup("dependent") &&
                      failed.failures().at("bad").attempted == phase && attempts == 1 && lookup("other"),
              "load/link failure was retried or poisoned an independent request");
        check(!failed.shutdown([](const auto &) { throw std::runtime_error("stop failure"); }) &&
                      failed.shutdown_failure()->id == "other" && !lookup("logger", ServiceMode::Find),
              "failed shutdown reopened the session");
    }
    for (auto phase: {ModulePhase::Loaded, ModulePhase::Linked, ModulePhase::Running}) {
        auto batch = inputs;
        batch.providers.compiled.at("bad").imports = {"logger"};
        batch.providers.compiled.at("lib").imports = {"bad"};
        batch.providers.compiled.at("dependent").imports = {"lib"};
        batch.roots.active_providers = {"dependent", "other"};
        batch.manifests["bad"].provides_services = {"side_effect"};
        batch.roots.plugins["side_client"] = {};
        batch.manifests["side_client"].requires_services = {"side_effect"};
        batch.roots.plugins["another_failure"] = {};
        batch.manifests["another_failure"] = {};
        loaded.clear();
        linked.clear();
        started.clear();
        stopped.clear();
        int attempts = 0;
        auto fail = [&](const std::string &id, ModulePhase next) {
            if (id == "bad" && next == phase) {
                ++attempts;
                throw std::runtime_error("batch failure");
            }
        };
        ModuleSession partial(catalog, batch,
                              {[&](const auto &id) {
                                   loaded.push_back(id);
                                   fail(id, ModulePhase::Loaded);
                               },
                               [&](const auto &module) {
                                   linked.push_back(module.consumer);
                                   fail(module.consumer, ModulePhase::Linked);
                               },
                               [&](const auto &id) {
                                   fail(id, ModulePhase::Running);
                                   if (id == "another_failure") return false;
                                   started.push_back(id);
                                   return true;
                               }, accessor},
                              "mock", {});
        check(!partial.start() && partial.failures().size() == 2 &&
                      partial.failures().at("bad").attempted == phase &&
                      partial.failures().at("another_failure").attempted == ModulePhase::Running &&
                      partial.blocked().at("dependent") == "bad" && partial.blocked().at("side_client") == "bad" &&
                      partial.blocked().contains("lib") == (phase != ModulePhase::Running),
              "batch failure did not isolate the affected dependency paths");
        check(started == std::vector<std::string>{"logger", "other", "startup"} &&
                      lookup("other", ServiceMode::Find) && !lookup("dependent", ServiceMode::Available) &&
                      !lookup("bad") && !lookup("dependent") && attempts == 1 &&
                      std::ranges::count(loaded, "logger") == 1 && std::ranges::count(linked, "logger") == 1 &&
                      std::ranges::count(loaded, "dependent") == (phase != ModulePhase::Loaded) &&
                      std::ranges::count(linked, "dependent") == (phase == ModulePhase::Running),
              "independent root skipped, failed dependency retried or blocked operation executed");
        check(partial.shutdown([&](const auto &id) { stopped.push_back(id); }) &&
                      stopped == std::vector<std::string>{"startup", "other", "logger"},
              "partial batch shutdown did not follow actual startup");
    }
    auto stateless = inputs;
    stateless.manifests["bad"].sdk_exports_require_start = false;
    stateless.roots.active_providers = {"dependent"};
    started.clear();
    ModuleSession independent(catalog, stateless, ops, "mock", {});
    check(!independent.start() && independent.failures().contains("bad") && independent.blocked().empty() &&
                  std::ranges::count(started, "dependent") == 1 && independent.shutdown([](const auto &) {}),
          "stateless export incorrectly required successful provider startup");
    check(overlapping.start() && !lookup("logger", ServiceMode::Available) && overlapping.shutdown({}), "empty session");
    for (bool conflict: {false, true}) {
        auto invalid = inputs;
        if (conflict) invalid.link_only.insert("startup");
        else invalid.manifests.erase("startup");
        try {
            ModulePlan::build(catalog, invalid, "mock", {});
            throw std::runtime_error("invalid lifecycle membership accepted");
        } catch (const std::invalid_argument &) {
        }
    }
    return 0;
} catch (const std::exception &e) {
    std::cerr << e.what() << '\n';
    return 1;
}
