#include "DstBindings.hpp"
#include "LinkPlan.hpp"

#include <iostream>

using namespace native_sdk;

static void check(bool condition, const char *message) {
    if (!condition) throw std::runtime_error(message);
}

static void rejects_links(const BindingPlan &bindings, const std::string &root = "plugin") {
    try {
        make_link_plan(bindings, root);
    } catch (const std::invalid_argument &) {
        return;
    }
    throw std::runtime_error("unexpectedly accepted link plan for " + root);
}

int main() try {
    {
        BindingTable host_table;
        host_table[service_lookup_key] = {{Kind::Function, "bool", {}}, {}, {}, "lookup", {}, true};
        Providers sources;
        const std::string_view requested[]{"lookup"};
        auto plan = [&] { return plan_providers(host_table, requested, "mock", {}, sources); };
        check(plan().required.at(service_lookup_key).provider == ProviderCheck::Missing, "missing host accepted");
        sources.host_exports.insert(service_lookup_key);
        auto links = make_link_plan(plan(), "client");
        check(links.modules.size() == 1 && std::holds_alternative<HostTarget>(links.modules.front().imports.at("lookup").target),
              "host export must not require another module");
        sources.compiled["shadow"] = {{"lookup"}, [](auto, const auto &) { return ProviderCheck::Verified; }};
        check(plan().required.at(service_lookup_key).provider == ProviderCheck::Ambiguous, "host export shadowed");
        sources.host_exports.clear();
        check(!plan().ready(), "module substituted for missing host");
    }
    const auto &table = generated::symbols();
    constexpr auto implicit = "Simulation::Update(double)";
    constexpr auto paused = "Simulation::IsPaused() const";
    constexpr auto custom = "Controller::HasSimulation() const";
    const auto &update_name = table.at(implicit).link_name;
    const auto &paused_name = table.at(paused).link_name;
    const auto &custom_name = table.at(custom).link_name;
    const std::string_view imports[]{update_name, paused_name, custom_name, update_name};
    const std::uint8_t image[]{1};
    Providers providers;
    int scans = 0, checks = 0;
    Callbacks callbacks;
    callbacks.resolvers["sim::FindPaused"] = [&](Image) {
        ++scans;
        return std::vector<Position>{0};
    };
    auto &sdk = providers.compiled["sdk"];
    sdk.exports = {update_name, custom_name};
    const auto run = [&] { return plan_providers(table, imports, "win", image, providers, callbacks); };
    auto plan = run();
    rejects_links(plan);
    check(!plan.ready() && !plan.required.at(implicit).selected &&
                  plan.required.at(implicit).provider == ProviderCheck::Unverified,
          "export names alone are insufficient");
    providers.native = [](auto, const auto &, const auto &) { return ProviderCheck::Verified; };
    sdk.check = [&](auto, const auto &) {
        ++checks;
        return ProviderCheck::Verified;
    };
    plan = run();
    check(plan.ready() && checks == 2 && scans == 2 && plan.required.size() == 3, "deduplicated mixed plan");
    rejects_links(plan, "");
    rejects_links(plan, "native");
    rejects_links(plan, "sdk");
    const auto mixed = make_link_plan(plan, "plugin");
    check(mixed.modules.size() == 2 && mixed.modules.front().consumer == "sdk" && mixed.modules.front().imports.empty() &&
                  mixed.modules.back().consumer == "plugin" && mixed.modules.back().imports.size() == 3 &&
                  std::get<ExportTarget>(mixed.modules.back().imports.at(custom_name).target).module_id == "sdk" &&
                  std::get<NativeTarget>(mixed.modules.back().imports.at(paused_name).target).image_offset == 0,
          "leaf provider, deduplicated plugin imports and native offset zero");
    const auto empty = make_link_plan(plan_providers(table, {}, "win", image, providers), "empty");
    check(empty.modules.size() == 1 && empty.modules.front().imports.empty(), "plugin without SDK imports");
    const std::string_view legacy_names[]{custom_name};
    auto legacy = plan_imports(table, legacy_names, "win", image, {}, {}, providers.native);
    check(legacy.ready(), "legacy host check passed");
    rejects_links(legacy);
    check(plan.required.at(implicit).selected->provider_id == "sdk" &&
                  plan.required.at(custom).selected->kind == ProviderKind::Compiled &&
                  plan.required.at(paused).selected->kind == ProviderKind::Native,
          "implicit and explicit compiled implementations");
    const std::string_view stale[]{paused_name, update_name, "unknown"};
    check(!plan_providers(table, stale, "win", image, providers, callbacks).ready() && checks == 2 && scans == 2,
          "reject stale imports before discovery");

    {
        auto shared = providers;
        shared.compiled.at("sdk").imports = {paused_name};
        shared.compiled["idle"].imports = {"stale"};
        ModuleSet modules;
        modules.plugins["a"] = {custom_name, paused_name};
        modules.plugins["b"] = {custom_name};
        modules.plugins["empty"] = {};
        auto expand = [&] { return plan_modules(table, modules, "win", image, shared, callbacks); };
        modules.plugins["b"].insert("stale");
        auto invalid = expand();
        check(!invalid.ready() && invalid.unknown_dependencies.at("b").contains("stale") && invalid.required.empty() &&
                      scans == 2 && checks == 2,
              "one stale root rejects the entire set before discovery");
        modules.plugins["b"].erase("stale");
        const auto batch = expand();
        check(batch.ready() && batch.required.size() == 2 && checks == 3 && scans == 3,
              "shared direct and transitive requirements resolved once");
        rejects_links(batch);
        const auto links = make_link_plan(batch);
        check(links.roots == std::set<std::string>{"a", "b", "empty"} && links.modules.size() == 4 &&
                      links.modules[0].consumer == "sdk" && links.modules[0].imports.size() == 1 &&
                      links.modules[1].consumer == "a" && links.modules[1].imports.size() == 2 &&
                      links.modules[2].consumer == "b" && links.modules[2].imports.size() == 1 &&
                      links.modules[3].consumer == "empty" && links.modules[3].imports.empty() &&
                      std::get<ExportTarget>(links.modules[1].imports.at(custom_name).target).module_id == "sdk" &&
                      std::get<ExportTarget>(links.modules[2].imports.at(custom_name).target).module_id == "sdk",
              "distinct import tables, shared implementation, no unused provider");
    }

    {
        const int previous_scans = scans, previous_checks = checks;
        Providers graph;
        graph.native = providers.native;
        auto &controller = graph.compiled["controller"];
        auto &simulation = graph.compiled["simulation"];
        controller = {{custom_name}, sdk.check, {update_name, paused_name}};
        simulation = {{update_name}, sdk.check, {paused_name}};
        graph.compiled["unused"] = {{paused_name}, sdk.check, {"stale"}};
        graph.policies[paused] = BindingPolicy::PreferNative;
        const std::string_view roots[]{custom_name, custom_name};
        auto expand = [&] { return plan_providers(table, roots, "win", image, graph, callbacks); };
        auto closure = expand();
        check(closure.ready() && closure.direct == std::set<std::string>{custom} && closure.required.size() == 3 &&
                      closure.module_imports.size() == 2 && !closure.module_imports.contains("unused") &&
                      closure.module_imports.at("controller") == std::set<std::string>{implicit, paused} &&
                      closure.module_imports.at("simulation").contains(paused) && scans == previous_scans + 1 && checks == previous_checks + 3,
              "shared dependency checked once; losing candidate does not expand");
        const auto links = make_link_plan(closure, "client");
        check(links.modules.size() == 3 && links.modules[0].consumer == "simulation" &&
                      links.modules[1].consumer == "controller" && links.modules[2].consumer == "client" &&
                      links.modules[0].imports.at(paused_name).key == paused &&
                      links.modules[1].imports.at(paused_name).key == paused &&
                      std::get<ExportTarget>(links.modules[1].imports.at(update_name).target).module_id == "simulation" &&
                      std::get<ExportTarget>(links.modules[2].imports.at(custom_name).target).module_id == "controller" &&
                      scans == previous_scans + 1 && checks == previous_checks + 3,
              "one edge per consumer, dependency first, without rechecking providers");
        std::swap(closure.provider_order[0], closure.provider_order[1]);
        rejects_links(closure);
        controller.imports.erase(paused_name);
        graph.policies[paused] = BindingPolicy::NativeOnly;
        closure = expand();
        check(closure.ready() && closure.required.at(paused).selected->kind == ProviderKind::Native && scans == previous_scans + 2,
              "multi-hop dependency uses its own policy");
        simulation.imports.insert(custom_name);
        closure = expand();
        check(!closure.ready() && closure.cycle == std::vector<std::string>{"controller", "simulation", "controller"},
              "cycle through an already selected root");
        rejects_links(closure);
        simulation.imports = {update_name};
        closure = expand();
        check(!closure.ready() && closure.cycle == std::vector<std::string>{"simulation", "simulation"},
              "explicit external self-import");
        simulation.imports = {"stale"};
        closure = expand();
        check(!closure.ready() && closure.unknown_imports.empty() && closure.unknown_dependencies.at("simulation").contains("stale"),
              "unknown dependency attributed to importing module");
        graph.compiled.erase("simulation");
        closure = expand();
        check(!closure.ready() && closure.required.at(implicit).provider == ProviderCheck::Missing,
              "missing transitive implementation");
    }

    sdk.exports.insert(paused_name);
    plan = run();
    const auto &conflict = plan.required.at(paused);
    check(!plan.ready() && conflict.provider == ProviderCheck::Ambiguous && conflict.candidates.size() == 2 &&
                  !conflict.selected,
          "unique rejects competing providers");
    providers.policies[paused] = BindingPolicy::PreferNative;
    check(run().required.at(paused).selected.value().kind == ProviderKind::Native, "prefer native");
    providers.policies[paused] = BindingPolicy::PreferCompiled;
    auto preferred = make_link_plan(run(), "plugin");
    check(std::get<ExportTarget>(preferred.modules.back().imports.at(paused_name).target).module_id == "sdk",
          "selected export wins even when a native offset exists");
    providers.compiled["other"] = {{paused_name}, sdk.check};
    check(run().required.at(paused).provider == ProviderCheck::Ambiguous, "same-kind tie");
    providers.compiled.erase("other");
    providers.native = [](auto, const auto &, const auto &) { return ProviderCheck::Incompatible; };
    check(run().required.at(paused).provider == ProviderCheck::Incompatible, "preference cannot mask incompatibility");
    providers.native = [](auto, const auto &, const auto &) { return ProviderCheck::Missing; };
    check(run().ready(), "missing provider permits fallback");

    providers.policies[paused] = BindingPolicy::NativeOnly;
    check(run().required.at(paused).provider == ProviderCheck::Missing, "native only excludes compiled");
    providers.policies[paused] = BindingPolicy::CompiledOnly;
    providers.policies[implicit] = BindingPolicy::CompiledOnly;
    const auto before = scans;
    check(plan_providers(table, imports, "win", image, providers, callbacks, DatabaseInput{"unused.json", {}}).ready() &&
                  scans == before,
          "compiled only skips native discovery");
    providers.policies.clear();
    callbacks.resolvers.clear();
    check(run().required.at(paused).provider == ProviderCheck::Failed, "missing callback is not absence");
    callbacks.resolvers["sim::FindPaused"] = [](Image) { return std::vector<Position>{}; };
    check(run().ready(), "no match permits fallback");
    providers.policies[custom] = BindingPolicy::NativeOnly;
    try {
        run();
    } catch (const std::invalid_argument &) {
        return 0;
    }
    throw std::runtime_error("custom() must not accept NativeOnly");
} catch (const std::exception &e) {
    std::cerr << e.what() << '\n';
    return 1;
}
