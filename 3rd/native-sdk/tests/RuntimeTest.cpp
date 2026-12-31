#include "DstBindings.hpp"

#include <iostream>
#include <type_traits>

using namespace native_sdk;

static_assert(std::is_same_v<Adapter<"Simulation::Update(float)">::Pointer, void (*)(dst::Simulation *, float)>);
static_assert(std::is_same_v<Adapter<"Simulation::IsPaused() const">::Pointer, bool (*)(const dst::Simulation *)>);
static_assert(std::is_same_v<Adapter<"Simulation::Inspect(Entity const*)">::Pointer, void (*)(const dst::Entity *)>);

template<typename Fn>
concept AddAdapter = requires(BindingRuntime &runtime, Fn fn) { runtime.bind<"Add(int,int)">(0, fn); };
static_assert(AddAdapter<int (*)(int, int)>);
static_assert(!AddAdapter<int (*)(float, int)>);
static_assert(!AddAdapter<void (*)(int, int)>);

template<typename Fn>
concept HasSimulationAdapter = requires(BindingRuntime &runtime, Fn fn) {
    runtime.bind_custom<"Controller::HasSimulation() const">(fn);
};
static_assert(HasSimulationAdapter<bool (*)(const dst::Controller *)>);
static_assert(!HasSimulationAdapter<bool (*)(dst::Controller *)>);
static_assert(!HasSimulationAdapter<bool (*)()>);

static int add(int a, int b) { return a + b; }
static int inspections = 0;
static void inspect(const dst::Entity *) { ++inspections; }

static void check(bool condition, const char *message) {
    if (!condition) throw std::runtime_error(message);
}

static void rejects(auto action) {
    try {
        action();
    } catch (const std::logic_error &) {
        return;
    }
    throw std::runtime_error("expected a rejected runtime operation");
}

int main() try {
    const auto &table = generated::symbols();
    constexpr auto custom = "Controller::HasSimulation() const";
    auto has_sim = [](const dst::Controller *self) { return self != nullptr; };
    BindingRuntime host(table, "win", {});
    check(host.find(custom)->status == BindingStatus::AwaitingCustom && !host.find(custom)->resolution,
          "custom implementation needs no image");
    rejects([&] { host.invoke<"Controller::HasSimulation() const">(nullptr); });
    rejects([&] { host.bind<"Controller::HasSimulation() const">(0, has_sim); });
    rejects([&] { host.bind_custom<"Controller::HasSimulation() const">(nullptr); });
    host.bind_custom<"Controller::HasSimulation() const">(has_sim);
    check(host.callable(custom) && !host.find(custom)->target() && !host.invoke<"Controller::HasSimulation() const">(nullptr),
          "typed custom call without position");
    rejects([&] { host.bind_custom<"Controller::HasSimulation() const">(has_sim); });
    const std::vector<std::uint8_t> bytes{0, 1, 2, 3, 0xe8, 1, 2, 3, 4};
    int scans = 0;
    Callbacks callbacks;
    int transforms = 0;
    callbacks.transforms["FindEntry"] = [&](Image, Candidate candidate) {
        ++transforms;
        return candidate.current - 1;
    };
    callbacks.resolvers["sim::FindPaused"] = [&](Image) {
        ++scans;
        return std::vector<Position>{1};
    };
    BindingRuntime runtime(table, "win", bytes, callbacks);
    rejects([&] { runtime.bind_custom<"Add(int,int)">(add); });
    rejects([&] { runtime.bind_custom<"Simulation::Update(float)">([](dst::Simulation *, float) {}); });
    rejects([&] { runtime.bind_custom<"Simulation::Update(double)">([](dst::Simulation *, double) {}); });
    constexpr auto paused = "Simulation::IsPaused() const";
    const std::string_view requested[]{table.at(paused).link_name, table.at(paused).link_name, table.at(custom).link_name};
    int planned_scans = 0;
    Callbacks selected;
    selected.resolvers["sim::FindPaused"] = [&](Image) {
        ++planned_scans;
        return std::vector<Position>{1};
    };
    selected.transforms = callbacks.transforms;
    auto plan = plan_imports(table, requested, "win", bytes, selected, DatabaseInput{"unused.json", {}});
    check(plan.required.size() == 2 && planned_scans == 1 && transforms == 1 && !plan.ready(),
          "only unique requested bindings run; no implicit ABI verification");
    check(plan.required.at(paused).state.target() == 1 && !plan.required.at(custom).state.target(), "mixed plan");
    const std::string_view stale[]{requested[0], "dst_sdk_v2_unknown", "dst_sdk_v2_unknown"};
    auto invalid = plan_imports(table, stale, "win", bytes, selected);
    check(!invalid.ready() && invalid.unknown_imports == std::vector<std::string>{"dst_sdk_v2_unknown"} &&
                  invalid.required.empty() && planned_scans == 1,
          "unknown contract rejected before resolution");
    check(plan_imports(table, {}, "win", {}, selected).ready() && planned_scans == 1, "no dependencies");
    auto duplicate = table;
    duplicate.at(custom).link_name = requested[0];
    rejects([&] { plan_imports(duplicate, requested, "win", bytes); });
    auto verify = [](std::string_view, const BindingEntry &, const BindingState &) { return ProviderCheck::Verified; };
    check(plan_imports(table, requested, "win", bytes, selected, {}, verify).ready(), "explicit host verification");
    auto denied = plan_imports(table, requested, "win", bytes, selected, {},
                               [](std::string_view, const BindingEntry &, const BindingState &state) {
                                   return state.target() ? ProviderCheck::Incompatible : ProviderCheck::Missing;
                               });
    check(!denied.ready() && denied.required.at(paused).provider == ProviderCheck::Incompatible &&
                  denied.required.at(custom).provider == ProviderCheck::Missing,
          "ABI mismatch and missing provider remain distinct");
    auto failed_plan = plan_imports(table, requested, "win", bytes, {}, {}, verify);
    check(!failed_plan.ready() && failed_plan.required.at(paused).state.resolution->status == ResolutionStatus::MissingCallback &&
                  failed_plan.required.at(paused).provider == ProviderCheck::Unverified,
          "provider cannot override failed locator");
    check(!runtime.find("Unknown") && !runtime.callable("Unknown"), "unknown symbol");
    check(runtime.find("Simulation::Update(double)")->status == BindingStatus::Unbound, "unbound overload");
    check(runtime.find("Simulation::mCount")->status == BindingStatus::Unsupported, "field");
    check(runtime.find("LocalOnly()")->status == BindingStatus::Unsupported, "no inline implementation");
    const auto &failed = *runtime.find("Simulation::Update(float)");
    check(failed.status == BindingStatus::Failed && failed.resolution->status == ResolutionStatus::MissingCallback,
          "per-symbol error retained");
    check(runtime.find(paused)->target() == 1 && runtime.find(paused)->status == BindingStatus::Located &&
                  !runtime.callable(paused) && scans == 1,
          "lookup reuses located result");
    rejects([&] { runtime.invoke<"Add(int,int)">(1, 2); });
    rejects([&] { runtime.bind<"Add(int,int)">(1, add); });
    rejects([&] { runtime.bind<"Add(int,int)">(0, nullptr); });
    rejects([&] { runtime.bind<"Simulation::Update(double)">(0, [](dst::Simulation *, double) {}); });
    check(!runtime.callable("Add(int,int)"), "rejected adapter cannot be called");
    runtime.bind<"Add(int,int)">(0, add);
    rejects([&] { runtime.bind<"Add(int,int)">(0, add); });
    check(runtime.callable("Add(int,int)") && runtime.invoke<"Add(int,int)">(10, 32) == 42, "typed host call");
    runtime.bind<"Simulation::Inspect(Entity const*)">(3, inspect);
    runtime.invoke<"Simulation::Inspect(Entity const*)">(nullptr);
    runtime.invoke<"Simulation::Inspect(Entity const*)">(nullptr);
    check(inspections == 2 && transforms == 1, "dynamic rule resolved once for repeated calls");

    BindingRuntime other(table, "imac", bytes, callbacks);
    check(other.find(custom)->status == BindingStatus::NotApplicable, "custom platform scope");
    rejects([&] { other.bind_custom<"Controller::HasSimulation() const">(has_sim); });
    check(other.find(paused)->status == BindingStatus::NotApplicable && scans == 1, "no cross-platform scan");
    check(other.find("Add(int,int)")->target() == 2 && !other.callable("Add(int,int)"), "isolated adapter state");
    BindingRuntime empty(table, "imac", {});
    check(empty.find("Add(int,int)")->resolution->status == ResolutionStatus::OutOfRange, "fixed offset bounds");
    callbacks.resolvers["sim::FindPaused"] = [](Image) { return std::vector<Position>{0, 1}; };
    BindingRuntime updated(table, "win", bytes, callbacks);
    check(updated.find(paused)->resolution->status == ResolutionStatus::Ambiguous && !updated.find(paused)->target(),
          "updated instance rechecks rule");
    rejects([&] { updated.bind<"Simulation::IsPaused() const">(0, [](const dst::Simulation *) { return true; }); });
    rejects([&] { updated.bind_custom<"Simulation::IsPaused() const">([](const dst::Simulation *) { return true; }); });
    check(!updated.callable("Simulation::Inspect(Entity const*)") && transforms == 2, "fresh image invalidates adapters");
    check(runtime.find(paused)->target() == 1, "old snapshot unchanged");
    return 0;
} catch (const std::exception &e) {
    std::cerr << e.what() << '\n';
    return 1;
}
