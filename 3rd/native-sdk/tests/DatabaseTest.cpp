#include "DstBindings.hpp"

#include <fstream>
#include <iostream>

using namespace native_sdk;

static void check(bool condition, const char *message) {
    if (!condition) throw std::runtime_error(message);
}

static void rejects(auto action, std::string_view detail) {
    try {
        action();
    } catch (const std::runtime_error &error) {
        check(std::string_view(error.what()).find(detail) != std::string_view::npos, error.what());
        return;
    }
    throw std::runtime_error("unexpectedly accepted: " + std::string(detail));
}

int main(int argc, char **argv) try {
    check(argc == 2 || argc == 3, "expected database and optional module digest");
    const auto &table = generated::symbols();
    const std::vector<std::uint8_t> image(10);
    constexpr auto update = "Simulation::Update(double)";
    constexpr auto get_sim = "Controller::GetSimulation()";
    DatabaseInput db{argv[1], argc == 3 ? argv[2] : std::string(64, 'a')};
    auto load = [&] { return BindingRuntime(table, "win", image, {}, db); };
    if (argc == 3) {
        auto exact = load();
        check(exact.find(update)->target() == 0 && !exact.callable(update), "exact key at zero, no inferred ABI");
        check(exact.find(get_sim)->status == BindingStatus::Unbound, "no implicit name fallback");
        db.allow_unique_names = true;
        auto named = load();
        check(named.find(get_sim)->target() == 2, "unique Ghidra name");
        check(named.find(update)->resolution->raw_hits == 1, "bare overloaded name ignored");
        check(named.find("Simulation::Update(float)")->resolution->status == ResolutionStatus::MissingCallback,
              "database must not mask failed explicit rules");
        check(!named.find("Unpublished()"), "no new public API");
        return 0;
    }

    auto write = [&](const std::string &rows, const std::string &extra = "") {
        std::ofstream out(db.path);
        out << "{\"platform\":\"win\",\"module_sha256\":\"" << std::string(64, 'a') << "\","
            << extra << "\"ranges\":[" << rows << "]}";
        out.close();
        check(out.good(), "cannot write test fixture");
    };
    write(R"json([0,1,"Simulation::Update(double)"],[0,1,"Simulation::Update(double)"],
             [3,4,"Add(int,int)"],[4,5,"LocalOnly()"],[5,6,"Simulation::mCount"],[6,7,"Controller::HasSimulation() const"])json");
    auto runtime = load();
    const auto &custom = *runtime.find("Controller::HasSimulation() const");
    check(custom.status == BindingStatus::AwaitingCustom && !custom.resolution && custom.database_source.empty(),
          "explicit custom implementation wins");
    check(runtime.find(update)->target() == 0 && runtime.find(update)->resolution->raw_hits == 2, "duplicate RVA");
    check(runtime.find(update)->database_source == db.path.string(), "database source");
    check(runtime.find("Add(int,int)")->target() == 0 && runtime.find("Add(int,int)")->database_source.empty(),
          "explicit numeric binding wins");
    check(runtime.find("LocalOnly()")->status == BindingStatus::Unsupported, "inline wins");
    check(runtime.find("Simulation::mCount")->status == BindingStatus::Unsupported, "field skipped");
    check(table.at(update).bindings.empty() && table.at(update).rules.empty(), "generated table immutable");
    const std::string_view requested[]{table.at(update).link_name};
    auto plan = plan_imports(table, requested, "win", image, {}, db);
    check(plan.required.size() == 1 && plan.required.at(update).state.target() == 0 && !plan.ready(),
          "requested database candidate still needs ABI review");
    db.allow_unique_names = true;
    write(R"json([1,2,"Simulation::Update"],[2,3,"Controller::GetSimulation"])json");
    plan = plan_imports(table, requested, "win", image, {}, db);
    check(plan.required.size() == 1 && plan.required.at(update).state.status == BindingStatus::Unbound,
          "requesting one overload must not make its bare name unique");
    Providers providers;
    providers.native = [](auto, const auto &, const auto &) { return ProviderCheck::Verified; };
    const auto &root = table.at("Controller::HasSimulation() const").link_name;
    providers.compiled["controller"] = {{root}, [](auto, const auto &) { return ProviderCheck::Verified; }, {table.at(get_sim).link_name}};
    const std::string_view imports[]{root};
    plan = plan_providers(table, imports, "win", image, providers, {}, db);
    check(plan.ready() && plan.required.size() == 2 && plan.required.at(get_sim).state.target() == 2 &&
                  plan.required.at(get_sim).selected->kind == ProviderKind::Native,
          "selected compiled module can require a database-backed native implementation");
    db.allow_unique_names = false;
    rejects([&] { BindingRuntime other(table, "imac", image, {}, db); }, "platform");
    db.module_sha256[0] = 'b';
    rejects(load, "module_sha256");
    db.module_sha256[0] = 'a';
    write(R"json([1,3,"Simulation::Update(double)"],[3,5,"Simulation::Update(double)"])json");
    auto ambiguous = load();
    check(ambiguous.find(update)->resolution->status == ResolutionStatus::Ambiguous && !ambiguous.find(update)->target(),
          "conflicting positions");
    write(R"json([1,3,"Simulation::Update(double)"],[8,11,"Simulation::Update(double)"])json");
    auto invalid = load();
    check(invalid.find(update)->resolution->status == ResolutionStatus::OutOfRange && !invalid.find(update)->target(),
          "out-of-range candidate invalidates symbol");
    write(R"json([0,10,"Simulation::Update(double)"])json");
    check(load().find(update)->target() == 0, "exclusive end at image boundary");
    write(R"([5,5,"Bad"])");
    rejects(load, "invalid half-open range");
    write(R"([-1,3,"Bad"])");
    rejects(load, "ranges[0]");
    write("", R"("platform":"linux",)");
    rejects(load, "duplicate JSON key");
    return 0;
} catch (const std::exception &error) {
    std::cerr << error.what() << '\n';
    return 1;
}
