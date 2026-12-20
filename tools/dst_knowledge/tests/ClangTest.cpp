#include "ClangImport.hpp"

#include <algorithm>
#include <iostream>

using namespace native_sdk;

static void check(bool condition, const char *message) {
    if (!condition) throw std::runtime_error(message);
}

int main(int argc, char **argv) try {
    check(argc == 2, "expected fixture directory");
    const std::filesystem::path fixtures(argv[1]);
    const auto unit = import_android_header(fixtures / "Simulation.hpp");
    check(unit.records.at("Simulation").bases == std::vector<std::string>{"Base"}, "inheritance");
    check(!unit.records.at("Entity").definition && unit.records.at("engine::State").definition, "forward and nested records");
    check(unit.skipped.size() == 1 && unit.skipped.front().ends_with("Simulation::Unsupported"), "unsupported callback");
    check(std::any_of(unit.declarations.begin(), unit.declarations.end(), [](const auto &d) {
              return symbol_key(d) == "Simulation::Update(float)" && d.is_virtual;
          }),
          "virtual method");
    const BuildScope build{"android64", std::string(64, 'b')};
    TypeKnowledge types;
    unit.observe(types, build, "r1");
    check(types.review().empty(), "scoped import");
    auto report = types.review(build);
    const TypeSubject ret{"Simulation::Update(double)", TypeProperty::Return};
    check(report.at(ret).candidates.empty() && report.at(ret).claims.begin()->original == "__ret", "placeholder");
    check(report.at({"Simulation::IsPaused() const", TypeProperty::Return}).candidates.empty(), "deduced return");
    const auto &data = *report.at({"Simulation::data", TypeProperty::Field}).claims.begin();
    check(std::get<Type>(data.value).spelling() == "uint8_t[3]" && data.evidence.source.row &&
                  data.evidence.source.revision == "r1",
          "field extent and provenance");
    types.observe(import_broma(fixtures / "Simulation.bro"));
    report = types.review(build);
    check(report.at(ret).claims.size() == 2 && report.at(ret).candidates.size() == 1 && !report.at(ret).verified_value(),
          "unknown does not conflict with or verify void");
    types.observe(import_broma(fixtures / "Conflict.bro"));
    check(types.review(build).at({"Simulation::Update(float)", TypeProperty::Return}).conflict(), "return mismatch");
    try {
        import_android_header(fixtures / "Simulation.bro");
        throw std::logic_error("accepted invalid C++");
    } catch (const std::runtime_error &) {}
    return 0;
} catch (const std::exception &error) {
    std::cerr << error.what() << '\n';
    return 1;
}
