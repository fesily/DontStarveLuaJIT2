#include "TypeKnowledge.hpp"

#include <iostream>

using namespace native_sdk;

static void check(bool ok, const char *message) {
    if (!ok) throw std::runtime_error(message);
}

int main(int argc, char **argv) try {
    check(argc == 2, "expected fixture directory");
    const std::filesystem::path fixtures(argv[1]);
    check(parse_type("const Entity*") == parse_type("Entity const *"), "equivalent const");
    check(parse_type("const Entity*") != parse_type("Entity* const"), "pointer vs pointee");
    check(parse_type("Entity* const", true) == parse_type("Entity*"), "by-value parameter");
    check(parse_type("const Entity* const*&", true).spelling() == "Entity const* const*&", "inner qualifiers");
    check(parse_type("Entity&&").layers == std::vector{TypeLayer::RValueReference}, "rvalue reference");
    const auto simulation = import_broma(fixtures / "Simulation.bro");
    TypeKnowledge names;
    names.observe(import_broma(fixtures / "Scopes.bro"));
    const auto scoped_types = names.review();
    const auto &assignment = scoped_types.at({"RakNet::RakString::operator=(RakNet::RakString const&)", TypeProperty::Return});
    check(std::get<Type>(*assignment.candidates.begin()).spelling() == "RakNet::RakString&", "qualified assignment type");
    const auto conflict = import_broma(fixtures / "Conflict.bro");
    TypeKnowledge types, reversed;
    types.observe(simulation);
    types.observe(conflict);
    reversed.observe(conflict);
    reversed.observe(simulation);
    const TypeSubject result{"Simulation::Update(float)", TypeProperty::Return};
    const TypeSubject arg{result.key, TypeProperty::Parameter};
    auto report = types.review();
    check(report.at(result).conflict() && report.at(result).claims == reversed.review().at(result).claims, "stable conflict");
    check(report.at(arg).claims.size() == 2 && !report.at(arg).conflict(), "parameter independent of return");
    check(!report.at({"Simulation::Update(double)", TypeProperty::Return}).conflict(), "overload isolation");
    types.observe(import_broma(fixtures / "Codegen.bro"));
    report = types.review();
    const auto &array = report.at({"Controller::values", TypeProperty::Field});
    check(std::get<Type>(*array.candidates.begin()).spelling() == "int[3]", "array extent");

    const BuildScope win{"win", std::string(64, 'a')}, next{"win", std::string(64, 'b')}, mac{"imac", win.module_sha256};
    Evidence e{{"reference", "r1", 10}, "game", "header", {}};
    const TypeSubject offset{"Simulation::mCount", TypeProperty::FieldOffset};
    TypeKnowledge scoped;
    scoped.observe(simulation);
    scoped.observe(conflict, mac, "r2");
    scoped.add(offset, {{}, "?", e, win});
    scoped.add(offset, {std::uint64_t{4}, "4", e, next});
    scoped.add(result, {{}, "__ret", e, win});
    check(scoped.review(win).at(offset).candidates.empty(), "unknown offset");
    check(!scoped.review().contains(offset) && scoped.review(mac).at(result).conflict(), "common and scoped claims");
    check(!scoped.review(win).at(result).conflict() && !scoped.review(win).at(result).verified_value(), "unknown not void");
    e.validation = Validation::Verified;
    scoped.add(offset, {std::uint64_t{0}, "0", e, win});
    scoped.add({"Simulation", TypeProperty::Alignment}, {std::uint64_t{8}, "8", e, win});
    scoped.add({"Simulation", TypeProperty::Size}, {std::uint64_t{64}, "64", e, win});
    check(scoped.review(win).at(offset).verified_value() == TypeValue{std::uint64_t{0}}, "zero offset and build isolation");
    e.validation = Validation::Rejected;
    scoped.add(offset, {std::uint64_t{8}, "8", e, win});
    check(scoped.review(win).at(offset).claims.size() == 3 && !scoped.review(win).at(offset).conflict(), "retain rejection");
    e.validation = Validation::Observed;
    scoped.add(offset, {std::uint64_t{16}, "16", e, win});
    check(!scoped.review(win).at(offset).verified_value(), "conflict blocks verification");
    try {
        scoped.add(offset, {std::uint64_t{0}, "0", e, {}});
        throw std::runtime_error("accepted global layout");
    } catch (const std::invalid_argument &) {}
    return 0;
} catch (const std::exception &error) {
    std::cerr << error.what() << '\n';
    return 1;
}
