#include "Resolution.hpp"
#include "SdkIR.hpp"

#include <array>
#include <iostream>
#include <stdexcept>

using namespace native_sdk;
using Status = ResolutionStatus;

static void check(bool ok, const char *what) {
    if (!ok) throw std::runtime_error(what);
}

static BindingRule rule(const std::string &expr) {
    return parse_bindings("bind Test() = " + expr + ";", "fixture.bro", "win").at(0);
}

static void expect_error(const Resolution &result, Status status, std::string_view message) {
    check(result.status == status && !result.target() && result.targets.empty(), "expected failure without target");
    check(result.detail.find(message) != std::string::npos, result.detail.c_str());
}

static void from_files(const std::filesystem::path &fixtures) {
    auto model = build_model(import_broma(fixtures / "Simulation.bro"), import_bindings(fixtures / "Simulation.win.bro", "win"));
    std::vector<std::uint8_t> bytes(62);
    bytes.insert(bytes.end(), {0x48, 0x89, 0x5c, 0x24, 0xab, 0x57, 0xe8, 1, 2, 3, 4});
    Callbacks callbacks;
    callbacks.filters["VerifyUpdate"] = [](Image image, Candidate c) {
        return c.raw == 62 && image[c.raw] == 0x48 && c.current == 0;
    };
    callbacks.resolvers["sim::FindPaused"] = [](Image image) {
        return std::vector<Position>{image.size() - 1};
    };
    callbacks.transforms["FindEntry"] = [](Image, Candidate c) { return c.current - 1; };
    auto run = [&](const char *name) {
        return resolve(model.lookup(name).rules.at("win"), bytes, callbacks);
    };
    check(run("Simulation::Update(float)").target() == 0, "negative offset and verifier");
    check(run("Simulation::IsPaused").target() == bytes.size() - 1, "resolver without signature");
    check(run("Simulation::Inspect").target() == 67, "match ending at image boundary");
    callbacks.resolvers["Field"] = [](Image) { return std::vector<Position>{0x240}; };
    callbacks.transforms["Extract"] = [](Image, Candidate) { return 0x240; };
    check(resolve_field(rule("offset(0)"), {}).target() == 0, "zero field offset");
    check(resolve_field(rule("resolve(Field)"), bytes, callbacks).target() == 0x240, "field outside image");
    auto mapped = rule("sig(\"48 89\").map(Extract)");
    check(resolve_field(mapped, bytes, callbacks).target() == 0x240, "final transform produces a field offset");
    expect_error(resolve(mapped, bytes, callbacks), Status::OutOfRange, "Extract");
    expect_error(resolve_field(rule("resolve(Field).map(Extract)"), bytes, callbacks), Status::OutOfRange, "source");
    callbacks.transforms["Extract"] = [](Image, Candidate) { return Position{INT32_MAX} + 1; };
    expect_error(resolve_field(mapped, bytes, callbacks), Status::OutOfRange, "Extract");
    bytes[62] = 0;
    expect_error(run("Simulation::Update(float)"), Status::Missing, "Simulation.win.bro:2");
}

static void uniqueness() {
    const std::array<std::uint8_t, 6> bytes{0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa};
    auto plan = rule("sig(\"aA AA\").offset(1).map(Group).where(Accept)");
    Callbacks callbacks;
    callbacks.transforms["Group"] = [](Image, Candidate c) { return c.current / 6; };
    callbacks.filters["Accept"] = [](Image, Candidate) { return true; };
    auto result = resolve(plan, bytes, callbacks);
    check(result.raw_hits == 5 && result.target() == 0, "five overlapping hits, one target");
    callbacks.transforms["Group"] = [](Image, Candidate c) { return c.current / 5; };
    result = resolve(plan, bytes, callbacks);
    check(result.raw_hits == 5 && result.status == Status::Ambiguous && !result.target() &&
                  result.targets == std::vector<Position>{0, 1},
          "distinct targets must not select first");
    callbacks.filters["Accept"] = [](Image, Candidate c) { return c.raw == 3; };
    check(resolve(plan, bytes, callbacks).target() == 0, "filter sees raw positions before deduplication");
    callbacks.transforms["Group"] = [](Image, Candidate) -> std::optional<Position> { return std::nullopt; };
    callbacks.filters["Accept"] = [](Image, Candidate) -> bool { throw std::runtime_error("unexpected filter"); };
    expect_error(resolve(plan, bytes, callbacks), Status::Rejected, "rejected");
    expect_error(resolve(rule("sig(\"AA\").where(Accept)"), bytes, callbacks), Status::CallbackError, "unexpected filter");
    callbacks.filters["Accept"] = [](Image, Candidate) { return false; };
    expect_error(resolve(rule("sig(\"AA\").where(Accept)"), bytes, callbacks), Status::Rejected, "rejected");
}

static void failures() {
    const std::array<std::uint8_t, 2> bytes{1, 2};
    Callbacks callbacks;
    auto run = [&](const std::string &expr) { return resolve(rule(expr), bytes, callbacks); };
    expect_error(run("custom()"), Status::NoLocator, "no locator");
    check(run("sig(\"01\").offset(+1)").target() == 1, "positive offset");
    expect_error(run("sig(\"?? ??\")"), Status::InvalidPattern, "fixed byte");
    expect_error(run("sig(\"01 02 03\")"), Status::Missing, "no candidates");
    expect_error(resolve(rule("sig(\"01\")"), {}), Status::Missing, "no candidates");
    expect_error(run("sig(\"01\").offset(-2147483648)"), Status::OutOfRange, "offset");
    expect_error(run("sig(\"02\").offset(1)"), Status::OutOfRange, "offset");
    expect_error(run("resolve(Missing)"), Status::MissingCallback, "resolve: Missing");
    expect_error(run("sig(\"FF\").map(Missing)"), Status::MissingCallback, "map: Missing");
    bool called = false;
    callbacks.resolvers["Positions"] = [&](Image) {
        called = true;
        return std::vector<Position>{0, 1};
    };
    expect_error(run("resolve(Positions).where(Missing)"), Status::MissingCallback, "where: Missing");
    check(!called, "validate callback registry before running source");
    callbacks.transforms["Bad"] = [](Image, Candidate c) { return c.current * 2; };
    expect_error(run("resolve(Positions).map(Bad)"), Status::OutOfRange, "Bad");
    callbacks.resolvers["Positions"] = [](Image image) { return std::vector<Position>{0, image.size()}; };
    expect_error(run("resolve(Positions)"), Status::OutOfRange, "source position");
    callbacks.resolvers["Positions"] = [](Image) -> std::vector<Position> { throw std::runtime_error("broken"); };
    expect_error(run("resolve(Positions)"), Status::CallbackError, "Positions: broken");
    expect_error(run("symbol(\"_ZN4TestEv\")"), Status::MissingCallback, "symbol: _ZN4TestEv");
    bool looked_up = false;
    callbacks.lookup_symbol = [&](Image image, std::string_view name) {
        looked_up = image.data() == bytes.data() && image.size() == bytes.size() && name == "_ZN4TestEv";
        return std::vector<Position>{1, 1};
    };
    expect_error(run(R"(symbol("_ZN4TestEv").where(Missing))"), Status::MissingCallback, "where: Missing");
    check(!looked_up, "preflight before symbol lookup");
    auto result = run(R"(symbol("_ZN4TestEv"))");
    check(result.target() == 1 && result.raw_hits == 2 && looked_up, "image-relative duplicate symbol hits");
    callbacks.lookup_symbol = [](Image, std::string_view) { return std::vector<Position>{0, 1}; };
    result = run(R"(symbol("Foo"))");
    check(result.status == Status::Ambiguous && result.targets == std::vector<Position>{0, 1}, "ambiguous symbol");
    callbacks.filters["First"] = [](Image, Candidate c) { return c.raw == 0; };
    callbacks.transforms["Identity"] = [](Image, Candidate c) { return c.current; };
    check(run(R"(symbol("Foo").where(First).offset(1).map(Identity))").target() == 1, "symbol pipeline");
    callbacks.lookup_symbol = [](Image image, std::string_view) { return std::vector<Position>{0, image.size()}; };
    expect_error(run(R"(symbol("Foo"))"), Status::OutOfRange, "source position");
    callbacks.lookup_symbol = [](Image, std::string_view) -> std::vector<Position> { throw std::runtime_error("broken"); };
    expect_error(run("symbol(\"_ZN4TestEv\")"), Status::CallbackError, "symbol: _ZN4TestEv: broken");
    callbacks.lookup_symbol = [](Image, std::string_view) { return std::vector<Position>{}; };
    expect_error(run("symbol(\"_ZN4TestEv\")"), Status::Missing, "no candidates");
}

int main(int argc, char **argv) try {
    check(argc == 2, "expected fixture directory");
    from_files(argv[1]);
    uniqueness();
    failures();
    return 0;
} catch (const std::exception &error) {
    std::cerr << error.what() << '\n';
    return 1;
}
