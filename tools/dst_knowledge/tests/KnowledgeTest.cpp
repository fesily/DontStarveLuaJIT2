#include "Knowledge.hpp"

#include <fstream>
#include <iostream>

using namespace native_sdk;

static void check(bool condition, const char *message) {
    if (!condition) throw std::runtime_error(message);
}

int main(int argc, char **argv) try {
    check(argc == 3, "expected declarations and output directory");
    const auto sdk = build_model(import_broma(argv[1]));
    constexpr auto key = "Simulation::Update(double)";
    const BuildScope win{"win", std::string(64, 'a')};
    const BuildScope linux_scope{"linux", win.module_sha256};
    const BuildScope next{"win", std::string(64, 'b')};
    auto write = [&](const char *name, const BuildScope &scope, std::string_view rows, std::string_view extra = "") {
        auto path = std::filesystem::path(argv[2]) / name;
        std::ofstream out(path);
        out << R"({"platform":")" << scope.platform << R"(","module_sha256":")" << scope.module_sha256
            << R"(","module":"game","ranges":[)" << rows << "]" << extra << "}";
        out.close();
        check(out.good(), "fixture write failed");
        return path;
    };
    const auto a = write("a.json", win, R"db([0,1,"Simulation::Update(double)"],[0,2,"Simulation::Update(double)"],
        [3,5,"Hidden()"],[6,7,"Simulation::Update"])db",
                         R"(,"image_base":4096,"provenance":{"0x1003":{"source":"USER_DEFINED","tags":"test"}})");
    constexpr auto moved = R"db([8,9,"Simulation::Update(double)"])db";
    const auto b = write("b.json", win, moved);
    Knowledge knowledge, reverse;
    import_symbols(knowledge, a, "r1");
    import_symbols(knowledge, a, "r1");
    const auto first = review_entries(sdk, knowledge.at(win));
    const auto &entry = first.at(key);
    check(entry.claims.size() == 2 && entry.candidates == std::set<std::uint64_t>{0} && !entry.verified_entry(),
          "independent rows preserved; zero is an observed entry");
    const auto &hidden = first.at("Hidden()");
    const auto &e = hidden.claims.front().evidence;
    check(!hidden.declared && !sdk.symbols.contains("Hidden()") && sdk.symbols.at(key).bindings.empty(), "immutable SDK");
    check(e.module == "game" && e.source == SourceRef{a.string(), "r1", 2} && e.origin == "USER_DEFINED" && e.tags == "test",
          "source and absolute VA provenance");
    check(first.at("Simulation::Update(float)").claims.empty() && !first.at("Simulation::Update").declared,
          "missing evidence and bare overload");
    const auto mapped = review_entries(sdk, knowledge.at(win), {{"Simulation::Update", key}});
    check(mapped.at(key).conflict() && !entry.conflict(), "explicit mapping does not mutate prior view");

    import_symbols(knowledge, b);
    import_symbols(reverse, b);
    import_symbols(reverse, a, "r1");
    check(knowledge == reverse && review_entries(sdk, knowledge.at(win)).at(key).conflict(), "order independent conflict");
    import_symbols(knowledge, write("linux.json", linux_scope, moved));
    import_symbols(knowledge, write("next.json", next, moved));
    check(knowledge.size() == 3 && knowledge.at(win).size() == 5 && knowledge.at(next).size() == 1 &&
                  knowledge.at(linux_scope).size() == 1,
          "scope isolation");
    auto verified = entry.claims.front();
    verified.evidence.validation = Validation::Verified;
    auto other = *review_entries(sdk, knowledge.at(win)).at(key).claims.rbegin();
    check(!review_entries(sdk, {verified, other}).at(key).verified_entry(), "conflict blocks verified candidate");
    other.evidence.validation = Validation::Rejected;
    const auto decided = review_entries(sdk, {verified, other});
    check(decided.at(key).verified_entry() == 0 && decided.at(key).claims.size() == 2, "rejected evidence retained");

    const auto bad = write("bad.json", win, moved, R"(,"image_base":1,"provenance":{"0x9":{"tags":false}})");
    try {
        import_symbols(knowledge, bad);
        throw std::logic_error("accepted malformed provenance");
    } catch (const std::runtime_error &) {
        check(knowledge.at(win) == reverse.at(win), "partial import");
    }
    return 0;
} catch (const std::exception &error) {
    std::cerr << error.what() << '\n';
    return 1;
}
