#include "SdkIR.hpp"
#include "CppGenerator.hpp"

#include <algorithm>
#include <iostream>
#include <stdexcept>

using namespace native_sdk;

static void check(bool ok, const char *what) {
    if (!ok) throw std::runtime_error(what);
}

template<typename F>
static void rejects(F f, std::string_view reason) {
    try {
        f();
    } catch (const std::runtime_error &e) {
        check(std::string_view(e.what()).find(reason) != std::string_view::npos, e.what());
        return;
    }
    throw std::runtime_error("expected error: " + std::string(reason));
}

int main(int argc, char **argv) try {
    check(argc == 3, "expected fixture directories");
    const std::filesystem::path fixtures = argv[1], upstream = argv[2];
    auto input = import_broma(fixtures / "Simulation.bro");
    check(build_model(input).lookup("Simulation::Update(float)").bindings.empty(), "unbound declaration");
    const auto rules = import_bindings(fixtures / "Simulation.win.bro", "win");
    const auto bound = build_model(input, rules);
    const auto headers = generate_cpp(bound);
    auto reordered = input;
    std::reverse(reordered.begin(), reordered.end());
    const auto other = generate_cpp(build_model(reordered, rules));
    check(headers.declarations == other.declarations && headers.bindings == other.bindings && headers.imports == other.imports,
          "stable output order");
    check(headers.imports == generate_cpp(build_model(input)).imports, "link identity independent of implementation");
    auto method = bound.lookup("Simulation::Update(float)").sources.front();
    auto contract = [&] { return import_contracts(build_model({method})).at(0); };
    const auto original = contract();
    method.type = "int";
    check(contract().key == original.key && contract().link_name != original.link_name, "return type changes link name");
    method.type = "void";
    method.is_static = true;
    check(contract().key == original.key && contract().link_name != original.link_name, "receiver changes link name");
    auto unknown = bound.lookup("Simulation::Inspect").sources.front();
    unknown.parameters = {"UnknownValue"};
    rejects([&] { generate_cpp(build_model({unknown})); }, "unverified by-value");
    const auto &rule = bound.lookup("Simulation::Update(float)").rules.at("win");
    auto locator = [&](const char *key) -> const Locator & {
        return std::get<Locator>(bound.lookup(key).rules.at("win").implementation);
    };
    const auto &plan = locator("Simulation::Update(float)");
    check(rule.line == 2 && std::get<Pattern>(plan.origin).bytes == "48 89 5C 24 ?? 57", "signature and source");
    check(std::get<Offset>(plan.steps.at(0)).value == -62 &&
                  std::get<Filter>(plan.steps.at(1)).callback == "VerifyUpdate",
          "ordered operations");
    check(bound.lookup("Simulation::Update(double)").rules.empty(), "rule overload isolation");
    check(std::get<Resolver>(locator("Simulation::IsPaused() const").origin).callback ==
                  "sim::FindPaused",
          "callback-only resolver");
    check(std::get<Transform>(locator("Simulation::Inspect").steps.at(0)).callback ==
                  "FindEntry",
          "canonical parameter and transform");
    auto extra = rules;
    extra.push_back(rule);
    rejects([&] { build_model(input, extra); }, "duplicate binding");
    extra.back().platform = "linux";
    check(build_model(input, extra).lookup(rule.target).rules.size() == 2, "independent platforms");
    auto parse = [](std::string_view s) { return parse_bindings(s, "test.bro", "win"); };
    auto globals = import_broma(fixtures / "product/Data.bro");
    auto data = build_model(globals, import_bindings(fixtures / "product/Data.win.bro", "win"));
    check(data.lookup("Tick()").sources.front().line == 9, "mixed declaration line numbers");
    check(data.lookup("current").signature.type == "Simulation*", "global pointer");
    check(describe(data.lookup("Simulation::vtable").rules.at("win")) == "symbol(\"table\").offset(16)", "data locator");
    rejects([&] { build_model(globals, parse("bind current = custom();")); }, "typed adapter");
    rejects([&] { build_model(input, parse("bind Simulation::mCount = resolve(F);")); }, "not a data symbol");
    rejects([&] { build_model(globals, parse("bind current() = resolve(F);")); }, "unknown function");
    rejects([&] { build_model(globals, parse("bind absent = resolve(F);")); }, "unknown data symbol");
    auto custom = parse("bind Simulation::IsPaused() const = custom();");
    check(describe(custom.front()) == "custom()", "custom implementation");
    auto symbol = parse_bindings("bind Simulation::IsPaused() const = symbol(\"_ZNK10Simulation9IsPausedEv\");",
                                 "test.bro", "android64");
    check(describe(symbol.front()) == "symbol(\"_ZNK10Simulation9IsPausedEv\")", "symbol locator");
    check(std::get<SymbolName>(std::get<Locator>(symbol.front().implementation).origin).name ==
                  "_ZNK10Simulation9IsPausedEv",
          "symbol name");
    auto android_rules = rules;
    android_rules.push_back(symbol.front());
    check(generate_cpp(build_model(input, android_rules)).bindings.find("SymbolName{") != std::string::npos,
          "symbol rule metadata");
    for (std::string expr: {R"(symbol("?Update@Simulation@@QEAAXM@Z"))", R"(symbol("a\"b\\c").offset(1))"}) {
        auto parsed = parse("bind F() = " + expr + ";");
        check(describe(parsed.front()) == expr, "opaque symbol round trip");
    }
    rejects([&] { parse(R"(bind F() = symbol("");)"); }, "test.bro:1");
    rejects([&] { parse(R"(bind F() = symbol("a\q");)"); }, "test.bro:1");
    rejects([&] { parse("bind F() = symbol(\"a\nb\");"); }, "test.bro:1");
    custom.push_back(bound.lookup("Simulation::IsPaused").rules.at("win"));
    rejects([&] { build_model(input, custom); }, "duplicate binding");
    rejects([&] { parse("bind F() = custom().offset(1);"); }, "test.bro:1");
    rejects([&] { parse("bind F() = custom(F);"); }, "test.bro:1");
    rejects([&] { build_model(import_broma(fixtures / "Codegen.bro"), parse("bind LogEvent(const char*, ...) = custom();")); },
            "requires a typed adapter");
    rejects([&] { build_model(input, parse("bind Simulation::IsPaused() = resolve(F);")); }, "unknown function");
    rejects([&] { parse("bind F() = sig(\"FF ZZ\");"); }, "test.bro:1");
    rejects([&] { parse("bind F() = resolve(R).offset(0x80000000);"); }, "int32");
    rejects([&] { parse("bind F() = resolve(R).bogus(A);"); }, "test.bro:1");
    rejects([&] { parse("bind F() = resolve(R)"); }, "test.bro:1");
    rejects([&] { parse_bindings("", "test.bro", "wni"); }, "unknown binding target");
    check(parse("/* comment */ bind F(std::vector<std::pair<int, float>>&, ...) = resolve(R);").at(0).target ==
                  "F(std::vector<std::pair<int,float>>&,...)",
          "template commas and variadic");
    auto append = [&](const char *file) {
        auto decls = import_broma(fixtures / file);
        input.insert(input.end(), decls.begin(), decls.end());
    };
    append("Bindings.bro");
    rejects([&] { build_model(input, rules); }, "duplicate binding");
    const auto model = build_model(input);
    check(model.conflicts.empty() && model.symbols.size() == 6, "canonical declaration count");
    const auto &update = model.lookup("Simulation::Update(float)");
    check(update.bindings.at("win") == 0 && update.sources.size() == 2, "merge zero offset");
    check(update.sources.front().line && !update.sources.front().source.empty(), "provenance");
    check(model.lookup("Simulation::Update(double)").bindings.empty(), "overload isolation");
    check(model.lookup("Simulation::Inspect(Entity const*)").sources.size() == 2, "const normalization");
    check(model.lookup("Simulation::Inspect").bindings.at("m1") == 32, "mac group");
    const auto &param = model.types.at(model.lookup("Simulation::Inspect").signature.parameters.at(0));
    check(param.base == "Entity" && param.base_const && param.layers == std::vector{TypeLayer::Pointer}, "typed pointer");
    check(model.types.contains("Simulation"), "record type");
    check(model.lookup("Simulation::IsPaused() const").signature.type == "bool", "const method");
    check(model.lookup("Simulation::mCount").signature.kind == Kind::Field, "field");
    rejects([&] { model.lookup("Simulation::Update"); }, "ambiguous");
    rejects([&] { model.lookup("Missing"); }, "unknown");

    append("Conflict.bro");
    auto conflict = build_model(input);
    rejects([&] { generate_cpp(conflict); }, "conflicting symbol");
    std::reverse(input.begin(), input.end());
    auto reversed = build_model(input);
    for (auto *m: {&conflict, &reversed}) {
        check(m->conflicts.at("Simulation::Update(float)").size() == 3, "preserve conflicting claims");
        rejects([&] { m->lookup("Simulation::Update(float)"); }, "conflicting");
    }
    auto a = update.sources.front(), b = a;
    b.type = "int";
    check(build_model({a, b}).conflicts.size() == 1, "return type conflict alone");
    b = a;
    b.binds["win"] = 9;
    check(build_model({a, b}).conflicts.size() == 1, "binding conflict alone");
    const auto classes = build_model(import_broma(upstream / "class.bro"));
    const auto &binds = classes.lookup("Test::bound_implicit_inline").bindings;
    check(!binds.contains("m1") && !binds.contains("imac") && binds.at("win") == -2 && binds.at("ios") == 0x5467,
          "default vs inline");
    const auto functions = build_model(import_broma(upstream / "free.bro"));
    check(functions.lookup("say_hello(int,int,int,...)").bindings.at("win") == 0, "variadic free function");
    rejects([&] { import_broma(fixtures / "absent.bro"); }, "absent.bro");
    return 0;
} catch (const std::exception &e) {
    std::cerr << e.what() << '\n';
    return 1;
}
