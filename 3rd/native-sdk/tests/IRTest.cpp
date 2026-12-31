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
    check(headers.declarations.find("#define NATIVE_SDK_FUNC __declspec(dllimport)") != std::string::npos &&
          headers.declarations.find("static NATIVE_SDK_FUNC void Inspect(Entity const*)") != std::string::npos &&
          headers.declarations.find("NATIVE_SDK_FUNC void Update(float)") != std::string::npos &&
          headers.declarations.find("NATIVE_SDK_FUNC bool IsPaused() const") != std::string::npos &&
          headers.declarations.find("#undef NATIVE_SDK_FUNC") != std::string::npos,
          "function declarations carry NATIVE_SDK_FUNC");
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
    auto records = import_broma(fixtures / "Complete.bro");
    const auto full = build_model(records, parse("layout Game::Pair { size = 8; align = 4; a = 4; }"));
    check(full.lookup("Game::Pair").sources.front().complete && !full.lookup("Game::Registry").sources.front().complete,
          "complete is scoped to a single record");
    const auto native = generate_cpp(full).declarations;
    check(native.find("int z;") < native.find("float a;") && native.find("float a;") != native.npos &&
          native.find("sizeof(Game::Pair) == 8") != native.npos && native.find("Pair() = delete") == native.npos &&
          native.find("NATIVE_SDK_FUNC ~Hash();") != native.npos &&
          native.find("NATIVE_SDK_FUNC Hash(Game::Hash const&);") != native.npos &&
          native.find("Registry() = delete") != native.npos &&
          native.find("NATIVE_SDK_FUNC Game::Pair Read(Game::Hash) const") != native.npos,
          "native object declarations");
    const auto hash_entries = build_model(records, parse(R"(
        bind Game::Hash::Hash(const Game::Hash&) [ctor] = symbol("copy");
        bind Game::Hash::~Hash() [dtor] as DestroyHash = symbol("destroy");
    )"));
    const auto &ctor = hash_entries.lookup("Game::Hash::Hash(Game::Hash const&)[ctor]");
    check(ctor.signature.importable() && !ctor.signature.data_import() &&
          hash_entries.lookup("Game::Hash::~Hash()[dtor]").signature.address_only, "native and explicit address imports");
    rejects([&] { generate_cpp(hash_entries); }, "requires --target");
    auto hash_view = full.lookup("Game::Hash").sources.front();
    hash_view.complete = false;
    records.push_back(hash_view);
    check(build_model(records).conflicts.contains("Game::Hash"), "conflicting class ownership");
    auto scoped = import_broma(fixtures / "Scopes.bro");
    const auto scopes = build_model(scoped, parse(R"(
        bind RakNet::RakString::operator=(const RakNet::RakString&) = symbol("assign");
        bind QueryPred::operator()(cEntity*) const = symbol("predicate");
        bind ShaderConstantSet::SetData(ShaderConstantSet::DataVecInfo&) = resolve(FindSetData);
        layout ShaderConstantSet::ColourInfo { size = 8; g = 4; }
    )"));
    check(scopes.scopes.at("RakNet").kind == ScopeKind::Namespace &&
          scopes.scopes.at("ShaderConstantSet::ColourInfo").parent == "ShaderConstantSet", "scope hierarchy");
    check(scopes.lookup("RakNet::RakString::operator=").signature.type == "RakNet::RakString&" &&
          scopes.lookup("RakNet::GetString").signature.type == "RakNet::RakString*", "namespace lookup");
    check(scopes.lookup("QueryPred::operator()(int) const").rules.empty() &&
          scopes.lookup("QueryPred::operator()(cEntity*) const").rules.contains("win"), "operator overload isolation");
    const auto scoped_cpp = generate_cpp(scopes);
    check(scoped_cpp.declarations.find("struct DataVecInfo;") != std::string::npos &&
          scoped_cpp.declarations.find("operator=(const RakString&) = delete") == std::string::npos,
          "nested forward and imported copy assignment");
    Declaration collision{};
    collision.kind = Kind::Record;
    collision.name = "RakNet";
    scoped.push_back(collision);
    rejects([&] { build_model(scoped); }, "scope collision");
    auto values = import_broma(fixtures / "Values.bro");
    const auto natural = generate_cpp(build_model(values));
    std::reverse(values.begin(), values.end());
    check(natural.declarations == generate_cpp(build_model(values)).declarations, "value order independent of observations");
    check(natural.declarations.find("float r;\n    float g;\n    float b;\n    float a;") != std::string::npos &&
          natural.declarations.find("struct Colour {") < natural.declarations.find("struct ColourPair {") &&
          natural.declarations.find("sdk_pad_") == std::string::npos, "complete aggregates preserve natural layout");
    const auto constrained = generate_cpp(build_model(values, import_bindings(fixtures / "Values.win.bro", "win")));
    check(constrained.imports == natural.imports &&
          constrained.declarations.find("static_assert(sizeof(Colour) == 16);") != std::string::npos &&
          constrained.declarations.find("static_assert(alignof(Colour) == 4);") != std::string::npos &&
          constrained.declarations.find("static_assert(offsetof(ColourPair, mode) == 32);") != std::string::npos,
          "layout constraints do not change value imports");
    rejects([&] { build_model(values, parse("layout Colour { align = 3; }")); }, "invalid value constraint");
    rejects([&] { build_model(values, parse("layout Colour { size = 16; size = 12; }")); }, "duplicate value constraint");
    rejects([&] { build_model(values, parse("layout Colour { size = 0; }")); }, "invalid value constraint");
    auto change_value = [&](const std::string &key, auto change) {
        auto copy = values;
        for (auto &decl: copy)
            if (symbol_key(decl) == key) change(decl);
        generate_cpp(build_model(copy));
    };
    rejects([&] { change_value("Colour::a", [](auto &d) { d.type = "ColourPair"; }); }, "recursive by-value");
    rejects([&] { change_value("Colour::a", [](auto &d) { d.type = "Opaque"; }); }, "unverified by-value");
    rejects([&] { change_value("Colour::a", [](auto &d) { d.type = "std::string"; }); }, "nontrivial");
    rejects([&] { change_value("Colour::a", [](auto &d) { d.dynamic_field = true; }); }, "invalid value member");
    rejects([&] { change_value("Colour", [](auto &d) { d.members.push_back("r"); }); }, "duplicate value field");
    rejects([&] { change_value("Mode", [](auto &d) { d.type = "float"; }); }, "invalid enum underlying");
    rejects([&] { change_value("Mode", [](auto &d) { d.enumerators.emplace_back("Loop", 3); }); }, "duplicate enumerator");
    const auto lifecycle = import_broma(fixtures / "Codegen.bro");
    auto android = [&](std::string_view rules) {
        return build_model(lifecycle, parse_bindings(rules, "entries.bro", "android64"));
    };
    const auto entries = android(R"(
        bind Controller::Controller() [C1] = symbol("ctor");
        bind Controller::Controller() [C2] as BaseCtor = resolve(FindBase);
        bind Controller::~Controller() [D0] = sig("AA BB").offset(4);
        bind Controller::~Controller() [D1] = symbol("destroy");
        bind Controller::~Controller() [D2] = symbol("destroy");
    )");
    const auto &destructor = entries.lookup("Controller::~Controller()");
    check(!destructor.signature.importable() && destructor.abi_entries.size() == 3 &&
          destructor.abi_entries.at("D0") == "Controller::~Controller()[D0]", "logical destructor entries");
    const auto &deleting = entries.lookup(destructor.abi_entries.at("D0"));
    check(deleting.signature.address_only && !deleting.signature.supports_adapter() &&
          deleting.rules.at("android64").target == destructor.abi_entries.at("D0"), "opaque destructor import");
    const auto entry_headers = generate_cpp(entries);
    check(entry_headers.declarations.find("FunctionAddress BaseCtor") != std::string::npos &&
          entry_headers.declarations.find("~Controller() = delete;") != std::string::npos, "non-owning lifetime imports");
    rejects([&] { android("bind Controller::~Controller() = resolve(F);"); }, "missing ABI entry");
    rejects([&] { android("bind Controller::~Controller() [C1] = resolve(F);"); }, "unsupported ABI entry");
    rejects([&] { android("bind Controller::Controller() [D0] = resolve(F);"); }, "unsupported ABI entry");
    rejects([&] { android("bind Controller::GetSimulation() [D0] = resolve(F);"); }, "unsupported ABI entry");
    rejects([&] { android("bind Controller::~Controller() [D1] = custom();"); }, "plain locator");
    rejects([&] { android("bind Controller::~Controller() [D1] = resolve(F); bind Controller::~Controller() [D1] = resolve(G);"); },
            "duplicate binding");
    rejects([&] { build_model(lifecycle, parse("bind Controller::~Controller() [D0] = resolve(F);")); }, "unsupported ABI entry");
    const TargetBackend windows{"x86_64-pc-windows-msvc", nullptr};
    rejects([&] { generate_cpp(entries, &windows); }, "incompatible target ABI");
    auto function_instances = import_broma(fixtures / "FunctionInstances.bro");
    const auto function_rules = parse(R"(
        bind cEntityManager::GetComponent<RoadManagerComponent>() = symbol("road");
        bind cSpatialHash<cEntity>::ApplyPred<QueryPred>(KleiMath::Vector2<float>, float, QueryPred&) const = symbol("point");
        bind cSpatialHash<cEntity>::ApplyPred<QueryPred>(float, QueryPred&) const = symbol("radius");
        bind Math::operator*<float>(float, float) as Multiply = symbol("mul");
        bind Math::Read<Box<(unsigned char)3>>(int) as ReadByte = symbol("read");
    )");
    const auto concrete = build_model(function_instances, function_rules);
    for (const auto &rule: function_rules)
        check(concrete.lookup(rule.target).rules.contains("win"), "function instance binding");
    check(concrete.overloads.at("cSpatialHash<cEntity>::ApplyPred<QueryPred>").size() == 2 &&
          concrete.lookup("cSpatialHash<cEntity>::ApplyPred<QueryPred>(float,QueryPred&) const").signature.is_const,
          "overloaded const method instances");
    rejects([&] { generate_cpp(concrete); }, "unverified by-value type: KleiMath::Vector2<float>");
    std::erase_if(function_instances, [](const auto &d) { return d.parameters.size() == 3; });
    auto supported = function_rules;
    supported.erase(supported.begin() + 1);
    const auto typed = generate_cpp(build_model(function_instances, supported));
    check(typed.declarations.find("RoadManagerComponent* GetComponent_RoadManagerComponent()") != std::string::npos &&
          typed.declarations.find("OtherComponent* GetComponent_OtherComponent()") != std::string::npos &&
          typed.declarations.find("void ApplyPred_QueryPred(float, QueryPred&) const") != std::string::npos &&
          typed.declarations.find("float Multiply(float, float)") != std::string::npos &&
          typed.declarations.find("int ReadByte(int)") != std::string::npos &&
          typed.bindings.find("Math::operator*<float>(float,float)") != std::string::npos, "typed consumer aliases");
    rejects([&] { generate_cpp(build_model(function_instances, parse(R"(
        bind cEntityManager::GetComponent<RoadManagerComponent>() as Get = symbol("road");
        bind cEntityManager::GetComponent<OtherComponent>() as Get = symbol("other");
    )"))); }, "duplicate consumer function");
    auto instances = import_broma(fixtures / "Instances.bro");
    auto specialized = build_model(instances, parse(R"(
        bind Lunar<AnimStateLuaProxy>::thunk(lua_State*) = symbol("thunk");
        bind cLuaNetworkVariableType<int>::set(lua_State*) = symbol("set");
        bind cSpatialHash<cEntity>::RemoveItem(cEntity*) = symbol("remove");
        bind AnimStateLuaProxy::className = symbol("name");
        bind Lunar<OtherProxy>::thunk = symbol("other");
        bind OtherProxy::className = symbol("other_name");
        bind PairView<cSpatialHash<cEntity>,int>::index = offset(8);
        layout PairView<cSpatialHash<cEntity>, int> { count = 0; }
    )"));
    const auto &member = specialized.lookup("AnimStateLuaProxy::className").signature;
    check(member.kind == Kind::Global && member.is_static && member.type == "char const*", "class static data");
    const auto generated = generate_cpp(specialized);
    check(generated.declarations.find("using LuaCallback = int (*)(lua_State*);") <
          generated.declarations.find("using lua_CFunction = LuaCallback;"), "callback dependency order");
    check(!specialized.lookup("LuaCallback").signature.importable() &&
          specialized.lookup("lua_pushcclosure").signature.supports_adapter(), "callback is not a separate import");
    rejects([&] { build_model(instances, parse("bind LuaCallback = symbol(\"bad\");")); }, "not a data symbol");
    Declaration first_alias{Kind::Alias, {}, "A", "B"};
    Declaration second_alias{Kind::Alias, {}, "B", "A"};
    rejects([&] { generate_cpp(build_model({first_alias, second_alias})); }, "cyclic type alias");
    unknown.parameters = {"A"};
    rejects([&] { generate_cpp(build_model({first_alias, unknown})); }, "unverified by-value");
    first_alias.is_callback = true;
    rejects([&] { generate_cpp(build_model({first_alias})); }, "unverified by-value");
    const auto &entry = specialized.lookup("Lunar<OtherProxy>::thunk").signature;
    check(entry.kind == Kind::Function && entry.address_only && !entry.supports_adapter() &&
          generated.declarations.find("OtherProxy") == std::string::npos, "address needs no class or callable prototype");
    rejects([&] { build_model(instances, parse("bind Lunar<OtherProxy>::thunk = custom();")); }, "typed adapter");
    auto alias = specialized.lookup("OtherProxy::className").sources.front();
    alias.name = "Another::className";
    instances.push_back(alias);
    rejects([&] { generate_cpp(build_model(instances)); }, "duplicate address alias");
    instances.pop_back();
    check(generated.declarations.find("template<> class Lunar<AnimStateLuaProxy> final") != std::string::npos &&
          generated.declarations.find("template<class, class> class PairView;") != std::string::npos &&
          generated.bindings.find(" = cSpatialHash<cEntity>;") != std::string::npos, "template views and adapters");
    rejects([&] { build_model(instances, parse("layout AnimStateLuaProxy { className = 0; }")); }, "static field");
    instances.push_back({Kind::Record, {}, "Lunar<int,int>"});
    rejects([&] { generate_cpp(build_model(instances)); }, "template arity");
    Declaration bytes{Kind::Record, {}, "Partial<(unsigned char)3>"};
    rejects([&] { generate_cpp(build_model({bytes})); }, "--cpp-declarations");
    Declaration field{Kind::Field, bytes.name, "count", "int"};
    rejects([&] { build_model({bytes, field}, parse("bind Partial<(unsigned char)3>::count = resolve(Bad);")); },
            "not a data symbol");
    Declaration map{Kind::Record, {}, "Map<Key, Value, &DataStructures::compare<Key>>"};
    Declaration get{Kind::Function, map.name, "get", "void"};
    auto opaque = build_model({map, get}, parse("bind Map<Key,Value,&DataStructures::compare<Key>>::get() = resolve(Get);"));
    check(opaque.lookup("Map<Key,Value,&DataStructures::compare<Key>>::get()").rules.contains("win"),
          "function address is part of the name");
    auto manual = generate_cpp(opaque, nullptr, {}, {}, {"template<class, class, auto> class Map;", {}});
    check(manual.declarations.find("template<class, class, auto> class Map;") != std::string::npos &&
          manual.bindings.find(" = Map<Key,Value,&DataStructures::compare<Key>>;") != std::string::npos,
          "manual primary template and opaque arguments");
    check(parse("bind Read(Partial<(unsigned char) 3>*) = resolve(Read);").front().target ==
          "Read(Partial<(unsigned char)3>*)", "cast inside parameter is not a parameter list");
    auto virtuals = import_broma(fixtures / "VTable.bro");
    const auto logical = build_model(virtuals);
    const auto &view = logical.vtables.at("DerivedView::vtable");
    auto point = [&](std::string_view target, const std::string &expression, const std::string &key = "DerivedView::vtable") {
        const auto source = parse("bind " + key + " = " + expression + ";").front();
        check(describe(source) == expression, "vtable address annotation round trip");
        return describe(vtable_backend(target).lower_address(logical.vtables.at(key), source));
    };
    const std::string raw = "symbol(\"table\")";
    check(point("arm64-apple-macos11", raw) == raw + ".offset(16)" &&
          point("android32", raw) == raw + ".offset(8)" &&
          point("x86_64-pc-windows-msvc", raw) == raw, "ABI symbol to address point");
    check(point("android64", raw + ".as_address_point()") == raw &&
          point("android64", raw + ".offset(16)") == raw + ".offset(16)" &&
          point("android64", raw + ".map(Read)") == raw + ".map(Read)" &&
          point("android64", raw + ".where(Check)") == raw + ".where(Check).offset(16)" &&
          point("linux", "resolve(Table)") == "resolve(Table)" &&
          point("linux", "sig(\"AB CD\").map(Find).address_point()") == "sig(\"AB CD\").map(Find).offset(16)",
          "only normalize ABI symbol results");
    const std::string secondary = "DerivedView::vtable_as_Side";
    rejects([&] { point("android64", raw, secondary); }, "secondary vtable");
    rejects([&] { point("unknown", raw); }, "unknown vtable address ABI");
    check(point("android64", raw + ".as_address_point()", secondary) == raw &&
          point("android64", raw + ".offset(72)", secondary) == raw + ".offset(72)", "explicit secondary address");
    rejects([&] { parse("bind F() = resolve(Table).address_point().offset(8);"); }, "test.bro:1");
    check(view.slots.at(1).is_destructor && view.slots.at(2).name == "After", "logical destructor slot");
    rejects([&] { generate_cpp(logical); }, "known target ABI");
    const auto apple = vtable_backend("arm64-apple-macos11").lower(view);
    const auto msvc = vtable_backend("x86_64-pc-windows-msvc").lower(view);
    check(apple.at(1).width == 2 && apple.at(3).index == 5 && msvc.at(1).width == 1 && msvc.at(3).index == 4,
          "destructor expansion preserves sparse logical slots");
    for (auto &d: virtuals)
        if (d.owner == "DerivedView" && d.name == "vtable") d.vtable->slots.emplace(3, view.slots.at(1));
    rejects([&] { build_model(virtuals); }, "duplicate");
    auto hierarchy = import_broma(fixtures / "product/Inheritance.bro");
    const auto views = build_model(hierarchy);
    check(views.vtables.at("Composite::vtable").slots.at(3).name == "Reset" &&
          views.vtables.at("Composite::vtable_as_Secondary").subobject == "Secondary" &&
          views.lookup("Root::vtable").signature.importable(), "flattened vtable views");
    check(build_model(hierarchy, parse("bind Root::vtable = resolve(Table);")).lookup("Root::vtable").rules.contains("win"),
          "inherited layout can also bind independently");
    auto change_view = [&](const std::string &key, auto edit) {
        auto copy = hierarchy;
        for (auto &d: copy)
            if (d.vtable && symbol_key(d) == key) edit(*d.vtable);
        return build_model(copy);
    };
    rejects([&] { change_view("Primary::vtable", [](auto &v) { v.parent = "Absent"; }); }, "missing vtable");
    rejects([&] { change_view("Root::vtable", [](auto &v) { v.parent = "Composite"; }); }, "cyclic vtable");
    rejects([&] { change_view("Root::vtable", [](auto &v) { v.slots.clear(); }); }, "opaque vtable");
    rejects([&] { change_view("Composite::vtable", [](auto &v) { v.slots.at(2).is_const = false; }); }, "incompatible");
    rejects([&] { change_view("Composite::vtable", [](auto &v) { v.slots.at(5).name = "Reset"; }); }, "duplicate");
    const auto sparse = change_view("Composite::vtable_as_Secondary", [](auto &v) {
        v.parent.clear();
        v.slots.emplace(17, VTableSlot{"Sparse", "void", {}, false});
    });
    check(sparse.vtables.at("Composite::vtable_as_Secondary").slots.size() == 1, "independent secondary layout");
    auto derive = [&](std::string_view rules) { return generate_cpp(build_model(hierarchy, parse(rules))); };
    rejects([&] { derive(""); }, "missing secondary base");
    rejects([&] { derive("layout Composite { base(Root) = 8; }"); }, "not a direct base");
    rejects([&] { derive("layout Composite { base(Primary) = 4; }"); }, "invalid base offset");
    rejects([&] { derive("layout Composite { base(Secondary) = 4; base(Secondary) = 8; }"); }, "duplicate base");
    const std::string primary_layout = "layout Root { size = 8; align = 4; id = 0; } layout Primary { size = 8; align = 4; } ";
    const auto sized = primary_layout + "layout Secondary { size = 8; align = 4; } ";
    rejects([&] { derive("layout Root { id = 0; } layout Composite { base(Secondary) = 8; }"); }, "Primary: Root");
    rejects([&] { derive(primary_layout + "layout Composite { base(Secondary) = 8; }"); }, "Composite: Secondary");
    rejects([&] { derive(sized + "layout Composite { base(Secondary) = 9; }"); }, "misaligned base");
    rejects([&] { derive(sized + "layout Composite { base(Secondary) = 4; }"); }, "overlapping base");
    rejects([&] { derive(sized + "layout Composite { base(Secondary) = 8; value = 12; }"); }, "overlapping field");
    const auto sized_header = derive(sized + "layout Composite { base(Secondary) = 8; }").declarations;
    check(sized_header.find("class alignas(4) Secondary") != sized_header.npos &&
          sized_header.find("sdk_tail[8]") != sized_header.npos && sized_header.find("sdk_base_anchor") == sized_header.npos,
          "opaque secondary base has its full declared storage");
    check(sized_header != derive(sized + "layout Composite { base(Secondary) = 16; }").declarations,
          "secondary offset is part of ABI");
    auto embed = [&](std::string_view rules) {
        return generate_cpp(build_model({{Kind::Record, {}, "Storage"}, {Kind::Field, "Storage", "id", "int"},
                                         {Kind::Record, {}, "Parent"}, {Kind::Field, "Parent", "element", "Storage"}},
                                        parse(rules)));
    };
    rejects([&] { embed("layout Storage { id = 0; } layout Parent { element = 0; }"); }, "view field requires size and align");
    rejects([&] { embed("layout Storage { size = 8; }"); }, "both size and align");
    rejects([&] { embed("layout Storage { size = 12; align = 8; }"); }, "multiple of align");
    rejects([&] { embed("layout Storage { size = 8; align = 2; id = 0; }"); }, "alignment too small");
    rejects([&] { embed("layout Storage { size = 8; align = 4; id = 8; }"); }, "size too small");
    rejects([&] { embed("layout Storage { size = 8; align = 8; } layout Parent { element = 4; }"); }, "misaligned field");
    check(embed("layout Storage { size = 16; align = 8; } layout Parent { element = 8; }").declarations.find(
              "sizeof(Parent) == 24") != std::string::npos, "embedded view uses full extent");
    auto native_derived = hierarchy;
    for (auto &d: native_derived)
        if (d.kind == Kind::Record && d.name == "Primary") d.complete = true;
    rejects([&] { generate_cpp(build_model(native_derived, parse(sized + "layout Composite { base(Secondary) = 8; }"))); },
            "complete class requires complete base");
    for (auto &d: hierarchy)
        if (d.kind == Kind::Record && d.name == "Root") d.bases = {{"Primary", {}}};
    rejects([&] { derive("layout Composite { base(Secondary) = 8; }"); }, "recursive");
    auto globals = import_broma(fixtures / "product/Data.bro");
    rejects([&] { build_model(globals, parse("bind current = resolve(Table).address_point();")); }, "vtable locator");
    auto generated_rule = [&](const std::string &suffix) {
        return generate_cpp(build_model(globals, parse_bindings(
            "bind Simulation::vtable = symbol(\"table\")" + suffix + "; bind current = symbol(\"table\");",
            "test.bro", "android64")));
    };
    const auto automatic = generated_rule("");
    const auto explicit_point = generated_rule(".as_address_point()");
    check(automatic.bindings == generated_rule(".offset(16)").bindings &&
          automatic.bindings != explicit_point.bindings && explicit_point.bindings.find("Offset{") == std::string::npos &&
          automatic.declarations == explicit_point.declarations && automatic.imports == explicit_point.imports,
          "normalize only vtable rules without changing the contract");
    auto data = build_model(globals, import_bindings(fixtures / "product/Data.win.bro", "win"));
    check(data.lookup("Tick()").sources.front().line == 9, "mixed declaration line numbers");
    check(data.lookup("current").signature.type == "Simulation*", "global pointer");
    check(data.lookup("FieldView::owner").signature.dynamic_field, "dynamic member");
    rejects([&] { build_model(globals, parse("layout FieldView { owner = 4; }")); }, "static field");
    rejects([&] { build_model(globals, parse("bind FieldView::owner = symbol(\"owner\");")); }, "final map");
    rejects([&] { build_model(globals, parse("bind current = offset(8);")); }, "dynamic field");
    rejects([&] { parse("layout FieldView { serial = -1; }"); }, "negative field");
    rejects([&] { generate_cpp(build_model(globals, parse("layout FieldView { serial = 2; }"))); }, "misaligned");
    rejects([&] { generate_cpp(build_model(globals, parse("layout FieldView { samples = 0; serial = 4; }"))); }, "overlapping");
    const auto fixed = generate_cpp(build_model(globals, parse("bind FieldView::owner = offset(8);")));
    const auto resolved = generate_cpp(build_model(globals, parse("bind FieldView::owner = resolve(Owner);")));
    check(fixed.declarations == resolved.declarations && fixed.imports == resolved.imports &&
          fixed.bindings != resolved.bindings, "dynamic binding knowledge is outside the ABI");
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
    const auto &bases = classes.lookup("Derive").sources.front().bases;
    check(bases.size() == 2 && bases.front().name == "Test" && bases.front().applies("win") &&
          !bases.front().applies("android64") && bases.back().applies("android64"), "platform-specific bases");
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
