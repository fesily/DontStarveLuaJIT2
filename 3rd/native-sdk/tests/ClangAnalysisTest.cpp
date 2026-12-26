#include "ClangAnalysis.hpp"
#include "ClangTarget.hpp"

#include <stdexcept>

using namespace native_sdk;

static void check(bool ok, const char *message) {
    if (!ok) throw std::runtime_error(message);
}

int main() {
    using Kind = CppDeclaration::Kind;
    const auto windows_layout = analyze_cpp("x86_64-pc-windows-msvc", R"(
#undef _CRT_USE_BUILTIN_OFFSETOF
#include <stddef.h>
struct HeaderLayout { int first; int second; };
static_assert(offsetof(HeaderLayout, second) == 4);
)", "WindowsLayout.hpp");
    check(!windows_layout.has_errors(), "MSVC offsetof layout check with UCRT stddef.h");
    const std::string triple = "aarch64-linux-android21";
    const std::string source = R"(
namespace game {
    class World;
    struct Sim {
        struct Data;
        World* Get();
        void Tick(int);
        void Tick(float);
    };
    class World {};
    using Id = unsigned;
    enum class Mode : int;
    template<class T> class Box;
    template<> class Box<int> { int value; };
    template<class T> using Ptr = T*;
    template<class T> int compare(T, T);
    template<class, auto> class Map;
    using Index = Map<World*, &compare<World*>>;
}
void game::Sim::Tick(int) { int local = 0; }
)";
    const auto clean = analyze_cpp(triple, source, "Manual.hpp");
    check(!clean.has_errors(), "valid manual header");
    const auto &index = clean.declarations;
    const auto &world = index.at("game::World");
    check(world.size() == 2 && !world.front().definition && world.back().definition, "forward and definition");
    check(world.front().location.file == "Manual.hpp" && world.front().location.offset == source.find("World"),
          "source location");
    check(index.at("game::Sim::Tick").size() == 3 && index.at("game::Sim::Tick").back().definition &&
          !index.contains("game::Sim::Tick::local"), "overloads and out-of-line definition");
    check(index.at("game::Sim::Data").front().kind == Kind::Record && index.at("game::Id").front().kind == Kind::Alias &&
          index.at("game::Mode").front().kind == Kind::Enum && index.at("game::Ptr").front().kind == Kind::AliasTemplate &&
          index.at("game::compare").front().kind == Kind::FunctionTemplate, "declaration kinds");
    check(index.at("game::Box").size() == 1 && index.at("game::Box").front().kind == Kind::ClassTemplate &&
          index.at("game::Box<int>::value").front().kind == Kind::Field, "specialization scope");

    const std::string broken = "struct Sim {\n  Missing* Get();\n  int Tick();\n};\nstruct Later {};";
    const auto recovered = analyze_cpp(triple, broken);
    check(recovered.has_errors() && recovered.diagnostics.front().location.offset == broken.find("Missing") &&
          recovered.diagnostics.front().location.line == 2 && recovered.diagnostics.front().location.column == 3 &&
          !recovered.diagnostics.front().message.empty(), "unknown type diagnostic");
    check(recovered.declarations.at("Sim::Get").front().invalid && !recovered.declarations.at("Sim::Tick").front().invalid &&
          recovered.declarations.contains("Later"), "recovery must preserve later declarations");
    try {
        clang_link_names(triple, broken, {});
        return 1;
    } catch (const std::runtime_error &) {}
    check(!analyze_cpp(triple, "class Missing;\n" + broken).has_errors(), "manual forward declaration");

    const auto incomplete = analyze_cpp(triple, "struct Data; struct Sim { Data data; };");
    check(incomplete.has_errors() && !incomplete.diagnostics.front().notes.empty() &&
          incomplete.diagnostics.front().notes.front().severity == CppDiagnostic::Severity::Note, "forward declaration note");
    const std::string missing_semi = "struct Sample { int value; }";
    const auto syntax = analyze_cpp(triple, missing_semi);
    check(syntax.has_errors() && !syntax.diagnostics.front().fixes.empty(), "missing semicolon fix");
    const auto &fix = syntax.diagnostics.front().fixes.front();
    check(fix.replacement == ";" && fix.range.begin.offset == missing_semi.size() &&
          fix.range.end.offset == fix.range.begin.offset, "zero-length insertion range");

    const Product product{"TestSDK", "game", "3"};
    const TargetBackend target{triple, clang_link_names};
    const auto generate = [&](const Model &model, const std::string &fragment) {
        return generate_cpp(model, &target, product, {}, {fragment, clang_declaration_index(triple, product, fragment)});
    };
    const auto model = build_model({{native_sdk::Kind::Record, {}, "Box<3>"},
                                    {native_sdk::Kind::Record, {}, "List<Item>"},
                                    {native_sdk::Kind::Record, {}, "World"}});
    const auto mixed = generate(model, R"(
namespace detail { template<int> class List; }
using Item = unsigned;
using Handle = World*;
template<int> class Box;
)").declarations;
    check(mixed.find("template<class> class List;") < mixed.find("using Item") &&
          mixed.find("class World;") < mixed.find("using Handle") &&
          mixed.find("class Item;") == std::string::npos &&
          mixed.find("template<class> class Box;") == std::string::npos &&
          mixed.find("template<int> class Box;") < mixed.find("template<> class Box<3>"), "selective declaration merge");
    try {
        generate(model, "class Box;");
        return 1;
    } catch (const std::runtime_error &e) {
        check(std::string(e.what()).find("conflicting manual declaration: Box") != std::string::npos, "record/template conflict");
    }
    try {
        generate(model, "template<int> class Box; using Bad = Missing;");
        return 1;
    } catch (const std::runtime_error &e) {
        check(std::string(e.what()).find("Missing") != std::string::npos, "strict validation after recovery");
    }

    using K = native_sdk::Kind;
    const auto imports = build_model({{K::Record, {}, "Manager"},
                                      {K::Function, "Manager", "Get<Road>", "Road*"},
                                      {K::Function, "Manager", "Get<City>", "City*"},
                                      {K::Function, "Manager", "Tick", "int", {"float"}, true},
                                      {K::Function, "Manager", "Reset", "void", {}, false, true},
                                      {K::Global, "Manager", "count", "int", {}, false, true},
                                      {K::Function, {}, "Read<int>", "int", {"int"}}});
    const auto reused = generate(imports, R"(
class Road;
struct Manager {
    template<class T> T* Get();
    int Tick(float) const;
    int Tick(int) const;
    static void Reset();
    static int count;
};
template<> Road* Manager::Get<Road>();
template<class T> T Read(T);
)");
    const auto &header = reused.declarations;
    check(header.find("Manager final") == header.npos && header.find("Get_Road") == header.npos &&
          header.find("Manager::Get<Road>") != header.npos &&
          header.find("Manager::Get<Road>") == header.rfind("Manager::Get<Road>") &&
          header.find("template<> City* Manager::Get<City>();") != header.npos &&
          header.find("template<> int Read<int>(int);") != header.npos &&
          header.find("sdk_import_checks") == header.npos, "reuse definitions and only add missing specializations");
    check(reused.imports.find("4TickEf") != header.npos && reused.imports.find("4TickEi") == header.npos &&
          reused.imports.find("3GetI") != header.npos, "target compiler selected original template and exact overload");
    const auto tick = build_model({{K::Record, {}, "Manager"}, {K::Function, "Manager", "Tick", "int", {"float"}, true}});
    check(generate(tick, "class Manager;").declarations.find("class Manager final") != header.npos,
          "forward declarations do not own definitions");
    auto reject = [&](const Model &contract, const char *fragment) {
        try {
            generate(contract, fragment);
        } catch (const std::runtime_error &) { return; }
        throw std::runtime_error(std::string("accepted incompatible manual declaration: ") + fragment);
    };
    reject(tick, "struct Manager {};");
    reject(tick, "struct Manager { float Tick(float) const; };");
    reject(tick, "struct Manager { int Tick(float); };");
    reject(tick, "struct Manager { static int Tick(float); };");
    reject(tick, "struct Manager { int Tick(float) const { return 0; } };");
    reject(tick, "struct Base { int Tick(float) const; }; struct Manager : Base {};");
    Declaration entries{K::Field, "Manager", "entries", "int"};
    entries.array_count = 2;
    const auto fields = build_model({{K::Record, {}, "Manager"}, entries, {K::Field, "Manager", "id", "int"}},
        parse_bindings("layout Manager { entries = 4; id = 12; }", "test.bro", "android64"));
    generate(fields, "struct Manager { int prefix, entries[2], id, extra; };");
    reject(fields, "struct Manager { int entries[2], id; };");
    reject(fields, "struct Manager { int prefix, entries[2]; float id; };");
    reject(fields, "struct Manager { int prefix, entries[1], extra, id; };");
    reject(fields, "struct Manager { int prefix, entries[2]; static int id; };");
    Declaration derived{K::Record, {}, "Manager"};
    derived.bases = {{"First", {}}, {"Second", {}}};
    const auto inheritance = build_model({{K::Record, {}, "First"}, {K::Record, {}, "Second"}, derived},
        parse_bindings("layout Manager { base(Second) = 4; }", "test.bro", "android64"));
    generate(inheritance, "struct First { int x; }; struct Second { int y; }; struct Manager : First, Second {};");
    reject(inheritance, "struct First { int x[2]; }; struct Second { int y; }; struct Manager : First, Second {};");
    reject(inheritance, "struct First { int x; }; struct Second { int y; };");
    const auto get = build_model({{K::Record, {}, "Manager"}, {K::Function, "Manager", "Get<Road>", "Road*"}});
    reject(get, "struct Manager { template<class T> int Get(); };");
    reject(get, "struct Manager { Road* Get_Road(); };");
    const auto partial = build_model({{K::Record, {}, "Manager"}, {K::Field, "Manager", "id", "int"},
                                      {K::Function, "Manager", "Get<Road>", "Road*"},
                                      {K::Function, "Manager", "Other<int>", "int"},
                                      {K::Function, "Manager", "Tick", "void"}},
                                     parse_bindings("layout Manager { id = 8; }", "test.bro", "android64"));
    auto with_members = [&](std::string owner, std::string body, std::string source = {}) {
        auto index = clang_declaration_index(triple, product, source, {{owner, body}});
        return generate_cpp(partial, &target, product, {}, {source, index});
    };
    const std::string primary = "template<class T> T* Get();";
    const auto projected = with_members("Manager", primary).declarations;
    check(projected.find("class Manager final") != header.npos && projected.find("offsetof(Manager, id) == 8") != header.npos &&
          projected.find(primary) != header.npos && projected.find("template<> Road* Manager::Get<Road>();") != header.npos &&
          projected.find("Get_Road") == header.npos && projected.find("Other_int(") != header.npos &&
          projected.find("Tick(") != header.npos, "member template fragment preserves generated layout and other imports");
    auto reject_members = [&](std::string owner, std::string body, std::string source = {}) {
        try {
            with_members(owner, body, source);
        } catch (const std::runtime_error &) { return; }
        throw std::runtime_error("accepted invalid member fragment: " + body);
    };
    reject_members("Unknown", primary);
    reject_members("Manager", primary, "struct Manager { int pad[2], id; };");
    reject_members("Manager", "template<class T> int Get();");
    reject_members("Manager", "template<class T> T* Get() { return nullptr; }");
    reject_members("Manager", primary + " int extra;");
    reject_members("Manager", "virtual void Update() {}");
    reject_members("Manager", "Manager(int) {}");
    reject_members("Manager", "virtual ~Manager() {}");
    with_members("Manager", "template<class T> T Twice(T t) const { return t + t; }");
    Declaration vec{K::Value, {}, "Vector2<float>"};
    vec.namespace_prefix = "KleiMath::";
    vec.members = {"x", "y"};
    const std::string vector_name = "KleiMath::Vector2<float>";
    const auto vectors = build_model({vec, {K::Field, vector_name, "x", "float"}, {K::Field, vector_name, "y", "float"}});
    const auto constants = clang_declaration_index(triple, product, "", {{vector_name, R"(
        static const Vector2<float> Zero = {0.f, /* } */ 0.f};
        static const Vector2<float> One = {float{1}, float{1}};
        static constexpr int Dimensions = 2;
        float LengthSquared() const { return x * x + y * y; }
    )"}});
    const auto local = generate_cpp(vectors, &target, product, {}, {"", constants});
    check(local.declarations.find("static const Vector2<float> Zero;") != header.npos &&
          local.declarations.find("inline const KleiMath::Vector2<float> KleiMath::Vector2<float>::One = {float{1}, float{1}};") != header.npos &&
          local.imports.find("Zero") == header.npos && local.bindings.find("Zero") == header.npos,
          "self constants are defined once outside the specialization without imports");
    Declaration hash{K::Record, {}, "Hash"};
    const Declaration copy{K::Function, {}, "Copy", "Hash", {"Hash"}};
    const auto handwritten = "struct Hash { unsigned id; Hash(const Hash& other) : id(other.id) {} };";
    reject(build_model({hash, copy}), handwritten);
    hash.complete = true;
    const auto local_hash = clang_declaration_index(triple, product, "", {{"Hash", "Hash(int) {} ~Hash() {}"}});
    generate_cpp(build_model({hash, copy}), &target, product, {}, {"", local_hash});
    const auto by_value = build_model({hash, copy}, parse_bindings("layout Hash { size = 4; align = 4; }", "test.bro", "android64"));
    check(generate(by_value, handwritten).declarations.find("Hash Copy(Hash)") != header.npos, "native by-value signature");
    reject(by_value, "struct Hash { unsigned long long id; };");
    reject(by_value, "struct alignas(1) Hash { char id[4]; };");
    const std::vector<Declaration> lifetime{hash, {K::Constructor, "Hash", "Hash", {}, {"int"}},
                                           {K::Destructor, "Hash", "~Hash"}};
    const auto lifecycle = build_model(lifetime, parse_bindings(R"(
        bind Hash::Hash(int) [C1] = symbol("init");
        bind Hash::~Hash() [D1] = symbol("destroy");
        bind Hash::~Hash() [D2] = symbol("base");
    )", "test.bro", "android64"));
    const auto external = generate(lifecycle, "struct Hash { Hash(float); Hash(int); ~Hash(); };");
    check(external.imports.find("4HashC1Ei") != header.npos && external.imports.find("4HashD1Ev") != header.npos &&
          external.imports.find("4HashD2Ev") != header.npos && external.declarations.find("special_") == header.npos,
          "external special member overloads and variants");
    reject(lifecycle, "struct Hash { Hash(float); ~Hash(); };");
    reject(lifecycle, "struct Hash { Hash(int) {} ~Hash(); };");
    reject(lifecycle, "struct Hash { Hash(int); ~Hash() = default; };");
    const TargetBackend msvc{"x86_64-pc-windows-msvc", clang_link_names};
    const auto windows = generate_cpp(build_model(lifetime, parse_bindings(R"(
        bind Hash::Hash(int) [ctor] = symbol("init");
        bind Hash::~Hash() [dtor] = symbol("destroy");
    )", "test.bro", "win")), &msvc);
    check(windows.imports.find("??0Hash@") != header.npos && windows.imports.find("??1Hash@") != header.npos,
          "MSVC special member imports");
    const auto aliased = build_model({{K::Record, {}, "Manager"}, {K::Function, "Manager", "Get<Road>", "Road*"}},
        parse_bindings("bind Manager::Get<Road>() as Find = symbol(\"road\");", "test.bro", "android64"));
    check(generate(aliased, "struct Manager { Road* Find(); };").imports.find("4FindEv") != header.npos,
          "explicit alias selects manual member");
}
