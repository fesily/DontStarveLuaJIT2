#include "ClangAnalysis.hpp"
#include "ClangTarget.hpp"

#include <stdexcept>

using namespace native_sdk;

static void check(bool ok, const char *message) {
    if (!ok) throw std::runtime_error(message);
}

int main() {
    using Kind = CppDeclaration::Kind;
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
}
