#include "DstBindings.hpp"
#include "DstImports.hpp"

#include <fstream>
#include <iostream>
#include <sstream>
#include <type_traits>

#ifdef CHECK_ANDROID_TYPES
#include "ClangImport.hpp"
#endif

using namespace native_sdk;

static_assert(std::is_convertible_v<dst::cConsoleInput *, dst::cStreamInput *>);
static_assert(sizeof(dst::cStreamInput) == 0x120 && alignof(dst::cStreamInput) == 8);
static_assert(sizeof(dst::cGameBase) == 0xb8 && alignof(dst::cGameBase) == 8);
static_assert(sizeof(dst::cGameEventListener) == 0x20 && alignof(dst::cGameEventListener) == 8);
static_assert(sizeof(dst::NdkTreeHead) == 0x18 && alignof(dst::NdkTreeHead) == 8);
static_assert(sizeof(dst::btMotionState) == 8 && alignof(dst::btMotionState) == 8);
static_assert(!std::is_default_constructible_v<dst::btMotionState>);
static_assert(offsetof(dst::cConsoleInput, pNetworkManager) == 0x118);
static_assert(offsetof(dst::cStreamInput, pNetworkManager) == 0x118);
static_assert(offsetof(dst::cNetworkManager, pGame) == 0x2a8);
static_assert(std::is_convertible_v<dst::cGame *, dst::cGameBase *>);
static_assert(std::is_convertible_v<dst::cGame *, dst::cGameEventListener *>);
static_assert(offsetof(dst::cGameBase, nGameIndex) == 0x70);
static_assert(offsetof(dst::cGameEventListener, listeners) == 8);
static_assert(sizeof(dst::cGame) == 0xd8);
static_assert(offsetof(dst::cConsoleInputVTable, Main) == 0x10);

using Symbols = std::map<std::string, std::string>;

#ifdef CHECK_ANDROID_TYPES
static Symbols reference_symbols(const std::filesystem::path &path, const Symbols &bindings) {
    std::ifstream header(path);
    std::vector<std::string> lines(1);
    for (std::string line; std::getline(header, line);) lines.push_back(line);
    if (!header.eof()) throw std::runtime_error("cannot read reference header");

    // Clang owns declaration parsing. Only the trailing symbol annotation is fixture-specific.
    Symbols expected;
    std::size_t unknown = 0;
    const auto unit = import_android_header(path);
    for (const auto &decl: unit.declarations) {
        if (decl.kind != Kind::Function) continue;
        const auto key = symbol_key(decl);
        if (!bindings.contains(key)) continue;
        const auto &line = lines.at(decl.line);
        const auto comment = line.find("//");
        if (comment == std::string::npos) throw std::runtime_error("missing symbol annotation: " + key);
        std::istringstream annotation(line.substr(comment + 2));
        std::string symbol;
        annotation >> symbol;
        if (!symbol.starts_with("_Z") || !expected.emplace(key, symbol).second)
            throw std::runtime_error("invalid or duplicate symbol annotation: " + key);
        if (decl.type == "auto" || decl.type == "__ret") ++unknown;
    }
    std::cout << "reference declarations=" << expected.size() << " unknown returns=" << unknown << '\n';
    return expected;
}

static void verify(const Symbols &bindings, const Symbols &expected) {
    for (const auto &[key, name]: bindings) {
        auto it = expected.find(key);
        if (it == expected.end()) throw std::runtime_error("no reference declaration: " + key);
        if (it->second != name)
            throw std::runtime_error(key + ": expected " + it->second + ", got " + name);
    }
}
#endif

int main(int argc, char **argv) try {
    if (argc != 2) throw std::runtime_error("expected reference header");
    const auto &table = generated::symbols();
    const auto &console = table.at("cConsoleInput::vtable").rules.at("android64");
    const auto &locator = std::get<Locator>(console.implementation);
    if (std::get<SymbolName>(locator.origin).name != "_ZTV13cConsoleInput" || locator.steps.size() != 1 ||
        std::get<Offset>(locator.steps.front()).value + offsetof(dst::cConsoleInputVTable, Main) != 0x20)
        throw std::runtime_error("incorrect Main slot relative to _ZTV");
    Symbols bindings;
    for (const auto &[key, entry]: table) {
        if (entry.signature.kind != Kind::Function || entry.host_only) continue;
        if (!entry.rules.contains("android64")) throw std::runtime_error("unbound: " + key);
        const auto &rule = entry.rules.at("android64");
        const auto *locator = std::get_if<Locator>(&rule.implementation);
        const auto *symbol = locator ? std::get_if<SymbolName>(&locator->origin) : nullptr;
        if (!symbol || !symbol->name.starts_with("_Z") || rule.target != key || rule.platform != "android64")
            throw std::runtime_error("invalid Android binding: " + key);
        bindings.emplace(key, symbol->name);
    }
    if (bindings.size() < 127) throw std::runtime_error("incomplete Android contract");
    for (const auto &entry: generated::imports) {
        if (table.at(std::string(entry.key)).link_name != entry.link_name || entry.link_name.empty())
            throw std::runtime_error("invalid SDK import: " + std::string(entry.key));
    }
#ifdef CHECK_ANDROID_TYPES
    static_assert(generated::target_triple == "aarch64-linux-android21");
    const auto expected = reference_symbols(argv[1], bindings);
    verify(bindings, expected);
    std::swap(bindings.at("btRigidBody::setDamping(float,float)"), bindings.at("btRigidBody::applyGravity()"));
    try {
        verify(bindings, expected);
    } catch (const std::runtime_error &) {
        return 0;
    }
    throw std::runtime_error("swapped native symbols were accepted");
#else
    std::ifstream header(argv[1]);
    std::set<std::string> annotations;
    for (std::string line; std::getline(header, line);) {
        const auto comment = line.find("// _Z");
        if (comment == std::string::npos) continue;
        std::istringstream annotation(line.substr(comment + 2));
        std::string name;
        annotation >> name;
        annotations.insert(name);
    }
    for (const auto &[key, name]: bindings)
        if (!annotations.contains(name)) throw std::runtime_error("missing reference symbol: " + key);
    std::cout << "Generic metadata only; Clang reference checks disabled\n";
#endif
} catch (const std::exception &error) {
    std::cerr << error.what() << '\n';
    return 1;
}
