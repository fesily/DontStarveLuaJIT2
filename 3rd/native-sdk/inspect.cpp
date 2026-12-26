#include "SdkIR.hpp"
#include "CppGenerator.hpp"
#ifdef DST_SDK_CLANG
#include "ClangTarget.hpp"
#endif

#include <fstream>
#include <iostream>
#include <iterator>
#include <string_view>
#include <utility>

namespace {
    using namespace native_sdk;

    void print_bindings(const std::map<std::string, std::ptrdiff_t> &bindings) {
        if (bindings.empty()) std::cout << "  [unbound]";
        for (const auto &[platform, offset]: bindings) {
            std::cout << "  " << platform << '=';
            if (offset == -2) std::cout << "inline";
            else
                std::cout << "0x" << std::hex << offset << std::dec;
        }
    }

    void print_symbol(const std::string &key, const Symbol &symbol) {
        const auto &sig = symbol.signature;
        if (sig.kind == Kind::Alias) std::cout << "using ";
        if (sig.kind == Kind::Record) std::cout << (symbol.sources.front().complete ? "complete class " : "class ");
        if (sig.kind == Kind::Value) std::cout << "value ";
        if (sig.kind == Kind::Enum) std::cout << "enum class ";
        if (sig.address_only) std::cout << (sig.kind == Kind::Function ? "address function " : "address data ");
        else if (sig.kind == Kind::Global && !sig.is_static) std::cout << "global ";
        if (sig.dynamic_field) std::cout << "dynamic ";
        if (sig.is_static) std::cout << "static ";
        if (sig.is_virtual) std::cout << "virtual ";
        if (sig.kind != Kind::Record && sig.kind != Kind::Alias && sig.kind != Kind::Value &&
            sig.kind != Kind::Enum && !sig.type.empty()) std::cout << sig.type << ' ';
        std::cout << key;
        if (sig.kind == Kind::Enum) std::cout << " : " << sig.type;
        if (sig.kind == Kind::Alias) std::cout << " = " << alias_spelling(sig);
        if (sig.address_only) std::cout << " as " << symbol.sources.front().address_alias;
        bool first = true;
        for (const auto &base: symbol.sources.front().bases) {
            std::cout << (first ? " : " : ", ");
            for (const auto &platform: base.platforms) std::cout << platform << ' ';
            std::cout << base.name;
            first = false;
        }
        if (sig.array_count) std::cout << '[' << sig.array_count << ']';
        if (symbol.abi_entries.empty() && sig.kind != Kind::Alias && sig.kind != Kind::Record && sig.kind != Kind::Field &&
            sig.kind != Kind::Value && sig.kind != Kind::Enum &&
            (symbol.rules.empty() || !symbol.bindings.empty()))
            print_bindings(symbol.bindings);
        std::cout << '\n';
        for (const auto &d: symbol.sources) std::cout << "  " << d.source << ':' << d.line << '\n';
        for (const auto &[name, number]: symbol.sources.front().enumerators) std::cout << "  " << name << " = " << number << '\n';
        for (const auto &[variant, entry]: symbol.abi_entries) std::cout << "  entry " << entry << '\n';
        for (const auto &[platform, rule]: symbol.rules)
            std::cout << "  " << platform << " = " << describe(rule) << "  " << rule.source << ':' << rule.line << '\n';
    }
}// namespace

int main(int argc, char **argv) try {
    std::string query, triple, extension;
    Product product;
    bool has_product = false;
    std::filesystem::path extension_header, declaration_header;
    std::map<std::string, std::filesystem::path> member_headers;
    std::filesystem::path output;
    constexpr auto usage = "Usage: native-sdk --extension NAMESPACE FILE.hpp --target TRIPLE --emit-cpp DIR | "
                           "native-sdk [--lookup NAME_OR_KEY | --emit-cpp DIR [--target TRIPLE] [--product NAME NS ABI] "
                           "[--cpp-declarations FILE.hpp] [--cpp-members CLASS FILE.inc]...] "
                           "[--bind PLATFORM RULES.bro]... FILE.bro ...";
    std::vector<Declaration> input;
    std::vector<BindingRule> rules;
    std::set<std::string> platforms;
    bool declarations = false;
    for (int i = 1; i < argc; ++i) {
        std::string_view arg(argv[i]);
        if (arg == "--extension" && i + 2 < argc && extension.empty()) {
            extension = argv[++i];
            extension_header = argv[++i];
            if (extension.empty() || extension_header.empty()) throw std::runtime_error(usage);
        } else if (arg == "--cpp-declarations" && i + 1 < argc && declaration_header.empty()) {
            declaration_header = argv[++i];
            if (declaration_header.empty()) throw std::runtime_error(usage);
        } else if (arg == "--cpp-members" && i + 2 < argc) {
            const auto owner = parse_type(argv[++i]);
            if (owner.base.empty() || owner.base_const || !owner.layers.empty() || owner.array_count)
                throw std::runtime_error("expected class name for --cpp-members");
            if (!member_headers.emplace(owner.base, argv[++i]).second)
                throw std::runtime_error("duplicate --cpp-members class: " + owner.base);
        } else if (arg == "--product" && i + 3 < argc && !has_product) {
            product = {argv[i + 1], argv[i + 2], argv[i + 3]};
            has_product = true;
            i += 3;
        } else if (arg == "--target" && i + 1 < argc && triple.empty()) {
            triple = argv[++i];
            if (triple.empty() || triple.starts_with('-')) throw std::runtime_error(usage);
        } else if (arg == "--bind" && i + 2 < argc) {
            platforms.insert(argv[i + 1]);
            auto batch = import_bindings(argv[i + 2], argv[i + 1]);
            std::move(batch.begin(), batch.end(), std::back_inserter(rules));
            i += 2;
        } else if (arg == "--emit-cpp" && i + 1 < argc && output.empty() && query.empty()) {
            output = argv[++i];
        } else if (arg == "--lookup" && i + 1 < argc && output.empty()) {
            query = argv[++i];
        } else if (arg.starts_with("-")) {
            throw std::runtime_error(usage);
        } else {
            auto batch = import_broma(argv[i]);
            std::move(batch.begin(), batch.end(), std::back_inserter(input));
            declarations = true;
        }
    }
    if (!triple.empty() && output.empty()) throw std::runtime_error(usage);
    if (!member_headers.empty() && (triple.empty() || !extension.empty()))
        throw std::runtime_error("--cpp-members requires --target and SDK generation");
    if ((has_product || !declaration_header.empty()) && (output.empty() || !extension.empty())) throw std::runtime_error(usage);
    if (!extension.empty() && (triple.empty() || declarations || !rules.empty() || !query.empty()))
        throw std::runtime_error(usage);
    if (extension.empty() && !declarations) throw std::runtime_error(usage);
    const auto model = build_model(std::move(input), std::move(rules));
    for (const auto &[key, sources]: model.conflicts) {
        std::cout << "conflict: " << key << '\n';
        for (const auto &d: sources) {
            std::cout << "  " << d.source << ':' << d.line << "  " << d.type;
            print_bindings(d.binds);
            std::cout << '\n';
        }
    }
    if (!output.empty()) {
        CppDeclarations manual;
        auto read_header = [](const std::filesystem::path &path) {
            std::ifstream file(path, std::ios::binary);
            if (!file) throw std::runtime_error("cannot read " + path.string());
            std::string source{std::istreambuf_iterator<char>(file), {}};
            if (source.empty()) throw std::runtime_error("empty declaration header: " + path.string());
            return source;
        };
        if (!declaration_header.empty()) manual.source = read_header(declaration_header);
        const auto tables = triple.empty() && platforms.size() == 1 ? vtable_backend(*platforms.begin()) : VTableBackend{};
#ifdef DST_SDK_CLANG
        const TargetBackend target{triple, clang_link_names};
        const auto headers = [&] {
            std::map<std::string, std::string> members;
            for (const auto &[owner, path]: member_headers) members.emplace(owner, read_header(path));
            if ((!manual.source.empty() || !members.empty()) && !triple.empty())
                manual.index = clang_declaration_index(triple, product, manual.source, members);
            if (extension.empty()) return generate_cpp(model, triple.empty() ? nullptr : &target, product, tables, manual);
            std::ifstream input(extension_header, std::ios::binary);
            if (!input) throw std::runtime_error("cannot read " + extension_header.string());
            const std::string source{std::istreambuf_iterator<char>(input), {}};
            return clang_extension(extension, triple, source);
        }();
#else
        if (!triple.empty()) throw std::runtime_error("--target requires DST_SDK_CLANG_ROOT");
        const auto headers = generate_cpp(model, nullptr, product, tables, manual);
#endif
        std::filesystem::create_directories(output);
        const auto prefix = extension.empty() ? "Dst" : extension;
        std::map<std::string, const std::string *> files{{extension.empty() ? "DstSdk.hpp" : extension + ".hpp", &headers.declarations},
                                                         {prefix + "Imports.hpp", &headers.imports}};
        if (!headers.bindings.empty()) files.emplace(prefix + "Bindings.hpp", &headers.bindings);
        if (!headers.windows_def.empty())
            files.emplace((extension.empty() ? product.name : extension) + ".def", &headers.windows_def);
        for (const auto &[name, text]: files) {
            const auto path = output / name;
            if (std::filesystem::is_symlink(path)) throw std::runtime_error("refusing output symlink: " + path.string());
            if (!std::filesystem::exists(path)) continue;
            if (!std::filesystem::is_regular_file(path)) throw std::runtime_error("invalid output: " + path.string());
            std::ifstream existing(path);
            std::string first_line;
            const auto marker = name.ends_with(".def") ? "; Generated by dst-sdk." : "// Generated by dst-sdk.";
            if (std::getline(existing, first_line) && first_line.starts_with(marker)) continue;
            // The first accessor generator put the include guard above its ownership marker.
            if (!extension.empty() && name == extension + ".hpp" && first_line == "#pragma once" &&
                std::getline(existing, first_line) && first_line == "// Generated by dst-sdk. Extension contract: " + extension)
                continue;
            throw std::runtime_error("refusing to overwrite non-generated file: " + path.string());
        }
        for (const auto &[name, text]: files) {
            const auto path = output / name;
            std::ofstream file(path, std::ios::binary);
            file << *text;
            file.close();
            if (!file) throw std::runtime_error("cannot write " + path.string());
            std::cout << path.string() << '\n';
        }
        return 0;
    }
    const auto *selected = query.empty() || model.vtables.contains(query) ? nullptr : &model.lookup(query);
    for (const auto &[key, symbol]: model.symbols) {
        if (!query.empty() && key != query && selected != &symbol) continue;
        print_symbol(key, symbol);
        if (auto it = model.value_constraints.find(key); it != model.value_constraints.end())
            for (const auto &[platform, rules]: it->second)
                for (const auto &[name, rule]: rules)
                    std::cout << "  " << platform << " " << name << " = " << std::get<StaticFieldOffset>(rule.implementation).value << '\n';
        if (!query.empty() && symbol.signature.kind == Kind::Value)
            for (const auto &name: symbol.sources.front().members) {
                const auto field = key + "::" + name;
                print_symbol(field, model.lookup(field));
            }
        if (auto it = model.base_offsets.find(key); it != model.base_offsets.end())
            for (const auto &[platform, rules]: it->second)
                for (const auto &[base, rule]: rules)
                    std::cout << "  " << platform << " " << describe(rule) << "  " << rule.source << ':' << rule.line << '\n';
    }
    for (const auto &[key, view]: model.vtables) {
        if (!query.empty() && query != key) continue;
        std::cout << "vtable " << view.owner;
        if (view.subobject != view.owner) std::cout << " as " << view.subobject;
        if (!view.parent.empty()) std::cout << " : " << view.parent;
        std::cout << '\n';
        for (const auto &[index, slot]: view.slots) {
            if (slot.is_destructor) {
                std::cout << "  [" << index << "] ~" << view.owner << "()\n";
                continue;
            }
            std::cout << "  [" << index << "] " << slot.type << ' ' << slot.name << '(';
            for (std::size_t i = 0; i < slot.parameters.size(); ++i)
                std::cout << (i ? ", " : "") << slot.parameters[i];
            std::cout << (slot.is_const ? ") const" : ")") << '\n';
        }
    }
    return model.conflicts.empty() ? 0 : 1;
} catch (const std::exception &error) {
    std::cerr << error.what() << '\n';
    return 1;
}
