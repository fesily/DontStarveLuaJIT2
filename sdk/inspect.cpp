#include "SdkIR.hpp"
#include "CppGenerator.hpp"
#include "Knowledge.hpp"
#include "TypeKnowledge.hpp"
#ifdef DST_SDK_CLANG
#include "ClangImport.hpp"
#include "ClangTarget.hpp"
#endif
#ifdef DST_SDK_LAYOUT
#include "ClangLayout.hpp"
#endif

#include <fstream>
#include <iostream>
#include <iterator>
#include <string_view>
#include <utility>

int archive_command(int argc, char **argv);

namespace {
    using namespace dst::sdk;

    void print_layout(const std::string &key, const std::filesystem::path &header) {
#ifdef DST_SDK_LAYOUT
        const auto layouts = import_android_layouts(header);
        auto it = layouts.records.find(key);
        if (it == layouts.records.end()) throw std::runtime_error("no complete layout for " + key);
        const auto &record = it->second;
        std::cout << "android64 compiler layout: " << key << " size=0x" << std::hex << record.size
                  << " align=0x" << record.alignment << std::dec << "  " << record.source.path << ':' << record.source.row << '\n';
        for (const auto &entry: record.offsets) {
            if (entry.bytes) std::cout << "  +0x" << std::hex << *entry.bytes << std::dec;
            else
                std::cout << "  ?";
            if (entry.property == TypeProperty::BaseOffset) std::cout << " base";
            else if (entry.property == TypeProperty::VirtualBaseOffset)
                std::cout << " virtual-base";
            else
                std::cout << " field";
            std::cout << ' ' << entry.name << "  line=" << entry.source.row << '\n';
        }
#else
        throw std::runtime_error("configure DST_SDK_LAYOUT and DST_SDK_CLANG_ROOT to inspect layouts");
#endif
    }

    bool print_types(const std::vector<Declaration> &input, const std::vector<std::filesystem::path> &headers) {
        TypeKnowledge types;
        types.observe(input);
#ifdef DST_SDK_CLANG
        for (const auto &header: headers) {
            const auto unit = import_android_header(header);
            unit.observe(types);
            std::cout << header.string() << " records=" << unit.records.size() << " declarations=" << unit.declarations.size()
                      << " skipped=" << unit.skipped.size() << '\n';
            for (const auto &item: unit.skipped) std::cerr << "skipped: " << item << '\n';
        }
#else
        if (!headers.empty()) throw std::runtime_error("configure DST_SDK_CLANG_ROOT to import Android headers");
#endif
        bool ok = true;
        std::size_t properties = 0, known = 0, shared = 0, conflicts = 0;
        for (const auto &[subject, entry]: types.review()) {
            ++properties;
            if (entry.conflict()) {
                ok = false;
                ++conflicts;
            }
            if (entry.candidates.size() == 1) ++known;
            bool cpp = false, bro = false;
            std::cout << (entry.conflict() ? "conflict" : entry.candidates.empty() ? "unknown"
                                                                                   : "observed")
                      << ": " << subject.key;
            switch (subject.property) {
                case TypeProperty::Field:
                    std::cout << " field";
                    break;
                case TypeProperty::Return:
                    std::cout << " return";
                    break;
                case TypeProperty::Parameter:
                    std::cout << " parameter[" << subject.parameter << ']';
                    break;
                default:
                    throw std::logic_error("unexpected layout in declaration report");
            }
            std::cout << '\n';
            for (const auto &claim: entry.claims) {
                const auto &source = claim.evidence.source;
                const auto *type = std::get_if<Type>(&claim.value);
                if (type) {
                    if (claim.evidence.origin == "clang:android64") cpp = true;
                    else
                        bro = true;
                }
                std::cout << "  " << source.path << ':' << source.row << "  " << (type ? type->spelling() : "?");
                if (!type && !claim.original.empty()) std::cout << " (" << claim.original << ')';
                std::cout << '\n';
            }
            if (cpp && bro && !entry.conflict()) ++shared;
        }
        std::cout << "unique=" << known << '/' << properties << " shared=" << shared << " conflicts=" << conflicts << '\n';
        return ok;
    }

    bool print_knowledge(const Model &model, const Knowledge &knowledge) {
        bool ok = true;
        for (const auto &[scope, claims]: knowledge) {
            std::cout << "build " << scope.platform << ' ' << scope.module_sha256 << '\n';
            std::size_t declared = 0, unique = 0, unmatched = 0, conflicts = 0;
            for (const auto &[key, entry]: review_entries(model, claims)) {
                if (entry.declared) {
                    ++declared;
                    if (entry.candidates.size() == 1) ++unique;
                } else {
                    ++unmatched;
                    std::cout << "unmatched ";
                }
                if (entry.conflict()) {
                    ++conflicts;
                    ok = false;
                    std::cout << "conflict";
                } else {
                    std::cout << (entry.candidates.empty() ? "missing" : "observed");
                }
                std::cout << ": " << key << '\n';
                for (const auto &claim: entry.claims) {
                    const auto &e = claim.evidence;
                    std::cout << "  [0x" << std::hex << claim.rva << ",0x" << claim.end << std::dec << ") "
                              << e.source.path << ":ranges[" << e.source.row << "]";
                    if (!e.origin.empty()) std::cout << " source=" << e.origin;
                    if (!e.tags.empty()) std::cout << " tags=" << e.tags;
                    std::cout << '\n';
                }
            }
            std::cout << "unique=" << unique << '/' << declared << " unmatched=" << unmatched << " conflicts=" << conflicts << '\n';
        }
        return ok;
    }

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
        if (sig.kind == Kind::Record) std::cout << "class ";
        if (sig.is_static) std::cout << "static ";
        if (sig.is_virtual) std::cout << "virtual ";
        if (sig.kind != Kind::Record && !sig.type.empty()) std::cout << sig.type << ' ';
        std::cout << key;
        if (sig.array_count) std::cout << '[' << sig.array_count << ']';
        if (sig.kind != Kind::Record && sig.kind != Kind::Field && (symbol.rules.empty() || !symbol.bindings.empty()))
            print_bindings(symbol.bindings);
        std::cout << '\n';
        for (const auto &d: symbol.sources) std::cout << "  " << d.source << ':' << d.line << '\n';
        for (const auto &[platform, rule]: symbol.rules)
            std::cout << "  " << platform << " = " << describe(rule) << "  " << rule.source << ':' << rule.line << '\n';
    }
}// namespace

int main(int argc, char **argv) try {
    if (argc > 1 && std::string_view(argv[1]) == "--archive") return archive_command(argc, argv);
    std::string query, triple, extension;
    std::filesystem::path extension_header;
    std::filesystem::path output;
    constexpr auto usage = "Usage: dst-sdk --extension NAMESPACE FILE.hpp --target TRIPLE --emit-cpp DIR | dst-sdk --layout CLASS --clang-android64 FILE.hpp | dst-sdk --types [--clang-android64 FILE.hpp]... [FILE.bro ...] | dst-sdk [--lookup NAME_OR_KEY | --emit-cpp DIR [--target TRIPLE] | --knowledge DB.json ...] [--bind PLATFORM RULES.bro]... FILE.bro ...";
    if (argc > 1 && std::string_view(argv[1]) == "--layout") {
        if (argc != 5 || std::string_view(argv[3]) != "--clang-android64") throw std::runtime_error(usage);
        print_layout(argv[2], argv[4]);
        return 0;
    }
    std::vector<std::filesystem::path> headers;
    Knowledge knowledge;
    std::vector<Declaration> input;
    std::vector<BindingRule> rules;
    bool declarations = false;
    bool types = false;
    for (int i = 1; i < argc; ++i) {
        std::string_view arg(argv[i]);
        if (arg == "--types" && !types) {
            types = true;
        } else if (arg == "--extension" && i + 2 < argc && extension.empty()) {
            extension = argv[++i];
            extension_header = argv[++i];
            if (extension.empty() || extension_header.empty()) throw std::runtime_error(usage);
        } else if (arg == "--clang-android64" && i + 1 < argc) {
            headers.emplace_back(argv[++i]);
        } else if (arg == "--target" && i + 1 < argc && triple.empty()) {
            triple = argv[++i];
            if (triple.empty() || triple.starts_with('-')) throw std::runtime_error(usage);
        } else if (arg == "--bind" && i + 2 < argc) {
            auto batch = import_bindings(argv[i + 2], argv[i + 1]);
            std::move(batch.begin(), batch.end(), std::back_inserter(rules));
            i += 2;
        } else if (arg == "--knowledge" && i + 1 < argc && output.empty() && query.empty()) {
            import_symbols(knowledge, argv[++i]);
        } else if (arg == "--emit-cpp" && i + 1 < argc && output.empty() && query.empty() && knowledge.empty()) {
            output = argv[++i];
        } else if (arg == "--lookup" && i + 1 < argc && output.empty() && knowledge.empty()) {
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
    if (!types && !headers.empty()) throw std::runtime_error(usage);
    if (!extension.empty() && (triple.empty() || declarations || types || !rules.empty() || !knowledge.empty() ||
                               !query.empty() || !headers.empty()))
        throw std::runtime_error(usage);
    if (extension.empty() && !declarations && knowledge.empty() && headers.empty()) throw std::runtime_error(usage);
    if (types) {
        if (!query.empty() || !output.empty() || !knowledge.empty() || !rules.empty()) throw std::runtime_error(usage);
        return print_types(input, headers) ? 0 : 1;
    }
    const auto model = build_model(std::move(input), std::move(rules));
    for (const auto &[key, sources]: model.conflicts) {
        std::cout << "conflict: " << key << '\n';
        for (const auto &d: sources) {
            std::cout << "  " << d.source << ':' << d.line << "  " << d.type;
            print_bindings(d.binds);
            std::cout << '\n';
        }
    }
    if (!knowledge.empty()) return print_knowledge(model, knowledge) && model.conflicts.empty() ? 0 : 1;
    if (!output.empty()) {
#ifdef DST_SDK_CLANG
        const TargetBackend target{triple, clang_link_names};
        const auto headers = [&] {
            if (extension.empty()) return generate_cpp(model, triple.empty() ? nullptr : &target);
            std::ifstream input(extension_header, std::ios::binary);
            if (!input) throw std::runtime_error("cannot read " + extension_header.string());
            const std::string source{std::istreambuf_iterator<char>(input), {}};
            return clang_extension(extension, triple, source);
        }();
#else
        if (!triple.empty()) throw std::runtime_error("--target requires DST_SDK_CLANG_ROOT");
        const auto headers = generate_cpp(model);
#endif
        std::filesystem::create_directories(output);
        const auto prefix = extension.empty() ? "Dst" : extension;
        std::map<std::string, const std::string *> files{{extension.empty() ? "DstSdk.hpp" : extension + ".hpp", &headers.declarations},
                                                         {prefix + "Imports.hpp", &headers.imports}};
        if (!headers.bindings.empty()) files.emplace(prefix + "Bindings.hpp", &headers.bindings);
        if (!headers.windows_def.empty()) files.emplace(extension.empty() ? "DstSDK.def" : extension + ".def", &headers.windows_def);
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
    const auto *selected = query.empty() ? nullptr : &model.lookup(query);
    for (const auto &[key, symbol]: model.symbols)
        if (!selected || selected == &symbol) print_symbol(key, symbol);
    return model.conflicts.empty() ? 0 : 1;
} catch (const std::exception &error) {
    std::cerr << error.what() << '\n';
    return 1;
}
