#include "SdkIR.hpp"
#include "Knowledge.hpp"
#include "TypeKnowledge.hpp"
#ifdef DST_SDK_CLANG
#include "ClangImport.hpp"
#endif
#ifdef DST_SDK_LAYOUT
#include "ClangLayout.hpp"
#endif

#include <iostream>
#include <iterator>
#include <string_view>
#include <utility>

int archive_command(int argc, char **argv);

namespace {
    using namespace native_sdk;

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

}// namespace

int main(int argc, char **argv) try {
    if (argc > 1 && std::string_view(argv[1]) == "--archive") return archive_command(argc, argv);
    constexpr auto usage = "Usage: dst-knowledge --archive ... | --layout CLASS --clang-android64 FILE.hpp | "
                           "--types [--clang-android64 FILE.hpp]... [FILE.bro ...] | "
                           "--knowledge DB.json ... [--bind PLATFORM RULES.bro]... [FILE.bro ...]";
    if (argc > 1 && std::string_view(argv[1]) == "--layout") {
        if (argc != 5 || std::string_view(argv[3]) != "--clang-android64") throw std::runtime_error(usage);
        print_layout(argv[2], argv[4]);
        return 0;
    }
    std::vector<std::filesystem::path> headers;
    std::vector<Declaration> input;
    std::vector<BindingRule> rules;
    Knowledge knowledge;
    bool types = false, database = false;
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg(argv[i]);
        if (arg == "--types" && !types) {
            types = true;
        } else if (arg == "--clang-android64" && i + 1 < argc) {
            headers.emplace_back(argv[++i]);
        } else if (arg == "--knowledge" && i + 1 < argc) {
            import_symbols(knowledge, argv[++i]);
            database = true;
        } else if (arg == "--bind" && i + 2 < argc) {
            auto batch = import_bindings(argv[i + 2], argv[i + 1]);
            std::move(batch.begin(), batch.end(), std::back_inserter(rules));
            i += 2;
        } else if (arg.starts_with("-")) {
            throw std::runtime_error(usage);
        } else {
            auto batch = import_broma(argv[i]);
            std::move(batch.begin(), batch.end(), std::back_inserter(input));
        }
    }
    if (types) {
        if (database || !rules.empty() || (input.empty() && headers.empty())) throw std::runtime_error(usage);
        return print_types(input, headers) ? 0 : 1;
    }
    if (!database || !headers.empty()) throw std::runtime_error(usage);
    const auto model = build_model(std::move(input), std::move(rules));
    for (const auto &[key, sources]: model.conflicts) {
        std::cout << "conflict: " << key << '\n';
        for (const auto &d: sources) std::cout << "  " << d.source << ':' << d.line << "  " << d.type << '\n';
    }
    return print_knowledge(model, knowledge) && model.conflicts.empty() ? 0 : 1;
} catch (const std::exception &error) {
    std::cerr << error.what() << '\n';
    return 1;
}
