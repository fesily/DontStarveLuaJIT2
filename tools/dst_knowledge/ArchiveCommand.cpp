#include "KnowledgeDiff.hpp"
#ifdef DST_SDK_CLANG
#include "ClangImport.hpp"
#endif
#ifdef DST_SDK_LAYOUT
#include "ClangLayout.hpp"
#endif

#include <iostream>

namespace {
    using namespace native_sdk;

    void print_fact(const FactSnapshot &side) {
        std::cout << side.state();
        if (side.key.empty()) return;
        std::cout << " " << side.key;
        for (const auto &[fact, sources]: side.observations) {
            const auto &[value, validation] = fact;
            std::cout << " [";
            if (auto type = std::get_if<Type>(&value)) std::cout << type->spelling();
            else if (auto number = std::get_if<std::uint64_t>(&value))
                std::cout << "0x" << std::hex << *number << std::dec;
            else
                std::cout << "?";
            std::cout << (validation == Validation::Rejected ? " rejected" : validation == Validation::Verified ? " verified"
                                                                                                                : " observed");
            for (const auto &source: sources) std::cout << " " << source.path << ":" << source.row << "@" << source.revision;
            std::cout << "]";
        }
    }

    void compare(const KnowledgeArchive &archive, int argc, char **argv) {
        auto revision = [&](std::string_view name) -> const KnowledgeRevision & {
            for (const auto &item: archive.revisions())
                if (item.name == name) return item;
            throw std::invalid_argument("unknown revision: " + std::string(name));
        };
        std::optional<BuildScope> from, to;
        std::string id;
        for (int i = 6; i < argc; ++i) {
            const std::string_view option(argv[i]);
            auto next = [&]() -> std::string {
                if (++i >= argc || !*argv[i]) throw std::invalid_argument("missing diff argument");
                return argv[i];
            };
            if (option == "--old-build" && !from) from = BuildScope{next(), next()};
            else if (option == "--new-build" && !to)
                to = BuildScope{next(), next()};
            else if (option == "--id" && id.empty())
                id = next();
            else
                throw std::invalid_argument("invalid diff option: " + std::string(option));
        }
        auto diff = diff_knowledge(revision(argv[4]), revision(argv[5]), from, to, id);
        auto label = [](const auto &scope) { return scope ? scope->platform + ":" + scope->module_sha256 : "common-only"; };
        std::cout << argv[4] << " " << label(diff.before) << " -> " << argv[5] << " " << label(diff.after);
        if (diff.before != diff.after)
            std::cout << (diff.before && diff.after ? " build-changed" : " scope-changed") << " review=resolution,layout,abi";
        std::cout << '\n';
        std::size_t unchanged = 0;
        for (const auto &[subject, row]: diff.facts) {
            const auto change = row.change();
            if (change == "unchanged") {
                ++unchanged;
                continue;
            }
            std::cout << change << (subject.persistent ? " id=" : " key=") << subject.name << " " << subject.property << ": ";
            print_fact(row.before);
            std::cout << " -> ";
            print_fact(row.after);
            std::cout << " review=" << row.review << '\n';
        }
        std::cout << "differences=" << diff.facts.size() - unchanged << " unchanged=" << unchanged << '\n';
    }

    void show(const KnowledgeArchive &archive, const std::string &id) {
        bool matched = false;
        for (const auto &revision: archive.revisions()) {
            if (!id.empty() && !revision.identities.contains(id)) continue;
            matched = true;
            std::size_t entries = 0, facts = 0;
            for (const auto &[build, group]: revision.entries) entries += group.size();
            for (const auto &[subject, group]: revision.types.claims()) facts += group.size();
            std::cout << revision.name << " declarations=" << revision.declarations.size() << " entries=" << entries
                      << " type_claims=" << facts << '\n';
            for (const auto &[identity, link]: revision.identities) {
                if (!id.empty() && identity != id) continue;
                std::cout << "  " << identity << ": ";
                if (!link.previous_key.empty()) std::cout << link.previous_key << " -> ";
                std::cout << link.key << '\n';
            }
        }
        if (!matched && !id.empty()) throw std::runtime_error("unknown persistent ID: " + id);
    }
}// namespace

int archive_command(int argc, char **argv) {
    constexpr auto usage = "Usage: dst-knowledge --archive show FILE [ID] | --archive diff FILE OLD NEW [--id ID] "
                           "[--old-build PLATFORM SHA256] [--new-build PLATFORM SHA256] | --archive save FILE REV [--from FILE] "
                           "[--bro FILE] [--symbols FILE] [--android64 SHA256 HEADER] [--id ID KEY] [--revise ID OLD NEW]";
    if (argc < 4) throw std::runtime_error(usage);
    const std::string_view action(argv[2]);
    if (action == "diff" && argc >= 6) {
        compare(KnowledgeArchive::load(argv[3]), argc, argv);
        return 0;
    }
    if (action == "show" && argc <= 5) {
        show(KnowledgeArchive::load(argv[3]), argc == 5 ? argv[4] : "");
        return 0;
    }
    if (action != "save" || argc < 5) throw std::runtime_error(usage);
    KnowledgeArchive archive;
    KnowledgeRevision revision;
    revision.name = argv[4];
    bool loaded = false, imported = false;
    for (int i = 5; i < argc; ++i) {
        const std::string_view option(argv[i]);
        auto next = [&]() -> std::string {
            if (++i >= argc || !*argv[i]) throw std::runtime_error(usage);
            return argv[i];
        };
        if (option == "--from" && !loaded) {
            archive = KnowledgeArchive::load(next());
            loaded = true;
        } else if (option == "--bro") {
            auto input = import_broma(next());
            revision.declare(input);
            revision.types.observe(input, {}, revision.name, "broma");
            imported = true;
        } else if (option == "--symbols") {
            import_symbols(revision.entries, next(), revision.name);
            imported = true;
        } else if (option == "--android64") {
#ifdef DST_SDK_CLANG
            BuildScope build{"android64", next()};
            const auto header = next();
            auto unit = import_android_header(header);
            revision.declare(unit.declarations);
            for (const auto &[name, record]: unit.records) revision.declarations.insert(name);
            unit.observe(revision.types, build, revision.name);
#ifdef DST_SDK_LAYOUT
            import_android_layouts(header).observe(revision.types, build, revision.name);
#endif
            imported = true;
#else
            throw std::runtime_error("configure DST_SDK_CLANG_ROOT to import Android headers");
#endif
        } else if (option == "--id" || option == "--revise") {
            const auto id = next();
            const auto old = option == "--revise" ? next() : "";
            if (!revision.identities.emplace(id, IdentityLink{next(), old}).second)
                throw std::runtime_error("duplicate persistent ID: " + id);
        } else
            throw std::runtime_error(usage);
    }
    if (!imported) throw std::runtime_error(usage);
    archive.append(std::move(revision));
    archive.save(argv[3]);
    show(archive, {});
    return 0;
}
