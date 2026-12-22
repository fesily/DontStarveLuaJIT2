#include "KnowledgeArchive.hpp"
#include "SymbolDocument.hpp"

#include <algorithm>
#include <fstream>
#include <limits>

namespace native_sdk {
    namespace {
        using Json = nlohmann::json;
        constexpr auto format = "dst-sdk-knowledge/v1";
        constexpr const char *properties[]{"field", "return", "parameter", "size", "alignment", "field_offset", "base_offset", "virtual_base_offset"};
        constexpr const char *layers[]{"*", "* const", "&", "&&"};
        constexpr const char *states[]{"observed", "verified", "rejected"};

        template<class Enum, std::size_t N>
        Enum decode(const Json &value, const char *const (&names)[N]) {
            const auto it = std::find(std::begin(names), std::end(names), value);
            if (it == std::end(names)) throw std::runtime_error("invalid archive enum: " + value.dump());
            return static_cast<Enum>(it - names);
        }

        const Json &array(const Json &doc, const char *key) {
            const auto &items = doc.at(key);
            if (!items.is_array()) throw std::runtime_error(std::string("expected array: ") + key);
            return items;
        }

        template<class T = std::uint64_t>
        T number(const Json &value) {
            if (!value.is_number_unsigned() || value.get<std::uint64_t>() > std::numeric_limits<T>::max())
                throw std::runtime_error("invalid unsigned archive value");
            return value.get<T>();
        }

        Json encode(const BuildScope &s) {
            return {{"platform", s.platform}, {"module_sha256", s.module_sha256}};
        }

        BuildScope scope(const Json &j) {
            return {j.at("platform").get<std::string>(), j.at("module_sha256").get<std::string>()};
        }

        Json encode(const SourceRef &s) {
            return {{"path", s.path}, {"revision", s.revision}, {"row", s.row}};
        }

        SourceRef source(const Json &j) {
            return {j.at("path").get<std::string>(), j.at("revision").get<std::string>(), number<std::size_t>(j.at("row"))};
        }

        Json encode(const Evidence &e) {
            auto refs = Json::array();
            for (const auto &ref: e.derived_from) refs.push_back(encode(ref));
            return {{"source", encode(e.source)}, {"module", e.module}, {"origin", e.origin}, {"tags", e.tags}, {"validation", states[static_cast<unsigned>(e.validation)]}, {"derived_from", std::move(refs)}};
        }

        Evidence evidence(const Json &j) {
            Evidence result{source(j.at("source")), j.at("module").get<std::string>(), j.at("origin").get<std::string>(),
                            j.at("tags").get<std::string>(), decode<Validation>(j.at("validation"), states)};
            for (const auto &ref: array(j, "derived_from")) result.derived_from.push_back(source(ref));
            return result;
        }

        Json encode(const TypeValue &value) {
            if (auto bytes = std::get_if<std::uint64_t>(&value)) return *bytes;
            const auto *type = std::get_if<Type>(&value);
            if (!type) return nullptr;
            auto chain = Json::array();
            for (auto layer: type->layers) chain.push_back(layers[static_cast<unsigned>(layer)]);
            return {{"base", type->base}, {"const", type->base_const}, {"layers", chain}, {"array_count", type->array_count}};
        }

        TypeValue type_value(const Json &j) {
            if (j.is_null()) return {};
            if (!j.is_object()) return number(j);
            Type type{j.at("base").get<std::string>(), j.at("const").get<bool>(), {}, number<std::size_t>(j.at("array_count"))};
            for (const auto &layer: array(j, "layers")) type.layers.push_back(decode<TypeLayer>(layer, layers));
            return type;
        }

        Json encode(const KnowledgeRevision &revision) {
            Json doc{{"name", revision.name}, {"declarations", revision.declarations}, {"identities", Json::object()}, {"entries", Json::array()}, {"types", Json::array()}};
            for (const auto &[id, link]: revision.identities)
                doc["identities"][id] = {{"key", link.key}, {"previous", link.previous_key}};
            for (const auto &[build, claims]: revision.entries) {
                Json group{{"scope", encode(build)}, {"claims", Json::array()}};
                for (const auto &claim: claims)
                    group["claims"].push_back({{"subject", claim.subject}, {"rva", claim.rva}, {"end", claim.end}, {"evidence", encode(claim.evidence)}});
                doc["entries"].push_back(std::move(group));
            }
            for (const auto &[subject, claims]: revision.types.claims())
                for (const auto &claim: claims)
                    doc["types"].push_back({{"key", subject.key}, {"property", properties[static_cast<unsigned>(subject.property)]}, {"parameter", subject.parameter}, {"value", encode(claim.value)}, {"original", claim.original}, {"scope", claim.scope ? encode(*claim.scope) : Json(nullptr)}, {"evidence", encode(claim.evidence)}});
            return doc;
        }

        KnowledgeRevision revision_from(const Json &doc) {
            KnowledgeRevision result;
            result.name = doc.at("name").get<std::string>();
            result.declarations = array(doc, "declarations").get<std::set<std::string>>();
            if (!doc.at("identities").is_object()) throw std::runtime_error("invalid identities");
            for (const auto &[id, link]: doc.at("identities").items())
                result.identities[id] = {link.at("key").get<std::string>(), link.at("previous").get<std::string>()};
            for (const auto &group: array(doc, "entries")) {
                auto &claims = result.entries[scope(group.at("scope"))];
                for (const auto &row: array(group, "claims"))
                    claims.insert({row.at("subject").get<std::string>(), number(row.at("rva")), number(row.at("end")),
                                   evidence(row.at("evidence"))});
            }
            for (const auto &row: array(doc, "types")) {
                TypeSubject subject{row.at("key").get<std::string>(), decode<TypeProperty>(row.at("property"), properties),
                                    number<std::size_t>(row.at("parameter"))};
                TypeClaim claim{type_value(row.at("value")), row.at("original").get<std::string>(), evidence(row.at("evidence")), {}};
                if (!row.at("scope").is_null()) claim.scope = scope(row.at("scope"));
                result.types.add(std::move(subject), std::move(claim));
            }
            return result;
        }
    }// namespace

    void KnowledgeRevision::declare(const std::vector<Declaration> &input) {
        const ScopeIndex index(input);
        for (const auto &d: input) declarations.insert(symbol_key(index.resolve(d)));
    }

    void KnowledgeArchive::append(KnowledgeRevision revision) {
        if (revision.name.empty() || std::any_of(history.begin(), history.end(), [&](const auto &r) { return r.name == revision.name; }))
            throw std::invalid_argument("empty or duplicate revision: " + revision.name);
        auto keys = revision.declarations;
        for (const auto &[subject, claims]: revision.types.claims()) keys.insert(subject.key);
        for (const auto &[build, claims]: revision.entries) {
            if (build.platform.empty() || build.module_sha256.size() != 64 ||
                build.module_sha256.find_first_not_of("0123456789abcdef") != std::string::npos)
                throw std::invalid_argument("invalid entry scope");
            for (const auto &claim: claims) {
                if (claim.subject.empty() || claim.rva >= claim.end) throw std::invalid_argument("invalid entry claim");
                keys.insert(claim.subject);
            }
        }
        // Validate the entire revision before reserving keys, including historical spellings.
        std::set<std::string> assigned;
        for (const auto &[id, link]: revision.identities) {
            if (id.empty() || link.key.empty() || !keys.contains(link.key))
                throw std::invalid_argument("missing identity or unknown key: " + link.key);
            if (!assigned.insert(link.key).second || (owners.contains(link.key) && owners.at(link.key) != id))
                throw std::invalid_argument("key already assigned: " + link.key);
            auto old = latest.find(id);
            if (old == latest.end() ? !link.previous_key.empty() : link.previous_key != old->second)
                throw std::invalid_argument("missing or stale previous key for " + id);
        }
        for (const auto &[id, link]: revision.identities) {
            latest[id] = link.key;
            owners[link.key] = id;
        }
        history.push_back(std::move(revision));
    }

    KnowledgeArchive KnowledgeArchive::load(const std::filesystem::path &path) {
        const auto doc = detail::read_json(path);
        if (doc.at("format") != format) throw std::runtime_error("unsupported knowledge archive");
        KnowledgeArchive result;
        for (const auto &item: array(doc, "revisions")) result.append(revision_from(item));
        return result;
    }

    void KnowledgeArchive::save(const std::filesystem::path &path) const {
        namespace fs = std::filesystem;
        auto temp = path;
        temp += ".writing";
        if (!fs::create_directory(temp)) throw std::runtime_error("archive writer already exists: " + temp.string());
        const auto file = temp / "snapshot";
        try {
            std::ofstream out(file, std::ios::binary);
            out.exceptions(std::ios::failbit | std::ios::badbit);
            out << "{\"format\":\"" << format << "\",\"revisions\":[";
            bool first = true;
            for (const auto &revision: history) {
                if (!first) out << ',';
                out << '\n'
                    << encode(revision);
                first = false;
            }
            out << "]}\n";
            out.close();
            // Publish only a complete file; never replace an old snapshot or follow an output symlink.
            fs::create_hard_link(file, path);
        } catch (...) {
            std::error_code ec;
            fs::remove(file, ec);
            fs::remove(temp, ec);
            throw;
        }
        fs::remove(file);
        fs::remove(temp);
    }
}// namespace native_sdk
