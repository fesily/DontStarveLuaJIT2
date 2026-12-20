#include "KnowledgeDiff.hpp"

#include <algorithm>
#include <stdexcept>

namespace native_sdk {
    std::string FactSnapshot::state() const {
        if (key.empty()) return "missing";
        if (observations.empty()) return "present";
        std::set<TypeValue> active;
        bool unknown = false, verified = false;
        for (const auto &[fact, sources]: observations) {
            const auto &[value, validation] = fact;
            if (validation == Validation::Rejected) continue;
            if (std::holds_alternative<std::monostate>(value)) {
                unknown = true;
                continue;
            }
            active.insert(value);
            verified |= validation == Validation::Verified;
        }
        if (active.empty()) return unknown ? "unknown" : "rejected";
        if (active.size() > 1) return "conflict";
        return verified ? "verified" : "observed";
    }

    std::string FactDiff::change() const {
        if (before.key.empty()) return "new-in-batch";
        if (after.key.empty()) return "missing-in-batch";
        if (before.observations.empty() && before.key != after.key) return "key-changed";
        const bool same = std::ranges::equal(before.observations, after.observations,
                                             [](const auto &a, const auto &b) { return a.first == b.first; });
        return same ? "unchanged" : "changed";
    }

    namespace {
        std::optional<BuildScope> select(const KnowledgeRevision &revision, const std::optional<BuildScope> &requested) {
            std::set<BuildScope> scopes;
            for (const auto &[build, group]: revision.entries) scopes.insert(build);
            for (const auto &[subject, group]: revision.types.claims())
                for (const auto &claim: group)
                    if (claim.scope) scopes.insert(*claim.scope);
            if (requested) {
                if (!scopes.contains(*requested)) throw std::invalid_argument("unknown build in " + revision.name);
                return requested;
            }
            if (scopes.size() > 1) throw std::invalid_argument("select a build for " + revision.name);
            if (scopes.empty()) return {};
            return *scopes.begin();
        }

        std::pair<std::string, std::string> describe(const TypeSubject &subject) {
            switch (subject.property) {
                case TypeProperty::Field:
                    return {"field", "field-access"};
                case TypeProperty::Return:
                    return {"return", "adapter/abi"};
                case TypeProperty::Parameter:
                    return {"parameter[" + std::to_string(subject.parameter) + "]", "adapter/abi"};
                case TypeProperty::Size:
                    return {"size", "layout"};
                case TypeProperty::Alignment:
                    return {"alignment", "layout"};
                case TypeProperty::FieldOffset:
                    return {"field_offset", "field-access"};
                case TypeProperty::BaseOffset:
                    return {"base_offset", "layout"};
                case TypeProperty::VirtualBaseOffset:
                    return {"virtual_base_offset", "layout"};
            }
            throw std::invalid_argument("unknown type property");
        }
    }// namespace

    KnowledgeDiff diff_knowledge(const KnowledgeRevision &before, const KnowledgeRevision &after,
                                 std::optional<BuildScope> from, std::optional<BuildScope> to, const std::string &id) {
        KnowledgeDiff result{select(before, from), select(after, to), {}};
        if (result.before && result.after && result.before->platform != result.after->platform)
            throw std::invalid_argument("cannot compare different platforms");
        if (!id.empty() && !before.identities.contains(id) && !after.identities.contains(id))
            throw std::invalid_argument("unknown persistent ID: " + id);

        auto collect = [&](const KnowledgeRevision &revision, const std::optional<BuildScope> &scope, bool old) {
            std::map<std::string, std::string> ids;
            for (const auto &[name, link]: revision.identities) ids.emplace(link.key, name);
            auto record = [&](const std::string &key, const std::string &property, const std::string &review,
                              const TypeValue &value = {}, const Evidence *evidence = nullptr) {
                const auto it = ids.find(key);
                const bool linked = it != ids.end();
                if (!id.empty() && (!linked || it->second != id)) return;
                auto &row = result.facts[{linked, linked ? it->second : key, property}];
                row.review = review;
                auto &side = old ? row.before : row.after;
                side.key = key;
                if (evidence) side.observations[{value, evidence->validation}].insert(evidence->source);
            };
            for (const auto &[key, name]: ids) record(key, "identity", "contract");
            for (const auto &key: revision.declarations) record(key, "declaration", "contract");
            for (const auto &[subject, group]: revision.types.claims()) {
                const auto [property, review] = describe(subject);
                for (const auto &claim: group)
                    if (!claim.scope || claim.scope == scope)
                        record(subject.key, property, review, claim.value, &claim.evidence);
            }
            if (scope && revision.entries.contains(*scope))
                for (const auto &claim: revision.entries.at(*scope))
                    record(claim.subject, "entry", "resolution", claim.rva, &claim.evidence);
        };
        collect(before, result.before, true);
        collect(after, result.after, false);
        return result;
    }
}// namespace native_sdk
