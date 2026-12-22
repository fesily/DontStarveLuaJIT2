#include "TypeKnowledge.hpp"

#include <stdexcept>

namespace native_sdk {
    void TypeKnowledge::add(TypeSubject subject, TypeClaim claim) {
        const auto &scope = claim.scope;
        const auto property = subject.property;
        const bool offset = property == TypeProperty::FieldOffset || property == TypeProperty::BaseOffset ||
                            property == TypeProperty::VirtualBaseOffset;
        const bool layout = property == TypeProperty::Size || property == TypeProperty::Alignment || offset;
        if (subject.key.empty() || (property != TypeProperty::Parameter && subject.parameter != 0))
            throw std::invalid_argument("invalid type subject");
        if (scope && (scope->platform.empty() || scope->module_sha256.size() != 64 ||
                      scope->module_sha256.find_first_not_of("0123456789abcdef") != std::string::npos))
            throw std::invalid_argument("invalid build scope");
        if (layout && !scope) throw std::invalid_argument("layout requires a build");
        if (auto bytes = std::get_if<std::uint64_t>(&claim.value)) {
            if (!layout || (!*bytes && !offset) ||
                (property == TypeProperty::Alignment && (*bytes & (*bytes - 1))))
                throw std::invalid_argument("invalid byte measurement");
        } else if (auto type = std::get_if<Type>(&claim.value)) {
            if (layout || type->base.empty()) throw std::invalid_argument("invalid type observation");
        }
        facts[std::move(subject)].insert(std::move(claim));
    }

    void TypeKnowledge::observe(const std::vector<Declaration> &declarations, std::optional<BuildScope> scope,
                                const std::string &revision, const std::string &origin,
                                const std::set<std::string> &unknown_returns) {
        const ScopeIndex names(declarations);
        for (const auto &d: declarations) {
            if (d.kind == Kind::Record) continue;
            const auto resolved = names.resolve(d);
            const auto key = symbol_key(resolved);
            const Evidence evidence{{d.source, revision, d.line}, {}, origin, {}};
            auto record = [&](TypeProperty property, const std::string &text, std::size_t index = 0) {
                TypeValue value;
                if (!text.empty() && !(property == TypeProperty::Return && unknown_returns.contains(text))) {
                    auto type = property == TypeProperty::Parameter ? parse_type(resolved.parameters[index], true)
                                                                   : parse_type(resolved.type);
                    if (property == TypeProperty::Field) type.array_count = d.array_count;
                    value = std::move(type);
                }
                add({key, property, index}, {std::move(value), text, evidence, scope});
            };
            if (d.kind == Kind::Field) record(TypeProperty::Field, d.type);
            if (d.kind == Kind::Function) record(TypeProperty::Return, d.type);
            for (std::size_t i = 0; i < d.parameters.size(); ++i) record(TypeProperty::Parameter, d.parameters[i], i);
        }
    }

    TypeReport TypeKnowledge::review(std::optional<BuildScope> scope) const {
        TypeReport report;
        for (const auto &[subject, claims]: facts) {
            for (const auto &claim: claims) {
                if (claim.scope && claim.scope != scope) continue;
                auto &entry = report[subject];
                entry.claims.insert(claim);
                if (claim.evidence.validation != Validation::Rejected && !std::holds_alternative<std::monostate>(claim.value))
                    entry.candidates.insert(claim.value);
            }
        }
        return report;
    }

    std::optional<TypeValue> TypeReview::verified_value() const {
        if (candidates.size() != 1) return std::nullopt;
        for (const auto &claim: claims)
            if (claim.evidence.validation == Validation::Verified && claim.value == *candidates.begin()) return claim.value;
        return std::nullopt;
    }
}// namespace native_sdk
