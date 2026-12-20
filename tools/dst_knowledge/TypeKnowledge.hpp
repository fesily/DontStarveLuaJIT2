#pragma once

#include "Knowledge.hpp"

namespace native_sdk {
    enum class TypeProperty { Field,
                              Return,
                              Parameter,
                              Size,
                              Alignment,
                              FieldOffset,
                              BaseOffset,
                              VirtualBaseOffset };

    struct TypeSubject {
        std::string key;
        TypeProperty property;
        std::size_t parameter = 0;
        auto operator<=>(const TypeSubject &) const = default;
    };

    using TypeValue = std::variant<std::monostate, Type, std::uint64_t>;
    struct TypeClaim {
        TypeValue value;
        std::string original;
        Evidence evidence;
        std::optional<BuildScope> scope;
        auto operator<=>(const TypeClaim &) const = default;
    };

    struct TypeReview {
        std::set<TypeClaim> claims;
        std::set<TypeValue> candidates;
        bool conflict() const { return candidates.size() > 1; }
        std::optional<TypeValue> verified_value() const;
    };

    using TypeReport = std::map<TypeSubject, TypeReview>;

    class TypeKnowledge {
    public:
        void add(TypeSubject subject, TypeClaim claim);
        void observe(const std::vector<Declaration> &declarations, std::optional<BuildScope> scope = {},
                     const std::string &revision = {}, const std::string &origin = "declaration",
                     const std::set<std::string> &unknown_returns = {});
        // A build sees common semantic observations plus its own facts, never another build's layout.
        TypeReport review(std::optional<BuildScope> scope = {}) const;
        const auto &claims() const { return facts; }

    private:
        std::map<TypeSubject, std::set<TypeClaim>> facts;
    };
}// namespace native_sdk
