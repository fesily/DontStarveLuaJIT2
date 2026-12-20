#pragma once

#include "KnowledgeArchive.hpp"

namespace native_sdk {
    struct DiffSubject {
        bool persistent;
        std::string name, property;
        auto operator<=>(const DiffSubject &) const = default;
    };

    struct FactSnapshot {
        std::string key;
        // Compare normalized facts and validation, not file paths or import order.
        std::map<std::pair<TypeValue, Validation>, std::set<SourceRef>> observations;
        std::string state() const;
    };

    struct FactDiff {
        FactSnapshot before, after;
        std::string review;
        std::string change() const;
    };

    struct KnowledgeDiff {
        std::optional<BuildScope> before, after;
        std::map<DiffSubject, FactDiff> facts;
    };

    KnowledgeDiff diff_knowledge(const KnowledgeRevision &before, const KnowledgeRevision &after,
                                 std::optional<BuildScope> from = {}, std::optional<BuildScope> to = {},
                                 const std::string &id = {});
}// namespace native_sdk
