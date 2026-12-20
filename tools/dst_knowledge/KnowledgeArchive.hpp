#pragma once

#include "TypeKnowledge.hpp"

namespace native_sdk {
    struct IdentityLink {
        std::string key;
        // Required for changes to an existing ID, including prototype corrections.
        std::string previous_key;
    };

    struct KnowledgeRevision {
        std::string name;
        Knowledge entries;
        TypeKnowledge types;
        std::set<std::string> declarations;
        std::map<std::string, IdentityLink> identities;
        void declare(const std::vector<Declaration> &input);
    };

    class KnowledgeArchive {
    public:
        void append(KnowledgeRevision revision);
        const auto &revisions() const { return history; }
        static KnowledgeArchive load(const std::filesystem::path &path);
        void save(const std::filesystem::path &path) const;

    private:
        std::vector<KnowledgeRevision> history;
        std::map<std::string, std::string> latest, owners;
    };
}// namespace native_sdk
