#pragma once

#include "TypeKnowledge.hpp"

namespace native_sdk {
    struct ClangRecord {
        SourceRef source;
        bool definition;
        std::vector<std::string> bases;
    };

    // Offline observations only. No Clang declaration is automatically published.
    struct ClangUnit {
        std::map<std::string, ClangRecord> records;
        std::vector<Declaration> declarations;
        std::vector<std::string> skipped;
        void observe(TypeKnowledge &types, std::optional<BuildScope> scope = {}, const std::string &revision = {}) const;
    };

    ClangUnit import_android_header(const std::filesystem::path &path);
}// namespace native_sdk
