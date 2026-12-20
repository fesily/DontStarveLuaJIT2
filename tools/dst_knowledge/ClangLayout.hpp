#pragma once

#include "TypeKnowledge.hpp"

namespace native_sdk {
    struct LayoutOffset {
        std::string name;
        TypeProperty property;
        std::optional<std::uint64_t> bytes;
        SourceRef source;
    };

    // A compiler prediction for a complete object, not a verified binary layout.
    struct RecordLayout {
        SourceRef source;
        std::uint64_t size, alignment;
        std::vector<LayoutOffset> offsets;
    };

    struct AndroidLayouts {
        std::map<std::string, RecordLayout> records;
        void observe(TypeKnowledge &types, const BuildScope &scope, const std::string &revision = {}) const;
    };

    AndroidLayouts import_android_layouts(const std::filesystem::path &path);
}// namespace native_sdk
