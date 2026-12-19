#pragma once

#include "SdkIR.hpp"

namespace dst::sdk {
    enum class CallForm { Free,
                          Static,
                          Member };

    struct ImportContract {
        std::string key;
        CallForm form;
        Signature signature;
        std::string link_name;
    };

    std::vector<ImportContract> import_contracts(const Model &model);

    struct CppHeaders {
        std::string declarations;
        std::string bindings;
        std::string imports;
        std::string windows_def;
    };

    // Byte offsets identify the exact overload in the generated translation unit.
    using NameOffsets = std::map<std::string, unsigned>;
    using LinkNames = std::map<std::string, std::string>;
    struct TargetBackend {
        std::string triple;
        LinkNames (*mangle)(const std::string &, const std::string &, const NameOffsets &);
    };

    CppHeaders generate_cpp(const Model &model, const TargetBackend *target = nullptr);
}// namespace dst::sdk
