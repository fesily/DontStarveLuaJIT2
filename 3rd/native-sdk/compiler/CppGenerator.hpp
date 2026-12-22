#pragma once

#include "SdkIR.hpp"
#include "VTableBackend.hpp"

#include <optional>
#include <set>

namespace native_sdk {
    enum class CallForm { Free,
                          Static,
                          Member,
                          Data };

    struct ImportContract {
        std::string key;
        CallForm form;
        Signature signature;
        std::string link_name;
        std::string service_type{};
    };

    struct Product {
        std::string name = "DstSDK";
        std::string ns = "dst";
        std::string abi = "1";
    };

    std::vector<ImportContract> import_contracts(const Model &model, const Product &product = {});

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

    struct CppDeclarations {
        struct Index {
            std::set<std::string> types, templates;
        };
        std::string source;
        std::optional<Index> index;
    };

    CppHeaders generate_cpp(const Model &model, const TargetBackend *target = nullptr, const Product &product = {},
                            VTableBackend tables = {}, const CppDeclarations &manual = {});
    CppHeaders generate_extension(const std::string &id, const std::string &triple, const std::string &header,
                                  const std::vector<ImportContract> &contracts);
}// namespace native_sdk
