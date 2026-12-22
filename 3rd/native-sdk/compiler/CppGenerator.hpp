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
    struct NameLocation {
        unsigned offset;
        std::string native_variant{};
        NameLocation(unsigned offset, std::string variant = {}) : offset(offset), native_variant(std::move(variant)) {}
    };
    using NameOffsets = std::map<std::string, NameLocation>;
    using LinkNames = std::map<std::string, std::string>;
    struct TargetBackend {
        std::string triple;
        LinkNames (*mangle)(const std::string &, const std::string &, const NameOffsets &);
    };

    struct CppDeclarations {
        struct Reference {
            const ImportContract *contract;
            std::string owner, name;
            bool specialize, specialize_owner;
        };
        struct Resolved {
            LinkNames links;
            std::string declarations;
        };
        struct Members {
            std::string body, definitions;
            std::set<std::string> local_templates;
            bool lifetime = false;
        };
        struct Index {
            std::set<std::string> types, templates, definitions, template_definitions, functions, function_templates;
            std::map<std::string, Members> members;
            Resolved (*resolve)(const std::string &, const std::string &, const std::vector<Reference> &) = nullptr;
        };
        std::string source;
        std::optional<Index> index;
    };

    CppHeaders generate_cpp(const Model &model, const TargetBackend *target = nullptr, const Product &product = {},
                            VTableBackend tables = {}, const CppDeclarations &manual = {});
    CppHeaders generate_extension(const std::string &id, const std::string &triple, const std::string &header,
                                  const std::vector<ImportContract> &contracts);
}// namespace native_sdk
