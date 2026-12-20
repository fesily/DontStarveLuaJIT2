#pragma once

#include "BindingTypes.hpp"

#include <filesystem>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace native_sdk {

    struct VTableSlot {
        std::string name, type;
        std::vector<std::string> parameters;
        bool is_const = false;
        bool operator==(const VTableSlot &) const = default;
    };

    // Frontends contribute observations. Never discard the original spelling or source.
    struct Declaration {
        Kind kind;
        std::string owner, name, type;
        std::vector<std::string> parameters;
        bool is_const = false, is_static = false, variadic = false, is_virtual = false;
        std::string source;
        std::size_t line = 0;
        std::map<std::string, std::ptrdiff_t> binds;
        std::size_t array_count = 0;
        std::string body;
        bool is_callback = false;
        std::vector<std::string> parameter_names;
        std::map<std::size_t, VTableSlot> slots;
    };

    std::vector<Declaration> import_broma(const std::filesystem::path &path);

    enum class TypeLayer { Pointer,
                           ConstPointer,
                           LValueReference,
                           RValueReference };

    // Inner to outer. Template arguments remain opaque in v1.
    struct Type {
        std::string base;
        bool base_const = false;
        std::vector<TypeLayer> layers;
        std::size_t array_count = 0;
        std::string spelling() const;
        auto operator<=>(const Type &) const = default;
    };

    Type parse_type(std::string_view text, bool parameter = false);

    std::vector<BindingRule> import_bindings(const std::filesystem::path &path, const std::string &platform);
    std::vector<BindingRule> parse_bindings(std::string_view text, const std::string &source, const std::string &platform);
    std::string describe(const BindingRule &rule);
    std::string symbol_key(const Declaration &decl);

    struct Symbol {
        Signature signature;
        std::vector<Declaration> sources;
        std::map<std::string, std::ptrdiff_t> bindings;
        std::map<std::string, BindingRule> rules;
    };

    // A conflicted key has observations, but no usable symbol.
    struct Model {
        std::map<std::string, Type> types;
        std::map<std::string, Symbol> symbols;
        std::map<std::string, std::vector<Declaration>> conflicts;
        std::map<std::string, std::set<std::string>> overloads;

        const Symbol &lookup(const std::string &key_or_name) const;
    };

    Model build_model(std::vector<Declaration> declarations, std::vector<BindingRule> rules = {});

}// namespace native_sdk
