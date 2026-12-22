#pragma once

#include "BindingTypes.hpp"

#include <filesystem>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace native_sdk {
    enum class ScopeKind { Global, Namespace, Record };
    struct Scope {
        ScopeKind kind;
        std::string parent;
        bool operator==(const Scope &) const = default;
    };

    struct VTableSlot {
        std::string name, type;
        std::vector<std::string> parameters;
        bool is_const = false;
        bool is_destructor = false;
        bool operator==(const VTableSlot &) const = default;
    };

    struct VTableLayout {
        std::string owner, type, subobject, parent;
        std::map<std::size_t, VTableSlot> slots;
        bool operator==(const VTableLayout &) const = default;
    };

    struct DirectBase {
        std::string name;
        std::set<std::string> platforms;
        bool applies(const std::string &platform) const { return platforms.empty() || platforms.contains(platform); }
        bool operator==(const DirectBase &) const = default;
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
        std::optional<VTableLayout> vtable;
        bool dynamic_field = false;
        std::vector<DirectBase> bases;
        std::string address_alias;
        std::vector<std::string> members; // Complete value definitions retain declaration order.
        std::vector<std::pair<std::string, std::int64_t>> enumerators;
        std::string namespace_prefix{}; // Includes trailing ::, distinct from the owning class.
        bool opaque = false;
        bool complete = false; // Author permits native object use, including by-value calls.
    };

    std::vector<Declaration> import_broma(const std::filesystem::path &path);

    struct ScopeIndex {
        explicit ScopeIndex(const std::vector<Declaration> &declarations);
        Declaration resolve(Declaration declaration) const;
        std::map<std::string, Scope> scopes{{"", {ScopeKind::Global, {}}}};
    private:
        std::set<std::string> type_names;
    };

    enum class TypeLayer { Pointer,
                           ConstPointer,
                           LValueReference,
                           RValueReference };

    // Inner to outer.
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
    std::string alias_spelling(const Signature &alias);

    struct Symbol {
        Signature signature;
        std::vector<Declaration> sources;
        std::map<std::string, std::ptrdiff_t> bindings;
        std::map<std::string, BindingRule> rules;
        std::string cpp_alias{};
        std::map<std::string, std::string> abi_entries{}; // Variant -> independently importable key.
        std::string native_variant{}; // Physical entry for a compiler-generated special member call.
    };

    // A conflicted key has observations, but no usable symbol.
    struct Model {
        std::map<std::string, Scope> scopes;
        std::map<std::string, Type> types;
        std::map<std::string, Symbol> symbols;
        std::map<std::string, std::vector<Declaration>> conflicts;
        std::map<std::string, std::set<std::string>> overloads;
        // Flattened logical views; each also declares an independently bindable global.
        std::map<std::string, VTableLayout> vtables;
        // Record -> platform -> direct base. These are ABI facts, not imports.
        std::map<std::string, std::map<std::string, std::map<std::string, BindingRule>>> base_offsets;
        // Value or record -> platform -> size/align. Only generated views synthesize storage.
        std::map<std::string, std::map<std::string, std::map<std::string, BindingRule>>> value_constraints;

        const Symbol &lookup(const std::string &key_or_name) const;
    };

    Model build_model(std::vector<Declaration> declarations, std::vector<BindingRule> rules = {});

}// namespace native_sdk
