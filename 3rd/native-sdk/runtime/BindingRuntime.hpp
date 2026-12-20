#pragma once

#include "Resolution.hpp"

#include <any>
#include <filesystem>
#include <set>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace native_sdk {
    struct BindingEntry {
        Signature signature;
        std::map<std::string, std::ptrdiff_t> bindings;
        std::map<std::string, BindingRule> rules;
        std::string link_name{};
        std::string service_type{};// Qualified interface returned by a recognized extension accessor.
        bool host_only = false;
        std::size_t data_size = 0, data_alignment = 0;
    };
    using BindingTable = std::map<std::string, BindingEntry>;

    struct DatabaseInput {
        std::filesystem::path path;
        std::string module_sha256;// Independently measured digest of the original module file.
        bool allow_unique_names = false;
    };

    // The generated specializations define the host-side adapter contract, not the game ABI.
    template<std::size_t N>
    struct FunctionKey {
        char text[N];
        constexpr FunctionKey(const char (&value)[N]) {
            for (std::size_t i = 0; i < N; ++i) text[i] = value[i];
        }
    };

    template<FunctionKey Key>
    struct Adapter;

    enum class BindingStatus {
        Unbound,
        NotApplicable,
        Unsupported,
        Failed,
        Located,
        AwaitingCustom,
        Callable
    };

    struct BindingState {
        BindingStatus status;
        std::optional<Resolution> resolution;
        std::string database_source{};

        std::optional<Position> target() const {
            return resolution ? resolution->target() : std::nullopt;
        }
    };

    enum class ProviderCheck { Unverified,
                               Missing,
                               Incompatible,
                               Verified,
                               Ambiguous,
                               Failed };
    enum class ProviderKind { Native,
                              Compiled,
                              Host };
    enum class BindingPolicy { Unique,
                               NativeOnly,
                               CompiledOnly,
                               PreferNative,
                               PreferCompiled };

    using CheckProvider = std::function<ProviderCheck(std::string_view key, const BindingEntry &, const BindingState &)>;

    struct CompiledProvider {
        std::set<std::string> exports;
        std::function<ProviderCheck(std::string_view key, const BindingEntry &)> check;
        std::set<std::string> imports{};// External SDK linker names for the whole module.
    };

    struct Providers {
        CheckProvider native;
        std::map<std::string, CompiledProvider> compiled;
        std::map<std::string, BindingPolicy> policies;
        std::set<std::string> host_exports{};// Reserved keys supplied by the resident host.
    };

    struct ModuleSet {
        std::map<std::string, std::set<std::string>> plugins;// Root ID -> normalized SDK imports.
        std::set<std::string> active_providers;              // Roots whose imports already live in Providers::compiled.
        // Host-triggered link roots are not symbol edges and impose no link order.
        std::map<std::string, std::set<std::string>> activates{};
        std::map<std::string, std::set<std::string>> on_demand_plugins{};
    };

    struct Implementation {
        ProviderKind kind;
        std::string provider_id;
        ProviderCheck verdict;
    };

    struct PlannedBinding {
        std::string link_name;
        BindingState state;// Native resolution diagnostics, not necessarily the selected implementation.
        ProviderCheck provider = ProviderCheck::Unverified;
        std::vector<Implementation> candidates{};
        std::optional<Implementation> selected{};
        Kind kind = Kind::Function;
    };

    struct BindingPlan {
        std::map<std::string, PlannedBinding> required;
        std::vector<std::string> unknown_imports;
        std::set<std::string> direct{};                                     // Union of root requests.
        std::map<std::string, std::set<std::string>> module_imports{};      // Module ID -> canonical keys.
        std::map<std::string, std::set<std::string>> unknown_dependencies{};// Module ID -> linker names.
        std::vector<std::string> cycle{};                                   // First closed path of provider IDs.
        std::vector<std::string> provider_order{};                          // Dependencies before consumers; empty on cycles.
        std::set<std::string> roots{};                                      // Named roots also appear in module_imports, even without SDK imports.
        bool ready() const;
    };

    BindingPlan plan_modules(const BindingTable &table, const ModuleSet &modules, const std::string &platform,
                             Image image, const Providers &providers, const Callbacks &callbacks = {},
                             const std::optional<DatabaseInput> &database = std::nullopt);

    BindingPlan plan_providers(const BindingTable &table, std::span<const std::string_view> sdk_imports,
                               const std::string &platform, Image image, const Providers &providers,
                               const Callbacks &callbacks = {}, const std::optional<DatabaseInput> &database = std::nullopt);

    BindingPlan plan_imports(const BindingTable &table, std::span<const std::string_view> sdk_imports,
                             const std::string &platform, Image image, const Callbacks &callbacks = {},
                             const std::optional<DatabaseInput> &database = std::nullopt, const CheckProvider &check = {});

    class BindingRuntime {
    public:
        BindingRuntime(const BindingTable &table, const std::string &platform, Image image, const Callbacks &callbacks = {},
                       const std::optional<DatabaseInput> &database = std::nullopt);

        const BindingState *find(std::string_view key) const;
        bool callable(std::string_view key) const;

        // Register only explicit, typed host functions. Never convert an image position into a pointer.
        template<FunctionKey Key>
        void bind(Position expected, typename Adapter<Key>::Pointer function) {
            install<Key>(BindingStatus::Located, expected, function);
        }

        template<FunctionKey Key>
        void bind_custom(typename Adapter<Key>::Pointer function) {
            install<Key>(BindingStatus::AwaitingCustom, std::nullopt, function);
        }

        template<FunctionKey Key, typename... Args>
        decltype(auto) invoke(Args &&...args) const {
            using Pointer = typename Adapter<Key>::Pointer;
            auto it = entries_.find(Key.text);
            if (it == entries_.end() || it->second.state.status != BindingStatus::Callable)
                throw std::logic_error(std::string("not callable: ") + Key.text);
            auto fn = std::any_cast<Pointer>(it->second.adapter);
            return fn(std::forward<Args>(args)...);
        }

    private:
        template<FunctionKey Key>
        void install(BindingStatus required, std::optional<Position> expected, typename Adapter<Key>::Pointer function) {
            const std::string key(Key.text);
            auto &entry = entries_.at(key);
            if (!function) throw std::invalid_argument("null adapter: " + key);
            if (entry.state.status != required || entry.state.target() != expected)
                throw std::logic_error("binding is unavailable, already registered or position mismatch: " + key);
            entry.adapter = function;
            entry.state.status = BindingStatus::Callable;
        }

        struct Entry {
            BindingState state;
            std::any adapter;
        };
        std::map<std::string, Entry, std::less<>> entries_;
    };
}// namespace native_sdk
