#pragma once

#include "NativeService.hpp"
#include "ModulePlan.hpp"

#include <functional>
#include <memory>

namespace native_sdk::host {
    enum class ModulePhase { Planned, Loaded, Linked, Running, Stopped };

    struct ModuleFailure {
        std::string id;
        ModulePhase attempted;
        std::string detail;
    };

    // The wrapper is borrowed for the call. FieldTarget storage in the immutable
    // plan remains valid through shutdown; consumers must not outlive the runtime.
    class ApprovedModule final {
    public:
        ApprovedModule(const ApprovedModule &) = delete;
        const native_sdk::DiscoveredModule &image() const { return image_; }
        const native_sdk::ModuleLinks &links() const { return links_; }

    private:
        friend class ModuleRuntime;
        ApprovedModule(const native_sdk::DiscoveredModule &image, const native_sdk::ModuleLinks &links)
            : image_(image), links_(links) {}
        const native_sdk::DiscoveredModule &image_;
        const native_sdk::ModuleLinks &links_;
    };

    struct ModuleEntrypoints {
        std::function<bool()> initialize;
        std::function<void()> shutdown;
    };

    enum class BindingCapability { Native, Provider, Host, Data, FieldOffset };

    struct ImageRange {
        std::size_t begin, end; // Half-open, relative to the image base.
    };

    struct NativeImage {
        native_sdk::Image bytes{};
        std::vector<ImageRange> executable;
        native_sdk::Callbacks callbacks{};
        std::function<bool(const native_sdk::Signature &)> supports_call{};
        std::vector<ImageRange> readable{};
    };

    bool executable_target(native_sdk::ModuleArch arch, native_sdk::Image image,
                           std::span<const ImageRange> executable, native_sdk::Position offset);

    struct PlatformBackend {
        std::set<BindingCapability> bindings;
        // Inspect without executing code. Map the same image, or throw on identity drift.
        ModuleInspector inspect;
        std::function<void(const ApprovedModule &)> map;
        // Bind/verify the planned imports and return resident entrypoints without calling them.
        std::function<ModuleEntrypoints(const ApprovedModule &)> link;
        std::function<native_sdk::ServiceAccessor(const ApprovedModule &, const std::string &)> accessor{};
        NativeImage native{};
    };

    struct RuntimeOptions {
        std::string platform;
        std::vector<std::filesystem::path> files;
        std::set<std::string> roots;
        std::map<std::string, ModulePolicy> policies;
        std::set<std::string> available_services;
        std::function<decltype(native_sdk::CompiledProvider::check)(const native_sdk::DiscoveredModule &)> authorize;
        std::map<std::string, native_sdk::BindingPolicy> binding_policies;
        std::optional<native_sdk::DatabaseInput> database;
    };

    // Construction performs offline admission and planning only. Single host thread.
    class ModuleRuntime final {
    public:
        ModuleRuntime(const ContractCatalog &catalog, RuntimeOptions options, PlatformBackend backend);
        ~ModuleRuntime();
        ModuleRuntime(const ModuleRuntime &) = delete;
        ModuleRuntime &operator=(const ModuleRuntime &) = delete;

        bool start();
        bool shutdown();
        const ModulePlan &plan() const;
        const auto &excluded() const { return plan().excluded(); }
        const std::map<std::filesystem::path, std::string> &rejected() const;
        const std::map<std::string, ModuleFailure> &failures() const;
        const std::map<std::string, std::string> &blocked() const;
        const std::optional<ModuleFailure> &shutdown_failure() const;

    private:
        struct State;
        std::unique_ptr<State> state_;
    };
}// namespace native_sdk::host
