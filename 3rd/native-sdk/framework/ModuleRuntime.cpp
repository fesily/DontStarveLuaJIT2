#include "ModuleRuntime.hpp"
#include "ModuleSession.hpp"

namespace native_sdk::host {
    using namespace native_sdk;

    bool executable_target(ModuleArch arch, Image image, std::span<const ImageRange> executable, Position offset) {
        if (arch != ModuleArch::Arm64 && arch != ModuleArch::X64) return false;
        const std::size_t width = arch == ModuleArch::Arm64 ? 4 : 1;
        if (offset >= image.size() || width > image.size() - offset ||
            reinterpret_cast<std::uintptr_t>(image.data() + offset) % width) return false;
        for (const auto &range: executable)
            if (range.begin <= offset && offset < range.end && range.end <= image.size() &&
                width <= range.end - offset) return true;
        return false;
    }

    static CheckProvider native_provider(ModuleArch arch, const NativeImage &image) {
        return [arch, &image](std::string_view, const BindingEntry &entry, const BindingState &state) {
            const auto target = state.target();
            if (!target) return ProviderCheck::Incompatible;
            const auto &signature = entry.signature;
            if (signature.dynamic_field) {
                if (!entry.data_size || !entry.data_alignment || *target > INT32_MAX ||
                    entry.data_size > INT32_MAX - *target || *target % entry.data_alignment)
                    return ProviderCheck::Incompatible;
                return ProviderCheck::Verified;
            }
            if (signature.kind == Kind::Global) {
                if (!entry.data_size || !entry.data_alignment || *target >= image.bytes.size() ||
                    reinterpret_cast<std::uintptr_t>(image.bytes.data() + *target) % entry.data_alignment)
                    return ProviderCheck::Incompatible;
                for (auto range: image.readable)
                    if (range.begin <= *target && *target < range.end && range.end <= image.bytes.size() &&
                        entry.data_size <= range.end - *target) return ProviderCheck::Verified;
                return ProviderCheck::Incompatible;
            }
            if (!executable_target(arch, image.bytes, image.executable, *target)) return ProviderCheck::Incompatible;
            if (signature.kind == Kind::Function && signature.address_only) return ProviderCheck::Verified;
            if (signature.kind != Kind::Function || signature.is_callback || signature.variadic ||
                signature.is_virtual || (image.supports_call && !image.supports_call(signature)))
                return ProviderCheck::Incompatible;
            return ProviderCheck::Verified;
        };
    }

    struct ModuleRuntime::State {
        PlatformBackend backend;
        std::map<std::filesystem::path, std::string> rejected;
        std::map<std::string, DiscoveredModule> images;
        std::map<std::string, const ModuleLinks *> links;
        std::map<std::string, ModuleEntrypoints> entries;
        std::optional<ModuleSession> session;

        ApprovedModule approved(const std::string &id) const {
            return ApprovedModule(images.at(id), *links.at(id));
        }

        void link(const ModuleLinks &module) {
            const auto &id = module.consumer;
            auto pair = backend.link(approved(id));
            const bool expected = images.at(id).plugin_lifecycle;
            if (bool(pair.initialize) != expected || bool(pair.shutdown) != expected)
                throw std::runtime_error("resident lifecycle differs from inspected module");
            if (expected) entries.emplace(id, std::move(pair));
        }
    };

    ModuleRuntime::ModuleRuntime(const ContractCatalog &catalog, RuntimeOptions options, PlatformBackend backend)
        : state_(std::make_unique<State>()) {
        if (!backend.inspect || !backend.map || !backend.link)
            throw std::invalid_argument("incomplete platform backend");
        auto &state = *state_;
        state.backend = std::move(backend);
        auto [modules, rejected] = discover_modules(options.files, state.backend.inspect, &catalog.symbols);
        state.rejected = std::move(rejected);
        auto inputs = prepare_modules(modules, catalog.target, std::move(options.roots), [&](const auto &module) {
            return options.authorize ? options.authorize(module) : decltype(CompiledProvider::check){};
        }, options.policies);
        const auto &native = state.backend.native;
        inputs.providers.native = native_provider(catalog.target.architecture, native);
        inputs.available_services = std::move(options.available_services);
        inputs.providers.policies = std::move(options.binding_policies);
        auto plan = ModulePlan::build(catalog, std::move(inputs), options.platform, native.bytes,
                                      native.callbacks, options.database);
        for (auto &module: modules)
            if (!plan.excluded().contains(module.id)) state.images.emplace(module.id, std::move(module));

        ModuleOperations ops;
        ops.load = [&state](const auto &id) { state.backend.map(state.approved(id)); };
        ops.link = [&state](const auto &module) { state.link(module); };
        ops.initialize = [&state](const auto &id) { return state.entries.at(id).initialize(); };
        if (!plan.requests().empty()) {
            if (!state.backend.accessor) throw std::invalid_argument("backend lacks service accessor lookup");
            ops.accessor = [&state](const auto &id, const auto &name) {
                return state.backend.accessor(state.approved(id), name);
            };
        }
        state.session.emplace(std::move(plan), std::move(ops));
        // Check the whole immutable plan, including modules reachable only via query<T>().
        for (const auto &module: this->plan().links().modules) {
            state.links.emplace(module.consumer, &module);
            for (const auto &[name, edge]: module.imports) {
                const auto required = std::holds_alternative<FieldTarget>(edge.target) ? BindingCapability::FieldOffset
                                    : std::holds_alternative<NativeTarget>(edge.target) ? BindingCapability::Native
                                    : std::holds_alternative<ExportTarget>(edge.target) ? BindingCapability::Provider
                                                                                       : BindingCapability::Host;
                // An opaque code address uses a data slot but still targets executable memory.
                if (!state.backend.bindings.contains(required) ||
                    (catalog.symbols.globals.contains(name) && !state.backend.bindings.contains(BindingCapability::Data)))
                    throw std::invalid_argument("unsupported backend binding: " + module.consumer + ": " + name);
            }
        }
    }

    ModuleRuntime::~ModuleRuntime() = default;
    bool ModuleRuntime::start() { return state_->session->start(); }
    bool ModuleRuntime::shutdown() {
        return state_->session->shutdown([this](const auto &id) { state_->entries.at(id).shutdown(); });
    }
    const ModulePlan &ModuleRuntime::plan() const { return state_->session->plan(); }
    const std::map<std::filesystem::path, std::string> &ModuleRuntime::rejected() const { return state_->rejected; }
    const std::map<std::string, ModuleFailure> &ModuleRuntime::failures() const { return state_->session->failures(); }
    const std::map<std::string, std::string> &ModuleRuntime::blocked() const { return state_->session->blocked(); }
    const std::optional<ModuleFailure> &ModuleRuntime::shutdown_failure() const {
        return state_->session->shutdown_failure();
    }
}// namespace native_sdk::host
