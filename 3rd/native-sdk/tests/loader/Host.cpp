#include "DstBindings.hpp"
#include "ModuleRuntime.hpp"
#include "../FixtureInspection.hpp"

#include <dlfcn.h>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string_view>

struct Module {
    const char *path;
    void *handle = nullptr;
    bool (*initialize)() = nullptr;
    void (*shutdown)() = nullptr;
    int (*state)() = nullptr;

    template<class T = void *>
    T symbol(const char *name) const {
        auto *address = dlsym(handle, name);
        Dl_info info{};
        if (!address || !dladdr(address, &info) || !info.dli_fname || !std::filesystem::equivalent(path, info.dli_fname))
            throw std::runtime_error(std::string("missing or foreign export: ") + name);
        return reinterpret_cast<T>(address);
    }
};

int main(int argc, char **argv) {
    using namespace native_sdk::host;
    using namespace native_sdk;
    if (argc < 2) return 1;
    const std::string_view mode = argv[1];
    const bool logical = mode.starts_with("logical-");
    const bool expect_mismatch = mode == "other" || mode == "logical-collision";
    if (argc != (logical ? 8 : 7)) return 1;
    if (mode == "logical-collision" && !dlopen(argv[7], RTLD_NOW | RTLD_GLOBAL)) {
        std::cerr << dlerror() << '\n';
        return 1;
    }
    const auto &table = generated::symbols();
    if (table.at("Add(int,int)").link_name != argv[5] || table.at("LocalOnly()").link_name != argv[6]) return 2;
    std::map<std::string, Module> modules{{"base", {argv[2]}}, {"derived", {argv[3]}}, {"plugin", {argv[4]}}};
#ifdef __APPLE__
    constexpr auto format = PluginFormat::MachO;
#else
    constexpr auto format = PluginFormat::Elf;
#endif
#ifdef __aarch64__
    constexpr auto arch = ModuleArch::Arm64;
#else
    constexpr auto arch = ModuleArch::X64;
#endif
    const std::string digest(64, 'a');
    ContractCatalog catalog(format, arch);
    catalog.add("DstSDK", digest, table);
    RuntimeOptions options;
    options.platform = "mock";
    options.files = {argv[2], argv[3], argv[4]};
    options.roots = {"plugin"};
    options.authorize = [](const auto &) { return [](auto, const auto &) { return ProviderCheck::Verified; }; };
    const bool derived_lifecycle = !logical || mode == "logical-services";
    std::vector<std::string> initialized, stopped;
    PlatformBackend backend;
    backend.bindings.insert(BindingCapability::Provider);
    // Synthetic offline facts; the imports and lifecycle entrypoints are checked against live images.
    backend.inspect = [&](const auto &path, const auto *) {
        const std::string id = path == argv[2] ? "base" : path == argv[3] ? "derived" : "plugin";
        auto image = fixture_image(format, arch, id, "DstSDK", digest,
                                   id == "plugin" || (id == "derived" && derived_lifecycle));
        if (id == "base") image.symbols.exports.insert(argv[5]);
        if (id == "derived") image.symbols = {{argv[5]}, {argv[6]}};
        if (id == "plugin") image.symbols.imports.insert(argv[6]);
        return image;
    };
    backend.map = [&](const ApprovedModule &approved) {
        const auto &id = approved.image().id;
        auto &module = modules.at(id);
        const bool publish = logical && id != "plugin";
        module.handle = dlopen(module.path, RTLD_NOW | (publish ? RTLD_GLOBAL : RTLD_LOCAL));
        if (!module.handle) throw std::runtime_error(dlerror());
    };
    backend.link = [&](const ApprovedModule &approved) -> ModuleEntrypoints {
        const auto &links = approved.links();
        auto &consumer = modules.at(links.consumer);
        for (const auto &[name, edge]: links.imports) {
            const auto &provider = modules.at(std::get<ExportTarget>(edge.target).module_id);
            auto *expected = provider.symbol(name.c_str());
            auto *actual = consumer.symbol<void *(*)()>("fixture_import")();
            if (!actual || actual != expected) throw std::runtime_error("provider mismatch: " + name);
        }
        if (!approved.image().plugin_lifecycle) return {};
        consumer.initialize = consumer.symbol<bool (*)()>("NativeModuleInitialize");
        consumer.shutdown = consumer.symbol<void (*)()>("NativeModuleShutdown");
        consumer.state = consumer.symbol<int (*)()>("fixture_state");
        return {[&, id = links.consumer] {
                    initialized.push_back(id);
                    return consumer.initialize() && consumer.state() == 1;
                },
                [&, id = links.consumer] {
                    consumer.shutdown();
                    if (consumer.state() != 2) throw std::runtime_error("shutdown failed");
                    stopped.push_back(id);
                }};
    };
    ModuleRuntime runtime(catalog, options, backend);
    if (runtime.plan().links().modules.size() != 3) return 3;
    if (!runtime.start()) {
        const auto &failure = runtime.failures().begin()->second;
        std::cerr << failure.id << ": " << failure.detail << '\n';
        if (!runtime.shutdown()) return 7;
        if (expect_mismatch && initialized.empty() && failure.id == "derived" &&
            failure.attempted == ModulePhase::Linked && failure.detail == std::string("provider mismatch: ") + argv[5])
            return 0;
        return 4;
    }
    std::vector<std::string> expected;
    if (derived_lifecycle) expected.push_back("derived");
    expected.push_back("plugin");
    if (expect_mismatch || initialized != expected) return 5;
    if (runtime.plan().link_only().size() != (derived_lifecycle ? 1 : 2)) return 5;
    const int result = modules.at("plugin").symbol<int (*)()>("plugin_tick")();
    if (!runtime.shutdown() || stopped != std::vector<std::string>(expected.rbegin(), expected.rend())) return 7;
    std::cout << "plugin -> LocalOnly -> Add: " << result << '\n';
    return result == 42 ? 0 : 6;
}
