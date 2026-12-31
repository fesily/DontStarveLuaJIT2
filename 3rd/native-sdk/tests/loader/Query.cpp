#include "ModuleRuntime.hpp"
#include "../FixtureInspection.hpp"
#include "DstBindings.hpp"
#include "profilerQuery.hpp"
#include "profilerBindings.hpp"

#include <dlfcn.h>
#include <stdexcept>
#include <thread>

int main(int argc, char **argv) {
    using namespace native_sdk::host;
    using namespace native_sdk;
    if (argc != 3) return 1;
    // This fixture supplies trusted discovery data; the Gum suite tests binary discovery separately.
#ifdef __APPLE__
    constexpr auto format = PluginFormat::MachO;
#else
    constexpr auto format = PluginFormat::Elf;
#endif
    ContractCatalog catalog(format, ModuleArch::TEST_ARCH);
    catalog.add("profiler", generated::profiler::Contract::digest, generated::profiler::symbols());
    catalog.add("DstSDK", std::string(64, 'a'), generated::symbols());
    const auto &lookup = catalog.table.at(service_lookup_key).link_name;
    RuntimeOptions options;
    options.platform = "mock";
    options.files = {argv[1], argv[2]};
    options.roots = {"optional"};
    options.authorize = [](const auto &) {
        return [](auto key, const auto &) {
            if (key != "profiler::GetProfiler()") throw std::runtime_error("unexpected whole-contract lookup");
            return ProviderCheck::Verified;
        };
    };
    std::set<std::string> exports;
    for (const auto &[name, owner]: catalog.symbols.owners)
        if (owner == "profiler") exports.insert(name);
    void *handle = nullptr;
    void *client = nullptr;
    unsigned (*sample_ticks)() = nullptr;
    auto symbol = [&](const char *name) {
        auto *address = dlsym(handle, name);
        if (!address) throw std::runtime_error(dlerror());
        return address;
    };
    PlatformBackend backend{
            {BindingCapability::Host},
            [&](const auto &path, const auto *) {
                const bool metrics = path == argv[1];
                const auto contract = metrics ? "profiler" : "DstSDK";
                auto image = fixture_image(format, ModuleArch::TEST_ARCH, metrics ? "metrics" : "optional",
                                           contract, catalog.target.digests.at(contract), metrics);
                if (metrics) image.symbols.exports = exports;
                else image.symbols.imports.insert(lookup);
                return image;
            },
            [&](const ApprovedModule &module) {
                const auto &id = module.image().id;
                if (id == "optional" && !client) {
                    client = dlopen(argv[2], RTLD_NOW | RTLD_LOCAL);
                    if (!client) throw std::runtime_error(dlerror());
                    return;
                }
                if (id != "metrics" || handle) throw std::runtime_error("unexpected load");
                handle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
                if (!handle) throw std::runtime_error(dlerror());
            },
            [&](const ApprovedModule &module) -> ModuleEntrypoints {
                const auto &links = module.links();
                if (links.consumer == "optional") {
                    if (links.imports.size() != 1 || !std::holds_alternative<HostTarget>(links.imports.at(lookup).target) ||
                        dlsym(RTLD_DEFAULT, lookup.c_str()) != reinterpret_cast<void *>(&native_sdk::LookupService))
                        throw std::runtime_error("incorrect Loader binding");
                    sample_ticks = reinterpret_cast<unsigned (*)()>(dlsym(client, "sample_ticks"));
                    if (!sample_ticks) throw std::runtime_error(dlerror());
                    return {};
                }
                for (const auto &name: exports) symbol(name.c_str());
                return {reinterpret_cast<bool (*)()>(symbol("NativeModuleInitialize")),
                        reinterpret_cast<void (*)()>(symbol("NativeModuleShutdown"))};
            }};
    int resolved = 0;
    backend.accessor = [&](const ApprovedModule &module, const auto &name) {
        if (module.image().id != "metrics") throw std::runtime_error("foreign provider");
        ++resolved;
        return reinterpret_cast<ServiceAccessor>(symbol(name.c_str()));
    };
    ModuleRuntime session(catalog, options, backend);
    using Interface = profiler::IProfiler;
    if (available<Interface>() || query<Interface>()) return 12;
    auto partial = options;
    partial.roots = {"strong"};
    auto subset = backend;
    subset.inspect = [&](const auto &path, const auto *symbols) {
        if (path == argv[1]) {
            auto image = backend.inspect(path, symbols);
            image.symbols.exports = {catalog.table.at("profiler::GetProfiler()").link_name};
            return image;
        }
        auto image = fixture_image(format, ModuleArch::TEST_ARCH, "strong", "profiler",
                                   catalog.target.digests.at("profiler"));
        image.symbols.imports.insert(catalog.table.at("profiler::End()").link_name);
        return image;
    };
    ModuleRuntime accessor_only(catalog, partial, subset);
    if (!accessor_only.start() || !accessor_only.excluded().contains("strong") || !available<Interface>() ||
        !accessor_only.shutdown() || handle) return 11;
    if (!session.start() || session.plan().requests().size() != 1 || handle) return 2;
    if (!available<Interface>() || find<Interface>() || !sample_ticks || handle) return 7;
    bool isolated = false;
    std::thread worker([&] { isolated = !available<Interface>() && sample_ticks() == 0; });
    worker.join();
    if (!isolated || handle) return 13;
    ServiceAccessor invalid{};
    if (native_sdk::LookupService("profiler", "wrong", "profiler::IProfiler", static_cast<unsigned>(ServiceMode::Query), &invalid) ||
        handle || invalid) return 8;
    if (sample_ticks() != 73 || !handle) return 9;
    const auto &request = session.plan().requests().at({"profiler", "profiler::IProfiler"});
    if (request.provider != "metrics" || request.accessor != catalog.table.at("profiler::GetProfiler()").link_name)
        return 3;
    auto running = reinterpret_cast<bool (*)()>(symbol("fixture_running"));
    auto resolve = [&](const char *key) {
        const auto &name = catalog.table.at(key).link_name;
        return symbol(name.c_str());
    };
    if (!running()) return 4;
    auto direct = reinterpret_cast<decltype(&profiler::GetProfiler)>(resolve("profiler::GetProfiler()"));
    if (direct() != find<Interface>() || direct() != query<Interface>() || resolved != 1) return 10;
    reinterpret_cast<void (*)(unsigned)>(resolve("profiler::Begin(unsigned int)"))(42);
    if (reinterpret_cast<decltype(&profiler::End)>(resolve("profiler::End()"))().ticks != 42) return 5;
    return session.shutdown() &&
                           !running() && !find<Interface>() && !query<Interface>() && !sample_ticks() ? 0 : 6;
}
