#include "ModuleSession.hpp"
#include "DstBindings.hpp"
#include "profilerQuery.hpp"
#include "profilerBindings.hpp"

#include <dlfcn.h>
#include <stdexcept>
#include <thread>

int main(int argc, char **argv) {
    using namespace ds::plugin;
    using namespace dst::sdk;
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
    ModuleInputs inputs;
    inputs.roots.plugins["optional"] = {lookup};
    inputs.link_only.insert("optional");
    inputs.manifests["metrics"] = {};
    auto &provider = inputs.providers.compiled["metrics"];
    provider.check = [](auto key, const auto &) {
        if (key != "profiler::GetProfiler()") throw std::runtime_error("unexpected whole-contract lookup");
        return ProviderCheck::Verified;
    };
    for (const auto &[name, owner]: catalog.symbols.owners)
        if (owner == "profiler") provider.exports.insert(name);
    void *handle = nullptr;
    void *client = nullptr;
    unsigned (*sample_ticks)() = nullptr;
    auto symbol = [&](const char *name) {
        auto *address = dlsym(handle, name);
        if (!address) throw std::runtime_error(dlerror());
        return address;
    };
    ModuleOperations ops{
            [&](const auto &id) {
                if (id == "optional" && !client) {
                    client = dlopen(argv[2], RTLD_NOW | RTLD_LOCAL);
                    if (!client) throw std::runtime_error(dlerror());
                    return;
                }
                if (id != "metrics" || handle) throw std::runtime_error("unexpected load");
                handle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
                if (!handle) throw std::runtime_error(dlerror());
            },
            [&](const ModuleLinks &links) {
                if (links.consumer == "optional") {
                    if (links.imports.size() != 1 || !std::holds_alternative<HostTarget>(links.imports.at(lookup).target) ||
                        dlsym(RTLD_DEFAULT, lookup.c_str()) != reinterpret_cast<void *>(&dst::LookupService))
                        throw std::runtime_error("incorrect Loader binding");
                    sample_ticks = reinterpret_cast<unsigned (*)()>(dlsym(client, "sample_ticks"));
                    if (!sample_ticks) throw std::runtime_error(dlerror());
                    return;
                }
                for (const auto &name: provider.exports) symbol(name.c_str());
            },
            [&](const auto &) { return reinterpret_cast<bool (*)()>(symbol("DstModuleInitialize"))(); }};
    int resolved = 0;
    ops.accessor = [&](const auto &id, const auto &name) {
        if (id != "metrics") throw std::runtime_error("foreign provider");
        ++resolved;
        return reinterpret_cast<ServiceAccessor>(symbol(name.c_str()));
    };
    ModuleSession session(catalog, inputs, ops, "mock", {});
    using Interface = profiler::IProfiler;
    if (available<Interface>() || query<Interface>()) return 12;
    auto partial = inputs;
    partial.roots.plugins.clear();
    partial.roots.plugins["strong"] = {catalog.table.at("profiler::End()").link_name};
    partial.manifests["strong"] = {};
    partial.providers.compiled.at("metrics").exports = {catalog.table.at("profiler::GetProfiler()").link_name};
    ModuleSession accessor_only(catalog, partial, ops, "mock", {});
    if (!accessor_only.start() || !accessor_only.excluded().contains("strong") || !available<Interface>() ||
        !accessor_only.shutdown({}) || handle) return 11;
    if (!session.start() || session.plan().requests().size() != 1 || handle) return 2;
    if (!available<Interface>() || find<Interface>() || !sample_ticks || handle) return 7;
    bool isolated = false;
    std::thread worker([&] { isolated = !available<Interface>() && sample_ticks() == 0; });
    worker.join();
    if (!isolated || handle) return 13;
    ServiceAccessor invalid{};
    if (dst::LookupService("profiler", "wrong", "profiler::IProfiler", static_cast<unsigned>(ServiceMode::Query), &invalid) ||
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
    return session.shutdown([&](const auto &) { reinterpret_cast<void (*)()>(symbol("DstModuleShutdown"))(); }) &&
                           !running() && !find<Interface>() && !query<Interface>() && !sample_ticks() ? 0 : 6;
}
