#include "DstBindings.hpp"
#include "ModuleLifecycle.hpp"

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
    using namespace ds::plugin;
    using namespace dst::sdk;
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
    ModuleSet roots;
    roots.plugins["plugin"].insert(argv[6]);
    Providers providers;
    // Only these test libraries, built with the same compiler and generated contract, are authorized.
    auto verified = [](auto, const auto &) { return ProviderCheck::Verified; };
    providers.compiled["base"] = {{argv[5]}, verified, {}};
    providers.compiled["derived"] = {{argv[6]}, verified, {argv[5]}};
    const auto plan = plan_modules(table, roots, "mock", {}, providers);
    if (!plan.ready() || plan.required.size() != 2) return 3;
    std::map<std::string, ModuleManifest> plugins{{"plugin", {}}};
    std::set<std::string> link_only{"base"};
    if (logical && mode != "logical-services")
        link_only.insert("derived");
    else
        plugins.emplace("derived", ModuleManifest{});
    ModuleLifecycle lifecycle(make_link_plan(plan), plugins, {}, link_only);
    std::vector<std::string> initialized, stopped;
    ModuleOperations ops;
    ops.load = [&](const std::string &id) {
        auto &module = modules.at(id);
        const bool publish = logical && id != "plugin";
        module.handle = dlopen(module.path, RTLD_NOW | (publish ? RTLD_GLOBAL : RTLD_LOCAL));
        if (!module.handle) throw std::runtime_error(dlerror());
    };
    ops.link = [&](const ModuleLinks &links) {
        auto &consumer = modules.at(links.consumer);
        for (const auto &[name, edge]: links.imports) {
            const auto &provider = modules.at(std::get<ExportTarget>(edge.target).module_id);
            auto *expected = provider.symbol(name.c_str());
            auto *actual = consumer.symbol<void *(*)()>("fixture_import")();
            if (!actual || actual != expected) throw std::runtime_error("provider mismatch: " + name);
        }
        if (plugins.contains(links.consumer)) {
            consumer.initialize = consumer.symbol<bool (*)()>("DstModuleInitialize");
            consumer.shutdown = consumer.symbol<void (*)()>("DstModuleShutdown");
            consumer.state = consumer.symbol<int (*)()>("fixture_state");
        }
    };
    ops.initialize = [&](const std::string &id) {
        auto &module = modules.at(id);
        initialized.push_back(id);
        return module.initialize() && module.state() == 1;
    };
    const bool ok = lifecycle.activate(ops);
    if (!ok) {
        const auto &failure = *lifecycle.failure();
        std::cerr << failure.id << ": " << failure.detail << '\n';
        if (expect_mismatch && initialized.empty() && failure.id == "derived" &&
            failure.attempted == ModulePhase::Linked && failure.detail == std::string("provider mismatch: ") + argv[5])
            return 0;
        return 4;
    }
    std::vector<std::string> expected;
    if (plugins.contains("derived")) expected.push_back("derived");
    expected.push_back("plugin");
    if (expect_mismatch || initialized != expected) return 5;
    for (const auto &id: link_only)
        if (lifecycle.phase(id) != ModulePhase::Linked) return 5;
    const int result = modules.at("plugin").symbol<int (*)()>("plugin_tick")();
    if (!lifecycle.shutdown([&](const auto &id) {
            auto &module = modules.at(id);
            module.shutdown();
            if (module.state() != 2) throw std::runtime_error("shutdown failed");
            stopped.push_back(id);
        }) || stopped != std::vector<std::string>(expected.rbegin(), expected.rend())) return 7;
    std::cout << "plugin -> LocalOnly -> Add: " << result << '\n';
    return result == 42 ? 0 : 6;
}
