#include "DstBindings.hpp"
#include "DstImports.hpp"

#ifdef DST_SDK_GUM_IMPORTS
#include "GumImports.hpp"
#include <frida-gum.h>
#endif

#include <dlfcn.h>
#include <iostream>
#include <set>

int main(int argc, char **argv) {
    if (argc < 2) return 1;
    using namespace native_sdk;
    std::vector<std::string_view> imports(argv + 2, argv + argc);
#ifdef DST_SDK_GUM_IMPORTS
    gum_init_embedded();
    struct Cleanup {
        ~Cleanup() { gum_deinit_embedded(); }
    } cleanup;
#ifdef __APPLE__
    constexpr auto format = PluginFormat::MachO;
#else
    constexpr auto format = PluginFormat::Elf;
#endif
    const auto names = read_sdk_imports(argv[1], format);
    if (argc == 2) imports.assign(names.begin(), names.end());
    else if (std::set<std::string_view>(imports.begin(), imports.end()) != std::set<std::string_view>(names.begin(), names.end())) {
        std::cerr << "Gum and nm disagree on SDK imports\n";
        return 7;
    }
    try {
        read_sdk_imports(std::string(argv[1]) + ".missing", format);
        return 8;
    } catch (const std::runtime_error &) {
    }
#endif
    if (imports.size() != 3) {
        std::cerr << "expected exactly three SDK imports, got " << imports.size() << '\n';
        return 1;
    }
    // Exercise the synthetic win binding fixture independently of the host's native linker.
    const std::uint8_t image[]{0, 0xe8, 1, 2, 3, 4};
    Callbacks callbacks;
    callbacks.transforms["FindEntry"] = [](Image, Candidate c) { return c.current - 1; };
    const auto plan = plan_imports(generated::symbols(), imports, "win", image, callbacks);
    if (!plan.unknown_imports.empty() || plan.required.size() != 3 || plan.ready() ||
        plan.required.at("Add(int,int)").state.target() != 0 ||
        plan.required.at("Simulation::Inspect(Entity const*)").state.target() != 0 ||
        plan.required.at("Controller::HasSimulation() const").state.status != BindingStatus::AwaitingCustom)
        return 6;
    auto *plugin = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!plugin) {
        std::cerr << dlerror() << '\n';
        return 2;
    }
    std::set<std::string_view> expected{"Add(int,int)", "Simulation::Inspect(Entity const*)", "Controller::HasSimulation() const"};
    Providers providers;
    auto &mock = providers.compiled["mock"];
    mock.check = [](std::string_view, const BindingEntry &) { return ProviderCheck::Verified; };
    for (const auto &entry: native_sdk::generated::imports) {
        const bool required = expected.erase(entry.key) != 0;
        const auto row = plan.required.find(std::string(entry.key));
        const bool imported = row != plan.required.end() && row->second.link_name == entry.link_name;
        const bool provided = dlsym(plugin, entry.link_name.data()) != nullptr;
        if (provided) mock.exports.emplace(entry.link_name);
        if (imported != required || provided != required) {
            std::cerr << "import/provider mismatch: " << entry.key << '\n';
            return 3;
        }
    }
    // The mock definitions and plugin were built together against the same generated header.
    auto matches = plan_providers(generated::symbols(), imports, "mock", {}, providers);
    if (!matches.ready() || matches.required.size() != 3) return 9;
    for (const auto &[key, row]: matches.required)
        if (!row.selected || row.selected->provider_id != "mock") return 10;
    if (!expected.empty()) {
        std::cerr << "missing provider symbol: " << *expected.begin() << '\n';
        return 4;
    }
    using Tick = int (*)(const dst::Controller *);
    auto tick = reinterpret_cast<Tick>(dlsym(plugin, "plugin_tick"));
    // The generated views are nonconstructible. Link the member, but don't fabricate a game object.
    if (!tick || tick(nullptr) != 42 || tick(nullptr) != 43) return 5;
    return dlclose(plugin);
}
