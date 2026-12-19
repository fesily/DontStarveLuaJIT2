#include "BindingRuntime.hpp"
#include "GumImports.hpp"
#include "LinkPlan.hpp"
#include <frida-gum.h>
#include <algorithm>
#include <iostream>

static int virtual_contract(const char *plugin_path, const char *core_path, const std::string &root, const std::string &add) {
    using namespace dst::sdk;
    const auto plugin = inspect_windows_module(plugin_path);
    const auto core = inspect_windows_module(core_path);
    if (plugin.imports != std::set{root} || !plugin.exports.empty() || core.exports != std::set{root} ||
        core.imports != std::set{add})
        return 4;

    // Names come from the target compiler's .def; only the native image and ABI verdict are synthetic.
    BindingTable table;
    table["LocalOnly()"] = {{Kind::Function, "int", {}}, {}, {}, root};
    table["Add(int,int)"] = {{Kind::Function, "int", {"int", "int"}}, {{"win", 0}}, {}, add};
    Providers providers;
    const std::vector<std::string_view> imports(plugin.imports.begin(), plugin.imports.end());
    const std::uint8_t image[]{0};
    auto run = [&] { return plan_providers(table, imports, "win", image, providers); };
    if (run().ready()) return 5;
    providers.compiled["core"] = {core.exports, [](auto, const auto &) { return ProviderCheck::Verified; }, core.imports};
    if (run().ready()) return 6;
    providers.native = [](auto, const auto &, const auto &) { return ProviderCheck::Verified; };
    const auto plan = run();
    if (!plan.ready() || plan.direct != std::set<std::string>{"LocalOnly()"} || plan.required.size() != 2 ||
        plan.required.at("LocalOnly()").selected->provider_id != "core" ||
        !plan.module_imports.at("core").contains("Add(int,int)") ||
        plan.required.at("Add(int,int)").selected->kind != ProviderKind::Native)
        return 7;
    const auto links = make_link_plan(plan, "virtual_plugin");
    if (links.modules.size() != 2 || links.modules[0].consumer != "core" || links.modules[1].consumer != "virtual_plugin" ||
        std::get<NativeTarget>(links.modules[0].imports.at(add).target).image_offset != 0 ||
        std::get<ExportTarget>(links.modules[1].imports.at(root).target).module_id != "core")
        return 8;
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 4) return 2;
    gum_init_embedded();
    struct Cleanup {
        ~Cleanup() { gum_deinit_embedded(); }
    } cleanup;
    if (std::string_view(argv[3]) == "--virtual" && argc == 6) return virtual_contract(argv[1], argv[2], argv[4], argv[5]);
    if (std::string_view(argv[3]) == "--wrong-provider") {
        try {
            dst::sdk::inspect_windows_module(argv[1]);
            return 1;
        } catch (const std::runtime_error &e) {
            if (std::string_view(e.what()) != "SDK import from unexpected DLL") return 1;
        }
        try {
            dst::sdk::inspect_windows_contract(argv[1], argv[2]);
        } catch (const std::runtime_error &e) {
            return std::string_view(e.what()) == "SDK import from unexpected DLL" ? 0 : 1;
        }
        return 1;
    }
    auto split = std::find(argv + 3, argv + argc, std::string("--missing"));
    if (split == argv + argc) return 2;
    auto names = dst::sdk::read_sdk_imports(argv[1], dst::sdk::PluginFormat::Pe);
    auto contract = dst::sdk::inspect_windows_contract(argv[1], argv[2]);
    std::set<std::string> expected(argv + 3, split);
    for (auto it = split + 1; it != argv + argc; ++it) expected.erase(*it);
    if (contract.exports != expected) return 3;
    if (names == std::vector<std::string>(argv + 3, split) && contract.imports == names &&
        contract.missing_exports == std::vector<std::string>(split + 1, argv + argc))
        return 0;
    for (const auto &name: contract.missing_exports) std::cerr << "missing: " << name << '\n';
    for (const auto &name: names) std::cerr << name << '\n';
    return 1;
}
