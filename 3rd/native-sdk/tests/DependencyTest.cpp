#include "DstBindings.hpp"
#include "GumImports.hpp"
#include "LinkPlan.hpp"

#include <frida-gum.h>

int main(int argc, char **argv) {
    if (argc != 3) return 1;
    using namespace native_sdk;
    gum_init_embedded();
    struct Cleanup {
        ~Cleanup() { gum_deinit_embedded(); }
    } cleanup;
#ifdef __APPLE__
    constexpr auto format = PluginFormat::MachO;
#else
    constexpr auto format = PluginFormat::Elf;
#endif
    const auto &table = generated::symbols();
    const auto &root = table.at("LocalOnly()").link_name;
    const auto &add = table.at("Add(int,int)").link_name;
    Providers providers;
    auto register_module = [&](const char *id, const char *path, const std::string &symbol) {
        auto &module = providers.compiled[id];
        module.exports.insert(symbol);
        const auto names = read_sdk_imports(path, format);
        module.imports.insert(names.begin(), names.end());
        module.check = [](auto, const auto &) { return ProviderCheck::Verified; };
    };
    register_module("derived", argv[1], root);
    register_module("base", argv[2], add);
    const std::string_view imports[]{root};
    const auto plan = plan_providers(table, imports, "mock", {}, providers);
    if (!plan.ready() || plan.required.size() != 2 || plan.direct.size() != 1 ||
        !plan.module_imports.at("derived").contains("Add(int,int)") || !plan.module_imports.at("base").empty() ||
        plan.required.at("Add(int,int)").selected->provider_id != "base")
        return 2;
    const auto links = make_link_plan(plan, "host");
    if (links.modules.size() != 3 || links.modules[0].consumer != "base" || links.modules[1].consumer != "derived" ||
        links.modules[2].consumer != "host" || std::get<ExportTarget>(links.modules[1].imports.at(add).target).module_id != "base" ||
        std::get<ExportTarget>(links.modules[2].imports.at(root).target).module_id != "derived")
        return 4;
    return dst::LocalOnly() == 42 ? 0 : 3;
}
