#include "BindingRuntime.hpp"
#include "DstSymbolNames.hpp"
#include "GumImports.hpp"
#include "LinkPlan.hpp"
#include "ModuleDiscovery.hpp"
#include <frida-gum.h>
#include <algorithm>
#include <fstream>
#include <iostream>

static int extension_contract(int argc, char **argv) {
    using namespace native_sdk;
    native_sdk::host::ContractCatalog catalog{PluginFormat::Pe, ModuleArch::X64};
    BindingTable table;
    for (int i = 7; i < argc; ++i)
        table[argv[i]] = {{Kind::Function, "void", {}}, {}, {}, argv[i]};
    catalog.add("profiler", argv[4], table);
    const bool mixed = std::string_view(argv[6]) != "-";
    if (mixed)
        catalog.add("DstSDK", argv[5], {{"Add(int,int)", {{Kind::Function, "int", {"int", "int"}}, {}, {}, argv[6]}}},
                    dst_sdk_import);
    auto scan = native_sdk::host::discover_modules({argv[1], argv[2]}, inspect_module, &catalog.symbols);
    if (!scan.rejected.empty() || scan.modules.size() != 2) return 1;
    const auto &client = scan.modules.front();
    const auto &provider = scan.modules.back();
    if (client.contracts != catalog.target.digests || provider.contracts != client.contracts ||
        client.symbols.imports != provider.symbols.exports || client.symbols.imports.size() != catalog.table.size()) return 2;
    auto inputs = native_sdk::host::prepare_modules(scan.modules, catalog.target, {client.id},
                                             [](const auto &) -> decltype(CompiledProvider::check) {
                                                 return [](auto, const auto &) { return ProviderCheck::Verified; };
                                             });
    auto admitted = native_sdk::host::plan_available_modules(catalog.table, inputs, "win", {});
    if (!admitted.bindings || !admitted.excluded.empty() ||
        admitted.bindings->provider_order != std::vector{provider.id, client.id}) return 3;
    if (mixed) {
        std::ifstream input(client.path, std::ios::binary);
        const std::string original(std::istreambuf_iterator<char>{input}, {});
        const auto header = original.find("NATSDK\x06");
        if (header == original.npos || original.substr(header + 112, 6) != "DstSDK" ||
            original.substr(header + 240, 8) != "profiler") return 5;
        const auto bad = client.path.parent_path() / "malformed-fixture.dll";
        auto rejects = [&](std::size_t offset, const std::string &replacement, std::string_view reason) {
            auto bytes = original;
            bytes.replace(header + offset, replacement.size(), replacement);
            std::ofstream(bad, std::ios::binary).write(bytes.data(), bytes.size());
            auto invalid = native_sdk::host::discover_modules({bad}, inspect_module, &catalog.symbols);
            std::filesystem::remove(bad);
            return invalid.rejected.contains(bad) && invalid.rejected.at(bad).starts_with(reason);
        };
        catalog.add("other", argv[5], {{"other::Test()", {{Kind::Function, "void", {}}, {}, {}, "?Test@other@@YAXXZ"}}});
        if (!rejects(240, std::string("DstSDK\0\0", 8), "duplicate SDK contract") ||
            !rejects(304, "!", "invalid SDK contract digest") ||
            !rejects(240, std::string("other\0\0\0", 8), "undeclared SDK symbol") ||
            !rejects(6, "\x04", "incompatible SDK descriptor")) return 6;
    }
    catalog.symbols.owners.at(argv[7]) = "wrong";
    return native_sdk::host::discover_modules({argv[1]}, inspect_module, &catalog.symbols).rejected.size() == 1 ? 0 : 4;
}

static int service_contract(char **argv) {
    using namespace native_sdk;
    const std::vector modules{discover_module(argv[1]), discover_module(argv[2]), discover_module(argv[4])};
    const auto &plugin = modules.front();
    const auto &derived = modules[1];
    const auto &base = modules.back();
    if (!plugin.plugin_lifecycle || plugin.startup != StartupPolicy::Automatic ||
        !derived.plugin_lifecycle || derived.startup != StartupPolicy::OnDemand ||
        base.plugin_lifecycle || base.startup != StartupPolicy::OnDemand ||
        plugin.symbols.imports.size() != 1 || derived.symbols.imports.size() != 1) return 2;
    BindingTable table;
    table["LocalOnly()"] = {{Kind::Function, "int", {}}, {}, {}, *plugin.symbols.imports.begin()};
    table["Add(int,int)"] = {{Kind::Function, "int", {"int", "int"}}, {}, {}, *derived.symbols.imports.begin()};
    // All files are fixtures from the same toolchain; no explicit activation roots.
    auto inputs = native_sdk::host::prepare_modules(modules, {plugin.format, plugin.architecture, plugin.contracts}, {},
                                              [](const auto &) -> decltype(CompiledProvider::check) {
                                                  return [](auto, const auto &) { return ProviderCheck::Verified; };
                                              });
    auto admitted = native_sdk::host::plan_available_modules(table, inputs, "mock", {});
    if (!admitted.bindings || !admitted.excluded.empty() || make_link_plan(*admitted.bindings).modules.size() != 3 ||
        admitted.bindings->roots != std::set{plugin.id} || admitted.link_only != std::set{base.id} ||
        admitted.startup_order != std::vector<std::string>{derived.id, plugin.id}) return 3;
    return 0;
}

static int virtual_contract(const char *plugin_path, const char *core_path, const std::string &root, const std::string &add,
                            const char *contract_hash) {
    using namespace native_sdk;
    const auto control = std::filesystem::path(core_path).parent_path() / "DstSDK.dll";
    // Names come from the target compiler's .def; only the native image and ABI verdict are synthetic.
    BindingTable table;
    table["LocalOnly()"] = {{Kind::Function, "int", {}}, {}, {}, root};
    table["Add(int,int)"] = {{Kind::Function, "int", {"int", "int"}}, {{"win", 0}}, {}, add};
    native_sdk::host::ContractCatalog catalog{PluginFormat::Pe, ModuleArch::X64};
    catalog.add("DstSDK", contract_hash, table, dst_sdk_import);
    const auto scan = native_sdk::host::discover_modules({plugin_path, control, core_path}, inspect_module, &catalog.symbols);
    if (scan.modules.size() != 2 || scan.rejected.size() != 1 || !scan.rejected.contains(control)) return 4;
    const auto &consumer = scan.modules.front();
    const auto &provider = scan.modules.back();
    const auto &plugin = consumer.symbols;
    const auto &core = provider.symbols;
    if (consumer.id != "virtual_plugin" || provider.id != "example.core" || provider.version != "1.2.0") return 4;
    if (plugin.imports != std::set{root} || !plugin.exports.empty() || core.exports != std::set{root} ||
        core.imports != std::set{add})
        return 4;

    const auto &contract = catalog.target;
    using Check = decltype(CompiledProvider::check);
    auto denied = native_sdk::host::prepare_modules(scan.modules, contract, {consumer.id},
                                              [](const auto &) { return Check{}; });
    if (!denied.providers.compiled.empty()) return 5;
    auto inputs = native_sdk::host::prepare_modules(scan.modules, contract, {consumer.id},
                                              [&](const auto &module) -> Check {
                                                  if (module.file_sha256 != provider.file_sha256) return {};
                                                  return [](auto, const auto &) { return ProviderCheck::Verified; };
                                              });
    if (!consumer.plugin_lifecycle || consumer.startup != StartupPolicy::Automatic ||
        inputs.link_only != std::set{provider.id}) return 5;
    auto &providers = inputs.providers;
    const std::uint8_t image[]{0};
    auto run = [&] { return native_sdk::host::plan_available_modules(table, inputs, "win", image); };
    if (run().bindings) return 6;
    providers.native = [](auto, const auto &, const auto &) { return ProviderCheck::Verified; };
    const auto admitted = run();
    if (!admitted.bindings || !admitted.excluded.empty()) return 7;
    const auto &plan = *admitted.bindings;
    if (!plan.ready() || plan.direct != std::set<std::string>{"LocalOnly()"} || plan.required.size() != 2 ||
        plan.required.at("LocalOnly()").selected->provider_id != provider.id ||
        !plan.module_imports.at(provider.id).contains("Add(int,int)") ||
        plan.required.at("Add(int,int)").selected->kind != ProviderKind::Native)
        return 7;
    const auto links = make_link_plan(plan);
    if (links.modules.size() != 2 || links.modules[0].consumer != provider.id || links.modules[1].consumer != consumer.id ||
        std::get<NativeTarget>(links.modules[0].imports.at(add).target).image_offset != 0 ||
        std::get<ExportTarget>(links.modules[1].imports.at(root).target).module_id != provider.id)
        return 8;
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 4) return 2;
    gum_init_embedded();
    struct Cleanup {
        ~Cleanup() { gum_deinit_embedded(); }
    } cleanup;
    if (std::string_view(argv[3]) == "--extension" && argc > 7) return extension_contract(argc, argv);
    if (std::string_view(argv[3]) == "--services" && argc == 5) return service_contract(argv);
    if (std::string_view(argv[3]) == "--reject" && argc == 4) {
        try {
            native_sdk::discover_module(argv[1]);
        } catch (const std::runtime_error &e) {
            return std::string_view(e.what()) == argv[2] ? 0 : 1;
        }
        return 1;
    }
    if (std::string_view(argv[3]) == "--virtual" && argc == 7) return virtual_contract(argv[1], argv[2], argv[4], argv[5], argv[6]);
    if (std::string_view(argv[3]) == "--discover" && argc == 8) {
        const auto m = native_sdk::discover_module(argv[1]);
        return m.id == argv[2] && m.file_sha256 == argv[4] && m.plugin_lifecycle == (std::string_view(argv[5]) == "1") &&
                               m.symbols.imports.size() == std::stoul(argv[6]) && m.symbols.exports.size() == std::stoul(argv[7])
                       ? 0
                       : 1;
    }
    if (std::string_view(argv[3]) == "--wrong-provider") {
        try {
            native_sdk::inspect_windows_module(argv[1]);
            return 1;
        } catch (const std::runtime_error &e) {
            if (std::string_view(e.what()) != "SDK import from unexpected DLL") return 1;
        }
        try {
            native_sdk::inspect_windows_contract(argv[1], argv[2]);
        } catch (const std::runtime_error &e) {
            return std::string_view(e.what()) == "SDK import from unexpected DLL" ? 0 : 1;
        }
        return 1;
    }
    auto split = std::find(argv + 3, argv + argc, std::string("--missing"));
    if (split == argv + argc) return 2;
    auto names = native_sdk::read_sdk_imports(argv[1], native_sdk::PluginFormat::Pe);
    auto contract = native_sdk::inspect_windows_contract(argv[1], argv[2]);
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
