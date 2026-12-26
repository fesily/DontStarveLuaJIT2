// End-to-end offline check for an independent production SDK provider:
// PluginHost::activate_native resolves declared providers from the owning
// plugin's package directory (never a legacy <mod>/sdk directory), validates
// containment/symlinks, and NativeModuleHost discovers the provider .so,
// validates the generated contract digest and links it on demand to a business
// module that only included the SDK header.
#include "NativeModuleHost.hpp"
#include "PluginHost.hpp"

#include "TestAuxBindings.hpp"
#include "TestAuxQuery.hpp"
#include "TestExtBindings.hpp"
#include "TestExtQuery.hpp"

#include <dlfcn.h>
#include <link.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

using namespace ds::plugin;
namespace fs = std::filesystem;

namespace {

    struct LoadedGame {
        void *handle = nullptr;
        std::uint8_t *base = nullptr;
        std::size_t size = 0;
    };

    struct PhdrSearch {
        std::string target;
        std::uintptr_t base = 0;
        std::size_t size = 0;
        bool found = false;
    };

    int find_phdr(struct dl_phdr_info *info, std::size_t, void *data) {
        auto &search = *static_cast<PhdrSearch *>(data);
        if (!info->dlpi_name || !info->dlpi_name[0]) return 0;
        std::error_code ec;
        const auto candidate = std::filesystem::weakly_canonical(info->dlpi_name, ec);
        const auto wanted = std::filesystem::weakly_canonical(search.target, ec);
        if (ec || candidate != wanted) return 0;
        search.base = info->dlpi_addr;
        for (unsigned i = 0; i < info->dlpi_phnum; ++i) {
            const auto &ph = info->dlpi_phdr[i];
            if (ph.p_type != PT_LOAD) continue;
            search.size = std::max(search.size, static_cast<std::size_t>(ph.p_vaddr + ph.p_memsz));
        }
        search.found = true;
        return 1;
    }

    bool load_game(const std::string &path, LoadedGame &game) {
        game.handle = dlopen(path.c_str(), RTLD_NOW | RTLD_GLOBAL);
        if (!game.handle) return false;
        PhdrSearch search{path};
        dl_iterate_phdr(&find_phdr, &search);
        if (!search.found || !search.size) return false;
        game.base = reinterpret_cast<std::uint8_t *>(search.base);
        game.size = search.size;
        return true;
    }

    NativeHostOptions game_options(const std::string &game_path, const LoadedGame &game) {
        NativeHostOptions options;
        options.is_client = true;
        options.game.base = game.base;
        options.game.size = game.size;
        options.game.path = game_path;
        return options;
    }

    bool copy_module(const std::filesystem::path &from, const std::filesystem::path &to) {
        std::error_code ec;
        std::filesystem::create_directories(to.parent_path(), ec);
        std::filesystem::copy_file(from, to, std::filesystem::copy_options::overwrite_existing, ec);
        if (ec) {
            std::cerr << "cannot copy " << from << " -> " << to << ": " << ec.message() << "\n";
            return false;
        }
        return true;
    }

    PluginPackageSpec make_spec(const std::string &id, const fs::path &package_dir,
                                const fs::path &module, const std::vector<std::string> &providers) {
        PluginModinfo info;
        info.ok = true;
        info.plugin_id = id;
        info.native = PluginManifest{};
        info.native->providers = providers;
        PluginPackageSpec spec;
        spec.info = std::move(info);
        spec.root = package_dir;
        spec.stem = "plugin_" + id;
        spec.module = module;
        spec.lua_entry = std::filesystem::path{};
        spec.config = {};
        return spec;
    }

    bool has_order(const std::vector<std::string> &order, const std::string &id) {
        return std::find(order.begin(), order.end(), id) != order.end();
    }

    std::size_t order_index(const std::vector<std::string> &order, const std::string &id) {
        const auto it = std::find(order.begin(), order.end(), id);
        return it == order.end() ? static_cast<std::size_t>(-1)
                                 : static_cast<std::size_t>(it - order.begin());
    }

    // 1) Co-located provider loads on demand; no legacy sdk directory involved.
    bool collocated_provider_case(const std::string &game_path, const LoadedGame &game,
                                  const std::string &provider_path,
                                  const std::string &consumer_path) {
        const fs::path root = fs::temp_directory_path() / "dst-plan-a-collocated";
        std::error_code ec;
        fs::remove_all(root, ec);
        const fs::path pkg = root / "plugins" / "plugin_sim_consumer";
        if (!copy_module(consumer_path, pkg / "sim_consumer.so") ||
            !copy_module(provider_path, pkg / "sdk_sim_lagcomp.so")) {
            return false;
        }

        NativeModuleHost host;
        host.set_default_options(game_options(game_path, game));
        PluginHost plugin_host;
        host.attach(plugin_host);
        if (!plugin_host.register_package(make_spec(
                    "sim.consumer", pkg, pkg / "sim_consumer.so", {"sdk_sim_lagcomp"}))) {
            std::cerr << "register_package failed\n";
            return false;
        }
        const auto activation = plugin_host.activate_native(
                true, [](const PluginPackageSpec &, std::string &) { return false; });
        if (!activation.ok || plugin_host.status("sim.consumer") != PluginStatus::Loaded) {
            std::cerr << "collocated activation failed\n";
            return false;
        }
        if (!has_order(activation.loaded_order, "sdk.sim_lagcomp")) {
            std::cerr << "co-located provider not linked on demand\n";
            return false;
        }
        const auto sentinel_probe = reinterpret_cast<int (*)()>(
                host.module_symbol("sim.consumer", "sim_consumer_sentinel_probe"));
        if (!sentinel_probe || sentinel_probe() != 0) {
            std::cerr << "consumer sentinel probe failed\n";
            return false;
        }
        const auto probe =
                reinterpret_cast<int (*)()>(host.module_symbol("sim.consumer", "sim_consumer_probe"));
        if (!probe || probe() != 0) {
            std::cerr << "consumer probe failed\n";
            return false;
        }
        if (!host.shutdown()) {
            std::cerr << "co-located provider shutdown failed\n";
            return false;
        }
        fs::remove_all(root, ec);
        return true;
    }

    // 2) A provider placed only in the legacy <mod>/sdk directory is not discovered.
    bool legacy_sdk_not_discovered_case(const std::string &game_path, const LoadedGame &game,
                                        const std::string &provider_path,
                                        const std::string &consumer_path) {
        const fs::path root = fs::temp_directory_path() / "dst-plan-a-legacy-sdk";
        std::error_code ec;
        fs::remove_all(root, ec);
        const fs::path pkg = root / "plugins" / "plugin_sim_consumer";
        if (!copy_module(consumer_path, pkg / "sim_consumer.so") ||
            !copy_module(provider_path, root / "sdk" / "sdk_sim_lagcomp.so")) {
            return false;
        }

        NativeModuleHost host;
        host.set_default_options(game_options(game_path, game));
        PluginHost plugin_host;
        host.attach(plugin_host);
        if (!plugin_host.register_package(make_spec(
                    "sim.consumer", pkg, pkg / "sim_consumer.so", {"sdk_sim_lagcomp"}))) {
            return false;
        }
        const auto activation = plugin_host.activate_native(
                true, [](const PluginPackageSpec &, std::string &) { return false; });
        const bool loaded_provider = has_order(activation.loaded_order, "sdk.sim_lagcomp");
        const bool loaded_consumer = plugin_host.status("sim.consumer") == PluginStatus::Loaded;
        if (loaded_provider || loaded_consumer) {
            std::cerr << "legacy <mod>/sdk provider was discovered\n";
            (void) host.shutdown();
            return false;
        }
        fs::remove_all(root, ec);
        return true;
    }

    // 3) A provider beside the plugin that plugin.json does not declare is ignored.
    bool undeclared_provider_ignored_case(const std::string &game_path, const LoadedGame &game,
                                          const std::string &provider_path,
                                          const std::string &consumer_path) {
        const fs::path root = fs::temp_directory_path() / "dst-plan-a-undeclared";
        std::error_code ec;
        fs::remove_all(root, ec);
        const fs::path pkg = root / "plugins" / "plugin_sim_consumer";
        if (!copy_module(consumer_path, pkg / "sim_consumer.so") ||
            !copy_module(provider_path, pkg / "sdk_sim_lagcomp.so")) {
            return false;
        }

        NativeModuleHost host;
        host.set_default_options(game_options(game_path, game));
        PluginHost plugin_host;
        host.attach(plugin_host);
        if (!plugin_host.register_package(
                    make_spec("sim.consumer", pkg, pkg / "sim_consumer.so", {}))) {
            return false;
        }
        const auto activation = plugin_host.activate_native(
                true, [](const PluginPackageSpec &, std::string &) { return false; });
        if (has_order(activation.loaded_order, "sdk.sim_lagcomp") ||
            plugin_host.status("sim.consumer") == PluginStatus::Loaded) {
            std::cerr << "undeclared co-located provider was discovered\n";
            (void) host.shutdown();
            return false;
        }
        fs::remove_all(root, ec);
        return true;
    }

    // 4) A symlinked provider inside the plugin package directory is rejected.
    bool symlinked_provider_rejected_case(const std::string &game_path, const LoadedGame &game,
                                          const std::string &provider_path,
                                          const std::string &consumer_path) {
        const fs::path root = fs::temp_directory_path() / "dst-plan-a-symlink";
        std::error_code ec;
        fs::remove_all(root, ec);
        const fs::path pkg = root / "plugins" / "plugin_sim_consumer";
        if (!copy_module(consumer_path, pkg / "sim_consumer.so")) {
            return false;
        }
        std::error_code link_ec;
        const auto real_provider = fs::absolute(provider_path, link_ec);
        fs::create_symlink(real_provider, pkg / "sdk_sim_lagcomp.so", link_ec);
        if (link_ec) {
            std::cerr << "cannot create provider symlink: " << link_ec.message() << "\n";
            return false;
        }

        NativeModuleHost host;
        host.set_default_options(game_options(game_path, game));
        PluginHost plugin_host;
        host.attach(plugin_host);
        if (!plugin_host.register_package(make_spec(
                    "sim.consumer", pkg, pkg / "sim_consumer.so", {"sdk_sim_lagcomp"}))) {
            return false;
        }
        const auto activation = plugin_host.activate_native(
                true, [](const PluginPackageSpec &, std::string &) { return false; });
        if (has_order(activation.loaded_order, "sdk.sim_lagcomp") ||
            plugin_host.status("sim.consumer") == PluginStatus::Loaded) {
            std::cerr << "symlinked provider was accepted\n";
            (void) host.shutdown();
            return false;
        }
        fs::remove_all(root, ec);
        return true;
    }

    // 5) A plugin disabled by its enabled_by gate does not load its provider.
    bool disabled_plugin_case(const std::string &game_path, const LoadedGame &game,
                              const std::string &provider_path, const std::string &consumer_path) {
        const fs::path root = fs::temp_directory_path() / "dst-plan-a-disabled";
        std::error_code ec;
        fs::remove_all(root, ec);
        const fs::path pkg = root / "plugins" / "plugin_sim_consumer";
        if (!copy_module(consumer_path, pkg / "sim_consumer.so") ||
            !copy_module(provider_path, pkg / "sdk_sim_lagcomp.so")) {
            return false;
        }

        NativeModuleHost host;
        host.set_default_options(game_options(game_path, game));
        PluginHost plugin_host;
        host.attach(plugin_host);
        auto spec = make_spec("sim.consumer", pkg, pkg / "sim_consumer.so", {"sdk_sim_lagcomp"});
        spec.info.native->enabled_by = "EnableProbe";
        spec.config["EnableProbe"] = ConfigValue::boolean(false);
        if (!plugin_host.register_package(std::move(spec))) {
            return false;
        }
        const auto activation = plugin_host.activate_native(
                true, [](const PluginPackageSpec &, std::string &) { return false; });
        if (plugin_host.status("sim.consumer") != PluginStatus::Disabled) {
            std::cerr << "disabled plugin was not marked Disabled\n";
            (void) host.shutdown();
            return false;
        }
        if (has_order(activation.loaded_order, "sdk.sim_lagcomp") ||
            has_order(activation.loaded_order, "sim.consumer")) {
            std::cerr << "disabled plugin or provider was loaded\n";
            (void) host.shutdown();
            return false;
        }
        fs::remove_all(root, ec);
        return true;
    }

    // 6) Two distinct files advertising the same SDK module ID across plugins are
    //    rejected by the module runtime (never silently deduplicated by ID): the
    //    dependent consumer fails Unsatisfied while an unrelated plugin stays loaded.
    bool duplicate_provider_id_rejected_case(const std::string &game_path, const LoadedGame &game,
                                             const std::string &provider_path,
                                             const std::string &consumer_path,
                                             const std::string &dummy_path) {
        const fs::path root = fs::temp_directory_path() / "dst-plan-a-duplicate-provider";
        std::error_code ec;
        fs::remove_all(root, ec);
        const fs::path pkg_a = root / "plugins" / "plugin_sim_consumer";
        const fs::path pkg_b = root / "plugins" / "plugin_dummy";
        if (!copy_module(consumer_path, pkg_a / "sim_consumer.so") ||
            !copy_module(provider_path, pkg_a / "sdk_sim_lagcomp.so") ||
            !copy_module(dummy_path, pkg_b / "plugin_dummy.so") ||
            !copy_module(provider_path, pkg_b / "sdk_sim_lagcomp.so")) {
            return false;
        }

        bool ok = true;
        {
            NativeModuleHost host;
            host.set_default_options(game_options(game_path, game));
            PluginHost plugin_host;
            host.attach(plugin_host);
            if (!plugin_host.register_package(make_spec(
                        "sim.consumer", pkg_a, pkg_a / "sim_consumer.so",
                        {"sdk_sim_lagcomp"})) ||
                !plugin_host.register_package(make_spec(
                        "debug.dummy", pkg_b, pkg_b / "plugin_dummy.so",
                        {"sdk_sim_lagcomp"}))) {
                std::cerr << "register_package failed for duplicate-provider case\n";
                (void) host.shutdown();
                fs::remove_all(root, ec);
                return false;
            }
            const auto activation = plugin_host.activate_native(
                    true, [](const PluginPackageSpec &, std::string &) { return false; });
            const auto *runtime = host.runtime();
            if (runtime == nullptr) {
                std::cerr << "module runtime missing after duplicate-provider activation\n";
                ok = false;
            } else {
                const auto provider_issue = runtime->excluded().find("sdk.sim_lagcomp");
                if (provider_issue == runtime->excluded().end() ||
                    provider_issue->second.reason !=
                            native_sdk::host::AdmissionFailure::Rejected) {
                    std::cerr << "duplicate provider module ID was not excluded as Rejected\n";
                    ok = false;
                }
                if (has_order(activation.loaded_order, "sdk.sim_lagcomp")) {
                    std::cerr << "duplicate provider module ID was accepted\n";
                    ok = false;
                }
                if (plugin_host.status("sim.consumer") != PluginStatus::Failed) {
                    std::cerr << "dependent consumer was not marked Failed\n";
                    ok = false;
                }
                const auto consumer_issue = runtime->excluded().find("sim.consumer");
                if (consumer_issue == runtime->excluded().end() ||
                    consumer_issue->second.reason !=
                            native_sdk::host::AdmissionFailure::Unsatisfied) {
                    std::cerr << "dependent consumer was not excluded as Unsatisfied\n";
                    ok = false;
                }
                if (has_order(activation.loaded_order, "sim.consumer")) {
                    std::cerr << "dependent consumer was loaded\n";
                    ok = false;
                }
                if (plugin_host.status("debug.dummy") != PluginStatus::Loaded ||
                    !has_order(activation.loaded_order, "debug.dummy")) {
                    std::cerr << "unrelated plugin was not fault-isolated and loaded\n";
                    ok = false;
                }
            }
            (void) host.shutdown();
        }
        fs::remove_all(root, ec);

        // Duplicate-only case (no unrelated plugin): one package declares two
        // distinct provider files that both carry the same SDK module ID.
        const fs::path dup_root =
                fs::temp_directory_path() / "dst-plan-a-duplicate-provider-only";
        std::error_code dup_ec;
        fs::remove_all(dup_root, dup_ec);
        const fs::path dup_pkg = dup_root / "plugins" / "plugin_sim_consumer";
        if (!copy_module(consumer_path, dup_pkg / "sim_consumer.so") ||
            !copy_module(provider_path, dup_pkg / "sdk_sim_lagcomp.so") ||
            !copy_module(provider_path, dup_pkg / "sdk_sim_lagcomp_dup.so")) {
            std::cerr << "cannot stage duplicate-only provider package\n";
            fs::remove_all(dup_root, dup_ec);
            return false;
        }
        {
            NativeModuleHost host;
            host.set_default_options(game_options(game_path, game));
            PluginHost plugin_host;
            host.attach(plugin_host);
            if (!plugin_host.register_package(make_spec(
                        "sim.consumer", dup_pkg, dup_pkg / "sim_consumer.so",
                        {"sdk_sim_lagcomp", "sdk_sim_lagcomp_dup"}))) {
                std::cerr << "register_package failed for duplicate-only case\n";
                (void) host.shutdown();
                fs::remove_all(dup_root, dup_ec);
                return false;
            }
            const auto activation = plugin_host.activate_native(
                    true, [](const PluginPackageSpec &, std::string &) { return false; });
            bool dup_ok = true;
            if (activation.ok) {
                std::cerr << "duplicate-only provider case unexpectedly succeeded\n";
                dup_ok = false;
            }
            if (!activation.loaded_order.empty()) {
                std::cerr << "duplicate-only provider case reported loaded modules:";
                for (const auto &id : activation.loaded_order) std::cerr << " " << id;
                std::cerr << "\n";
                dup_ok = false;
            }
            if (plugin_host.status("sim.consumer") != PluginStatus::Failed) {
                std::cerr << "duplicate-only dependent consumer was not marked Failed\n";
                dup_ok = false;
            }
            const auto *runtime = host.runtime();
            if (runtime == nullptr) {
                std::cerr << "module runtime missing after duplicate-only activation\n";
                dup_ok = false;
            } else {
                const auto provider_issue = runtime->excluded().find("sdk.sim_lagcomp");
                if (provider_issue == runtime->excluded().end() ||
                    provider_issue->second.reason !=
                            native_sdk::host::AdmissionFailure::Rejected) {
                    std::cerr << "duplicate-only provider module ID was not excluded as Rejected\n";
                    dup_ok = false;
                }
                const auto consumer_issue = runtime->excluded().find("sim.consumer");
                if (consumer_issue == runtime->excluded().end() ||
                    consumer_issue->second.reason !=
                            native_sdk::host::AdmissionFailure::Unsatisfied) {
                    std::cerr << "duplicate-only consumer was not excluded as Unsatisfied\n";
                    dup_ok = false;
                }
            }
            if (host.module_symbol("sdk.sim_lagcomp", "SimLagCompSdk::GetSimLagComp()") !=
                nullptr) {
                std::cerr << "duplicate-only provider export resolved despite rejection\n";
                dup_ok = false;
            }
            if (!dup_ok) {
                ok = false;
            }
            (void) host.shutdown();
        }
        fs::remove_all(dup_root, dup_ec);
        return ok;
    }

    // 7) A no-provider native plugin (plugin_dummy) still loads.
    bool no_provider_plugin_case(const std::string &game_path, const LoadedGame &game,
                                 const std::string &dummy_path) {
        const fs::path root = fs::temp_directory_path() / "dst-plan-a-no-provider";
        std::error_code ec;
        fs::remove_all(root, ec);
        const fs::path pkg = root / "plugins" / "plugin_dummy";
        if (!copy_module(dummy_path, pkg / "plugin_dummy.so")) {
            return false;
        }

        NativeModuleHost host;
        host.set_default_options(game_options(game_path, game));
        PluginHost plugin_host;
        host.attach(plugin_host);
        if (!plugin_host.register_package(
                    make_spec("debug.dummy", pkg, pkg / "plugin_dummy.so", {}))) {
            return false;
        }
        const auto activation = plugin_host.activate_native(
                true, [](const PluginPackageSpec &, std::string &) { return false; });
        if (!activation.ok || plugin_host.status("debug.dummy") != PluginStatus::Loaded ||
            !has_order(activation.loaded_order, "debug.dummy") || !host.shutdown()) {
            std::cerr << "no-provider plugin_dummy load failed\n";
            return false;
        }
        fs::remove_all(root, ec);
        return true;
    }

    bool register_ext_contracts(NativeModuleHost &host) {
        std::string detail;
        if (!host.register_contract("TestExt",
                                    std::string(native_sdk::generated::TestExt::Contract::digest),
                                    native_sdk::generated::TestExt::symbols(), nullptr, &detail)) {
            std::cerr << "register TestExt failed: " << detail << "\n";
            return false;
        }
        if (!host.register_contract("TestAux",
                                    std::string(native_sdk::generated::TestAux::Contract::digest),
                                    native_sdk::generated::TestAux::symbols(), nullptr, &detail)) {
            std::cerr << "register TestAux failed: " << detail << "\n";
            return false;
        }
        return true;
    }

    // 8) A provider module linked on demand by two consumers: provider starts before
    //    both consumers and shutdown tears the session down cleanly.
    bool multi_provider_order_case(const std::string &game_path, const LoadedGame &game,
                                   const std::string &provider_path,
                                   const std::string &consumer_path,
                                   const std::string &aux_consumer_path) {
        const fs::path root = fs::temp_directory_path() / "dst-plan-a-multiprovider";
        std::error_code ec;
        fs::remove_all(root, ec);
        const fs::path pkg = root / "plugins" / "plugin_ext_consumer";
        const fs::path aux_pkg = root / "plugins" / "plugin_ext_aux_consumer";
        if (!copy_module(provider_path, pkg / "sdk_ext.so") ||
            !copy_module(consumer_path, pkg / "ext_consumer.so") ||
            !copy_module(aux_consumer_path, aux_pkg / "ext_aux_consumer.so")) {
            return false;
        }

        NativeModuleHost host;
        if (!register_ext_contracts(host)) {
            return false;
        }
        host.set_default_options(game_options(game_path, game));
        PluginHost plugin_host;
        host.attach(plugin_host);
        if (!plugin_host.register_package(
                    make_spec("ext.consumer", pkg, pkg / "ext_consumer.so", {"sdk_ext"})) ||
            !plugin_host.register_package(make_spec("ext.aux.consumer", aux_pkg,
                                                    aux_pkg / "ext_aux_consumer.so", {}))) {
            return false;
        }
        const auto activation = plugin_host.activate_native(
                true, [](const PluginPackageSpec &, std::string &) { return false; });
        if (!activation.ok) {
            std::cerr << "multi-provider activation failed\n";
            return false;
        }
        const auto provider_index = order_index(activation.loaded_order, "ext.provider");
        const auto consumer_index = order_index(activation.loaded_order, "ext.consumer");
        const auto aux_index = order_index(activation.loaded_order, "ext.aux.consumer");
        if (provider_index == static_cast<std::size_t>(-1) ||
            provider_index > consumer_index || provider_index > aux_index) {
            std::cerr << "provider was not linked before its consumers\n";
            return false;
        }
        const auto ext_run =
                reinterpret_cast<int (*)()>(host.module_symbol("ext.consumer", "ext_consumer_run"));
        const auto aux_run = reinterpret_cast<int (*)()>(
                host.module_symbol("ext.aux.consumer", "ext_aux_consumer_run"));
        if (!ext_run || !aux_run || ext_run() != 84 || aux_run() != 7) {
            std::cerr << "multi-provider consumer results mismatch\n";
            return false;
        }
        if (!host.shutdown()) {
            std::cerr << "multi-provider shutdown failed\n";
            return false;
        }
        fs::remove_all(root, ec);
        return true;
    }

}// namespace

int main(int argc, char **argv) {
    if (argc != 8) {
        std::cerr << "usage: " << argv[0]
                  << " <game.so> <provider.so> <consumer.so> <plugin_dummy.so>"
                     " <ext_provider.so> <ext_consumer.so> <ext_aux_consumer.so>\n";
        return 2;
    }
    const std::string game_path = argv[1];
    const std::string provider_path = argv[2];
    const std::string consumer_path = argv[3];
    const std::string actual_plugin_path = argv[4];
    const std::string ext_provider_path = argv[5];
    const std::string ext_consumer_path = argv[6];
    const std::string ext_aux_consumer_path = argv[7];
    LoadedGame game;
    if (!load_game(game_path, game)) {
        std::cerr << "cannot load fake game image\n";
        return 1;
    }

    const char *old_plugin_dir = std::getenv("DS_LUAJIT_PLUGIN_DIR");
    const std::string old_value = old_plugin_dir ? old_plugin_dir : "";
    const std::string plugin_dir =
            (fs::temp_directory_path() / "dst-plan-a-sdk-provider-plugins").string();
    std::error_code ec;
    fs::create_directories(plugin_dir, ec);
    setenv("DS_LUAJIT_PLUGIN_DIR", plugin_dir.c_str(), 1);

    bool ok = true;
    ok = ok && collocated_provider_case(game_path, game, provider_path, consumer_path);
    ok = ok && legacy_sdk_not_discovered_case(game_path, game, provider_path, consumer_path);
    ok = ok && undeclared_provider_ignored_case(game_path, game, provider_path, consumer_path);
    ok = ok && symlinked_provider_rejected_case(game_path, game, provider_path, consumer_path);
    ok = ok && disabled_plugin_case(game_path, game, provider_path, consumer_path);
    ok = ok && duplicate_provider_id_rejected_case(game_path, game, provider_path, consumer_path,
                                                   actual_plugin_path);
    ok = ok && no_provider_plugin_case(game_path, game, actual_plugin_path);
    ok = ok && multi_provider_order_case(game_path, game, ext_provider_path, ext_consumer_path,
                                         ext_aux_consumer_path);

    if (old_plugin_dir) setenv("DS_LUAJIT_PLUGIN_DIR", old_value.c_str(), 1);
    else
        unsetenv("DS_LUAJIT_PLUGIN_DIR");
    fs::remove_all(plugin_dir, ec);
    if (ok) {
        std::cout << "co-located provider discovery/security/dependency scenarios passed\n";
    }
    return ok ? 0 : 1;
}
