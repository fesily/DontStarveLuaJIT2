// End-to-end offline check for an independent production SDK provider:
// PluginHost::activate_native scans <mod>/sdk, NativeModuleHost discovers the
// provider .so, validates the generated contract digest and links it on demand
// to a business module that only included the SDK header.
#include "NativeModuleHost.hpp"
#include "PluginHost.hpp"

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

using namespace ds::plugin;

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

} // namespace

int main(int argc, char **argv) {
    if (argc != 5) {
        std::cerr << "usage: " << argv[0]
                  << " <game.so> <provider.so> <consumer.so> <actual_plugin.so>\n";
        return 2;
    }
    const std::string game_path = argv[1];
    const std::string provider_path = argv[2];
    const std::string consumer_path = argv[3];
    const std::string actual_plugin_path = argv[4];
    LoadedGame game;
    if (!load_game(game_path, game)) {
        std::cerr << "cannot load fake game image\n";
        return 1;
    }

    char templ[] = "/tmp/dst-plan-a-sdk-provider-XXXXXX";
    char *dir = mkdtemp(templ);
    if (!dir) {
        std::perror("mkdtemp");
        return 1;
    }
    const std::filesystem::path root{dir};
    const auto plugins = root / "plugins";
    const auto sdk_dir = root / "sdk";
    std::error_code ec;
    std::filesystem::create_directories(plugins, ec);
    std::filesystem::create_directories(sdk_dir, ec);
    std::filesystem::create_symlink(std::filesystem::absolute(provider_path, ec),
                                    sdk_dir / "sdk_sim_lagcomp.so", ec);
    if (ec) {
        std::cerr << "cannot stage provider: " << ec.message() << "\n";
        std::filesystem::remove_all(root);
        return 1;
    }

    const char *old_plugin_dir = std::getenv("DS_LUAJIT_PLUGIN_DIR");
    const std::string old_value = old_plugin_dir ? old_plugin_dir : "";
    setenv("DS_LUAJIT_PLUGIN_DIR", plugins.c_str(), 1);

    bool ok = false;
    do {
        NativeModuleHost host;
        NativeHostOptions options;
        options.is_client = true;
        options.game.base = game.base;
        options.game.size = game.size;
        options.game.path = game_path;
        host.set_default_options(std::move(options));

        PluginHost plugin_host;
        host.attach(plugin_host);

        PluginModinfo info;
        info.ok = true;
        info.plugin_id = "sim.consumer";
        info.native = PluginManifest{};
        PluginPackageSpec spec;
        spec.info = std::move(info);
        spec.root = plugins;
        spec.stem = "sim_consumer";
        spec.module = std::filesystem::absolute(consumer_path, ec);
        spec.lua_entry = std::filesystem::path{};
        spec.config = {};
        if (!plugin_host.register_package(std::move(spec))) {
            std::cerr << "register_package failed\n";
            break;
        }
        const auto activation = plugin_host.activate_native(true, [](const PluginPackageSpec &, std::string &) {
            return false;
        });
        if (!activation.ok || plugin_host.status("sim.consumer") != PluginStatus::Loaded) {
            std::cerr << "activation failed\n";
            for (const auto &id : activation.loaded_order) std::cerr << "  loaded " << id << "\n";
            break;
        }
        bool provider_seen = false;
        for (const auto &id : activation.loaded_order) {
            if (id == "sdk.sim_lagcomp") provider_seen = true;
        }
        if (!provider_seen) {
            std::cerr << "provider not linked on demand\n";
            break;
        }
        const auto sentinel_probe = reinterpret_cast<int (*)()>(
            host.module_symbol("sim.consumer", "sim_consumer_sentinel_probe"));
        if (!sentinel_probe || sentinel_probe() != 0) {
            std::cerr << "consumer sentinel probe failed: "
                      << (sentinel_probe ? sentinel_probe() : -99) << "\n";
            break;
        }
        const auto probe = reinterpret_cast<int (*)()>(
            host.module_symbol("sim.consumer", "sim_consumer_probe"));
        if (!probe || probe() != 0) {
            std::cerr << "consumer probe failed: " << (probe ? probe() : -99) << "\n";
            break;
        }
        if (!host.shutdown()) {
            std::cerr << "shutdown failed\n";
            break;
        }

        // Actual migrated product plugin (debug.dummy): proves its generated
        // v6 descriptor/contract records pass ModuleRuntime admission.
        NativeModuleHost real_host;
        NativeHostOptions real_options;
        real_options.is_client = true;
        real_options.game.base = game.base;
        real_options.game.size = game.size;
        real_options.game.path = game_path;
        const auto real_result = real_host.start(real_options, {actual_plugin_path}, {"debug.dummy"});
        if (!real_result.ok ||
            std::find(real_result.loaded_order.begin(), real_result.loaded_order.end(),
                      "debug.dummy") == real_result.loaded_order.end()) {
            std::cerr << "actual migrated plugin admission failed: " << real_result.detail << "\n";
            break;
        }
        if (!real_host.shutdown()) {
            std::cerr << "actual plugin shutdown failed\n";
            break;
        }
        std::cout << "production SDK provider discovered from <mod>/sdk and linked on demand; "
                     "actual debug.dummy v6 module loaded\n";
        ok = true;
    } while (false);

    if (old_plugin_dir) setenv("DS_LUAJIT_PLUGIN_DIR", old_value.c_str(), 1);
    else unsetenv("DS_LUAJIT_PLUGIN_DIR");
    std::filesystem::remove_all(root, ec);
    return ok ? 0 : 1;
}
