// Minimal end-to-end offline verification of the Native SDK (scheme A) host:
//   ulfi base    - DstSDK .bro headers -> native symbol imports -> ModuleRuntime
//                  resolves through the host Native Provider and binds the
//                  plugin's ELF JUMP_SLOT/GLOB_DAT slots (native_sdk_elf).
//   host         - typed host extension via native_sdk::query<IInjectorHost>()
//                  (config/log/service publishing; no add_signatures).
//   provider     - an independent multi-contract SDK provider .so discovered
//                  and linked on demand by the same ModuleRuntime.
#include "NativeModuleHost.hpp"
#include "PluginHost.hpp"
#include "PluginServices.hpp"

#include "TestAuxBindings.hpp"
#include "TestAuxQuery.hpp"
#include "TestExtBindings.hpp"
#include "TestExtQuery.hpp"

#include <dlfcn.h>
#include <link.h>
#include <unistd.h>

#include <cstdio>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <string>
#include <vector>

#ifndef DS_NATIVE_SDK_EXPECT_BUILD_TYPE
#  define DS_NATIVE_SDK_EXPECT_BUILD_TYPE "release"
#endif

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
        const auto end = static_cast<std::size_t>(ph.p_vaddr + ph.p_memsz);
        if (end > search.size) search.size = end;
    }
    search.found = true;
    return 1;
}

bool load_game(const std::string &path, LoadedGame &game) {
    game.handle = dlopen(path.c_str(), RTLD_NOW | RTLD_GLOBAL);
    if (!game.handle) {
        std::cerr << "dlopen game fixture failed: " << dlerror() << "\n";
        return false;
    }
    PhdrSearch search{path};
    dl_iterate_phdr(&find_phdr, &search);
    if (!search.found || !search.size) {
        std::cerr << "cannot locate game fixture mapping\n";
        return false;
    }
    game.base = reinterpret_cast<std::uint8_t *>(search.base);
    game.size = search.size;
    return true;
}

NativeGameImage game_image(const std::string &path, const LoadedGame &game) {
    NativeGameImage image;
    image.base = game.base;
    image.size = game.size;
    image.path = path;
    image.lookup_symbol = [handle = game.handle](const char *name) -> std::uintptr_t {
        return reinterpret_cast<std::uintptr_t>(dlsym(handle, name));
    };
    return image;
}

bool base_mode(const std::string &game_path, const std::string &consumer_path) {
    LoadedGame loaded;
    if (!load_game(game_path, loaded)) return false;
    ConfigView config;
    NativeHostOptions options;
    options.game = game_image(game_path, loaded);
    options.config = &config;
    NativeModuleHost host;
    const auto result = host.start(options, {consumer_path}, {"base.consumer"});
    if (!result.ok) {
        std::cerr << "base start failed: " << result.detail << "\n";
        for (const auto &[id, detail] : result.failures) std::cerr << "  failure " << id << ": " << detail << "\n";
        for (const auto &[id, detail] : result.excluded) std::cerr << "  excluded " << id << ": " << detail << "\n";
        for (const auto &[path, detail] : result.rejected) std::cerr << "  rejected " << path << ": " << detail << "\n";
        return false;
    }
    if (result.excluded.contains("base.consumer") || result.rejected.size() != 0) {
        std::cerr << "base admission failed\n";
        for (const auto &[id, detail] : result.excluded) std::cerr << "  excluded " << id << ": " << detail << "\n";
        for (const auto &[path, detail] : result.rejected) std::cerr << "  rejected " << path << ": " << detail << "\n";
        return false;
    }
    const auto tick_fn = reinterpret_cast<long long (*)()>(
        host.module_symbol("base.consumer", "native_sdk_base_tick"));
    if (!tick_fn) {
        std::cerr << "base.consumer export missing\n";
        return false;
    }
    const auto tick = tick_fn();
    const auto expected = reinterpret_cast<long long>(dlsym(loaded.handle, "fixture_lua_module"));
    if (!expected || tick != expected) {
        std::cerr << "base lua_module import mismatch: got " << tick << " expected " << expected << "\n";
        return false;
    }
    const auto build_type = reinterpret_cast<const char *(*)()>(
        host.module_symbol("base.consumer", "native_sdk_base_build_type"));
    if (!build_type || std::strcmp(build_type(), DS_NATIVE_SDK_EXPECT_BUILD_TYPE) != 0) {
        std::cerr << "build type mismatch: " << (build_type && build_type() ? build_type() : "<null>")
                  << " expected " << DS_NATIVE_SDK_EXPECT_BUILD_TYPE << "\n";
        return false;
    }
    if (!host.shutdown()) return false;
    std::cout << "base mode ok: lua_module=" << tick << " build_type=" << DS_NATIVE_SDK_EXPECT_BUILD_TYPE << "\n";
    return true;
}

bool attach_mode(const std::string &game_path, const std::string &consumer_path) {
    LoadedGame loaded;
    if (!load_game(game_path, loaded)) return false;
    NativeHostOptions options;
    options.game = game_image(game_path, loaded);
    PluginHost plugin_host;
    NativeModuleHost host;
    host.set_default_options(options);
    host.attach(plugin_host);
    if (plugin_host.native_sdk_host() != &host || !plugin_host.native_sdk_starter()) return false;
    std::string detail;
    if (!plugin_host.native_sdk_starter()(true, {consumer_path}, {"base.consumer"}, detail)) {
        std::cerr << "attach starter failed: " << detail << "\n";
        return false;
    }
    const auto tick_fn = reinterpret_cast<long long (*)()>(
        host.module_symbol("base.consumer", "native_sdk_base_tick"));
    const auto expected = reinterpret_cast<long long>(dlsym(loaded.handle, "fixture_lua_module"));
    if (!tick_fn || !expected || tick_fn() != expected) return false;
    return host.shutdown();
}

bool host_mode(const std::string &game_path, const std::string &consumer_path) {
    LoadedGame loaded;
    if (!load_game(game_path, loaded)) return false;
    ConfigView config;
    config["flag"] = ConfigValue::boolean(true);
    config["rate"] = ConfigValue::number(2.5);
    config["name"] = ConfigValue::string("native-sdk");
    std::vector<std::string> logs;
    bool published = false;
    int published_value = 0;
    unsigned published_types[2]{};
    std::string published_name;
    NativeHostOptions options;
    options.game = game_image(game_path, loaded);
    options.config = &config;
    options.callbacks.log = [&](int level, const char *message) {
        logs.push_back(std::to_string(level) + ":" + message);
    };
    options.callbacks.publish_service = [&](const char *name, const GiType *types, size_t count,
                                            void *fn, ds_plugin_invoke_fn) {
        published = true;
        published_name = name ? name : "";
        if (count == 2) {
            published_types[0] = static_cast<unsigned>(types[0]);
            published_types[1] = static_cast<unsigned>(types[1]);
        }
        if (fn) published_value = reinterpret_cast<int (*)(int)>(fn)(41);
        return ds::plugin::register_service(name, types, count, fn);
    };
    NativeModuleHost host;
    const auto result = host.start(options, {consumer_path}, {"host.consumer"});
    if (!result.ok) {
        std::cerr << "host start failed: " << result.detail << "\n";
        for (const auto &s : result.requested_services) std::cerr << "  requested " << s << "\n";
        for (const auto &[id, d] : result.failures) std::cerr << "  failure " << id << ": " << d << "\n";
        for (const auto &[id, d] : result.excluded) std::cerr << "  excluded " << id << ": " << d << "\n";
        return false;
    }
    if (result.requested_services.size() != 1 ||
        result.requested_services.front() != "InjectorHost:InjectorHost::IInjectorHost") {
        std::cerr << "unexpected requested services\n";
        return false;
    }
    if (!published || published_name != "test.service" || published_types[0] != 3 ||
        published_types[1] != 3 || published_value != 42) {
        std::cerr << "host service publication mismatch\n";
        return false;
    }
    if (logs.size() != 1 || logs.front() != "1:host consumer init") {
        std::cerr << "host log mismatch\n";
        return false;
    }
    const auto tick_fn = reinterpret_cast<long long (*)()>(
        host.module_symbol("host.consumer", "host_consumer_tick"));
    const auto expected = reinterpret_cast<long long>(dlsym(loaded.handle, "fixture_lua_module"));
    if (!tick_fn || !expected || tick_fn() != expected) {
        std::cerr << "host consumer lua_module mismatch\n";
        return false;
    }
    if (!host.shutdown()) return false;
    std::cout << "host mode ok: query=InjectorHost::IInjectorHost tick=" << expected << "\n";
    return true;
}

bool provider_mode(const std::string &game_path, const std::string &provider_path,
                   const std::string &consumer_path, const std::string &aux_consumer_path) {
    LoadedGame loaded;
    if (!load_game(game_path, loaded)) return false;
    NativeModuleHost host;
    std::string detail;
    if (!host.register_contract("TestExt",
                                std::string(native_sdk::generated::TestExt::Contract::digest),
                                native_sdk::generated::TestExt::symbols(), nullptr, &detail) ||
        !host.register_contract("TestAux",
                                std::string(native_sdk::generated::TestAux::Contract::digest),
                                native_sdk::generated::TestAux::symbols(), nullptr, &detail)) {
        std::cerr << "register extension contract failed: " << detail << "\n";
        return false;
    }
    NativeHostOptions options;
    options.game = game_image(game_path, loaded);
    const auto result = host.start(options, {provider_path, consumer_path, aux_consumer_path},
                                   {"ext.consumer", "ext.aux.consumer"});
    if (!result.ok) {
        std::cerr << "provider start failed: " << result.detail << "\n";
        for (const auto &[id, failure] : result.failures) std::cerr << "  failure " << id << ": " << failure << "\n";
        for (const auto &[id, issue] : result.excluded) std::cerr << "  excluded " << id << ": " << issue << "\n";
        return false;
    }
    if (result.loaded_order.empty() || result.loaded_order.front() != "ext.provider") {
        std::cerr << "provider was not linked before its consumers\n";
        return false;
    }
    const auto ext_run = reinterpret_cast<int (*)()>(host.module_symbol("ext.consumer", "ext_consumer_run"));
    const auto aux_run = reinterpret_cast<int (*)()>(host.module_symbol("ext.aux.consumer", "ext_aux_consumer_run"));
    if (!ext_run || !aux_run || ext_run() != 84 || aux_run() != 7) {
        std::cerr << "provider consumer results mismatch\n";
        return false;
    }
    if (!host.shutdown()) return false;
    std::cout << "provider mode ok: multi-contract ext.provider linked on demand (84, 7)\n";
    return true;
}

} // namespace

int main(int argc, char **argv) {
    if (argc != 8) {
        std::cerr << "usage: " << argv[0]
                  << " <mode> <game.so> <base.so> <host.so> <provider.so> <consumer.so> <aux.so>\n";
        return 2;
    }
    const std::string mode = argv[1];
    bool ok = false;
    if (mode == "base") ok = base_mode(argv[2], argv[3]);
    else if (mode == "attach") ok = attach_mode(argv[2], argv[3]);
    else if (mode == "host") ok = host_mode(argv[2], argv[4]);
    else if (mode == "provider") ok = provider_mode(argv[2], argv[5], argv[6], argv[7]);
    else {
        std::cerr << "unknown mode: " << mode << "\n";
        return 2;
    }
    return ok ? 0 : 1;
}
