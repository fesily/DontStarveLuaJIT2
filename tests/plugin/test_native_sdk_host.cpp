// Minimal end-to-end offline verification of the Native SDK (scheme A) host:
//   ulfi base    - DstSDK .bro headers -> native symbol imports -> ModuleRuntime
//                  resolves through the host Native Provider and binds the
//                  plugin's ELF JUMP_SLOT/GLOB_DAT slots (native_sdk_elf).
//   host         - typed host extension via native_sdk::query<IInjectorHost>()
//                  (config/log/service publishing; no add_signatures).
//   provider     - an independent multi-contract SDK provider .so discovered
//                  and linked on demand by the same ModuleRuntime.
#include "NativeModuleHost.hpp"
#include "NativeElfLoader.hpp"
#include "PluginHost.hpp"
#include "PluginServices.hpp"
#include "GameInjectorLuaRegistry.hpp"
#include "GumImports.hpp"

#include "TestAuxBindings.hpp"
#include "TestAuxQuery.hpp"
#include "TestExtBindings.hpp"
#include "TestExtQuery.hpp"

#include <dlfcn.h>
#include <elf.h>
#include <frida-gum.h>
#include <link.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <thread>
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

bool register_testext_contract(NativeModuleHost &host, std::string &detail) {
    if (!host.register_contract("TestExt",
                                std::string(native_sdk::generated::TestExt::Contract::digest),
                                native_sdk::generated::TestExt::symbols(), nullptr, &detail))
        return false;
    return host.register_contract("TestAux",
                                  std::string(native_sdk::generated::TestAux::Contract::digest),
                                  native_sdk::generated::TestAux::symbols(), nullptr, &detail);
}

std::string maps_permissions(std::uintptr_t address) {
    std::ifstream maps("/proc/self/maps");
    std::string line;
    while (std::getline(maps, line)) {
        std::istringstream input(line);
        std::string range, perms;
        if (!(input >> range >> perms)) continue;
        const auto dash = range.find('-');
        if (dash == std::string::npos) continue;
        const auto begin = std::stoull(range.substr(0, dash), nullptr, 16);
        const auto end = std::stoull(range.substr(dash + 1), nullptr, 16);
        if (address >= begin && address < end) return perms;
    }
    return {};
}

struct ElfView {
    std::vector<std::uint8_t> bytes;
    Elf64_Ehdr eh{};
    std::vector<Elf64_Shdr> sections;
    std::vector<std::string> names;
};

bool parse_elf_view(const std::string &path, ElfView &view) {
    std::ifstream input(path, std::ios::binary);
    if (!input) return false;
    view.bytes.assign(std::istreambuf_iterator<char>(input), {});
    if (view.bytes.size() < sizeof(Elf64_Ehdr)) return false;
    std::memcpy(&view.eh, view.bytes.data(), sizeof(view.eh));
    if (view.eh.e_shoff == 0 || view.eh.e_shentsize != sizeof(Elf64_Shdr) ||
        view.eh.e_shnum == 0 || view.eh.e_shstrndx >= view.eh.e_shnum)
        return false;
    view.sections.resize(view.eh.e_shnum);
    std::memcpy(view.sections.data(), view.bytes.data() + view.eh.e_shoff,
                view.sections.size() * sizeof(Elf64_Shdr));
    const auto &str = view.sections[view.eh.e_shstrndx];
    if (str.sh_offset + str.sh_size > view.bytes.size()) return false;
    view.names.resize(view.sections.size());
    for (std::size_t i = 0; i < view.sections.size(); ++i) {
        const auto &sh = view.sections[i];
        if (sh.sh_name >= str.sh_size) continue;
        const char *start = reinterpret_cast<const char *>(view.bytes.data() + str.sh_offset + sh.sh_name);
        const auto limit = str.sh_size - sh.sh_name;
        const auto len = strnlen(start, limit);
        if (len < limit) view.names[i].assign(start, len);
    }
    return true;
}

bool write_temporary_elf(const ElfView &view, const std::string &tag, std::filesystem::path &out) {
    out = std::filesystem::temp_directory_path() / ("ds_native_sdk_" + tag + ".so");
    std::ofstream file(out, std::ios::binary | std::ios::trunc);
    file.write(reinterpret_cast<const char *>(view.bytes.data()),
               static_cast<std::streamsize>(view.bytes.size()));
    return static_cast<bool>(file);
}

bool reject_malformed_elf(const ElfView &view, const std::string &tag,
                          const std::string &expected_error) {
    std::filesystem::path path;
    if (!write_temporary_elf(view, tag, path)) return false;
    bool discovery_ok = false;
    try {
        const auto inspected = native_sdk::inspect_module(path);
        discovery_ok = !inspected.descriptor.empty();
    } catch (const std::exception &error) {
        std::cerr << "malformed fixture " << tag << " failed discovery: " << error.what() << "\n";
        std::filesystem::remove(path);
        return false;
    }
    if (!discovery_ok) {
        std::filesystem::remove(path);
        return false;
    }
    ds::plugin::LoadedNativeElf loaded;
    std::string error;
    const native_sdk::ContractSymbols empty;
    std::ifstream input(path, std::ios::binary);
    const std::string bytes{std::istreambuf_iterator<char>(input), {}};
    const bool accepted = ds::plugin::load_native_elf(bytes, empty, loaded, error);
    std::error_code ec;
    std::filesystem::remove(path, ec);
    if (accepted) {
        std::cerr << "malformed fixture " << tag << " was accepted\n";
        return false;
    }
    if (error.find(expected_error) == std::string::npos) {
        std::cerr << "malformed fixture " << tag << " rejected with unexpected error: " << error << "\n";
        return false;
    }
    return true;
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
    config["flag"] = ConfigValue::boolean(false);
    ConfigView module_config;
    module_config["flag"] = ConfigValue::boolean(true);
    module_config["rate"] = ConfigValue::number(2.5);
    module_config["name"] = ConfigValue::string("native-sdk");
    std::vector<std::string> logs;
    bool published = false;
    int published_value = 0;
    unsigned published_types[2]{};
    std::string published_name;
    NativeHostOptions options;
    options.game = game_image(game_path, loaded);
    options.config = &config;
    options.module_configs["host.consumer"] = &module_config;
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
    if (ds::plugin::lookup_service("test.service") != nullptr ||
        game_injector_export_exists("test.service")) {
        std::cerr << "host service was not revoked on shutdown\n";
        return false;
    }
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

bool rollback_mode(const std::string &game_path, const std::string &rollback_path) {
    LoadedGame loaded;
    if (!load_game(game_path, loaded)) return false;
    NativeHostOptions options;
    options.game = game_image(game_path, loaded);
    bool published = false;
    options.callbacks.commit_module_services = [&](const std::string &,
                                                   const std::vector<NativeModuleServicePublication> &) {
        published = true;
        return true;
    };
    NativeModuleHost host;
    const auto result = host.start(options, {rollback_path}, {"rollback.consumer"});
    if (result.ok || published || result.failures.find("rollback.consumer") == result.failures.end()) {
        std::cerr << "rollback semantics failed: ok=" << result.ok << " published=" << published
                  << " failures=" << result.failures.size() << "\n";
        return false;
    }
    if (!host.shutdown() && host.running()) return false;
    const auto shutdown_probe = reinterpret_cast<int (*)()>(
        host.module_symbol("rollback.consumer", "rollback_shutdown_calls"));
    if (!shutdown_probe || shutdown_probe() != 0) {
        std::cerr << "failed module shutdown callback was invoked\n";
        return false;
    }
    std::cout << "rollback mode ok: failed module publications were discarded, shutdown not called\n";
    return true;
}

bool isolation_mode(const std::string &game_path, const std::string &base_path,
                    const std::string &host_path) {
    LoadedGame loaded;
    if (!load_game(game_path, loaded)) return false;
    NativeHostOptions options;
    options.game = game_image(game_path, loaded);
    NativeModuleHost module_host;
    module_host.set_default_options(options);
    PluginHost plugin_host;
    module_host.attach(plugin_host);
    auto add_package = [&](const std::string &id, const std::string &path) {
        PluginModinfo info;
        info.ok = true;
        info.plugin_id = id;
        info.native = PluginManifest{};
        PluginPackageSpec spec;
        spec.info = std::move(info);
        spec.root = std::filesystem::path(path).parent_path();
        spec.stem = id;
        spec.module = path;
        spec.lua_entry = std::filesystem::path{};
        return plugin_host.register_package(std::move(spec));
    };
    if (!add_package("base.consumer", base_path) ||
        !add_package("host.consumer", host_path)) {
        std::cerr << "isolation package registration failed\n";
        return false;
    }
    const auto result = plugin_host.activate_native(true, [](const PluginPackageSpec &, std::string &) {
        return false;
    });
    const bool base_ok = plugin_host.status("base.consumer") == PluginStatus::Loaded;
    const bool host_failed = plugin_host.status("host.consumer") == PluginStatus::Failed;
    if (!base_ok || !host_failed || result.ok) {
        std::cerr << "isolation statuses wrong: base="
                  << static_cast<int>(plugin_host.status("base.consumer"))
                  << " host=" << static_cast<int>(plugin_host.status("host.consumer"))
                  << " result.ok=" << result.ok << "\n";
        return false;
    }
    if (!module_host.shutdown()) return false;
    std::cout << "isolation mode ok: failed optional root did not mark unrelated root failed\n";
    return true;
}

bool config_mode(const std::string &game_path, const std::string &host_path) {
    LoadedGame loaded;
    if (!load_game(game_path, loaded)) return false;
    ConfigView global_config;
    global_config["flag"] = ConfigValue::boolean(false);
    ConfigView owner_config;
    owner_config["flag"] = ConfigValue::boolean(true);
    owner_config["rate"] = ConfigValue::number(2.5);
    owner_config["name"] = ConfigValue::string("native-sdk");
    NativeHostOptions options;
    options.game = game_image(game_path, loaded);
    options.config = &global_config;
    NativeModuleHost module_host;
    module_host.set_default_options(options);
    PluginHost plugin_host;
    module_host.attach(plugin_host);
    PluginModinfo info;
    info.ok = true;
    info.plugin_id = "host.consumer";
    info.native = PluginManifest{};
    info.native->provides_services = {"test.service"};
    info.native->provides_lua_services = {"test.service"};
    PluginPackageSpec spec;
    spec.info = std::move(info);
    spec.root = std::filesystem::path(host_path).parent_path();
    spec.stem = "host_consumer";
    spec.module = host_path;
    spec.config = owner_config;
    if (!plugin_host.register_package(std::move(spec))) return false;
    const auto result = plugin_host.activate_native(true, [](const PluginPackageSpec &, std::string &) {
        return false;
    });
    if (!result.ok || plugin_host.status("host.consumer") != PluginStatus::Loaded) {
        std::cerr << "owner config failed: result.ok=" << result.ok
                  << " status=" << static_cast<int>(plugin_host.status("host.consumer"))
                  << " loaded=" << result.loaded_order.size() << "\n";
        return false;
    }
    if (!ds::plugin::lookup_service("test.service") ||
        !game_injector_export_exists("test.service")) {
        std::cerr << "config mode did not publish both native service and Lua export\n";
        return false;
    }
    if (!module_host.shutdown()) return false;
    if (ds::plugin::lookup_service("test.service") ||
        game_injector_export_exists("test.service")) {
        std::cerr << "config mode did not revoke native service and Lua export on shutdown\n";
        return false;
    }
    std::cout << "config mode ok: per-module owner config passed through PluginHost\n";
    return true;
}

bool tls_mode(const std::string &game_path, const std::string &tls_path) {
    LoadedGame loaded;
    if (!load_game(game_path, loaded)) return false;
    NativeHostOptions options;
    options.game = game_image(game_path, loaded);
    NativeModuleHost host;
    const auto result = host.start(options, {tls_path}, {"tls.consumer"});
    if (!result.ok) {
        std::cerr << "tls start failed: " << result.detail << "\n";
        for (const auto &[id, detail] : result.failures) std::cerr << "  failure " << id << ": " << detail << "\n";
        for (const auto &[id, detail] : result.excluded) std::cerr << "  excluded " << id << ": " << detail << "\n";
        for (const auto &[path, detail] : result.rejected) std::cerr << "  rejected " << path << ": " << detail << "\n";
        return false;
    }
    const auto probe = reinterpret_cast<int (*)()>(host.module_symbol("tls.consumer", "native_sdk_tls_probe"));
    if (!probe || probe() != 42) {
        std::cerr << "tls probe mismatch: " << (probe ? probe() : -1) << "\n";
        return false;
    }
    if (!host.shutdown()) return false;

    // A malformed ELF must be rejected during discovery without process-level faults.
    const std::filesystem::path bad = std::filesystem::temp_directory_path() / "ds_native_sdk_bad_elf.so";
    {
        std::ofstream out(bad, std::ios::binary | std::ios::trunc);
        const char bytes[] = "\x7f" "ELF\x02\x01\x01\x00not a real shared object";
        out.write(bytes, sizeof(bytes) - 1);
    }
    NativeModuleHost bad_host;
    const auto bad_result = bad_host.start(options, {bad}, {"corrupt.module"});
    std::error_code erase_ec;
    std::filesystem::remove(bad, erase_ec);
    if (bad_result.ok || (bad_result.rejected.empty() && bad_result.excluded.empty())) {
        std::cerr << "malformed ELF was not rejected (ok=" << bad_result.ok
                  << " rejected=" << bad_result.rejected.size()
                  << " excluded=" << bad_result.excluded.size()
                  << " failures=" << bad_result.failures.size()
                  << " detail=" << bad_result.detail << ")\n";
        return false;
    }
    std::cout << "tls mode ok: PT_TLS + external TLS + throw/catch and corrupt ELF rejection\n";
    return true;
}
 
bool tls_finalizer_mode(const std::string &game_path, const std::string &module_path) {
    LoadedGame loaded;
    if (!load_game(game_path, loaded)) return false;
    const auto marker = std::filesystem::temp_directory_path() / "ds_native_sdk_tls_finalizer_marker";
    std::error_code ec;
    std::filesystem::remove(marker, ec);
    setenv("DS_NATIVE_SDK_TLS_FINALIZER_FILE", marker.c_str(), 1);
    bool started_ok = false;
    {
        NativeHostOptions options;
        options.game = game_image(game_path, loaded);
        NativeModuleHost host;
        const auto result = host.start(options, {module_path}, {"tls.finalizer.consumer"});
        if (!result.ok) {
            unsetenv("DS_NATIVE_SDK_TLS_FINALIZER_FILE");
            std::cerr << "tls_finalizer start failed: " << result.detail << "\n";
            for (const auto &[id, detail] : result.failures) std::cerr << "  failure " << id << ": " << detail << "\n";
            for (const auto &[id, detail] : result.excluded) std::cerr << "  excluded " << id << ": " << detail << "\n";
            return false;
        }
        const auto probe = reinterpret_cast<int (*)()>(
            host.module_symbol("tls.finalizer.consumer", "tls_finalizer_probe"));
        if (!probe || probe() != 42) {
            unsetenv("DS_NATIVE_SDK_TLS_FINALIZER_FILE");
            std::cerr << "tls_finalizer probe mismatch: " << (probe ? probe() : -1) << "\n";
            return false;
        }
        if (std::filesystem::exists(marker)) {
            unsetenv("DS_NATIVE_SDK_TLS_FINALIZER_FILE");
            std::cerr << "tls_finalizer ran before host destruction\n";
            return false;
        }
        started_ok = host.shutdown();
    }
    unsetenv("DS_NATIVE_SDK_TLS_FINALIZER_FILE");
    std::ifstream input(marker, std::ios::binary);
    const std::string contents{std::istreambuf_iterator<char>(input), {}};
    std::filesystem::remove(marker, ec);
    if (!started_ok || contents != "T42") {
        std::cerr << "tls_finalizer failed: shutdown=" << started_ok
                  << " marker='" << contents << "'\n";
        return false;
    }
    std::cout << "tls_finalizer mode ok: destructor read module TLS before TLS retirement\n";
    return true;
}
 
bool pin_provider_closure_mode(const std::string &game_path, const std::string &provider_path,
                               const std::string &consumer_path) {
    LoadedGame loaded;
    if (!load_game(game_path, loaded)) return false;
    int (*release)() = nullptr;
    {
        NativeModuleHost host;
        std::string detail;
        if (!register_testext_contract(host, detail)) {
            std::cerr << "register TestExt failed: " << detail << "\n";
            return false;
        }
        NativeHostOptions options;
        options.game = game_image(game_path, loaded);
        const auto result = host.start(options, {provider_path, consumer_path}, {"pin.consumer"});
        if (!result.ok) {
            std::cerr << "pin_provider_closure start failed: " << result.detail << "\n";
            for (const auto &[id, failure] : result.failures)
                std::cerr << "  failure " << id << ": " << failure << "\n";
            for (const auto &[id, issue] : result.excluded)
                std::cerr << "  excluded " << id << ": " << issue << "\n";
            return false;
        }
        release = reinterpret_cast<int (*)()>(
            host.module_symbol("pin.consumer", "pin_consumer_release_and_wait"));
        if (!release) {
            std::cerr << "pin.consumer release export missing\n";
            return false;
        }
        if (!host.shutdown()) {
            std::cerr << "pin_provider_closure shutdown failed\n";
            return false;
        }
    }
    // Host is destroyed while the pin.consumer worker thread still owns its TLS
    // block. Releasing the worker now calls the independent provider function.
    const int value = release();
    if (value != 42) {
        std::cerr << "pin_provider_closure worker result mismatch: " << value << "\n";
        return false;
    }
    std::cout << "pin_provider_closure mode ok: pinned TLS consumer kept provider closure mapped\n";
    return true;
}
 
bool full_relro_mode(const std::string &game_path, const std::string &provider_path,
                     const std::string &consumer_path) {
    LoadedGame loaded;
    if (!load_game(game_path, loaded)) return false;
    NativeModuleHost host;
    std::string detail;
    if (!register_testext_contract(host, detail)) {
        std::cerr << "register TestExt failed: " << detail << "\n";
        return false;
    }
    NativeHostOptions options;
    options.game = game_image(game_path, loaded);
    const auto result = host.start(options, {provider_path, consumer_path}, {"full.relro.consumer"});
    if (!result.ok) {
        std::cerr << "full relro start failed: " << result.detail << "\n";
        for (const auto &[id, failure] : result.failures) std::cerr << "  failure " << id << ": " << failure << "\n";
        for (const auto &[id, issue] : result.excluded) std::cerr << "  excluded " << id << ": " << issue << "\n";
        for (const auto &[p, issue] : result.rejected) std::cerr << "  rejected " << p << ": " << issue << "\n";
        return false;
    }
    const auto value = reinterpret_cast<int (*)()>(
        host.module_symbol("full.relro.consumer", "full_relro_data_value"));
    const auto data_addr = reinterpret_cast<void *(*)()>(
        host.module_symbol("full.relro.consumer", "full_relro_data_address"));
    const auto relro_addr = reinterpret_cast<void *(*)()>(
        host.module_symbol("full.relro.consumer", "full_relro_relro_address"));
    const auto write_data = reinterpret_cast<int (*)(int)>(
        host.module_symbol("full.relro.consumer", "full_relro_write_data"));
    const auto native_address = reinterpret_cast<void *(*)()>(
        host.module_symbol("full.relro.consumer", "full_relro_native_address"));
    const auto expected_native = dlsym(loaded.handle, "fixture_lua_module");
    if (!value || !data_addr || !relro_addr || !write_data || !native_address ||
        value() != 99 || write_data(123) != 123 || !expected_native ||
        native_address() != expected_native) {
        std::cerr << "full relro data/binding check failed\n";
        return false;
    }
    const auto data_perms = maps_permissions(reinterpret_cast<std::uintptr_t>(data_addr()));
    const auto relro_perms = maps_permissions(reinterpret_cast<std::uintptr_t>(relro_addr()));
    if (data_perms.find('w') == std::string::npos ||
        relro_perms.find('w') != std::string::npos ||
        relro_perms.find('r') == std::string::npos) {
        std::cerr << "full relro page permissions wrong: data=" << data_perms
                  << " relro=" << relro_perms << "\n";
        return false;
    }
    if (!host.shutdown()) return false;
    std::cout << "full_relro mode ok: Native/Host/Export slots bound; relro=" << relro_perms
              << " data=" << data_perms << "\n";
    return true;
}

bool malformed_mode(const std::string &game_path, const std::string &tls_path) {
    gum_init();
    LoadedGame loaded;
    if (!load_game(game_path, loaded)) return false;
    ElfView base;
    if (!parse_elf_view(tls_path, base)) {
        std::cerr << "cannot parse tls fixture ELF\n";
        return false;
    }
    try {
        const auto inspected = native_sdk::inspect_module(tls_path);
        if (inspected.descriptor.empty()) return false;
    } catch (const std::exception &error) {
        std::cerr << "tls fixture discovery failed: " << error.what() << "\n";
        return false;
    }
    // 1) .eh_frame points outside any readable PT_LOAD (into an unmapped hole).
    {
        ElfView view = base;
        bool found = false;
        for (std::size_t i = 0; i < view.sections.size(); ++i) {
            if (view.names[i] != ".eh_frame") continue;
            view.sections[i].sh_addr = 0x7fffffff0ull;
            found = true;
            break;
        }
        if (!found) return false;
        std::memcpy(view.bytes.data() + view.eh.e_shoff, view.sections.data(),
                    view.sections.size() * sizeof(Elf64_Shdr));
        if (!reject_malformed_elf(view, "bad_eh_frame_hole", "eh_frame")) return false;
    }
    // 2) .eh_frame record length exceeds the section boundary.
    {
        ElfView view = base;
        bool found = false;
        for (std::size_t i = 0; i < view.sections.size(); ++i) {
            if (view.names[i] != ".eh_frame") continue;
            const auto &sh = view.sections[i];
            if (sh.sh_offset + 4 > view.bytes.size()) return false;
            const std::uint32_t bad_length = 0x100000u;
            std::memcpy(view.bytes.data() + sh.sh_offset, &bad_length, sizeof(bad_length));
            found = true;
            break;
        }
        if (!found) return false;
        if (!reject_malformed_elf(view, "bad_eh_frame_length", "eh_frame")) return false;
    }
    // 3) DTPOFF64 addend outside the target TLS block.
    {
        ElfView view = base;
        bool found = false;
        for (std::size_t si = 0; si < view.sections.size() && !found; ++si) {
            const auto &sh = view.sections[si];
            if (sh.sh_type != SHT_RELA || sh.sh_offset + sh.sh_size > view.bytes.size()) continue;
            const auto count = sh.sh_size / sizeof(Elf64_Rela);
            for (std::size_t i = 0; i < count; ++i) {
                Elf64_Rela rela{};
                std::memcpy(&rela, view.bytes.data() + sh.sh_offset + i * sizeof(Elf64_Rela),
                            sizeof(rela));
                if (ELF64_R_TYPE(rela.r_info) != R_X86_64_DTPOFF64) continue;
                rela.r_addend = 1ll << 40;
                std::memcpy(view.bytes.data() + sh.sh_offset + i * sizeof(Elf64_Rela), &rela,
                            sizeof(rela));
                found = true;
                break;
            }
        }
        if (!found) return false;
        if (!reject_malformed_elf(view, "bad_dtpoff", "DTPOFF64")) return false;
    }
    // 4) TPOFF64 must be rejected (no static TLS guarantee for external/module TLS).
    {
        ElfView view = base;
        bool found = false;
        for (std::size_t si = 0; si < view.sections.size() && !found; ++si) {
            const auto &sh = view.sections[si];
            if (sh.sh_type != SHT_RELA || sh.sh_offset + sh.sh_size > view.bytes.size()) continue;
            const auto count = sh.sh_size / sizeof(Elf64_Rela);
            for (std::size_t i = 0; i < count; ++i) {
                Elf64_Rela rela{};
                std::memcpy(&rela, view.bytes.data() + sh.sh_offset + i * sizeof(Elf64_Rela),
                            sizeof(rela));
                if (ELF64_R_TYPE(rela.r_info) != R_X86_64_DTPOFF64) continue;
                rela.r_info = ELF64_R_INFO(ELF64_R_SYM(rela.r_info), R_X86_64_TPOFF64);
                std::memcpy(view.bytes.data() + sh.sh_offset + i * sizeof(Elf64_Rela), &rela,
                            sizeof(rela));
                found = true;
                break;
            }
        }
        if (!found) return false;
        if (!reject_malformed_elf(view, "bad_tpoff", "TPOFF64")) return false;
    }
    std::cout << "malformed mode ok: eh_frame/TLS malformed fixtures rejected after discovery\n";
    return true;
}

bool failpartial_mode(const std::string &game_path, const std::string &module_path) {
    LoadedGame loaded;
    if (!load_game(game_path, loaded)) return false;
    const pid_t pid = fork();
    if (pid < 0) return false;
    if (pid == 0) {
        NativeHostOptions options;
        options.game = game_image(game_path, loaded);
        NativeModuleHost host;
        (void)host.start(options, {module_path}, {"failpartial.consumer"});
        _exit(0);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) != pid) return false;
    if (!WIFEXITED(status) || WEXITSTATUS(status) != EXIT_FAILURE) {
        std::cerr << "FailPartial exception path did not terminate with EXIT_FAILURE (status=" << status << ")\n";
        return false;
    }
    std::cout << "failpartial mode ok: exception after FailPartial terminated with EXIT_FAILURE\n";
    return true;
}

bool finalizer_mode(const std::string &game_path, const std::string &module_path) {
    LoadedGame loaded;
    if (!load_game(game_path, loaded)) return false;
    const auto marker = std::filesystem::temp_directory_path() / "ds_native_sdk_finalizer_marker";
    std::error_code ec;
    std::filesystem::remove(marker, ec);
    setenv("DS_NATIVE_SDK_FINALIZER_FILE", marker.c_str(), 1);
    {
        NativeHostOptions options;
        options.game = game_image(game_path, loaded);
        NativeModuleHost host;
        const auto result = host.start(options, {module_path}, {"finalizer.consumer"});
        if (!result.ok) {
            unsetenv("DS_NATIVE_SDK_FINALIZER_FILE");
            std::cerr << "finalizer start failed: " << result.detail << "\n";
            return false;
        }
        if (std::filesystem::exists(marker)) {
            unsetenv("DS_NATIVE_SDK_FINALIZER_FILE");
            std::cerr << "finalizer ran before host destruction\n";
            return false;
        }
    }
    unsetenv("DS_NATIVE_SDK_FINALIZER_FILE");
    std::ifstream input(marker, std::ios::binary);
    const std::string contents{std::istreambuf_iterator<char>(input), {}};
    std::filesystem::remove(marker, ec);
    if (contents != "F") {
        std::cerr << "finalizer marker missing: '" << contents << "'\n";
        return false;
    }
    std::cout << "finalizer mode ok: DT_FINI_ARRAY ran before unmap\n";
    return true;
}

bool shutdown_cross_mode(const std::string &game_path, const std::string &host_path,
                         const std::string &rollback_path) {
    LoadedGame loaded;
    if (!load_game(game_path, loaded)) return false;
    ConfigView config;
    config["flag"] = ConfigValue::boolean(true);
    config["rate"] = ConfigValue::number(2.5);
    config["name"] = ConfigValue::string("native-sdk");
    NativeHostOptions options;
    options.game = game_image(game_path, loaded);
    options.config = &config;
    options.callbacks.publish_service = [](const char *name, const GiType *types, size_t count,
                                           void *fn, ds_plugin_invoke_fn invoke) {
        return ds::plugin::register_service(name, types, count, fn) &&
               ds::plugin::register_game_injector_export(name, types, count, fn, invoke);
    };
    NativeModuleHost host;
    const auto result = host.start(options, {host_path, rollback_path},
                                   {"host.consumer", "rollback.consumer"});
    if (result.ok || !result.failures.contains("rollback.consumer")) {
        std::cerr << "cross-thread shutdown setup failed: ok=" << result.ok << " detail=" << result.detail << "\n";
        return false;
    }
    const auto tick = reinterpret_cast<long long (*)()>(
        host.module_symbol("host.consumer", "host_consumer_tick"));
    const auto rollback_shutdown = reinterpret_cast<int (*)()>(
        host.module_symbol("rollback.consumer", "rollback_shutdown_calls"));
    if (!host.running() || !tick || tick() == 0 ||
        !ds::plugin::lookup_service("test.service") ||
        !game_injector_export_exists("test.service") ||
        !rollback_shutdown) {
        std::cerr << "cross-thread shutdown initial state wrong\n";
        return false;
    }
    bool wrong_thread_result = true;
    std::thread closer([&] { wrong_thread_result = host.shutdown(); });
    closer.join();
    if (wrong_thread_result) {
        std::cerr << "cross-thread shutdown was not rejected\n";
        return false;
    }
    if (!host.running() || tick() == 0 ||
        !ds::plugin::lookup_service("test.service") ||
        !game_injector_export_exists("test.service")) {
        std::cerr << "rejected cross-thread shutdown damaged the running host\n";
        return false;
    }
    const bool shutdown_ok = host.shutdown();
    if (!shutdown_ok || host.running() || (tick && tick() != 0) ||
        rollback_shutdown() != 0 ||
        ds::plugin::lookup_service("test.service") != nullptr ||
        game_injector_export_exists("test.service")) {
        std::cerr << "same-thread shutdown failed: ok=" << shutdown_ok
                  << " running=" << host.running()
                  << " tick=" << (tick ? tick() : -1)
                  << " rollback_shutdown=" << (rollback_shutdown ? rollback_shutdown() : -1)
                  << " service=" << (ds::plugin::lookup_service("test.service") != nullptr)
                  << " lua=" << game_injector_export_exists("test.service") << "\n";
        return false;
    }
    // Prove the startup thread's thread_local ModuleSession was closed and
    // clear: start a brand-new host in a fresh scope on the same thread.
    {
        NativeModuleHost second;
        const auto second_result = second.start(options, {host_path}, {"host.consumer"});
        if (!second_result.ok || !second.running() ||
            !ds::plugin::lookup_service("test.service") ||
            !game_injector_export_exists("test.service")) {
            std::cerr << "second host failed to start on the same thread: ok=" << second_result.ok
                      << " detail=" << second_result.detail << "\n";
            return false;
        }
        if (!second.shutdown() || second.running() ||
            ds::plugin::lookup_service("test.service") ||
            game_injector_export_exists("test.service")) {
            std::cerr << "second host shutdown failed on same thread\n";
            return false;
        }
    }
    std::cout << "shutdown_cross mode ok: cross-thread rejected; same-thread shutdown closed session, revoked services/Lua and reopened host\n";
    return true;
}

bool uninit_no_fini_mode(const std::string &game_path, const std::string &module_path) {
    LoadedGame loaded;
    if (!load_game(game_path, loaded)) return false;
    const auto marker = std::filesystem::temp_directory_path() / "ds_native_sdk_uninit_marker";
    std::error_code ec;
    std::filesystem::remove(marker, ec);
    setenv("DS_NATIVE_SDK_UNINIT_FILE", marker.c_str(), 1);
    bool failed_at_link = false;
    {
        NativeHostOptions options;
        options.game = game_image(game_path, loaded);
        NativeModuleHost host;
        const auto result = host.start(options, {module_path}, {"uninit.consumer"});
        failed_at_link = !result.ok &&
                         (result.detail.find("missing native SDK relocation slot") != std::string::npos ||
                          result.failures.contains("uninit.consumer"));
        if (result.ok) {
            unsetenv("DS_NATIVE_SDK_UNINIT_FILE");
            std::cerr << "uninit fixture unexpectedly started\n";
            return false;
        }
        if (std::filesystem::exists(marker)) {
            unsetenv("DS_NATIVE_SDK_UNINIT_FILE");
            std::cerr << "uninit fixture constructor ran despite link failure\n";
            return false;
        }
    }
    unsetenv("DS_NATIVE_SDK_UNINIT_FILE");
    std::ifstream input(marker, std::ios::binary);
    const std::string contents{std::istreambuf_iterator<char>(input), {}};
    std::filesystem::remove(marker, ec);
    if (!failed_at_link || !contents.empty()) {
        std::cerr << "uninit_no_fini failed: link_failed=" << failed_at_link
                  << " marker='" << contents << "'\n";
        return false;
    }
    std::cout << "uninit_no_fini mode ok: link failure before init_array did not run constructor or destructor\n";
    return true;
}

bool link_only_failure_mode(const std::string &game_path, const std::string &provider_path,
                            const std::string &consumer_path) {
    LoadedGame loaded;
    if (!load_game(game_path, loaded)) return false;
    NativeModuleHost host;
    std::string detail;
    if (!register_testext_contract(host, detail)) {
        std::cerr << "register TestExt failed: " << detail << "\n";
        return false;
    }
    NativeHostOptions options;
    options.game = game_image(game_path, loaded);
    const auto result = host.start(options, {provider_path, consumer_path}, {"ext.consumer"});
    if (result.ok || !result.failures.contains("ext.provider")) {
        std::cerr << "link-only failure setup wrong: ok=" << result.ok << " detail=" << result.detail << "\n";
        return false;
    }
    if (std::find(result.loaded_order.begin(), result.loaded_order.end(), "ext.provider") !=
        result.loaded_order.end()) {
        std::cerr << "failed link-only provider was reported as loaded\n";
        return false;
    }
    std::cout << "link_only_failure mode ok: map-only failed provider was not reported as loaded\n";
    return true;
}

} // namespace

int main(int argc, char **argv) {
    if (argc < 8) {
        std::cerr << "usage: " << argv[0]
                  << " <mode> <game.so> <base.so> <host.so> <provider.so> <consumer.so> <aux.so> [tls.so] [rollback.so] [full_relro.so] [failpartial.so] [finalizer.so] [uninit.so] [broken_provider.so] [tls_finalizer.so] [pin_consumer.so]\n";
        return 2;
    }
    const std::string mode = argv[1];
    bool ok = false;
    if (mode == "base") ok = base_mode(argv[2], argv[3]);
    else if (mode == "attach") ok = attach_mode(argv[2], argv[3]);
    else if (mode == "host") ok = host_mode(argv[2], argv[4]);
    else if (mode == "provider") ok = provider_mode(argv[2], argv[5], argv[6], argv[7]);
    else if (mode == "tls" && argc >= 9) ok = tls_mode(argv[2], argv[8]);
    else if (mode == "tls_finalizer" && argc >= 17)
        ok = tls_finalizer_mode(argv[2], argv[15]);
    else if (mode == "pin_provider_closure" && argc >= 17)
        ok = pin_provider_closure_mode(argv[2], argv[5], argv[16]);
    else if (mode == "rollback" && argc >= 10) ok = rollback_mode(argv[2], argv[9]);
    else if (mode == "isolation" && argc >= 10) ok = isolation_mode(argv[2], argv[3], argv[4]);
    else if (mode == "config") ok = config_mode(argv[2], argv[4]);
    else if (mode == "full_relro" && argc >= 11) ok = full_relro_mode(argv[2], argv[5], argv[10]);
    else if (mode == "malformed" && argc >= 9) ok = malformed_mode(argv[2], argv[8]);
    else if (mode == "failpartial" && argc >= 12) ok = failpartial_mode(argv[2], argv[11]);
    else if (mode == "shutdown_cross" && argc >= 10)
        ok = shutdown_cross_mode(argv[2], argv[4], argv[9]);
    else if (mode == "finalizer" && argc >= 13)
        ok = finalizer_mode(argv[2], argv[12]);
    else if (mode == "uninit_no_fini" && argc >= 14)
        ok = uninit_no_fini_mode(argv[2], argv[13]);
    else if (mode == "link_only_failure" && argc >= 15)
        ok = link_only_failure_mode(argv[2], argv[14], argv[6]);
    else {
        std::cerr << "unknown mode: " << mode << "\n";
        return 2;
    }
    return ok ? 0 : 1;
}
