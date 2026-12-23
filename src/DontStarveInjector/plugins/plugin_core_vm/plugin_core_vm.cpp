// plugin_core_vm — optional core.vm module (V-S2+V-S3).
// Owns Signature + ReplaceLuaModule. L0 calls ds_core_vm_run_signature_and_replace
// when the module is present; missing module is a soft skip (no legacy fallback).
// Also owns VM option schema (LuaVmType / EnabledGenGC / DisableJITWhenServer).
#include "core/CoreVmBootstrap.hpp"
#include "config/ConfigSource.hpp"
#include "plugins/plugin_core_vm/VmOptionKeys.hpp"
#include "../../modinfo.hpp"
#include "util/PathText.hpp"

#include "GameLua.hpp"
#include "injector/PluginStageDispatch.hpp"
#include "LuaEvent.hpp"
#include "DontStarveSignature.hpp"
#include "CoreVmRuntime.hpp"
#include "CoreVmSdk.hpp"
#include "CoreVmSdkQuery.hpp"
#include "InjectorHostSupport.hpp"
#include "NativeModule.hpp"
#include "NativeModuleDescriptor.hpp"
#include "DstSdkDigest.hpp"
#include "CoreVmSdkDigest.hpp"
#include "InjectorHostDigest.hpp"
#include "ProcessMutex.hpp"
#include "config/InjectorHostConfig.hpp"
#include "util/platform.hpp"
#include "util/tools.hpp"
#include "ctx.hpp"
#include "ModuleSections.hpp"
#include "disasm.h"

#include <cstdio>
#include <cstdlib>
#include <mutex>
#include <string>
#include <string_view>

#include <spdlog/spdlog.h>
#include <frida-gum.h>
#include "util/frida_gum_interceptor.hpp"
#ifdef _WIN32
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <Windows.h>
#endif

namespace {

using namespace ds::plugin;

// Mirror of Injector showError — hard fail for signature path when VM module is active.
// The message box is the only evidence a user can report: log it first (release
// builds only keep error level), and force it above the fullscreen game window.
[[noreturn]] void showError(const std::string_view &msg) {
#ifdef _WIN32
    spdlog::error("fatal: {}", msg);
    if (auto *logger = spdlog::default_logger_raw()) logger->flush();
    MessageBoxA(NULL, msg.data(), "error!", MB_SETFOREGROUND | MB_TOPMOST | MB_ICONERROR);
#else
    spdlog::error("error: {}", msg);
#endif
    std::exit(1);
}

// Dev branch patch lives with the VM path (was replace_game_branch_flag_to_dev in Injector).
// Only Windows and Linux define core.vm.build_type. macOS has no such accessor,
// so there the flag stays injector-side (modconfiguration_*_dev / modindex_dev).
#if defined(DS_SIG_TARGET_WINDOWS_X64) || defined(DS_SIG_TARGET_LINUX_X64)
using GetBuildTypeFn = const char *(*)(void *self);
GetBuildTypeFn original_get_build_type = nullptr;

const char *forced_get_build_type(void *self) {
    (void) self;
    return "dev";
}
#endif

void replace_game_branch_flag_to_dev(const std::string &mainPath) {
    (void) mainPath;
    if (!InjectorConfig::instance()->AppVersionDevPatch) {
        return;
    }
#if defined(DS_SIG_TARGET_WINDOWS_X64) || defined(DS_SIG_TARGET_LINUX_X64)

    static bool patched = false;
    if (patched) {
        return;
    }

    auto *core_vm_sdk = CoreVmSdk::GetCoreVm();
    const auto target = core_vm_sdk ? core_vm_sdk->BuildTypeAddress() : 0;
    if (!target) {
        spdlog::error("failed to locate GetBuildType function through CoreVmSdk");
        return;
    }

    auto interceptor = InjectorCtx::instance()->GetGumInterceptor();
    auto replace_result = ds::gum::replace(
        interceptor,
        reinterpret_cast<void *>(target),
        reinterpret_cast<void *>(&forced_get_build_type),
        reinterpret_cast<void **>(&original_get_build_type));
    if (replace_result != GUM_REPLACE_OK) {
        spdlog::error("failed to replace GetBuildType at {}: {}",
                      reinterpret_cast<void *>(target), static_cast<int>(replace_result));
        return;
    }

    patched = true;
    spdlog::info("patched GetBuildType at {} to force dev build type", reinterpret_cast<void *>(target));
#endif // windows || linux
}

// The caller reads the resulting VM type from the context, never from this return:
// a successful replace that degrades to the engine VM must report Puc.
ds::core_vm::BootstrapVm run_signature_and_replace(const ds::core_vm::BootstrapArgs &args) {
    // Shared function_relocation: process-wide capstone/ctx (refcounted).
    if (!function_relocation::init_ctx()) {
        showError("can't init signature");
        return ds::core_vm::BootstrapVm::Unavailable;
    }
    auto defer_ctx = create_defer(&function_relocation::deinit_ctx);

    auto lua51 = loadlib(lua51_name);
    if (!lua51) {
        showError("can't load lua51");
        return ds::core_vm::BootstrapVm::Unavailable;
    }
    auto defer1 = create_defer([&lua51]() {
        if (lua51)
            unloadlib(lua51);
    });

    spdlog::info("main module base address:{}",
                 (void *) gum_module_get_range(gum_process_get_main_module())->base_address);
    std::string mainPathOwned;
    const char *mainPathC = args.main_path;
    if (!mainPathC || !*mainPathC) {
        // FunctionRelocation takes a narrow module path; keep ANSI when it maps.
        mainPathOwned = ds::util::path_to_native_lossy(getExePath());
        mainPathC = mainPathOwned.c_str();
    }
    const std::string mainPath{mainPathC};

    // Fixed Lua-module anchor comes from the CoreVmSdk provider (DstSDK .bro).
    auto *core_vm_sdk = CoreVmSdk::GetCoreVm();
    const uintptr_t lua_anchor = core_vm_sdk ? core_vm_sdk->LuaModuleAddress() : 0;
    if (!lua_anchor) {
        spdlog::error("can't find luamodule base address through CoreVmSdk");
        return ds::core_vm::BootstrapVm::Unavailable;
    }
    ProcessMutex mtx("DontStarveInjectorSignature");
    std::lock_guard guard{mtx};
    const uintptr_t lua_base = args.lua_module_base != 0 ? args.lua_module_base : lua_anchor;
    ds::core_vm::set_lua_module_base(lua_base);
    auto res = SignatureUpdater::create_or_update(args.is_client, lua_base);
    if (!res) {
        showError(res.error());
        return ds::core_vm::BootstrapVm::Unavailable;
    }
    unloadlib(lua51);
    lua51 = nullptr;
    auto &val = res.value();
    #ifdef DS_PUC_ONLY
    constexpr bool use_game_vm = true;
    #else
    const bool use_game_vm = args.use_game_vm;
    #endif
    const bool replaced = ReplaceLuaModule(mainPath, val.signatures, val.exports, use_game_vm);
    replace_game_branch_flag_to_dev(mainPath);
    if (!replaced) {
        spdlog::warn("[plugin_core_vm] ReplaceLuaModule could not reinitialize the VM");
        return ds::core_vm::BootstrapVm::Unavailable;
    }
    // The actual VM type is the context's, not "the replace call returned true".
    const auto lua_type = GetGameLuaContext().luaType;
    switch (lua_type) {
    case GameLuaType::jit:
    case GameLuaType::jit_gen:
        return ds::core_vm::BootstrapVm::LuaJit;
    case GameLuaType::game:
    case GameLuaType::_51:
        return ds::core_vm::BootstrapVm::Puc;
    case GameLuaType::unknown:
    default:
        return ds::core_vm::BootstrapVm::Unavailable;
    }
}

} // namespace

namespace ds::core_vm {
intptr_t read_game_version_from_memory() {
    auto *core_vm_sdk = CoreVmSdk::GetCoreVm();
    return core_vm_sdk ? static_cast<intptr_t>(core_vm_sdk->ReadGameVersionFromMemory()) : -1;
}
} // namespace ds::core_vm

DS_NATIVE_MODULE_DESCRIPTOR_3("core.vm", "1.0.0",
                              "CoreVmSdk", DS_CORE_VM_SDK_DIGEST,
                              "DstSDK", DST_SDK_CONTRACT_DIGEST,
                              "InjectorHost", DS_INJECTOR_HOST_CONTRACT_DIGEST);

NATIVE_MODULE_INITIALIZE {
    if (!ds::native_host::bind_host()) return false;
    if (!function_relocation::init_ctx()) return false;
    std::fprintf(stderr, "[plugin_core_vm] core.vm EarlyNative load\n");
    auto *core_vm_sdk = CoreVmSdk::GetCoreVm();
    if (!core_vm_sdk) return false;
    using ds::native_host::provide;
    return provide("ds_core_vm_get_game_lua_context", &ds_core_vm_get_game_lua_context) &&
           provide("ds_register_lua_event_listener", &ds_register_lua_event_listener);
}

NATIVE_MODULE_SHUTDOWN {
    ds::native_host::clear_host();
}

extern "C" DS_PLUGIN_EXPORT ds::core_vm::BootstrapVm
ds_core_vm_run_signature_and_replace(const ds::core_vm::BootstrapArgs *args) {
    if (!args) {
        spdlog::error("[plugin_core_vm] ds_core_vm_run_signature_and_replace: null args");
        return ds::core_vm::BootstrapVm::Unavailable;
    }
    ds::core_vm::detail::set_plugin_host(args->plugin_host);
    std::fprintf(stderr, "[plugin_core_vm] running signature + ReplaceLuaModule\n");

    return run_signature_and_replace(*args);
}
