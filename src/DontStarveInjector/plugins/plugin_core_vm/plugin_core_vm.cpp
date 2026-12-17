// plugin_core_vm — optional core.vm module (V-S2+V-S3).
// Owns Signature + ReplaceLuaModule. L0 calls ds_core_vm_run_signature_and_replace
// when the module is present; missing module is a soft skip (no legacy fallback).
// Also owns VM option schema (LuaVmType / EnabledGenGC / DisableJITWhenServer).
#include "core/PluginSdkBindings.hpp"
#include "core/CoreVmBootstrap.hpp"
#include "config/ConfigSource.hpp"
#include "plugins/plugin_core_vm/VmOptionKeys.hpp"
#include "../../modinfo.hpp"
#include "util/PathText.hpp"

#include "GameLua.hpp"
#include "injector/PluginStageDispatch.hpp"
#include "LuaEvent.hpp"
#include "DontStarveSignature.hpp"
#include "CoreVmSignatures.hpp"
#include "ProcessMutex.hpp"
#include "config/InjectorHostConfig.hpp"
#include "util/platform.hpp"
#include "util/tools.hpp"
#include "ctx.hpp"
#include "ModuleSections.hpp"
#include "disasm.h"
#include "core/SignatureResolveApi.hpp"
#include "ProviderDesc.hpp"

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

    // The definition (and its "release"-string filter) lives in
    // CoreVmSignatures.cpp; this call is the same one every other consumer uses.
    ds::sig::ResolveReport report{};
    // A FilteredLowest entry legitimately has many raw candidates (the Linux
    // literal-getter cluster is ~190); its verifier is the uniqueness evidence,
    // so only a failed resolve rejects the patch.
    if (!ds::sig::host_resolve("core.vm.build_type", &report) || report.target_va == 0) {
        spdlog::error("failed to locate GetBuildType function by binary signature ({})", report.detail);
        return;
    }
    const auto target = report.target_va;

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

int start_core_vm(const ds_plugin_start_context_v1 *, void *, const char **detail) {
    if (!function_relocation::init_ctx()) {
        *detail = "cannot initialize function relocation";
        return DS_PLUGIN_FAILED;
    }
    std::fprintf(stderr, "[plugin_core_vm] core.vm EarlyNative load\n");
    return DS_PLUGIN_STARTED;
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

    // Anchor through the shared registry (definition in CoreVmSignatures.cpp);
    // the Lua matcher/generator itself is unchanged and still owns everything
    // below this point.
    ds::sig::ResolveReport lua_anchor{};
    if (!ds::sig::host_resolve("core.vm.lua_module", &lua_anchor) || lua_anchor.target_va == 0) {
        spdlog::error("can't find luamodule base address ({})", lua_anchor.detail);
        return ds::core_vm::BootstrapVm::Unavailable;
    }
    ProcessMutex mtx("DontStarveInjectorSignature");
    std::lock_guard guard{mtx};
    const uintptr_t lua_base_anchor =
        args.lua_module_base != 0 ? args.lua_module_base : static_cast<uintptr_t>(lua_anchor.target_va);
    // Same rule tools/Creater uses, so the shipped DB offsets address the same bytes (macOS
    // anchors inside the image and wins a bounded window; see lua_signature_base). A zero base
    // means the window could not be computed -- refuse rather than silently switch domains.
    std::string base_detail;
    const uintptr_t lua_base =
            ds::core_vm::lua_signature_base(lua_base_anchor, mainPath.c_str(), &base_detail);
    if (lua_base == 0) {
        showError(base_detail.empty() ? "cannot compute the Lua signature base" : base_detail.c_str());
        return ds::core_vm::BootstrapVm::Unavailable;
    }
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

extern "C" DS_PLUGIN_EXPORT int ds_plugin_register_v1(const ds_plugin_registration_v1 *sdk) {
    using namespace ds::plugin::sdk;
    constexpr auto context_types = signature<decltype(&ds_core_vm_get_game_lua_context)>();
    return sdk &&
           sdk->set_start(sdk->context, &start_core_vm, nullptr) &&
           sdk->provide(sdk->context, "ds_core_vm_get_game_lua_context", context_types.data(),
                        context_types.size(), reinterpret_cast<void *>(&ds_core_vm_get_game_lua_context),
                        nullptr) &&
           provide(*sdk, "ds_register_lua_event_listener", &ds_register_lua_event_listener) &&
           add_signatures(*sdk, ds::core_vm::signature_provider());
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
