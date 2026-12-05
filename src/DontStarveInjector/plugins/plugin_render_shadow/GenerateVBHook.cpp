#include "GenerateVBHook.hpp"

#include "AnimDrawHook.hpp"
#include "ShadowEngineBindings.hpp"
#include "ShadowLog.hpp"
#include "SunModel.hpp"

#include "config/InjectorHostConfig.hpp"
#include "util/frida_gum_interceptor.hpp"

#include <frida-gum.h>
#include <spdlog/spdlog.h>

#include <atomic>
#include <cstdint>
#include <cstring>

#ifdef _WIN32

namespace ds::shadow {
namespace {

namespace abi = ds::shadow::abi;
namespace L = ds::shadow::abi::layout;

// Trampoline of the replaced GenerateVB. The replay never re-enters it directly;
// it always goes through the continuation the wrapper installs below.
abi::FnGenerateVB g_original = nullptr;
std::atomic<bool> g_installed{false};

// Bound once by InstallGenerateVBHook(); doubles as the continuation's target.
uintptr_t g_generate_vb = 0;

// The continuation handed to ReplayGenerateVB: the native call, exactly once.
uint32_t NativeContinuation(void *self, void *list, const SunSample &) {
    if (g_original == nullptr) {
        return abi::value::kInvalidHandle;
    }
    return g_original(self, list);
}

uint32_t __fastcall hooked_GenerateVB(void *self, void *list) {
    if (g_original == nullptr) {
        return abi::value::kInvalidHandle;
    }
    const SunSample sample = LoadPublished();
    return ReplayGenerateVB(self, list, sample, &NativeContinuation);
}

} // namespace

bool InstallGenerateVBHook() {
    if (g_installed.load(std::memory_order_acquire)) {
        return true;
    }
    auto *ctx = InjectorCtx::instance();
    if (ctx == nullptr || !ctx->DontStarveInjectorIsClient) {
        SHADOW_TRACE("[render.shadow] skip GenerateVB hook: not client");
        return false;
    }
    const auto *main_path = gum_module_get_path(gum_process_get_main_module());
    if (main_path == nullptr || std::strstr(main_path, "dedicated") != nullptr ||
        std::strstr(main_path, "nullrenderer") != nullptr) {
        SHADOW_TRACE("[render.shadow] skip GenerateVB hook: dedicated/nullrenderer module");
        return false;
    }
    const abi::WrapperBindings *bindings = abi::ResolveWrapperBindings();
    if (bindings == nullptr || bindings->generate_vb == nullptr) {
        spdlog::error("[render.shadow] GenerateVB signature miss");
        return false;
    }
    g_generate_vb = reinterpret_cast<uintptr_t>(bindings->generate_vb);

    auto *interceptor = ctx->GetGumInterceptor();
    if (interceptor == nullptr) {
        spdlog::error("[render.shadow] GumInterceptor unavailable");
        return false;
    }
    const auto result = ds::gum::replace(interceptor,
                                         reinterpret_cast<void *>(g_generate_vb),
                                         reinterpret_cast<void *>(&hooked_GenerateVB),
                                         reinterpret_cast<void **>(&g_original));
    if (result != GUM_REPLACE_OK) {
        spdlog::error("[render.shadow] gum replace GenerateVB failed: {}", static_cast<int>(result));
        g_original = nullptr;
        return false;
    }
    g_installed.store(true, std::memory_order_release);
    SHADOW_TRACE("[render.shadow] GenerateVB wrapper @ {:#x}", g_generate_vb);
    return true;
}

bool IsHookInstalled() noexcept {
    return g_installed.load(std::memory_order_acquire);
}

uintptr_t GetGenerateVBAddress() noexcept {
    return g_generate_vb;
}

} // namespace ds::shadow

#else

namespace ds::shadow {

bool InstallGenerateVBHook() { return false; }
bool IsHookInstalled() noexcept { return false; }
uintptr_t GetGenerateVBAddress() noexcept { return 0; }
} // namespace ds::shadow

#endif
