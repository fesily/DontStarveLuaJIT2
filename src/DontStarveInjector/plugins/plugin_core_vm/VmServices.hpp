#pragma once
// core.vm service discovery helpers for peer plugins, routed through the
// typed InjectorHost extension contract (native_sdk::query<IInjectorHost>()).
#include "GameLua.hpp"
#include "InjectorHostSupport.hpp"

#include <atomic>

namespace ds::core_vm {

inline constexpr const char *kGetGameLuaContextService = "ds_core_vm_get_game_lua_context";
using GetGameLuaContextFn = GameLuaContext &(*)();

inline std::atomic<GetGameLuaContextFn> &game_lua_context_fn_cache() {
    static std::atomic<GetGameLuaContextFn> cached{nullptr};
    return cached;
}

inline bool BindGameLuaContextService() {
    if (auto *fn = game_lua_context_fn_cache().load(std::memory_order_acquire)) {
        (void) fn;
        return true;
    }
    auto *fn = ds::native_host::get_service<GetGameLuaContextFn>(kGetGameLuaContextService);
    if (!fn) {
        return false;
    }
    game_lua_context_fn_cache().store(fn, std::memory_order_release);
    return true;
}

inline GameLuaContext *TryGetGameLuaContext() {
    auto *fn = game_lua_context_fn_cache().load(std::memory_order_acquire);
    if (!fn) {
        if (!BindGameLuaContextService()) {
            return nullptr;
        }
        fn = game_lua_context_fn_cache().load(std::memory_order_acquire);
    }
    return fn ? &fn() : nullptr;
}

} // namespace ds::core_vm
