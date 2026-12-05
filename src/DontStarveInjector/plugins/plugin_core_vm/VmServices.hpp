#pragma once
// core.vm service discovery helpers for peer plugins.
#include "GameLua.hpp"
#include "core/PluginServices.hpp"

#include <atomic>

namespace ds::core_vm {

inline constexpr const char *kGetGameLuaContextService = "ds_core_vm_get_game_lua_context";

// Schema must match plugin_core_vm registration (LightUserdata = pointer-sized return).
inline constexpr ds::plugin::ServiceDesc<GameLuaContext &(*)()>
    kGetGameLuaContext{kGetGameLuaContextService};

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
    auto *fn = kGetGameLuaContext.request();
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
