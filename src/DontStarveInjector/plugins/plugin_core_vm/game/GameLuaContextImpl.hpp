// game/GameLuaContextImpl.hpp — complete GameLuaContextImpl for multi-TU subclasses
#pragma once

#include "game/GameLuaContext.hpp"
#include "game/CfunctionHook.hpp"
#include "game/InjectorFileHijack.hpp"
#include "game/PrivateLuaRegistry.hpp"
#include "game/GameLuaInternal.hpp"
#include "injector/PluginStageDispatch.hpp"
#include "DontStarveSignature.hpp"
#include "CoreVmSignatures.hpp"
#include "core/SignatureResolveApi.hpp"
#include "util/inlinehook.hpp"
#include "util/frida_gum_interceptor.hpp"
#include "util/FastHook.hpp"
#include "util/platform.hpp"
#include "util/lua_io2.hpp"
#include "config/InjectorHostConfig.hpp"
#include "config/ResolvedConfig.hpp"
#include "config/ConfigSession.hpp"
#include "lua_debugger_helper.hpp"
#include "LuaEvent.hpp"
#include "io/gameio.h"

#include <map>
#include <string>
#include <string_view>
#include <algorithm>
#include <vector>
#include <list>
#include <array>
#include <cassert>
#include <cstdio>
#include <exception>
#include <spdlog/spdlog.h>
#include <fast_assert/fast_assert.hpp>
#include <fmt/format.h>
#include <frida-gum.h>

using namespace std::literals;
using ds::core_vm::detail::UseGameIO;
using ds::core_vm::detail::replace_game_io_open;
using ds::core_vm::detail::load_game_fn_io_open;
using ds::core_vm::detail::CreateLuaStateForCurrentVm;
using ds::core_vm::detail::MarkLuaStateClosed;

namespace ds::core_vm::detail {
// Hijack of the engine's register_debug_getsize (implemented in GameLuaContext.cpp).
// The replacement keeps the observable contract (fetch the global `debug` table and leave
// it on the Lua stack, +1) and drops the Lua 5.1 GC-layout read that is invalid under
// LuaJIT/arenagc. Installed unconditionally (every VM) with FastHook; no revert.
void register_debug_getsize_replacement(lua_State *L);
void hook_register_debug_getsize(void *addr);
// Port of Klei's debug.getsize (src/lua51/src/new.c) using only the public Lua API so it is
// valid under both the game Lua 5.1 and LuaJIT; injected from our luaL_openlibs path so both
// VMs expose the same debug.getsize (原版一致性).
void install_debug_getsize(lua_State *L);
// Hand the environment over to this mod: binds GameInjector/GameLuaInjector into the mod env and
// returns (root, real registry). Called from Lua (GameInjector.InitializeModEnvironment) before
// the mod clears the real GLOBAL fields. The root is invisible to Lua by construction (LuaJIT
// second registry / PUC holder upvalue), so no registry filter is installed.
int initialize_mod_environment(lua_State *L);
} // namespace ds::core_vm::detail

struct LuaStackGuard {
    GameLuaContext &ctx;
    lua_State *L;
    int top;
    LuaStackGuard(GameLuaContext &c, lua_State *l);
    LuaStackGuard(GameLuaContext *p, lua_State *l);
    ~LuaStackGuard();
};

int split_string(const std::string_view &str, std::vector<std::string_view> &out, char delimiter);
void do_lua_env(GameLuaContext &ctx, lua_State *L, const std::string_view &env);
std::string wrapper_game_main_buffer(lua_State *L, std::string_view buffer);
extern int (*luaopen_game_io)(lua_State *L);

struct GameLuaInjectorFramework {
    void init(GameLuaContext &ctx, lua_State *L);
    void forceEnabledLuaMod(GameLuaContext &ctx, lua_State *L, const std::string_view &modname);
};
extern GameLuaInjectorFramework gameLuaInjectorFramework;

// Available to subclass TUs (also redefined inside some method bodies historically).
#define HOOK_LUA_API(name) \
    overrideapis[#name] = (void *) (decltype(&#name))
#define LOAD_LUA_API(name)                                                 \
    api._##name = (decltype(&name)) find_export_by_name(LuaModule, #name); \
    name2apis[#name] = (void **) &api._##name;

struct GameLuaContextImpl : GameLuaContext {
    GameLuaContextImpl(const char *sharedLibraryName, GameLuaType type)
        : GameLuaContext{sharedLibraryName, type} {
    }

    // C-function hooks owned by this VM: installed when a state loads main.lua, cleared by
    // ResetApis when the VM is torn down.
    ds::core_vm::detail::CfunctionHook cfuncHooks;

    // Injector file hijack (relocation + one-shot module afterload): the file-hijack policy is
    // attached to the global `require`/`kleiloadlua` closures by pointing their implementation
    // pointers at dedicated thunks (InjectorFileHijackInstall.cpp, policy in
    // InjectorFileHijack.cpp). Installed when the state loads main.lua.
    void install_injector_file_hooks(lua_State *L);

    void cleanup_lua_io_lib(lua_State *L) {
        // Drop global io table reference.
        api._lua_pushnil(L);
        api._lua_setglobal(L, "io");

        // Drop FILE* metatable so game io can recreate its own.
        api._lua_pushnil(L);
        api._lua_setfield(L, LUA_REGISTRYINDEX, LUA_FILEHANDLE);

        // Critical: clear package.loaded/registry._LOADED["io"].
        // Both Lua 5.1 and LuaJIT reuse _LOADED[libname] on re-open.
        // Without this, reloading io just mutates the old table (or fails).
        api._lua_getfield(L, LUA_REGISTRYINDEX, "_LOADED");
        if (api._lua_istable(L, -1)) {
            api._lua_pushnil(L);
            api._lua_setfield(L, -2, LUA_IOLIBNAME);
        }
        api._lua_pop(L, 1);

        // package.loaded is usually the same table as registry._LOADED,
        // but clear it explicitly for safety.
        api._lua_getglobal(L, "package");
        if (api._lua_istable(L, -1)) {
            api._lua_getfield(L, -1, "loaded");
            if (api._lua_istable(L, -1)) {
                api._lua_pushnil(L);
                api._lua_setfield(L, -2, LUA_IOLIBNAME);
            }
            api._lua_pop(L, 1);
        }
        api._lua_pop(L, 1);

        api._lua_gc(L, LUA_GCCOLLECT, 0);
        assert(!check_lua_io_lib(L));
    }

    bool check_lua_io_lib(lua_State *L) {
        api._lua_getglobal(L, "io");
        const bool ok = api._lua_istable(L, -1);
        api._lua_pop(L, 1);
        return ok;
    }

    virtual void luaL_openlibs_hooker(lua_State *L) {
        api._luaL_openlibs(L);
        // One private root per state: LuaJIT exposes it as the second registry
        // (LUA_REGISTRYINDEX2 / global_State.registry2tv), PUC through a C holder keyed by
        // this context's LuaApis address. A missing/mismatched mode is a hard error: running on without the root would
        // silently lose every policy this plugin installs.
        privateRegistry = ds::core_vm::detail::GameLuaPrivateRegistry::initialize(this->api, this->luaType, L);
        FAST_ASSUME(privateRegistry != nullptr);
        // Both VMs run this hooker (the game context calls it through the chain), so both end
        // up with the same debug.getsize (原版一致性). The engine's own register_debug_getsize
        // step stays hijacked above; this only adds the function to the debug table.
        ds::core_vm::detail::install_debug_getsize(L);
         if (InjectorCtx::instance()->config.DisableReplaceLuaIO) {
            spdlog::info("DISABLE_REPLACE_LUA_IO is set, skip replacing io module");
        } else if (UseGameIO()) {
            if (luaType != GameLuaType::game && luaopen_game_io) {
                cleanup_lua_io_lib(L);
                replace_game_io_open(*this, L);
                assert(check_lua_io_lib(L));
                spdlog::info("Replaced Lua io library with game io library");
            }
            // open io2 module
            api._lua_pushcfunction(L, luaopen_io2);
            api._lua_pushstring(L, "io2");
            api._lua_call(L, 1, 0);
            spdlog::info("Injector luaopen_io2");
        }

        // The native table must exist before the framework chunk runs: the framework captures it
        // by reference in the event environment it builds, and this mod clears the real GLOBAL
        // field while the game keeps booting. One table per state: luaopen_GameInjector
        // allocates a fresh table on every call, so a second publish would orphan the reference
        // the framework already captured.
        api._lua_getglobal(L, "GameInjector");
        const bool native_published = api._lua_istable(L, -1) != 0;
        api._lua_pop(L, 1);
        if (!native_published) {
            int luaopen_GameInjector(lua_State *L);
            api._lua_pushcfunction(L, luaopen_GameInjector);
            api._lua_pushstring(L, "GameInjector");
            api._lua_call(L, 1, 0);
        }
        // Deferred code reads the native table from the private root: the hand-off clears
        // GLOBAL.GameInjector/GameLuaInjector right after binding them into the mod env.
        {
            const int top = api._lua_gettop(L);
            api.push_private_root(L);
            api._lua_getglobal(L, "GameInjector");
            FAST_ASSERT(api._lua_istable(L, -1) != 0);
            api._lua_setfield(L, -2, "GameInjector");
            api._lua_settop(L, top);
        }

        do_lua_env(*this, L, "GAME_INIT");
        gameLuaInjectorFramework.init(*this, L);
        // One registry per state: every state phase dispatches under this token, and
        // the plan's per-owner Lua faces reuse this state's own package tables.
        ds::core_vm::detail::plugin_state_open(L);
        // Both VM branches meet here, with the framework's myenv ready: hand the event
        // bus the first state phase (`after_lua_bridge`), which runs package Lua faces
        // before any DST modmain exists.
        {
            const int top = api._lua_gettop(L);
            api.push_private_root(L);
            api._lua_getfield(L, -1, GameLuaInjectorName);
            if (api._lua_istable(L, -1)) {
                api._lua_getfield(L, -1, "push_event");
                api._lua_pushstring(L, "after_lua_bridge");
                if (api._lua_pcall(L, 1, 0, 0) != 0) {
                    spdlog::error("after_lua_bridge push failed: {}",
                                  api._lua_tostring(L, -1) ?: "?");
                    api._lua_pop(L, 1);
                }
            }
            api._lua_settop(L, top);
        }

        if (InjectorConfig::instance()->enable_lua_debugger) {
            dontstarveinjector::lua_debugger_helper::initialize_lua_debugger();
        }

        if (!InjectorConfig::instance()->DisableForceLoadLuaJITMod) {
            (void) ds::config::ensure_resolved();
            if (auto *rc = ds::config::current()) {
                auto modname = rc->modname();
                if (!modname.empty()) {
                    gameLuaInjectorFramework.forceEnabledLuaMod(*this, L, std::string{modname});
                }
            }
        }

        InjectorConfig::EnvOrCmdOptValue force_enable_opts{"force_enable_mods"};
        auto force_enable_str = static_cast<const char *>(force_enable_opts);
        if (force_enable_str && strlen(force_enable_str) > 0) {
            std::string_view sv{force_enable_str};
            std::vector<std::string_view> outs;
            split_string(sv, outs, ';');
            for (const auto &modname: outs) {
                gameLuaInjectorFramework.forceEnabledLuaMod(*this, L, modname);
            }
        }
    }

    virtual bool LoadLuaModule() {
        if (LuaModule) {
            return true;
        }
        if (getenv("GAME_LUA_MODULE_NAME")) {
            sharedlibraryName = getenv("GAME_LUA_MODULE_NAME");
        }

        // Windows: gum_module_load("lua51DS.dll") only searches the game bin64
        // default path and fails 0x7E when the VM is under Mod/deps. loadlib()
        // resolves Mod/deps (next to Injector / plugin_core_vm) and maps the DLL;
        // then gum attaches to the already-loaded module.
        auto try_attach = [&](const std::string &name) -> bool {
            if (name.empty()) {
                return false;
            }
            if (loadlib(name.c_str())) {
                LuaModule = gum_process_find_module_by_name(name.c_str());
                if (LuaModule) {
                    sharedlibraryName = name;
                    spdlog::info("Attached Lua module (loadlib): {}", name);
                    std::fprintf(stderr, "[core.vm] Attached Lua module (loadlib): %s\n", name.c_str());
                    return true;
                }
                // Loaded but gum name lookup failed — try basename of what loadlib used.
                std::fprintf(stderr,
                             "[core.vm] loadlib(%s) mapped module but gum_process_find_module_by_name failed\n",
                             name.c_str());
            }
            return false;
        };

        if (!try_attach(sharedlibraryName)) {
#ifdef _WIN32
            if (sharedlibraryName.find('.') == std::string::npos) {
                (void) try_attach(sharedlibraryName + ".dll");
            }
#endif
        }

        if (!LuaModule) {
            GError *error = nullptr;
            LuaModule = gum_module_load(sharedlibraryName.c_str(), &error);
            if (!LuaModule) {
                spdlog::error("Cannot load Lua module: {}, error: {}", sharedlibraryName,
                              error ? error->message : "unknown");
                std::fprintf(stderr, "[core.vm] Cannot load Lua module: %s, error: %s\n",
                             sharedlibraryName.c_str(), error ? error->message : "unknown");
                if (error) {
                    g_error_free(error);
                }
            } else {
                spdlog::info("Loaded Lua module: {}", sharedlibraryName);
                std::fprintf(stderr, "[core.vm] Loaded Lua module: %s\n", sharedlibraryName.c_str());
            }
        }
        if (!LuaModule) {
            spdlog::error("Failed to load Lua module: {}", sharedlibraryName);
            std::fprintf(stderr, "[core.vm] Failed to load Lua module: %s\n", sharedlibraryName.c_str());
        }
        return LuaModule != nullptr;
    }
    virtual void LoadAllInterfaces() {
        if (LuaModule) {
#define LOAD_LUA_API(name)                                                 \
    api._##name = (decltype(&name)) find_export_by_name(LuaModule, #name); \
    name2apis[#name] = (void **) &api._##name;

            LUA51_API_DEFINES(LOAD_LUA_API);
        }
    }

    virtual void *GetLuaExport(const std::string_view &target) {
        if (!LuaModule) {
            spdlog::error("Lua module is not loaded, cannot find export: {}", target);
            return nullptr;
        }
        if (auto iter = overrideapis.find(std::string{target}); iter != overrideapis.end()) {
            return iter->second;
        }
#define GET_LUA_API(name)            \
    if (target == #name) {           \
        return (void *) api._##name; \
    }
        LUA51_API_DEFINES(GET_LUA_API);
#undef GET_LUA_API
        return nullptr;
    }

    virtual void LoadMyLuaApi() {
#define HOOK_LUA_API(name) \
    overrideapis[#name] = (void *) (decltype(&#name))

        HOOK_LUA_API(lua_gc) + [](lua_State *L, int what, int data) {
            if (currentCtx->luaType == GameLuaType::jit_gen) {
                switch (what) {
                    case LUA_GCCOUNT:
                    case LUA_GCCOUNTB:
                        return (*currentCtx)->_lua_gc(L, what, data);
                    default:
                        lua_event_notifyer(LUA_EVENT::call_lua_gc, L);
                        return 0;
                }
            }
            lua_event_notifyer(LUA_EVENT::call_lua_gc, L);
            return (*currentCtx)->_lua_gc(L, what, data);
        };
        HOOK_LUA_API(lua_close) + [](lua_State *L) {
            lua_event_notifyer(LUA_EVENT::close_state, L);
            spdlog::info("lua_close:{}", (void *) L);
            // Before the state's closures go away: drop this registry's recorded
            // phase outcomes and its token.
            ds::core_vm::detail::plugin_state_close(L);
            (*currentCtx)->_lua_close(L);
            // The state's closures are gone with it: release their hook slots.
            (*currentCtx).cfuncHooks.drop_state(L);
            MarkLuaStateClosed(L, "lua_close");
        };
        HOOK_LUA_API(luaL_openlibs) + [](lua_State *L) {
            LuaStackGuard guard(*currentCtx, L);
            currentCtx->luaL_openlibs_hooker(L);
        };
        HOOK_LUA_API(luaL_loadbuffer) + [](lua_State *L, const char *buff, size_t size, const char *name) {
            auto &ctx = *currentCtx;
            if (name == "@scripts/main.lua"sv) {
                ctx.install_injector_file_hooks(L);
                int top = ctx->_lua_gettop(L);
                auto new_buffer = wrapper_game_main_buffer(L, {buff, size});
                assert(ctx->_lua_gettop(L) == top);
                if (new_buffer.empty()) {
                    return ctx->_luaL_loadbuffer(L, buff, size, name);
                }
                // Keep original chunk name; do not use new_buffer.c_str() as name.
                return ctx->_luaL_loadbuffer(L, new_buffer.c_str(), new_buffer.size(), name);
            }
            return ctx->_luaL_loadbuffer(L, buff, size, name);
        };
    }

    virtual bool ReplaceApis(const Signatures &signatures, const ListExports_t &exports) {
        std::vector<const std::string *> hookTargets;
        hookTargets.reserve(exports.size());
        for (auto &[name, _]: exports) {
            if (UseGameIO() && name == "luaopen_io"sv) {
                continue;
            }
            // Only APIs resolvable in the loaded LuaJIT module. Hook(null) AVs.
            if (GetLuaExport(name) == nullptr) {
                spdlog::warn("skip replace {}: no export in loaded Lua module", name);
                continue;
            }
            hookTargets.emplace_back(&name);
        }

        GumInterceptor *interceptor = InjectorCtx::instance()->GetGumInterceptor();
        std::list<uint8_t *> hookeds;
        size_t skipped = 0;
        for (auto *_name: hookTargets) {
            auto &name = *_name;
            auto offset = signatures.funcs.at(name).offset;
            auto target = (uint8_t *) GSIZE_TO_POINTER(ds::core_vm::lua_module_base() + GPOINTER_TO_INT(offset));
#ifdef _WIN32
            if (name == "lua_getstack"sv &&
                target[0] == 0x0f && target[1] == 0xb6 && target[4] == 0xc3) {
                target += 0x20;
            }
            if (name == "lua_getinfo"sv) {
                bool has_gt = false;
                for (int k = 0; k < 0x40; ++k) {
                    if (target[k] == 0x80 && target[k + 1] == 0x3a && target[k + 2] == 0x3e) {
                        has_gt = true;
                        break;
                    }
                }
                assert(has_gt);
            }
#endif
            // Signature targets are the engine's own Lua entries (verified native prologues);
            // any runtime `jmp` there is a previous Gum replacement, so hook this address only.
            auto replacer = (uint8_t *) GetLuaExport(name);
            if (replacer == nullptr) {
                spdlog::error("replace {} aborted: null replacer", name);
                break;
            }
            if (replacer == target) {
                // Branching a function to itself would loop forever.
                spdlog::info("skip replace {}: replacer equals target", name);
                ++skipped;
                continue;
            }
            const bool isVmAnchor = (name == "lua_newstate");
            void *trampoline = nullptr;
            auto rc = ds::FastHook::Install(interceptor, target, replacer, isVmAnchor ? &trampoline : nullptr);
            if (rc == GumReplaceReturn::GUM_REPLACE_ALREADY_REPLACED && isVmAnchor) {
                if (ds::core_vm::detail::native_new_state() == nullptr) {
                    spdlog::error("VM anchor has no cached native trampoline");
                    break;
                }
                // Its replacement dispatches through currentCtx for every VM. Keep the
                // original trampoline alive instead of removing and rebuilding the anchor.
                ++skipped;
                spdlog::info("keep VM anchor {} hook at {}", name, (void *) target);
                continue;
            }
            if (rc == GumReplaceReturn::GUM_REPLACE_ALREADY_REPLACED) {
                // A previous VM left its replacement in place: drop it first, otherwise the
                // new replacement would be layered on an already patched prologue.
                if (!ds::FastHook::Revert(interceptor, target)) {
                    spdlog::error("Cannot restore previous fast hook for {}", name);
                    break;
                }
                rc = ds::FastHook::Install(interceptor, target, replacer, isVmAnchor ? &trampoline : nullptr);
            }
            if (rc != GumReplaceReturn::GUM_REPLACE_OK) {
                spdlog::error("replace {} failed: {}", name, (int) rc);
                break;
            }
            hookeds.emplace_back(target);
            if (isVmAnchor) {
                // lua_newstate is the VM-identity anchor: keep its hook across switches and
                // remember the trampoline to the image's own implementation for the creator.
                anchorTargets.push_back(target);
                ds::core_vm::detail::set_native_new_state((ds::core_vm::detail::LuaNewStateFn) trampoline);
                spdlog::info("VM anchor {} (fast): {} -> {} native={}", name, (void *) target,
                             (void *) replacer, trampoline);
            }
            spdlog::info("replace {} (fast): {} to {}", name, (void *) target, (void *) replacer);
        }

        if (hookeds.size() + skipped != hookTargets.size()) {
            for (auto target: hookeds) {
                if (std::find(anchorTargets.begin(), anchorTargets.end(), target) != anchorTargets.end()) {
                    continue;
                }
                if (!ds::FastHook::Revert(interceptor, target)) {
                    replacedTargets.push_back(target);
                    spdlog::error("Failed to roll back fast hook at {}", (void *) target);
                }
            }
            spdlog::info("reset all hook");
            return false;
        }
        for (auto target: hookeds) {
            replacedTargets.push_back(target);
        }
        return true;
    }

    virtual void ResetApis(const Signatures &signatures, const ListExports_t &exports) {
        // Revert exactly what ReplaceApis installed (Gum replacements recorded per target).
        (void) signatures;
        (void) exports;
        GumInterceptor *interceptor = InjectorCtx::instance()->GetGumInterceptor();
        size_t reverted = 0;
        size_t failed = 0;
        std::vector<void *> pending;
        for (void *target: replacedTargets) {
            if (std::find(anchorTargets.begin(), anchorTargets.end(), target) != anchorTargets.end()) {
                spdlog::info("keep VM anchor hook at {} (state creation must stay behind us)", target);
                continue;
            }
            if (ds::FastHook::Revert(interceptor, target)) {
                ++reverted;
            } else {
                ++failed;
                pending.push_back(target);
                spdlog::error("Failed to restore lua api entry at {}", target);
            }
        }
        spdlog::info("Reverted {} base lua api targets for vm={} (failed={})", reverted, GameLuaTypeToString(luaType),
                     failed);
        replacedTargets.assign(pending.begin(), pending.end());
        // The root table dies with the state. The mode object is intentionally leaked with the
        // process-lifetime context; it must not be released here.
        // Unconditional: the VM is being torn down, so its hook slots go too. The next state that
        // loads main.lua attaches them again (a closed state's closures are already gone, so
        // clear() only frees slots and never writes into them).
        cfuncHooks.clear();
    }

    virtual void HotfixApis(const std::string &mainPath) {
#if DEBUG_GETSIZE_PATCH
        // Game register_debug_getsize reads the Lua 5.1 GC layout
        // (L->base[1].value.gc->cl.c.f) -- invalid under LuaJIT/arenagc -- and it leaves the
        // global `debug` table on the Lua stack (+1), which the rest of the boot relies on.
        // Replace the whole function with our own implementation (same observable contract,
        // no GC-layout read) via FastHook instead of writing a one-way `ret`.
        // Unconditional (every VM); there is deliberately no revert path.
        ds::sig::ResolveReport getsize{};
        if (ds::sig::host_resolve("core.vm.register_debug_getsize", &getsize) && getsize.target_va != 0) {
            ds::core_vm::detail::hook_register_debug_getsize((void *) getsize.target_va);
        } else {
            spdlog::warn("register_debug_getsize signature not found ({}); getsize may still register",
                         getsize.detail);
        }
#endif

        // Publish the engine's execution-error storage into the swapped-in VM: the engine's
        // own error display reads its static message block / flag, so the VM's
        // lua_setexecutionerror / getexecutionerror / clearexecutionerror must write through
        // those same slots. Cross-platform note: those two slots are 64-bit engine globals,
        // resolved from the definition in CoreVmSignatures.cpp (docs/engine-execerror-slots.md).
        // A missing window or a VM without the exports keeps the VM's private storage, i.e.
        // the write-through stays disabled (hooks NULL).
        ds::sig::ResolveReport execution_error{};
        if (ds::sig::host_resolve("core.vm.execution_error", &execution_error) &&
            execution_error.target_va != 0) {
            const auto storage = ds::core_vm::detail::decode_execution_error_storage(
                    execution_error.target_va);
            auto *const buffer = reinterpret_cast<char **>(
                    find_export_by_name(LuaModule, "extern_error_message_buffer"));
            auto *const flag = reinterpret_cast<const char ***>(
                    find_export_by_name(LuaModule, "extern_had_execution_error"));
            if (storage && buffer != nullptr && flag != nullptr) {
                *buffer = reinterpret_cast<char *>(storage.buffer);
                *flag = reinterpret_cast<const char **>(storage.flag);
                spdlog::info("execution-error storage published to VM: flag={:#x} buffer={:#x}",
                             storage.flag, storage.buffer);
            } else {
                spdlog::warn(
                        "execution-error storage not published (storage={} buffer-export={} flag-export={})",
                        static_cast<bool>(storage), buffer != nullptr, flag != nullptr);
            }
        } else {
            spdlog::warn("execution-error storage: pattern not resolved in {} ({}); nothing written", mainPath,
                         execution_error.detail);
        }
    }

    virtual ~GameLuaContextImpl() = default;
    GameLuaContextImpl(const GameLuaContextImpl &) = delete;
    decltype(&gum_module_find_export_by_name) find_export_by_name = &gum_module_find_export_by_name;
    std::map<std::string, void *> overrideapis;
    std::map<std::string, void **> name2apis;
    static GameLuaContextImpl *currentCtx;
};
