// game/GameLuaContext.cpp — base context helpers, currentCtx, GetGameLuaContext
#include "game/GameLuaContextImpl.hpp"
#include "game/GameLuaInternal.hpp"
#include "VmConfig.hpp"
#include "LuajitVariantNames.hpp"
#include "config/ResolvedConfig.hpp"
#include "config/ConfigSession.hpp"
#include "core/ExternalPluginAdmission.hpp"
#include "../injector/ExternalPackLuaExports.hpp"
#include "util/platform.hpp"
#include "util/lua_io2.hpp"
#include "io/gameio.h"
#include "lua_debugger_helper.hpp"
#include <zlib.h>
#include <fast_assert/fast_assert.hpp>
#include <filesystem>
#include <vector>
#include <fmt/format.h>
#include <fmt/ranges.h>
#include <spdlog/spdlog.h>
#include <cassert>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#ifndef _WIN32
#include <dlfcn.h>
#endif

#ifdef _WIN32
#define SHARED_LIBRARY_EXT ".dll"
#define SHARED_LIBRARY_PRE ""
#elif defined(__linux__)
#define SHARED_LIBRARY_EXT ".so"
#define SHARED_LIBRARY_PRE "lib"
#elif defined(__APPLE__)
#define SHARED_LIBRARY_EXT ".dylib"
#define SHARED_LIBRARY_PRE "lib"
#endif

LuaStackGuard::LuaStackGuard(GameLuaContext &c, lua_State *l) : ctx(c), L(l) {
    top = ctx.api._lua_gettop(L);
}
LuaStackGuard::LuaStackGuard(GameLuaContext *p, lua_State *l) : LuaStackGuard(*p, l) {
}
LuaStackGuard::~LuaStackGuard() {
    int new_top = ctx.api._lua_gettop(L);
    if (new_top != top) {
        spdlog::error("Lua stack imbalance detected: before={} after={}", top, new_top);
        assert(top == new_top);
        ctx.api._lua_settop(L, top);
    }
}

int split_string(const std::string_view &str, std::vector<std::string_view> &out, char delimiter) {
    size_t start = 0;
    size_t end = str.find(delimiter);
    while (end != std::string_view::npos) {
        out.push_back(str.substr(start, end - start));
        start = end + 1;
        end = str.find(delimiter, start);
    }
    out.push_back(str.substr(start, end));
    return out.size();
}

#pragma region GAME_IO
int (*luaopen_game_io)(lua_State *L);

namespace ds::core_vm::detail {

bool UseGameIO() {
    return !InjectorConfig::instance()->DisableGameIO;
}

void load_game_fn_io_open(const Signatures &signatures) {
    auto offset = signatures.funcs.at("luaopen_io").offset;
    auto target = (uint8_t *) GSIZE_TO_POINTER(ds::core_vm::lua_module_base() + GPOINTER_TO_INT(offset));
    luaopen_game_io = (decltype(luaopen_game_io)) target;
}

void replace_game_io_open(GameLuaContext &ctx, lua_State *L) {
    assert(luaopen_game_io);
    const int top = ctx.api._lua_gettop(L);
    ctx.api._lua_pushcclosure(L, luaopen_game_io, 0);
    ctx.api._lua_pushstring(L, LUA_IOLIBNAME);
    ctx.api._lua_call(L, 1, 0);
    assert(ctx.api._lua_gettop(L) == top);
}

} // namespace ds::core_vm::detail

#pragma endregion GAME_IO

void do_lua_env(GameLuaContext &ctx, lua_State *L, const std::string_view &env) {
    if (env.empty())
        return;
    const char *init = getenv(env.data());
    if (init == NULL)
        return;
    if (init[0] == '@')
        ctx->_luaL_dofile(L, init + 1);
    else
        ctx->_luaL_dostring(L, init);
}

static std::string decompress_embedded_lua_buffer(
    const unsigned char *buffer,
    unsigned int compressed_len,
    unsigned int original_len,
    const char *buffer_name) {
    if (buffer == nullptr || compressed_len == 0 || original_len == 0) {
        spdlog::error("{} buffer is empty", buffer_name);
        return {};
    }

    std::string output;
    output.resize(original_len);
    uLongf decompressed_len = original_len;
    auto ret = uncompress(
        reinterpret_cast<Bytef *>(output.data()),
        &decompressed_len,
        reinterpret_cast<const Bytef *>(buffer),
        compressed_len);
    if (ret != Z_OK) {
        spdlog::error("Failed to decompress {}: zlib error {}", buffer_name, ret);
        return {};
    }

    output.resize(decompressed_len);
    return output;
}

void GameLuaInjectorFramework::init(GameLuaContext &ctx, lua_State *L) {
        LuaStackGuard guard(ctx, L);
#include "../injector/GameLuaInjectFramework.c"
        auto buffer = decompress_embedded_lua_buffer(
            GameLuaInjectFramework,
            GameLuaInjectFramework_len,
            GameLuaInjectFramework_original_len,
            "GameLuaInjectFramework");
        if (buffer.empty()) {
            return;
        }
        ctx->_luaL_loadbuffer(L, buffer.c_str(), buffer.size(), "@GameLuaInjectFramework.lua");

        // register spdlog in lua
        ctx->_lua_newtable(L);
        ctx->_lua_pushcfunction(L, +[](lua_State *L) -> int {
            auto &ctx = GetGameLuaContext();
            const char *msg = ctx->_luaL_checkstring(L, 1);
            spdlog::info("[Lua] {}", msg); 
            return 0; });
        ctx->_lua_setfield(L, -2, "info");
        ctx->_lua_pushcfunction(L, +[](lua_State *L) -> int {
            auto &ctx = GetGameLuaContext();
            const char *msg = ctx->_luaL_checkstring(L, 1);
            spdlog::warn("[Lua] {}", msg);
            return 0; });
        ctx->_lua_setfield(L, -2, "warn");
        ctx->_lua_pushcfunction(L, +[](lua_State *L) -> int {
            auto &ctx = GetGameLuaContext();
            const char *msg = ctx->_luaL_checkstring(L, 1);
            spdlog::error("[Lua] {}", msg);
            return 0; });
        ctx->_lua_setfield(L, -2, "error");

        if (ctx.luaType == GameLuaType::game) {
            // push native_getenv
            ctx->_lua_pushcfunction(L, +[](lua_State *L) -> int {
                auto &ctx = GetGameLuaContext();
                const char *varname = ctx->_luaL_checkstring(L, 1);
                const char *value = getenv(varname);
                if (value) {
                    ctx->_lua_pushstring(L, value);
                } else {
                    ctx->_lua_pushnil(L);
                }
                return 1; });
        } else {
            ctx->_lua_pushnil(L);
        }
        // args: spdlog table + native_getenv; chunk sets global GameLuaInjector
        if (ctx->_lua_pcall(L, 2, 0, 0) != LUA_OK) {
            const char *err = ctx->_lua_tostring(L, -1);
            spdlog::error("GameLuaInjectFramework pcall failed: {}", err ? err : "?");
            ctx->_lua_pop(L, 1);
            return;
        }
        ctx->_lua_getglobal(L, GameLuaInjectorName);
        const bool ok = ctx->_lua_istable(L, -1) != 0;
        if (!ok) {
            ctx->_lua_pop(L, 1);
            spdlog::error("GameLuaInjector global is not a table after framework init");
            return;
        }
        // The plugin works from the private root from now on: the mod may clear the real GLOBAL
        // field while the game is still loading, and every reader below (and in
        // InjectorFileHijack.cpp) must keep working after that.
        ctx->push_private_root(L);
        ctx->_lua_pushvalue(L, -2);
        ctx->_lua_setfield(L, -2, GameLuaInjectorName);
        ctx->_lua_pop(L, 2);
}

void GameLuaInjectorFramework::forceEnabledLuaMod(GameLuaContext &ctx, lua_State *L, const std::string_view &modname) {
        LuaStackGuard guard(ctx, L);
        // Read the framework from the private root, not from GLOBAL: the mod that installs this
        // plugin removes the GLOBAL field while the game boot continues.
        ctx->push_game_injector(L);
        ctx->_lua_getfield(L, -1, "forceEnableLuaMod");
        if (!ctx->_lua_isfunction(L, -1)) {
            ctx->_lua_pop(L, 2);
            spdlog::error("forceEnableLuaMod: GameLuaInjector.forceEnableLuaMod is not a function");
            return;
        }
        ctx->_lua_pushboolean(L, 1);
        ctx->_lua_pushlstring(L, modname.data(), modname.size());
        if (ctx->_lua_pcall(L, 2, 0, 0) != LUA_OK) {
            spdlog::error("{}", ctx->_lua_tostring(L, -1));
            ctx->_lua_pop(L, 2); // error object + GameLuaInjector
            return;
        }
        ctx->_lua_pop(L, 1); // GameLuaInjector
        spdlog::info("Forced enabled Lua mod: {}", modname);
}

GameLuaInjectorFramework gameLuaInjectorFramework;

GameLuaContextImpl *GameLuaContextImpl::currentCtx = nullptr;

namespace {
std::string MakeFullLibraryName(const char *baseName) {
    if (!baseName) return {};
    return std::string(SHARED_LIBRARY_PRE) + baseName + SHARED_LIBRARY_EXT;
}
} // namespace



namespace ds::core_vm::detail {

const char *DefaultLua51LibraryName() {
    static const std::string name = MakeFullLibraryName(GetLuajitVariantBaseName(GameLuaType::_51));
    return name.c_str();
}
const char *DefaultLuajitLibraryName() {
    static const std::string name = MakeFullLibraryName(GetLuajitVariantBaseName(GameLuaType::jit));
    return name.c_str();
}
const char *DefaultLuajitGenLibraryName() {
    static const std::string name = MakeFullLibraryName(GetLuajitVariantBaseName(GameLuaType::jit_gen));
    return name.c_str();
}

} // namespace ds::core_vm::detail

#if DONTSTARVEINJECTOR_INITIALIZE_ALL_SO
static __attribute__((constructor)) void initialize_all_so() {
    using ds::core_vm::detail::DefaultLua51LibraryName;
    using ds::core_vm::detail::DefaultLuajitLibraryName;
    using ds::core_vm::detail::DefaultLuajitGenLibraryName;
    loadlib(DefaultLua51LibraryName());
    loadlib(DefaultLuajitLibraryName());
    loadlib(DefaultLuajitGenLibraryName());
}
#endif

GameLuaContext &GetGameLuaContext() {
    if (!GameLuaContextImpl::currentCtx) {
        // default to jit
        auto *jit = ds::core_vm::detail::ctx_jit();
        jit->LoadLuaModule();
        jit->LoadAllInterfaces();
        GameLuaContextImpl::currentCtx = jit;
    }
    return *GameLuaContextImpl::currentCtx;
}

// Stable C export for plugins / L0 that cannot hard-link C++ mangled GetGameLuaContext.
// Windows: exported via GameLua.def; non-Windows: visibility default.
extern "C" {
#if !defined(_WIN32)
__attribute__((visibility("default")))
#endif
GameLuaContext &ds_core_vm_get_game_lua_context() {
    return GetGameLuaContext();
}
}

extern "C" int ds_core_vm_push_private_root(lua_State *L) {
    GetGameLuaContext()->push_private_root(L);
    return 1;
}

std::string wrapper_game_main_buffer(lua_State *L, std::string_view buffer) {
    // before replace buffer frist line
    size_t first_newline = buffer.find('\n');
    if (first_newline != std::string_view::npos) {
        buffer = buffer.substr(first_newline + 1);
    }
    /*
    find ModManager:LoadMods() next line
   */
    constexpr std::string_view modManagerLoadMods = "ModManager:LoadMods()";
    auto pos = buffer.find(modManagerLoadMods);
    if (pos == std::string_view::npos) {
        spdlog::warn("ModManager:LoadMods() not found in main.lua, never injector script");
        return std::string(buffer);
    }

    // DBG=1 forces game debug APIs (getstack/getlocal via CallInfo). Those walk
    // L->ci/base_ci which do not exist on LuaJIT states and AV at LOADING LUA.
    // Only enable when lua debugger is explicitly requested.
    std::string before_code;
    if (InjectorConfig::instance()->enable_lua_debugger) {
        before_code = "DBG=1;";
    }
    std::string before_injector_code;
    auto ictx = InjectorCtx::instance();
    bool default_before_code = !ictx->config.GameInjectorNoDefaultBeforeCode;

    // -injector
    std::string_view injector_file;
    std::vector<std::string_view> injector_args;
    std::vector<std::pair<std::string_view, std::string_view>> relocation_files;

    auto injector_file_env = getenv("GAME_INJECTOR_FILE");
    auto injector_args_env = getenv("GAME_INJECTOR_ARGS");

    if (injector_file_env) {
        injector_file = injector_file_env;
    }
    if (injector_args_env) {
        split_string(injector_args_env, injector_args, ' ');
    }
    // skip first cmd, it is executable path
    auto cmds = get_cmds();
    for (size_t i = 1; i < cmds.size(); i++) {
        auto cmd = std::string_view{cmds[i]};
        if (cmd.starts_with('-') || cmd.starts_with("--")) {
            std::string_view key;
            std::string_view value;
            if (cmd.contains('=')) {
                // single cmd with key=value
                auto pos = cmd.find('=');
                key = cmd.substr(0, pos);
                value = cmd.substr(pos + 1);
            } else {
                key = cmd.substr(cmd.find_first_not_of("-"));
                if (i + 1 >= cmds.size() || cmds[i + 1].starts_with('-')) {
                    spdlog::error("No value provided for option: {}", key);
                    continue;
                }
                i++;
                value = cmds[i];
                if (value.empty()) {
                    spdlog::error("No value provided for option: {}", key);
                    continue;
                }
            }
            switch (key.front()) {
                case 'e':
                    if (key == "e"sv)
                        (default_before_code ? before_code : before_injector_code) += std::format("{};", value);
                    break;
                case 'E':
                    if (key == "E"sv)
                        before_injector_code += std::format("{};", value);
                case 'R':
                case 'r':
                    if (key == "r"sv || key == "R"sv || key == "relocation"sv || key == "Relocation"sv) {
                        std::vector<std::string_view> value_parts;
                        split_string(value, value_parts, '=');
                        if (value_parts.size() == 2) {
                            relocation_files.emplace_back(value_parts[0], value_parts[1]);
                        } else {
                            spdlog::warn("Invalid relocation format: {}\ntargetfile=newfile", value);
                        }
                    }
                default:
                    spdlog::warn("Unknown injector command line option: {}", key);
                    break;
            }
        } else if (std::filesystem::exists(std::filesystem::path{cmd})) {
            // last cmd is file args
            injector_file = cmd;
            for (size_t j = i + 1; j < cmds.size(); j++) {
                injector_args.push_back(cmds[j]);
            }
            break;
        }
    }
    /*
        local GameLuaInjector = _G.GameLuaInjector
        GameLuaInjector.register_event_before_main(<before_code>)
        GameLuaInjector.register_event_game_initialized(<before_injector_code>)
        GameLuaInjector.register_event_game_initialized_injector_file(<injector_file>, <injector_args>)
    */
    auto &ctx = *GameLuaContextImpl::currentCtx;
    // The framework lives in the private root (GameLuaContextImpl::luaL_openlibs_hooker ->
    // GameLuaInjectorFramework::init). Reading GLOBAL here would lose every event as soon as
    // this mod clears the real global while the same chunk is still running.
    ctx.api.push_game_injector(L);

    if (!before_code.empty()) {
        spdlog::info("Inject main before code: {}", before_code);

        ctx->_lua_getfield(L, -1, "register_event_before_main");
        if (!ctx->_lua_isfunction(L, -1)) {
            spdlog::error("register_event_before_main is not a function");
            ctx->_lua_pop(L, 2);
            return {};
        }

        ctx->_lua_pushstring(L, before_code.c_str());

        if (ctx->_lua_pcall(L, 1, 0, 0) != LUA_OK) {
            spdlog::error("Error calling register_event_before_main: {}", ctx->_lua_tostring(L, -1));
        }
    }


    if (!before_injector_code.empty()) {
        spdlog::info("Inject game initialized code: {}", before_injector_code);

        ctx->_lua_getfield(L, -1, "register_event_game_initialized");
        if (!ctx->_lua_isfunction(L, -1)) {
            spdlog::error("register_event_game_initialized is not a function");
            ctx->_lua_pop(L, 2);
            return {};
        }

        ctx->_lua_pushstring(L, before_injector_code.c_str());

        if (ctx->_lua_pcall(L, 1, 0, 0) != LUA_OK) {
            spdlog::error("Error calling register_event_game_initialized: {}", ctx->_lua_tostring(L, -1));
            ctx->_lua_pop(L, 1);
        }
    }

    if (!injector_file.empty()) {
        spdlog::info("Injector file: {}", injector_file);
        ctx->_lua_getfield(L, -1, "register_event_game_initialized_injector_file");
        if (!ctx->_lua_isfunction(L, -1)) {
            spdlog::error("register_event_game_initialized_injector_file is not a function");
            ctx->_lua_pop(L, 2);
            return {};
        }

        ctx->_lua_pushlstring(L, injector_file.data(), injector_file.size());
        ctx->_lua_createtable(L, injector_args.size(), 0);
        for (const auto &arg: injector_args) {
            ctx->_lua_pushlstring(L, arg.data(), arg.size());
            ctx->_lua_rawseti(L, -2, ctx->_lua_objlen(L, -2) + 1);
        }

        if (ctx->_lua_pcall(L, 2, 0, 0) != LUA_OK) {
            spdlog::error("Error calling register_event_game_initialized_injector_file: {}", ctx->_lua_tostring(L, -1));
            ctx->_lua_pop(L, 1);
        }
    }

    if (relocation_files.size() > 0) {
        for (const auto &[old_file, new_file]: relocation_files) {
            spdlog::info("Relocating {} to {}", old_file, new_file);
            ctx->_lua_getfield(L, -1, "relocation_file");
            if (!ctx->_lua_isfunction(L, -1)) {
                spdlog::error("relocation_file is not a function");
                ctx->_lua_pop(L, 2);
                return {};
            }
            ctx->_lua_pushlstring(L, old_file.data(), old_file.size());
            ctx->_lua_pushlstring(L, new_file.data(), new_file.size());
            if (ctx->_lua_pcall(L, 2, 0, 0) != LUA_OK) {
                spdlog::error("Error calling relocation_file: {}", ctx->_lua_tostring(L, -1));
                ctx->_lua_pop(L, 1);
            }
        }
    }

    ctx->_lua_pop(L, 1);

    auto buffer_prefix = buffer.substr(0, pos);
    auto buffer_after = buffer.substr(pos);
    // 在buffer_prefix反向中寻找一个空行, 必须检查该行是空行
    auto last_newline = buffer_prefix.find_last_of('\n');
    if (last_newline != std::string_view::npos) {
        // 确保找到的行是空行
        auto line_start = buffer_prefix.substr(0, last_newline).find_last_of('\n');
        if (line_start == std::string_view::npos) {
            line_start = 0;
        } else {
            line_start += 1;// 跳过换行符
        }
        auto line_content = buffer_prefix.substr(line_start, last_newline - line_start);
        if (std::ranges::all_of(line_content, [](char c) { return std::isspace(c); })) {
            buffer_prefix = buffer_prefix.substr(0, line_start);
        }
    }

    ctx->_luaL_dostring(L, GameLuaInjectorName ".push_event('before_main')");

    // Capture the framework once, at the top of the game's own main chunk: this mod clears the
    // real GLOBAL.GameLuaInjector while LoadMods runs, and the rest of this chunk still needs the
    // table for game_initialized and the debugger hook.
    auto new_buffer = std::format(
        "local __ds_private_framework = " GameLuaInjectorName ";\n{};"
        "__ds_private_framework.push_event('game_initialized');{}",
        buffer_prefix, buffer_after);
    if (ictx->config.enable_lua_debugger) {
        // replace buffer
        if (!ictx->config.disable_lua_debugger_code_patch) {
            auto target = "DEBUGGER_ENABLED = TheSim:ShouldInitDebugger() and IsNotConsole() and CONFIGURATION ~= \"PRODUCTION\" and not TheNet:IsDedicated()"sv;
            auto npos = new_buffer.find(target);
            if (npos != std::string_view::npos) {
                spdlog::info("Enable lua debugger in main.lua");
                const char *debugger_preload_code = "DEBUGGER_ENABLED =__ds_private_framework.check_enable_debugger()";
                new_buffer = new_buffer.substr(0, npos) + debugger_preload_code + new_buffer.substr(npos + target.size());
            }
        }
    }
    //spdlog::info("New buffer:\n {}", new_buffer);
    return new_buffer;
}

namespace ds::core_vm::detail {
namespace {

// One hand-off per lua_State. The flag lives in that state's registry: it dies
// with the state, so a VM switch that reuses the same lua_State address is not
// mistaken for a second install.
constexpr const char *kModEnvLatchKey = "__ds_luajit_mod_env_initialized";

// The admission table is keyed by a token stored in this state's registry, never
// by the lua_State pointer: the C side must not dereference a state that was
// destroyed, and a new state at the same address starts with an empty table.
ds::plugin::ExternalPackStateToken state_admission_token(LuaApis &api, lua_State *L) {
    api._lua_getfield(L, LUA_REGISTRYINDEX, kExternalPackStateTokenKey);
    ds::plugin::ExternalPackStateToken token = 0;
    if (api._lua_type(L, -1) == LUA_TNUMBER) {
        token = static_cast<decltype(token)>(api._lua_tointeger(L, -1));
    }
    api._lua_pop(L, 1);
    if (token == 0) {
        token = ds::plugin::allocate_external_pack_state_token();
        api._lua_pushinteger(L, static_cast<lua_Integer>(token));
        api._lua_setfield(L, LUA_REGISTRYINDEX, kExternalPackStateTokenKey);
    }
    return token;
}

bool latch_mod_environment(LuaApis &api, lua_State *L) {
    api._lua_getfield(L, LUA_REGISTRYINDEX, kModEnvLatchKey);
    const bool already = api._lua_type(L, -1) == LUA_TBOOLEAN && api._lua_toboolean(L, -1) != 0;
    api._lua_pop(L, 1);
    if (already) {
        return false;
    }
    api._lua_pushboolean(L, 1);
    api._lua_setfield(L, LUA_REGISTRYINDEX, kModEnvLatchKey);
    return true;
}

// private_root._install_external_pack_admissions(modnames): rebuilds this
// state's external pack admission table from the game's actual selection.
// Raw API table calls (this TU links no Lua symbols), one state identity: the
// list is stored against the calling lua_State and every read export queries it.
int install_external_pack_admissions(lua_State *L) {
    auto *ctx = GameLuaContextImpl::currentCtx;
    FAST_ASSUME(ctx != nullptr);
    LuaApis &api = ctx->api;
    api._luaL_checktype(L, 1, LUA_TTABLE);

    std::vector<std::string> names;
    const int count = static_cast<int>(api._lua_objlen(L, 1));
    names.reserve(static_cast<std::size_t>(count > 0 ? count : 0));
    for (int i = 1; i <= count; ++i) {
        api._lua_rawgeti(L, 1, i);
        if (api._lua_type(L, -1) == LUA_TSTRING) {
            std::size_t len = 0;
            const char *name = api._lua_tolstring(L, -1, &len);
            if (name != nullptr && len > 0) {
                names.emplace_back(name, len);
            }
        }
        api._lua_pop(L, 1);
    }

    const auto report = ds::plugin::bind_external_pack_state(state_admission_token(api, L), names);

    api._lua_createtable(L, 0, 4);
    api._lua_pushinteger(L, static_cast<lua_Integer>(report.bound_mods));
    api._lua_setfield(L, -2, "bound_mods");
    api._lua_pushinteger(L, static_cast<lua_Integer>(report.plugins_lua_only));
    api._lua_setfield(L, -2, "plugins_lua_only");
    api._lua_pushinteger(L, static_cast<lua_Integer>(report.plugins_native));
    api._lua_setfield(L, -2, "plugins_native");
    api._lua_createtable(L, static_cast<int>(report.skipped.size()), 0);
    int index = 1;
    for (const auto &reason : report.skipped) {
        api._lua_pushlstring(L, reason.data(), reason.size());
        api._lua_rawseti(L, -2, index++);
    }
    api._lua_setfield(L, -2, "skipped");
    return 1;
}

} // namespace

// GameInjector.InitializeModEnvironment(mod_env): the one hand-off from this mod to the plugin.
// It binds the injector tables into the mod's environment (the mod clears the real GLOBAL
// fields right after this) and returns the exact pair the manager needs: (private root, real
// registry). The root is already invisible to Lua: LuaJIT stores it in the second registry, PUC
// keeps it as a C holder's upvalue (the 5.1 debug library refuses C upvalues).
int initialize_mod_environment(lua_State *L) {
    auto *ctx = GameLuaContextImpl::currentCtx;
    if (ctx == nullptr) {
        // Broken invariant, not a Lua-level error: this closure is installed by the injector
        // only after the context exists, and this module links no Lua symbols (the API table
        // is the only way to talk to the VM). Mirrors PrivateLuaRegistry's convention.
        FAST_PANIC("cannot install the mod environment: no VM context");
    }
    LuaApis &api = ctx->api;
    api._luaL_checktype(L, 1, LUA_TTABLE);  // the mod's env table
    if (!latch_mod_environment(api, L)) {
        return api._luaL_error(L, "mod environment already initialized for this lua_State");
    }
    api.push_private_root(L);

    // The mod's own environment keeps both injector tables. Nothing is exported to GLOBAL and no
    // other mod gets these references; the manager hands the local ones to nobody else.
    api._lua_getfield(L, -1, "GameInjector");
    api._lua_setfield(L, 1, "GameInjector");
    api._lua_getfield(L, -1, "GameLuaInjector");
    api._lua_setfield(L, 1, "GameLuaInjector");

    // Private per-state admission builder: mounted on the private root only (never
    // on the public GameInjector table), so only this mod can hand the selection in.
    api._lua_pushcfunction(L, &install_external_pack_admissions);
    api._lua_setfield(L, -2, "_install_external_pack_admissions");

    // results: root, real registry (the manager writes its private caches into both).
    api._lua_pushvalue(L, LUA_REGISTRYINDEX);
    return 2;
}

namespace {
gpointer g_getsize_target = nullptr;
} // namespace

// Replacement body for the engine's register_debug_getsize: keep the observable contract --
// fetch the global `debug` table and leave it on the Lua stack (+1) -- and skip the Lua 5.1
// GC-layout read (L->base[1].value.gc->cl.c.f) that is invalid under LuaJIT/arenagc.
void register_debug_getsize_replacement(lua_State *L) {
    auto *ctx = GameLuaContextImpl::currentCtx;
    if (ctx == nullptr) {
        return;
    }
    ctx->api._lua_getfield(L, LUA_GLOBALSINDEX, "debug");
}

// Unconditional hijack: installed for every VM (jit and game). No original trampoline is
// exposed; FastHook redirects the entry straight to the replacement.
void hook_register_debug_getsize(void *addr) {
    if (addr == nullptr) {
        return;
    }
    if (g_getsize_target == addr) {
        return; // already hijacked
    }
    auto *interceptor = InjectorCtx::instance()->GetGumInterceptor();
    const auto rc = ds::FastHook::Install(interceptor, addr, (gpointer) &register_debug_getsize_replacement);
    if (rc == GUM_REPLACE_OK) {
        g_getsize_target = addr;
        spdlog::info("register_debug_getsize replaced at {} (fast)", addr);
    } else {
        spdlog::error("Failed to replace register_debug_getsize at {} (rc={})", addr, (int) rc);
    }
}

namespace {

// Port of the engine's getsize closure (src/lua51/src/new.c — sub_7FF7D069AB60) using only
// the public Lua API, so it is valid under both the game Lua 5.1 and LuaJIT. Same value-type
// dispatch, same option letters (P/U/V/p/u/v) and same error text; tables return three
// results (total bytes, array slots, hash slots), C closures count 16*nup+40 and userdata
// uses its block size. The parts new.c reads straight out of the GC internals (hash-part
// capacity, Proto sizes, thread stack fields) are approximated from public information --
// reading them portably would repeat the very layout access that is invalid under LuaJIT.
int ds_debug_getsize(lua_State *L) {
    auto *ctx = GameLuaContextImpl::currentCtx;
    if (ctx == nullptr) {
        return 0;
    }
    auto &api = ctx->api;
    bool calc_proto = false;
    bool calc_upvalue = true;
    bool use_v = true;
    size_t len = 0;
    const char *options = api._lua_tolstring(L, 2, &len);
    if (options == nullptr) {
        options = "";
        len = 0;
    }
    for (size_t i = 0; i < len; ++i) {
        switch (options[i]) {
            case 'P': calc_proto = false; break;
            case 'U': calc_upvalue = false; break;
            case 'V': use_v = false; break;
            case 'p': calc_proto = true; break;
            case 'u': calc_upvalue = true; break;
            case 'v': use_v = true; break;
            default:
                return api._luaL_error(L, "unknown option for 'getsize': %c", options[i]);
        }
    }
    switch (api._lua_type(L, 1)) {
        case LUA_TNIL:
            api._lua_pushinteger(L, 0);
            return 1;
        case LUA_TBOOLEAN:
            api._lua_pushinteger(L, use_v ? 4 : 0);
            return 1;
        case LUA_TLIGHTUSERDATA:
        case LUA_TNUMBER:
            api._lua_pushinteger(L, use_v ? 8 : 0);
            return 1;
        case LUA_TSTRING:
            api._lua_pushinteger(L, (lua_Integer) api._lua_objlen(L, 1) + 25);
            return 1;
        case LUA_TTABLE: {
            // new.c: 16 * (sizearray + 4) + 40 * (1 << lsizenode). sizearray -> the public
            // border; the hash-part capacity is not exposed, so count hash-part pairs.
            const lua_Integer arrayslots = (lua_Integer) api._lua_objlen(L, 1);
            lua_Integer hashslots = 0;
            api._lua_pushnil(L);
            while (api._lua_next(L, 1) != 0) {
                const bool inarray = (api._lua_type(L, -2) == LUA_TNUMBER) &&
                                     (api._lua_tointeger(L, -2) >= 1) &&
                                     (api._lua_tointeger(L, -2) <= arrayslots);
                if (!inarray) {
                    ++hashslots;
                }
                api._lua_pop(L, 1); // pop value, keep key for the next iteration
            }
            api._lua_pushinteger(L, 16 * (arrayslots + 4) + 40 * hashslots);
            api._lua_pushinteger(L, arrayslots);
            api._lua_pushinteger(L, hashslots);
            return 3;
        }
        case LUA_TFUNCTION: {
            const bool is_c = api._lua_iscfunction(L, 1) != 0;
            lua_Integer nup = 0;
            while (nup < 250 && api._lua_getupvalue(L, 1, (int) nup + 1) != nullptr) {
                ++nup;
                api._lua_pop(L, 1);
            }
            lua_Integer size = is_c ? 16 * nup + 40 : 8 * nup + 40 + (calc_upvalue ? 40 * nup : 0);
            if (!is_c && calc_proto) {
                size += 4 * 30; // Proto sizes are internal; keep new.c's constant term only.
            }
            api._lua_pushinteger(L, size);
            return 1;
        }
        case LUA_TUSERDATA:
            api._lua_pushinteger(L, (lua_Integer) api._lua_objlen(L, 1) + 40);
            return 1;
        case LUA_TTHREAD:
            api._lua_pushinteger(L, 40); // thread stack fields are internal
            return 1;
        default:
            return 0;
    }
}

} // namespace

void install_debug_getsize(lua_State *L) {
    auto *ctx = GameLuaContextImpl::currentCtx;
    if (ctx == nullptr) {
        return;
    }
    auto &api = ctx->api;
    api._lua_getfield(L, LUA_GLOBALSINDEX, "debug");
    if (api._lua_istable(L, -1)) {
        api._lua_pushcclosure(L, ds_debug_getsize, 0);
        api._lua_setfield(L, -2, "getsize");
    } else {
        spdlog::warn("debug table not found after openlibs; debug.getsize not installed (L={})", (void *) L);
    }
    api._lua_pop(L, 1); // drop the debug table; leave the stack as openlibs left it
}

} // namespace ds::core_vm::detail
