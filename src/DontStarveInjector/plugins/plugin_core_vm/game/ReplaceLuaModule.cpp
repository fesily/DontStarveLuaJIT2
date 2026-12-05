// game/ReplaceLuaModule.cpp — ReplaceLuaModule entry for VM startup
#include "GameLua.hpp"
#include "game/GameLuaInternal.hpp"
#include "VmConfig.hpp"
#include "config/ResolvedConfig.hpp"
#include "config/ConfigSession.hpp"
#include "DontStarveSignature.hpp"
#include "CoreVmSignatures.hpp"
#include <spdlog/spdlog.h>

using ds::core_vm::detail::CacheRuntimeSetup;
using ds::core_vm::detail::RequestVmType;
using ds::core_vm::detail::ReinitializeCurrentVm;

bool ReplaceLuaModule(const std::string &mainPath, const Signatures &signatures,
                      const ListExports_t &exports, bool use_game_vm) {
    // init game lua
    for (auto &[name, address]: exports) {
        auto offset = signatures.funcs.at(name).offset;
        auto target = (uint8_t *) GSIZE_TO_POINTER(ds::core_vm::lua_module_base() + GPOINTER_TO_INT(offset));
        spdlog::info("Game export {}: {}", name, (void *) target);
        ds::core_vm::detail::NoteGameLuaExport(name, (GumAddress) target);
    }
    ds::core_vm::detail::NoteGameLuaExportsForDebugSymbols();
    ds::core_vm::detail::load_game_fn_io_open(signatures);
    CacheRuntimeSetup(mainPath, signatures, exports);
    auto luaType = GameLuaType::game;
    if (use_game_vm) {
        ds::core_vm::detail::PinGameVm();
    } else {
        luaType = GameLuaType::jit;
        (void)ds::config::ensure_resolved();
        if (const auto *rc = ds::config::current()) {
            luaType = ds::core_vm::get_lua_vm_type(*rc);
        }
    }

    RequestVmType(luaType, nullptr, "Default VM type setup");
    return ReinitializeCurrentVm("ReplaceLuaModule startup");
}
