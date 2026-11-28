#pragma once

#include "config/InjectorHostConfig.hpp" // DS_INJECTOR_CXX_API

#include <cstdint>

namespace ds::core_vm {

struct BootstrapArgs {
    bool is_client = true;
    uintptr_t lua_module_base = 0;
    const char *main_path = nullptr;
};

// What the VM actually became after signature + ReplaceLuaModule. This is the single
// source of the manifest's `has_luajit` fact: the Lua face reads `type(jit)` in its own
// state, and the native face must use the same truth, not "the replace call returned".
enum class BootstrapVm : std::uint8_t {
    Unavailable = 0, // VM path intentionally off, or a soft miss (no luamodule base)
    Puc,             // game / _51: the engine's own PUC Lua 5.1
    LuaJit,          // jit / jit_gen
};

using RunSigReplaceFn = BootstrapVm (*)(const BootstrapArgs *);

// The module export `ds_core_vm_run_signature_and_replace` is resolved on the handle
// the Injector mapped through DynamicPluginLoader.load_module_path. Null when the
// module is absent or the export is missing.
DS_INJECTOR_CXX_API RunSigReplaceFn run_signature_and_replace_from_handle(void *handle);

// Intentional VM-path disable: a dedicated server with DisableJITWhenServer, or the
// DS_LUAJIT_FORCE_DISABLE_VM harness switch. Native plugins keep loading.
DS_INJECTOR_CXX_API bool vm_bootstrap_disabled(bool is_client);

// Runs signature + ReplaceLuaModule through the already-mapped module. A missing export
// in normal mode is a hard failure (report + exit); DS_LUAJIT_FORCE_NO_CORE_VM=1 is the
// CI-only soft skip. Hard failures inside the plugin still report themselves.
DS_INJECTOR_CXX_API BootstrapVm ForceRunSignatureAndReplace(const BootstrapArgs &args,
                                                            RunSigReplaceFn fn);

} // namespace ds::core_vm
