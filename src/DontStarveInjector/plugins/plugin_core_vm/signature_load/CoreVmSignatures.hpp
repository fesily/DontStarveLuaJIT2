#pragma once
// core.vm fixed signatures: the Lua module anchor, the debug-getsize registration
// contract, the engine execution-error storage helper, the dev-build-type flag and
// the macOS version-string probe.
//
// This TU is linked by plugin_core_vm (runtime consumer), the offline tool and the
// Linux verifier. It owns only definitions, read-only decode helpers and the
// optional repair hook — never hooks, never game state.

#include "ProviderDesc.hpp"

#include <cstdint>
#include <string>

namespace ds::core_vm::detail {

// Decode the engine's execution-error storage from the window matched by
// core.vm.execution_error: the `cmp [flag], 0` slot, and the block as the `lea`
// target of the register that the `mov [flag], …` store publishes (not simply
// the window's first `lea`). Zero fields mean "not recognized" (fail closed).
struct ExecutionErrorStorage {
    uintptr_t flag = 0;
    uintptr_t buffer = 0;
    explicit operator bool() const { return flag != 0 && buffer != 0; }
};
ExecutionErrorStorage decode_execution_error_storage(uintptr_t helper);

// Target of a `lea reg, [rip + disp]` at `code` (x86-64), 0 for anything else. The macOS
// version accessors are one such instruction followed by `ret`; the resolver returns the
// instruction address, so the string has to be followed from here.
uintptr_t decode_rip_lea_target(uintptr_t code);

} // namespace ds::core_vm::detail

namespace ds::core_vm {

// Entry table + read-only verifiers. The owning plugin's module_init publishes it
// through PluginHost::register_signature_provider(); the offline tool links the
// same TU and drives the table through the stateless runner.
const ds::sig::ProviderDesc &signature_provider();

// The base that DB offsets are stored relative to, derived from the resolved
// core.vm.lua_module anchor. macOS links Lua into the game image and anchors on a
// body inside it, so offsets come from a bounded window below the anchor (see the
// implementation); every other platform uses the anchor as-is. The runtime and
// tools/Creater MUST both go through this: a different rule silently shifts every
// shipped offset by the window size.
//
// Returns 0 (with `detail` filled) when the module's sections cannot be resolved on
// macOS -- i.e. when the window cannot be computed. Callers must treat that as a hard
// error: falling back to the bare anchor would silently switch to a different offset
// domain, and the stored DB would then look "verified" while addressing other bytes.
uintptr_t lua_signature_base(uintptr_t anchor, const char *module_path, std::string *detail = nullptr);

// Base address of the Lua module this process resolved (core.vm.lua_module).
// Set once, before any consumer installs base-API hooks; the Lua signature DB
// stores offsets relative to it, so consumers must not re-derive it themselves.
uintptr_t lua_module_base();
void set_lua_module_base(uintptr_t base);

// macOS only: the version string the engine embeds is the only version source
// there (no version.txt on those builds). Returns -1 when the probe fails.
intptr_t read_game_version_from_memory();

} // namespace ds::core_vm
