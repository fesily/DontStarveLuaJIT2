#pragma once
// Forward declaration only: the two exports are compiled in the plugin_core_vm
// TU (LuaJIT headers, with the GameDbg_* API remap) and in a PUC 5.1 host test.
// Keeping lua.h out of this header lets each TU control the include/remap order.
struct lua_State;

#include <cstdint>

namespace ds::core_vm::detail {

// Registry key holding this lua_State's external pack admission token. The token
// is created by the private-root builder at bind time; a state that never bound
// (worldgen) has none, and a destroyed state's key dies with its registry (a new
// state at the same address cannot inherit the old permissions).
inline constexpr char kExternalPackStateTokenKey[] =
    "__ds_luajit_external_pack_state_token";

// GameInjector.DS_LUAJIT_external_pack_root(modname) -> root, plugin_id, stem,
// has_lua_face | nil, reason. GameInjector.DS_LUAJIT_pack_readfile(modname,
// relpath) -> source | nil, reason. Both query the admission table of the
// calling lua_State only: a state that never built one (worldgen), or a mod
// outside this state's round, is refused.
int external_pack_root_export(lua_State *L);
int pack_readfile_export(lua_State *L);

} // namespace ds::core_vm::detail
