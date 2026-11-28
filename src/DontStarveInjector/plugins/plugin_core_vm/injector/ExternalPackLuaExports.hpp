#pragma once
// Forward declaration only: the two exports are compiled in the plugin_core_vm
// TU (LuaJIT headers, with the GameDbg_* API remap) and in a PUC 5.1 host test.
// Keeping lua.h out of this header lets each TU control the include/remap order.
struct lua_State;

#include <cstdint>

namespace ds::core_vm::detail {

// GameInjector.DS_LUAJIT_external_pack_root(modname) -> root, plugin_id, stem,
// has_lua_face | nil, reason. GameInjector.DS_LUAJIT_pack_readfile(modname,
// relpath) -> source | nil, reason. Both answer from the process plan: only a pack
// this startup admitted exists, its root identity is re-checked on every read, and
// `modinfo.lua` returns the exact bytes the review executed.
int external_pack_root_export(lua_State *L);
int pack_readfile_export(lua_State *L);

} // namespace ds::core_vm::detail
