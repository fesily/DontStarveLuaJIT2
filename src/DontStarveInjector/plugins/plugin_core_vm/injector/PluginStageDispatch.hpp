#pragma once
#include "core/PluginHost.hpp"
#include "PluginHostRef.hpp"

#include <cstdint>
#include <string>

struct lua_State;

namespace ds::core_vm::detail {

// Per state: allocate the registry token this lua_State dispatches under and mount
// the state tables on the private root. Called by the luaL_openlibs hooker after the
// private root exists; plugin_state_close() releases the token before the state dies.
void plugin_state_open(lua_State *L);
void plugin_state_close(lua_State *L);

// Lua C functions (mounted on the private root only; never on the public table).
//   after_lua_bridge(myenv)            — the framework's event callback
//   _dispatch_plugin_modmain(envmap)   — modmain hands over the owner envs for this state
//   _dispatch_plugin_on_demand()       — explicit re-dispatch after modmain
int dispatch_after_lua_bridge(lua_State *L);
int dispatch_plugin_modmain(lua_State *L);
int dispatch_plugin_on_demand(lua_State *L);

// The host's Lua-face runner: replays Mod/plugins/package_load.lua's run_lua_face in
// this state. Installed through PluginHost::set_lua_entry_runner.
ds::plugin::PluginLuaFaceResult run_lua_face(const ds::plugin::PluginLuaEntryRequest &request,
                                             lua_State *L, std::string *error);

} // namespace ds::core_vm::detail
