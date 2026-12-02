#pragma once
#include "PluginHostRef.hpp"

struct lua_State;

namespace ds::core_vm::detail {
int get_native_plugin_service(lua_State *L);

// Mount the plugin tables on the VM's private registry root.
void plugin_state_open(lua_State *L);

int dispatch_after_lua_bridge(lua_State *L);
int dispatch_plugin_modmain(lua_State *L);

} // namespace ds::core_vm::detail
