#pragma once
#include <cstddef>

struct lua_State;
namespace ds::core_vm {
// Installs every export into the table at `table_idx`.
void apply_game_injector_exports(lua_State *L, int table_idx);
// Installs only the exports with registry index >= `start`, i.e. the batch a module
// committed since this state last looked. Returns the new applied count.
std::size_t apply_game_injector_exports_from(lua_State *L, int table_idx, std::size_t start);
}
