// Compile-only check: disabling the getsize patch must not remove the
// CoreVmSdk execution-error path from GameLuaContextImpl.hpp.
#define DEBUG_GETSIZE_PATCH 0
#include "game/GameLuaContextImpl.hpp"
