local expected = assert(os.getenv("DS_TEST_LUA_VM"))
local in_game = os.getenv("DS_TEST_LUA_ENV") == "game"

assert(_VERSION == "Lua 5.1", _VERSION)
assert((rawget(_G, "TheSim") ~= nil) == in_game, "unexpected Lua host")
if in_game then
    assert(TheNet:IsDedicated(), "expected a dedicated server")
    assert(rawget(_G, "jit") == nil, "LuaJIT leaked into engine globals")
    assert(io == rawget(_G, "io"), "injected script did not inherit engine io")
    assert(dofile == rawget(_G, "dofile"), "injected script did not inherit engine dofile")
else
    assert((type(rawget(_G, "jit")) == "table") == (expected == "luajit"), "unexpected Lua VM")
end
