local G = GLOBAL
for _, name in ipairs({"jit", "ffi", "io2", "luajit", "GameInjector",
                       "GameLuaInjector", "__ds_installer"}) do
    G.assert(G.rawget(env, name) == nil and G.rawget(G, name) == nil, name)
end
for _, name in ipairs({"jit", "jit.opt", "jit.vmdef", "ffi", "table.new", "string.buffer"}) do
    G.assert(not G.pcall(require, name) and not G.pcall(G.require, name), name)
end
G.assert(type(G.bit.band) == "function")
G.assert(G.debug.upvalueid == nil and table.new == nil and string.buffer == nil)

local chunk = G.assert(G.loadstring("return function(n) return n + 7 end", "=puc_dump_dynamic"))
local f = chunk()
local bytes = string.dump(f)
G.assert(#bytes > 6 and string.sub(bytes, 1, 6) == "\27Lua\81\0", "expected Lua 5.1 bytecode")
G.assert(f(5) == 12)
