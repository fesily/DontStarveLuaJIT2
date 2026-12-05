local registry = debug.getregistry()
local stock_require = require
local require_package = debug.getfenv(stock_require)
local loaded, loaders = package.loaded, package.loaders
local has_luajit = type(jit) == "table"
local original_jit, original_bit = jit, bit
local reads = 0
local surface = assert(loadfile("Mod/scripts/luajit_surface.lua"))(
    has_luajit, registry, require_package, function(filename)
        reads = reads + 1
        if filename == "fixture.lua" then
            return 'return require("jit")'
        end
    end
)

assert(require == stock_require and package.loaded == loaded and package.loaders == loaders)
assert(bit == original_bit)
for _, name in ipairs({"jit", "jit.opt", "jit.util", "jit.profile", "ffi",
                       "table.new", "table.clear", "string.buffer"}) do
    assert(loaded[name] == nil and package.preload[name] == nil, name)
    assert(not pcall(require, name), name)
end
assert(jit == nil and ffi == nil and io2 == nil)
assert(debug.upvalueid == nil and table.new == nil and string.buffer == nil)

local owner = {
    marker = "owner value",
    require = function(name) return "owner loader: " .. name end,
}
local env = surface.new_environment(owner)
local second_env = surface.new_environment({})
assert(next(env) == nil and env ~= second_env)
assert(env.GLOBAL == _G and env._G == _G and env.marker == owner.marker)
assert(env.require("ordinary") == "owner loader: ordinary")
assert(env.jit == original_jit and surface.jit == original_jit)
if has_luajit then
    assert(env.require("jit") == original_jit)
    assert(env.require("jit.opt") == original_jit.opt)
    assert(env.require("jit.fixture") == original_jit)
    assert(second_env.require("jit.fixture") == original_jit and reads == 1)
    assert(loaded["jit.fixture"] == nil)
end

-- Model DST strict.lua's check at the write site. The game test uses DST's own strict.lua.
local declared = {}
setmetatable(_G, {
    __newindex = function(t, name, value)
        local caller = debug.getinfo(2, "S").what
        assert(declared[name] or caller == "main" or caller == "C", name)
        declared[name] = true
        rawset(t, name, value)
    end,
})
local update, declare = setfenv(assert(loadstring([[
    surface_spec_bare = 1
    GLOBAL.surface_spec_explicit = 2
    return function() surface_spec_bare = 3 end,
           function() surface_spec_callback = 4 end
]])), env)()
assert(surface_spec_bare == 1 and surface_spec_explicit == 2)
assert(next(env) == nil and owner.surface_spec_bare == nil)
update()
assert(surface_spec_bare == 3 and second_env.surface_spec_bare == 3)
local ok, err = pcall(declare)
assert(not ok and err:find("surface_spec_callback", 1, true))
setmetatable(_G, nil)

print("DST Lua surface contract passed")
