local loader = dofile("Mod/plugins/package_load.lua")
local owner = { marker = "owner", assert = assert, getfenv = getfenv }
local descriptor = {
    entry_file = "entry.lua", root = "fixture", config = { option = false },
    provides = { "fixture.value" }, requires = { "fixture.native" },
}
local script = [[
    local ctx = ...
    assert(getfenv(1) == ctx.mod_env)
    assert(ctx.get_config("option") == false)
    assert(ctx.services:get("fixture.native")() == 41)
    ctx.import("helper.lua")
]]
local helper = [[
    local ctx = ...
    ctx.services:publish("fixture.value", function() return marker end)
]]
local api = {
    read = function(path)
        if path == "helper.lua" then
            return helper
        end
        return script
    end,
    native_services = { ["fixture.native"] = function() return 41 end },
}

assert(loader.run_lua_face(descriptor, owner, api) == "ran")
descriptor.provides = { "fixture.broken" }
script = [[
    local ctx = ...
    ctx.services:publish("fixture.broken", function() return false end)
    assert(false, "startup failed")
]]
local status, message = loader.run_lua_face(descriptor, owner, api)
assert(not status and message:find("startup failed", 1, true))
descriptor.provides = {}
descriptor.requires = { "fixture.broken" }
assert(loader.run_lua_face(descriptor, owner, api) == "skipped")
descriptor.requires = { "fixture.value" }
script = [[
    local ctx = ...
    assert(ctx.services:get("fixture.value")() == "owner")
]]
assert(loader.run_lua_face(descriptor, owner, api) == "ran")
print("plugin Lua service contract passed")
