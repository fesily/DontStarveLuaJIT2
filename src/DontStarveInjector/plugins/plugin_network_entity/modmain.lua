-- Lua face of network.entity (lifecycle script).
-- Depends on network.rpc: the native EarlyNative plugin installs the
-- GameNetWorkHookRpc4 entity serialize hooks; this face registers the SpawnPrefab
-- extension. Priority 40 (architecture inventory §7.3).
--
-- Run with the package loader's context.

local ctx = ...

-- The option is the face's own switch (the package has no native face to gate):
-- NetworkOptEntity == false means "leave SpawnPrefab alone".
local function get_config(key)
    local value
    local config = ctx and ctx.config
    if type(config) == "function" then
        value = config(key)
    elseif type(config) == "table" then
        value = config[key]
    end
    -- A table view only carries the keys this state projected; fall back to the mod's
    -- own option (the installer env binds GetModConfigData for a built-in package).
    if value == nil and type(GetModConfigData) == "function" then
        value = GetModConfigData(key)
    end
    return value
end
if get_config("NetworkOptEntity") == false then
    return
end

local register_entity = ctx.services:get("network.rpc.register_entity")

local old_SpawnPrefab = GLOBAL.rawget(GLOBAL, "SpawnPrefab")
if type(old_SpawnPrefab) ~= "function" then
    return
end
function GLOBAL.SpawnPrefab(...)
    local inst = old_SpawnPrefab(...)
    if inst and inst.Network and not inst.NetworkExtension then
        inst.NetworkExtension = register_entity(
            inst.Network,
            inst.Network:GetNetworkID()
        )
    end
    return inst
end
