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

local injector = ctx and ctx.injector
if not injector then
    return
end
-- Same dynamic module as network.rpc: without it the first networked
-- prefab would call a nil export and abort world start.
if type(injector.DS_LUAJIT_EntityNetWorkExtension_Register) ~= "function" then
    print("[luajit][plugin] network.entity: DS_LUAJIT_EntityNetWorkExtension_Register missing (native plugin_network_rpc not loaded); SpawnPrefab wrap skipped")
    return
end

local old_SpawnPrefab = SpawnPrefab
function SpawnPrefab(...)
    local inst = old_SpawnPrefab(...)
    if inst and inst.Network and not inst.NetworkExtension then
        inst.NetworkExtension = injector.DS_LUAJIT_EntityNetWorkExtension_Register(
            inst.Network,
            inst.Network:GetNetworkID()
        )
    end
    return inst
end
