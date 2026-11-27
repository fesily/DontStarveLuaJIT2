-- Lua face of network.entity (lifecycle script).
-- Depends on network.rpc: the native EarlyNative plugin installs the
-- GameNetWorkHookRpc4 entity serialize hooks; this face registers the SpawnPrefab
-- extension. Priority 40 (architecture inventory §7.3).
--
-- Run with the package loader's context.

local ctx = ...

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
