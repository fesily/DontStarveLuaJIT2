local _G = GLOBAL
-- DST also runs this file when loading world customization for the frontend.
if _G.rawget(_G, "WORLDGEN_MAIN") == nil then
    return
end

local owner = _G.getfenv(1)
local installer = _G.rawget(owner, "__ds_installer")
_G.rawset(owner, "__ds_installer", nil)
if not installer then
    print("[luajit] native GameInjector missing: worldgen hand-off skipped")
    return
end

installer.ready()
