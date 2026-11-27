-- Explicit Lua plugin registry (Path A).
-- Each entry is a plugin table consumed by Mod/plugins/host.lua.
--
-- Game path: init is kleiloadlua'd with MODROOT in env; sibling plugins load the same way
-- because custom env.require only rewrites under MODROOT/scripts/.
-- Test path: package.path includes Mod/?.lua so require("plugins.*") works.
--
-- AfterModMain priority bands (§7.3; gc.policy merged into debug.profiler):
--   10 jit.tailcall | 20 debug.profiler | 40 network.*
--   50 fps.render | 60 sim/save | 70 jit.runtime
--
-- Dual-face packages use load_package; Lua-only faces remain load_flat.

local function get_api()
    local env = getfenv(1)
    -- Parent for our package envs: the authorised view the host bound to this chunk
    -- (`env.parent_env`), not the chunk env itself, so `jit`/`ffi`/`package` resolve to the
    -- granted surface while engine names still fall through to the real GLOBAL.
    local parent = (type(env) == "table" and rawget(env, "parent_env")) or env
    local root = (type(env) == "table" and (rawget(env, "MODROOT") or env.MODROOT)) or _G.MODROOT
    local loadlua = (type(env) == "table" and (rawget(env, "kleiloadlua") or env.kleiloadlua)) or _G.kleiloadlua
    local modimport = (type(env) == "table" and (rawget(env, "modimport") or env.modimport)) or _G.modimport
    -- Late-bind the engine's mod hooks (so host tests can stub them after requiring init) and
    -- keep the thin chunk env as the only source: they live there, never on GLOBAL.
    local function deferred_hook(name)
        return function(fn)
            local f = type(env) == "table" and (rawget(env, name) or env[name])
                or rawget(_G, name)
            if type(f) == "function" then
                return f(fn)
            end
            -- Immediate run only as last resort (no host deferred registry).
            return fn()
        end
    end
    return {
        MODROOT = root,
        kleiloadlua = loadlua,
        modimport = modimport,
        parent_env = parent,
        GetModConfigData = (type(env) == "table" and env.GetModConfigData) or GetModConfigData,
        config_modname = (type(env) == "table" and (rawget(env, "modname") or env.modname))
            or _G.modname
            or "DontStarveLuaJit2",
        AddGamePostInit = deferred_hook("AddGamePostInit"),
        AddSimPostInit = deferred_hook("AddSimPostInit"),
        AddPlayerPostInit = deferred_hook("AddPlayerPostInit"),
        AddPrefabPostInit = deferred_hook("AddPrefabPostInit"),
        print = print,
        package_modimport = function(package_root, rel, package_env)
            -- Prefer loading package-local file with kleiloadlua + package env.
            -- package_env keeps deferred AddGamePostInit modimport rebind alive.
            local path = package_root .. rel .. ".lua"
            if type(loadlua) == "function" then
                local chunk = loadlua(path)
                if type(chunk) == "function" then
                    setfenv(chunk, package_env or env)
                    return chunk()
                end
                error("package modimport failed: " .. path .. " " .. tostring(chunk))
            end
            -- Test path: honor parent/global modimport stub when kleiloadlua is absent.
            local mi = modimport or _G.modimport
            if type(mi) == "function" then
                return mi(rel)
            end
            local chunk, err = loadfile(path)
            if type(chunk) ~= "function" then
                error("package modimport failed: " .. path .. " " .. tostring(err or chunk))
            end
            setfenv(chunk, package_env or env or _G)
            return chunk()
        end,
    }
end

local function load_package_load()
    local api = get_api()
    if not api.MODROOT or not api.kleiloadlua then
        -- test path (require plugins.* via package.path)
        return require("plugins.package_load")
    end
    local path = api.MODROOT .. "plugins/package_load.lua"
    local chunk = api.kleiloadlua(path)
    if type(chunk) ~= "function" then
        -- test path fallback when kleiloadlua cannot open the file
        return require("plugins.package_load")
    end
    setfenv(chunk, getfenv(1))
    return chunk()
end

local R = load_package_load()
local api = get_api()

local function injector_get(name)
    local env = getfenv(1)
    if type(env) == "table" then
        local v = rawget(env, name)
        if v == nil then
            v = env[name]
        end
        if v ~= nil then
            return v
        end
    end
    return rawget(_G, name)
end

-- The injector resolves exactly one native plugin root and can read package
-- files from it. MODROOT is an engine path: for a Workshop item it names the
-- UGC tree, and with a dev Injector it may name a different install entirely,
-- so package Lua must not be loaded relative to it when a native root exists.
local injector = injector_get("GameInjector")
local native_root, abs_load
if injector then
    if type(injector.DS_LUAJIT_plugin_root) == "function" then
        local ok, root = pcall(injector.DS_LUAJIT_plugin_root)
        if ok and type(root) == "string" and root ~= "" then
            native_root = root
        end
    end
    if type(injector.DS_LUAJIT_readfile_abs) == "function" then
        local read_abs = injector.DS_LUAJIT_readfile_abs
        abs_load = function(path)
            local source = read_abs(path)
            if type(source) ~= "string" then
                return "cannot read " .. path
            end
            local chunk, err = loadstring(source, "@" .. path)
            if type(chunk) ~= "function" then
                return err or ("cannot compile " .. path)
            end
            return chunk
        end
    end
end

local function package_api()
    if not (native_root and abs_load) then
        return api
    end
    local p = setmetatable({ kleiloadlua = abs_load }, { __index = api })
    p.package_modimport = function(package_root, rel, package_env)
        local path = package_root .. rel .. ".lua"
        local chunk = abs_load(path)
        if type(chunk) == "function" then
            setfenv(chunk, package_env or getfenv(2))
            return chunk()
        end
        error("package modimport failed: " .. path .. " " .. tostring(chunk))
    end
    return p
end

local function load_flat(name)
    -- Flat faces live under the same native root; prefer reading them there.
    local env = getfenv(1)
    if native_root and abs_load then
        local path = native_root:gsub("\\", "/") .. "/" .. name .. ".lua"
        local chunk = abs_load(path)
        if type(chunk) == "function" then
            setfenv(chunk, env)
            return chunk()
        end
        error("failed to load plugin " .. path .. ": " .. tostring(chunk))
    end
    local root = api.MODROOT
    local loadlua = api.kleiloadlua
    if root and loadlua then
        local path = root .. "plugins/" .. name .. ".lua"
        local chunk = loadlua(path)
        if type(chunk) == "function" then
            setfenv(chunk, env)
            return chunk()
        end
        error("failed to load plugin " .. path .. ": " .. tostring(chunk))
    end
    return require("plugins." .. name)
end

local function load_package(stem)
    -- Native root first: the same tree the native loader initializes.
    if native_root and abs_load then
        local root = native_root:gsub("\\", "/")
        if root:sub(-1) ~= "/" then
            root = root .. "/"
        end
        return R.load_package_from_root(root .. stem .. "/", stem, package_api())
    end
    -- Test path (require plugins.*): no MODROOT; resolve package under package.path root.
    if not api.MODROOT then
        local root = (os.getenv("REPO_ROOT") or "."):gsub("\\", "/")
        if root:sub(-1) ~= "/" then
            root = root .. "/"
        end
        return R.load_package_from_root(root .. "Mod/plugins/" .. stem .. "/", stem, api)
    end
    return R.load_package(stem, api)
end

-- Package discovery. The DST Lua sandbox has no directory listing, so the
-- registry asks the injector (core.vm) which package dirs under plugins/ carry
-- modinfo.lua — the same filesystem the native loader scans. The registry is
-- therefore exactly the installed set: a package that is not installed (e.g.
-- the Windows-only plugin_render_shadow on Linux/macOS) is never referenced,
-- which used to raise inside load_package and drop every plugin.

-- No GameInjector means no Lua bridge (core.vm absent / not injected / unit-test
-- run): every Lua face would be inert, so the plugin system stays off entirely.
-- There is deliberately no static fallback list — it would be a second source of
-- truth that drifts from what is installed (the original Linux bug).
local function plugin_system_disabled(reason)
    print("[luajit][plugin] plugin system disabled: " .. reason)
    return {}
end

local packages_dir = native_root or (api.MODROOT and (api.MODROOT .. "plugins/") or "")
local list_fn = injector and injector.DS_LUAJIT_list_plugin_packages
if type(list_fn) ~= "function" then
    return plugin_system_disabled("GameInjector.DS_LUAJIT_list_plugin_packages unavailable")
end
local ok_list, discovered = pcall(list_fn, packages_dir)
if not ok_list or type(discovered) ~= "table" then
    return plugin_system_disabled("package discovery failed: " .. tostring(discovered))
end

local registry = {
    load_flat("jit_tailcall"),
    load_flat("network_entity"),
    load_flat("jit_runtime"),
}

-- One bad package must not hide the rest (the native loader behaves the same).
local function add_package(stem)
    local ok, pkg = pcall(load_package, stem)
    if ok and pkg then
        if pkg.luajit_plugin_pack then
            -- The marker only says "this package is a plugin" and carries no
            -- identity. Built-in fixture usage: plugin_dummy ships it so this
            -- registry leaves the smoke package to external discovery.
            print("[luajit][plugin] package " .. tostring(stem) .. " is a plugin package; skipped")
            return false
        end
        registry[#registry + 1] = pkg
        return true
    end
    print("[luajit][plugin] package " .. tostring(stem) .. " failed to load: " .. tostring(pkg))
    return false
end

local loaded = 0
for _, stem in ipairs(discovered) do
    if add_package(stem) then
        loaded = loaded + 1
    end
end
print(string.format("[luajit][plugin] discovered %d package(s) under %s", loaded, packages_dir))

return registry
