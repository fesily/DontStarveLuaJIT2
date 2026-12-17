-- Compiled by core.vm immediately after the game's standard libraries open.
local has_luajit, registry, require_package, read_jit = ...
local global = _G
local stock_require = require
local extensions = {}
local libraries = {}
local surface = {}

local function is_extension(name)
    return type(name) == "string" and (name == "jit" or name:sub(1, 4) == "jit."
        or name == "ffi" or name == "bit" or name == "memprof"
        or name == "table.new" or name == "table.clear" or name == "string.buffer")
end

if has_luajit then
    local loaded = assert(registry._LOADED)
    local preload = assert(require_package.preload)
    extensions.jit = assert(rawget(global, "jit"))
    extensions.bit = rawget(global, "bit")
    for _, name in ipairs({"ffi", "memprof", "jit.opt", "jit.util", "jit.profile",
                          "table.new", "table.clear", "string.buffer"}) do
        if loaded[name] ~= nil or preload[name] ~= nil or
            (name == "jit.opt" and extensions.jit.opt ~= nil) then
            extensions[name] = stock_require(name)
        end
    end
    local function remove_extensions(map)
        for name in pairs(map) do
            if is_extension(name) then
                rawset(map, name, nil)
            end
        end
    end
    remove_extensions(loaded)
    remove_extensions(preload)
    if type(registry._PRELOAD) == "table" then
        remove_extensions(registry._PRELOAD)
    end

    for name, fields in pairs({
        debug = {"upvalueid", "upvaluejoin"},
        table = {"new", "clear"},
        string = {"buffer"},
    }) do
        local original = global[name]
        local copy = {}
        for key, value in pairs(original) do
            copy[key] = value
        end
        for _, field in ipairs(fields) do
            rawset(original, field, nil)
        end
        libraries[name] = copy
    end
    -- The real io table keeps its identity everywhere: io.open/io.write and the standard files
    -- resolve through its environment (io2 is a separate service table), so no copy is ever
    -- bound over the name "io". popen and tmpfile are the two entries the shipped engine
    -- deletes, so both are cut here, with no preserved grant behind them.
    local io_table = global.io
    if type(io_table) == "table" then
        rawset(io_table, "popen", nil)
        rawset(io_table, "tmpfile", nil)
    end
    libraries.table.new = extensions["table.new"] or libraries.table.new
    libraries.table.clear = extensions["table.clear"] or libraries.table.clear
    libraries.string.buffer = extensions["string.buffer"] or libraries.string.buffer
    rawset(global, "jit", nil)
    rawset(global, "ffi", nil)

    local loadlib = require_package.loadlib
    if type(loadlib) == "function" then
        require_package.loadlib = function(path, opener)
            if type(opener) == "string" then
                -- The native loader reads the opener as a C string, so "luaopen_os\0suffix"
                -- would resolve to the disabled opener while failing the name check below.
                if opener:find("%z") then
                    return nil, "invalid opener name"
                end
                if opener:sub(1, 8) == "luaopen_" then
                    local name = opener:sub(9)
                    if name == "string" or name == "table" or name == "debug"
                        or name == "os" or name == "io"
                        or is_extension((name:gsub("_", "."))) then
                        return nil, "LuaJIT extension libraries are disabled in this package"
                    end
                end
            end
            return loadlib(path, opener)
        end
    end
end

-- os: one pass for both VMs. LuaJIT carries the engine-deleted entries and the stock VM
-- gets os.getenv completed by the VM init hook, so the shared table keeps the engine shape
-- (the game and mods see no escape hatch) and the copy is what admitted plugin environments
-- bind. The copy is the only os table a plugin can reach.
do
    local original = global.os
    local copy = {}
    for key, value in pairs(original) do
        copy[key] = value
    end
    for _, field in ipairs({"execute", "exit", "getenv", "remove", "rename", "setlocale", "tmpname"}) do
        rawset(original, field, nil)
    end
    libraries.os = copy
end

local loading = {}
local compile, bind = loadstring, setfenv

function surface.new_environment(owner)
    local bindings = { GLOBAL = global }
    local env = setmetatable({}, {
        __index = function(_, name)
            local value = bindings[name]
            if value == nil then
                value = owner[name]
            end
            if value == nil then
                return global[name]
            end
            return value
        end,
        -- A table-valued metamethod preserves the original caller for DST strict.lua.
        __newindex = global,
    })
    for name, value in pairs(libraries) do
        bindings[name] = value
    end
    if has_luajit then
        bindings.jit = extensions.jit
        bindings.ffi = extensions.ffi
        bindings.require = function(name)
            if not is_extension(name) then
                return (owner.require or stock_require)(name)
            end
            local existing = extensions[name]
            if existing == loading then
                error("loop loading module '" .. name .. "'", 2)
            elseif existing ~= nil then
                return existing
            end
            local filename = name:match("^jit%.([%w_]+)$")
            local source = filename and read_jit and read_jit(filename .. ".lua")
            if source == nil then
                error("module '" .. name .. "' not found", 2)
            end
            local chunk = assert(compile(source, "@jit/" .. filename .. ".lua"))
            extensions[name] = loading
            local ok, result = pcall(bind(chunk, env), name)
            extensions[name] = ok and (result == nil and true or result) or nil
            if not ok then
                error(result, 2)
            end
            return extensions[name]
        end
    end
    return env
end

surface.jit = extensions.jit
return surface
