local M = {}
local published = {}
local compile, bind = loadstring, setfenv

function M.run_lua_face(descriptor, owner, api)
    local function get_service(id)
        if id == "vm.luajit" then
            return descriptor.has_luajit or nil
        end
        return published[id] or rawget(api.native_services, id)
    end

    for _, id in ipairs(descriptor.requires) do
        if get_service(id) == nil then
            return "skipped", "missing service: " .. id
        end
    end
    local declared, staged = {}, {}
    for _, id in ipairs(descriptor.provides) do
        declared[id] = true
    end

    local starting = true
    local ctx = {
        is_client = descriptor.is_client,
        is_windows = descriptor.is_windows,
        has_luajit = descriptor.has_luajit,
        injector = api.injector,
        game_lua_injector = api.game_lua_injector,
        mod_env = owner,
        config = descriptor.config,
        get_config = function(key)
            local get = rawget(owner, "GetModConfigData")
            if get then
                local value = get(key)
                if value ~= nil then
                    return value
                end
            end
            return descriptor.config[key]
        end,
        services = {
            get = function(_, id)
                return get_service(id)
            end,
            publish = function(_, id, fn)
                if not starting or not declared[id] or type(fn) ~= "function" or staged[id] then
                    error("invalid service publication: " .. tostring(id), 2)
                end
                staged[id] = fn
            end,
        },
    }
    local env = api.new_environment(owner)
    local function load_file(path)
        local source, reason = api.read(path)
        if source == nil then
            return nil, "read " .. path .. ": " .. tostring(reason)
        end
        local chunk, err = compile(source, "@" .. descriptor.root .. "/" .. path)
        if not chunk then
            return nil, err
        end
        return bind(chunk, env)
    end
    ctx.import = function(path)
        local chunk, err = load_file(path)
        if not chunk then
            error(err, 2)
        end
        return chunk(ctx)
    end

    local ok, err = pcall(ctx.import, descriptor.entry_file)
    starting = false
    if not ok then
        return nil, tostring(err)
    end
    for id in pairs(declared) do
        if not staged[id] then
            return nil, "service was not published: " .. id
        end
    end
    for id, fn in pairs(staged) do
        published[id] = fn
    end
    return "ran"
end

return M
