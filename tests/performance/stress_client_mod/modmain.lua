-- Client-side WallUpdate timing probe for stress_ab.py.
local G = GLOBAL
local params = {}
if G.pcall(modimport, "test_params") then
    params = env.TEST_PARAMS or {}
end
if params["DS_PERF_CLIENT_MEASURE"] ~= "1" then
    return
end

local warmup = tonumber(params["DS_PERF_CLIENT_WARMUP"] or "0") or 0
local window = tonumber(params["DS_PERF_CLIENT_WINDOW"] or "10") or 10
local started = false

local function now_ms()
    local w = rawget(G, "walltime")
    if w then return w() * 1000 end
    return os.clock() * 1000
end

local function stats(arr)
    local n = #arr
    if n == 0 then
        return { n = 0, mean = 0, p95 = 0, p99 = 0, max = 0, over30 = 0, over100 = 0 }
    end
    local sorted = {}
    local sum = 0
    local over30 = 0
    local over100 = 0
    for i = 1, n do
        local v = arr[i]
        sorted[i] = v
        sum = sum + v
        if v >= 30 then over30 = over30 + 1 end
        if v >= 100 then over100 = over100 + 1 end
    end
    table.sort(sorted)
    local function pct(p)
        local idx = math.ceil(p * n)
        if idx < 1 then idx = 1 elseif idx > n then idx = n end
        return sorted[idx]
    end
    return {
        n = n, mean = sum / n, p95 = pct(0.95), p99 = pct(0.99),
        max = sorted[n], over30 = over30, over100 = over100,
    }
end

local function put(prefix, st, parts)
    parts[#parts + 1] = string.format(
        "%s_n=%d %s_mean_ms=%.6f %s_p95_ms=%.6f %s_p99_ms=%.6f %s_max_ms=%.6f %s_over_30ms=%d %s_over_100ms=%d",
        prefix, st.n, prefix, st.mean, prefix, st.p95, prefix, st.p99,
        prefix, st.max, prefix, st.over30, prefix, st.over100)
end

local function finish(M, error_text)
    if error_text then
        print("[lc_probe] TOKEN DS_PERF_CLIENT_MEASURE_STOP error=" .. error_text)
        return
    end
    M.rec = false
    if M.ent and G.WallUpdatingEnts then
        G.WallUpdatingEnts[M.ent] = nil
    end
    local dts, walls = {}, {}
    for i = 1, #M.frames do
        local f = M.frames[i]
        dts[i] = f[1]
        walls[i] = f[2]
    end
    local ds = stats(dts)
    local ws = stats(walls)
    local wall_s = (now_ms() - M.start) / 1000
    local fps = 0
    if ws.mean > 0 then fps = 1000 / ws.mean end
    local parts = { string.format(
        "frames=%d wall_s=%.6f fps=%.6f",
        ds.n, wall_s, fps) }
    put("dt", ds, parts)
    put("wall", ws, parts)
    print("[lc_probe] TOKEN DS_PERF_CLIENT_MEASURE_STOP " .. table.concat(parts, " "))
end

local function begin()
    local world = rawget(G, "TheWorld")
    local player = rawget(G, "ThePlayer")
    if not world or not player then return end
    if not rawget(G, "WallUpdatingEnts") then
        print("[lc_probe] TOKEN DS_PERF_CLIENT_MEASURE_STOP error=no_WallUpdatingEnts")
        return
    end
    started = true
    local M = { frames = {}, rec = false }
    local cmp = {}
    function cmp:OnWallUpdate(dt)
        if not M.rec then return end
        local now = now_ms()
        if M.prev then
            M.frames[#M.frames + 1] = { dt * 1000, now - M.prev }
        end
        M.prev = now
    end
    local ent = { wallupdatecomponents = { [cmp] = true } }
    G.WallUpdatingEnts[ent] = ent
    M.ent = ent
    M.start = now_ms()
    M.prev = nil
    world:DoTaskInTime(warmup, function()
        M.start = now_ms()
        M.prev = nil
        M.rec = true
        world:DoTaskInTime(window, function()
            finish(M)
        end)
    end)
end

local function schedule_start()
    if started then return end
    local world = rawget(G, "TheWorld")
    local player = rawget(G, "ThePlayer")
    if world and player then
        begin()
        return
    end
    local global_instance = rawget(G, "TheGlobalInstance")
    if global_instance and global_instance.DoTaskInTime then
        global_instance:DoTaskInTime(0.25, schedule_start)
    end
end

AddSimPostInit(function()
    schedule_start()
end)

AddPlayerPostInit(function(player)
    if player ~= nil then
        schedule_start()
    end
end)
