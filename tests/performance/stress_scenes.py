"""Deterministic DST stress scenes and checks for performance benchmarks."""

from __future__ import annotations

_SETUP_WORLD = r'''
local function ds_perf_setup_world()
  local w = rawget(_G, "TheWorld")
  if w and w.state then
    if w.state.phase ~= "day" then w:PushEvent("ms_setphase", "day") end
    if w.state.season ~= "autumn" then w:PushEvent("ms_setseason", "autumn") end
    if w.state.israining or w.state.issnowing then w:PushEvent("ms_forceprecipitation", false) end
  end
end
ds_perf_setup_world()
'''

# 1,504-entity stress scene adapted to a headless dedicated server:
# the spawn point replaces dbg.player(), entities
# are forced awake (no client keeps them simulated), and no dbg helpers are
# required.
SCENE_1504 = (_SETUP_WORLD + r'''
math.randomseed(2026)
local wx,wy,wz = TheWorld.components.playerspawner:GetAnySpawnPoint()
math.randomseed(2026)
local spawned = {}
local center_targets = {}
local turrets = {}
local catapults = {}
local function ring(prefab, n, r0, r1, fn)
  for i = 1, n do
    local a = (i / n) * math.pi * 2 + (i % 7) * 0.031
    local r = r0 + ((i * 37) % 100) / 100 * (r1 - r0)
    local e = SpawnPrefab(prefab)
    if e then
      e.Transform:SetPosition(wx + math.cos(a) * r, 0, wz + math.sin(a) * r)
      if e.entity then e.entity:SetCanSleep(false) end
      if e.components.health then e.components.health:SetInvincible(true) end
      if fn then fn(e, i) end
      spawned[#spawned + 1] = e
    end
  end
end
local function reg_target(e) center_targets[#center_targets + 1] = e end
local function make_sturdy(e)
  if e.components.workable then e.components.workable:SetWorkable(false) end
end
ring("pigman", 156, 3, 14)
ring("merm", 156, 3, 14, reg_target)
ring("spider", 156, 3, 13, reg_target)
ring("spider_warrior", 94, 3, 13, reg_target)
ring("hound", 94, 4, 14, reg_target)
ring("killerbee", 125, 3, 15)
ring("winona_catapult", 38, 12, 14, function(e)
  make_sturdy(e)
  catapults[#catapults + 1] = e
end)
ring("winona_battery_high", 10, 13, 13, function(e)
  make_sturdy(e)
  if e.components.trader then
    for _ = 1, 3 do
      local gem = SpawnPrefab("bluegem")
      if gem then e.components.trader:AcceptGift(e, gem) end
    end
  end
end)
ring("eyeturret", 50, 10, 15, function(e)
  make_sturdy(e)
  turrets[#turrets + 1] = e
end)
ring("butterfly", 156, 4, 24)
ring("bee", 125, 5, 24)
ring("rabbit", 94, 6, 24)
ring("dragonflyfurnace", 50, 8, 22, make_sturdy)
ring("berrybush", 125, 6, 23)
ring("flower", 75, 5, 24)
local function pick_target_for(src, min_d, max_d, idx)
  local sx, _, sz = src.Transform:GetWorldPosition()
  local nt = #center_targets
  if nt == 0 then return nil end
  local min_sq, max_sq = min_d * min_d, max_d * max_d
  for step = 0, nt - 1 do
    local cand = center_targets[((idx * 13 + step) % nt) + 1]
    if cand and cand:IsValid() then
      local cx, _, cz = cand.Transform:GetWorldPosition()
      local dx, dz = cx - sx, cz - sz
      local dsq = dx * dx + dz * dz
      if dsq >= min_sq and dsq <= max_sq then return cand end
    end
  end
  return center_targets[(idx % nt) + 1]
end
for i, cat in ipairs(catapults) do
  if cat.AddBatteryPower then cat:AddBatteryPower(600) end
  cat:PushEvent("activewakeup", { doer = cat })
  local tgt = pick_target_for(cat, 7, 14.5, i)
  if tgt and cat.components.combat then
    cat.components.combat:SetTarget(tgt)
    if tgt.components.combat then tgt.components.combat:SetTarget(cat) end
  end
end
for i, et in ipairs(turrets) do
  local tgt = pick_target_for(et, 2, 14.5, i + 7)
  if tgt and et.components.combat then
    et.components.combat:SetTarget(tgt)
    if tgt.components.combat then tgt.components.combat:SetTarget(et) end
  end
end
rawset(_G, "_ds_perf_s1504", spawned)
rawset(_G, "_ds_perf_s1504_turrets", turrets)
rawset(_G, "_ds_perf_s1504_catapults", catapults)
print("DS_PERF_SPAWNED", #spawned, #turrets, #catapults, #center_targets, wx, 0, wz)
''').replace("\n", " ").strip()

# 1,060-entity cold/warm burst stress scene.
SCENE_1060 = (_SETUP_WORLD + r'''
math.randomseed(1337)
local wx,wy,wz = TheWorld.components.playerspawner:GetAnySpawnPoint()
math.randomseed(1337)
local spawned = {}
local function ring(prefab, n, r0, r1, fn)
  for i = 1, n do
    local a = (i / n) * math.pi * 2 + (i % 7) * 0.03
    local r = r0 + ((i * 37) % 100) / 100 * (r1 - r0)
    local e = SpawnPrefab(prefab)
    if e then
      e.Transform:SetPosition(wx + math.cos(a) * r, 0, wz + math.sin(a) * r)
      if e.entity then e.entity:SetCanSleep(false) end
      if e.components.health then e.components.health:SetInvincible(true) end
      if fn then fn(e) end
      spawned[#spawned + 1] = e
    end
  end
end
ring("pigman", 160, 6, 22)
ring("spider", 160, 6, 22)
ring("hound", 80, 7, 23)
ring("bee", 150, 5, 24)
ring("butterfly", 150, 4, 24)
ring("rabbit", 120, 8, 25)
ring("berrybush", 100, 5, 22)
ring("firepit", 60, 6, 20, function(e)
  if e.components.fueled then e.components.fueled:SetPercent(1) end
end)
ring("firesuppressor", 40, 8, 22, function(e)
  if e.components.machine and not e.components.machine:IsOn() then
    e.components.machine:TurnOn()
  end
end)
ring("spiderden", 40, 9, 24)
rawset(_G, "_ds_perf_s1060", spawned)
print("DS_PERF_SPAWNED", #spawned)
''').replace("\n", " ").strip()

# Check for the 1,504-entity scene. The first nine fields are numeric; the last
# field is the world phase.
CHECK_1504 = r'''
local list = rawget(_G, "_ds_perf_s1504") or {}
local turrets = rawget(_G, "_ds_perf_s1504_turrets") or {}
local cats = rawget(_G, "_ds_perf_s1504_catapults") or {}
local alive, fighting, missing = 0, 0, 0
for i = 1, #list do
  local e = list[i]
  if e and not e:IsValid() then missing = missing + 1 end
  if e and e:IsValid() then
    alive = alive + 1
    if e.components.combat and e.components.combat.target and
       e.components.combat.target:IsValid() then
      fighting = fighting + 1
    end
  end
end
local function combat_state(group)
  local targets, latest = 0, 0
  for _, e in ipairs(group) do
    local combat = e and e:IsValid() and e.components.combat
    if combat then
      if combat.target and combat.target:IsValid() then targets = targets + 1 end
      latest = math.max(latest, combat.laststartattacktime or 0)
    end
  end
  return targets, latest
end
local turret_targets, turret_time = combat_state(turrets)
local cat_targets, cat_time = combat_state(cats)
local powered, active = 0, 0
for _, e in ipairs(cats) do
  if e and e:IsValid() then
    if e.IsPowered and e:IsPowered() then powered = powered + 1 end
    if e.IsActiveMode and e:IsActiveMode() then active = active + 1 end
  end
end
print("DS_PERF_CHECK", alive, missing, fighting, turret_targets, turret_time,
      cat_targets, cat_time, powered, active,
      TheWorld and TheWorld.state and TheWorld.state.phase or "?")
'''.replace("\n", " ").strip()

# Check for the 1,060-entity burst scene.
CHECK_1060 = r'''
local missing, alive, lit, on, frozen = 0, 0, 0, 0, 0
for _, e in ipairs(rawget(_G, "_ds_perf_s1060") or {}) do
  if not e:IsValid() then missing = missing + 1 end
  if e:IsValid() then
    alive = alive + 1
    if e.prefab == "firepit" and e.components.burnable and
       e.components.burnable:IsBurning() then lit = lit + 1 end
    if e.prefab == "firesuppressor" and e.components.machine and
       e.components.machine:IsOn() then on = on + 1 end
    if e.components.freezable and e.components.freezable:IsFrozen() then
      frozen = frozen + 1
    end
  end
end
print("DS_PERF_CHECK", alive, missing, lit, on, frozen,
      TheWorld and TheWorld.state and TheWorld.state.phase or "?")
'''.replace("\n", " ").strip()

CLEAR_1504 = r'''
for _, e in ipairs(rawget(_G, "_ds_perf_s1504") or {}) do
  if e and e:IsValid() then e:Remove() end
end
rawset(_G, "_ds_perf_s1504", nil)
rawset(_G, "_ds_perf_s1504_turrets", nil)
rawset(_G, "_ds_perf_s1504_catapults", nil)
collectgarbage("collect")
print("DS_PERF_CLEARED")
'''.replace("\n", " ").strip()

CLEAR_1060 = r'''
for _, e in ipairs(rawget(_G, "_ds_perf_s1060") or {}) do
  if e and e:IsValid() then e:Remove() end
end
rawset(_G, "_ds_perf_s1060", nil)
collectgarbage("collect")
print("DS_PERF_CLEARED")
'''.replace("\n", " ").strip()

SCENES = {
    "1504": {"spawn": SCENE_1504, "check": CHECK_1504, "clear": CLEAR_1504, "expected": 1504},
    "1060": {"spawn": SCENE_1060, "check": CHECK_1060, "clear": CLEAR_1060, "expected": 1060},
}


def scene_scripts(name: str) -> dict:
    if name not in SCENES:
        raise ValueError(f"unknown scene {name!r}; expected one of {', '.join(SCENES)}")
    return SCENES[name]


MEASURE_START = r"""
local function now_ms()
  local w=rawget(_G,"walltime")
  if w then return w()*1000 end
  return os.clock()*1000
end
local M={frames={},ticks={},rec=false}
local cmp={}
function cmp:OnWallUpdate(dt)
  if not M.rec then return end
  local now=now_ms()
  if M.prev then
    M.frames[#M.frames+1]={dt*1000,now-M.prev,TheSim:GetTick()}
  end
  M.prev=now
end
local ent={wallupdatecomponents={[cmp]=true}}
function ent:GetComponentName() return "DS_PERF_MEASURE" end
WallUpdatingEnts[ent]=ent
M.ent=ent
M.start=now_ms()
M.cpu0=os.clock()
M.k0=TheSim:GetTick()
M.rec=true
local world=rawget(_G,"TheWorld")
if world and world.DoPeriodicTask then
  local interval=rawget(_G,"FRAMES") or (1/30)
  M.task=world:DoPeriodicTask(interval,function()
    if M.rec then M.ticks[#M.ticks+1]={TheSim:GetTick(),now_ms()} end
  end)
end
rawset(_G,"DS_PERF_MEASURE",M)
print("DS_PERF_MEASURE_START",M.k0)
""".replace("\n", " ").strip()

MEASURE_STOP = r"""
local M=rawget(_G,"DS_PERF_MEASURE")
if not M then
  print("DS_PERF_MEASURE_STOP_ERROR","missing measurement state")
  return
end
M.rec=false
if M.task then M.task:Cancel() M.task=nil end
if M.ent and WallUpdatingEnts then WallUpdatingEnts[M.ent]=nil end
local function now_ms()
  local w=rawget(_G,"walltime")
  if w then return w()*1000 end
  return os.clock()*1000
end
local function stats(arr)
  local n=#arr
  if n==0 then return {n=0,mean=0,p95=0,p99=0,max=0,over30=0,over100=0} end
  local sorted={}
  local sum=0
  local over30=0
  local over100=0
  for i=1,n do
    local v=arr[i]
    sorted[i]=v
    sum=sum+v
    if v>=30 then over30=over30+1 end
    if v>=100 then over100=over100+1 end
  end
  table.sort(sorted)
  local function pct(p)
    local idx=math.ceil(p*n)
    if idx<1 then idx=1 elseif idx>n then idx=n end
    return sorted[idx]
  end
  return {n=n,mean=sum/n,p95=pct(0.95),p99=pct(0.99),max=sorted[n],over30=over30,over100=over100}
end
local function put(prefix,st,parts)
  parts[#parts+1]=string.format(
    "%s_n=%d %s_mean_ms=%.6f %s_p95_ms=%.6f %s_p99_ms=%.6f %s_max_ms=%.6f %s_over_30ms=%d %s_over_100ms=%d",
    prefix,st.n,prefix,st.mean,prefix,st.p95,prefix,st.p99,prefix,st.max,prefix,st.over30,prefix,st.over100)
end
local dts={}
local walls={}
for i=1,#M.frames do
  local f=M.frames[i]
  dts[i]=f[1]
  walls[i]=f[2]
end
local tick_ints={}
for i=2,#M.ticks do
  tick_ints[#tick_ints+1]=M.ticks[i][2]-M.ticks[i-1][2]
end
local ds=stats(dts)
local ws=stats(walls)
local ts=stats(tick_ints)
local first=M.frames[1]
local last=M.frames[#M.frames]
local tick_delta=0
if first and last then tick_delta=last[3]-first[3] end
local dt_sum=0
for i=1,#dts do dt_sum=dt_sum+dts[i] end
local tps_dt_sum=0
for i=2,#dts do tps_dt_sum=tps_dt_sum+dts[i] end
local wall_s=(now_ms()-M.start)/1000
local cpu_s=os.clock()-M.cpu0
local server_tps=0
if tps_dt_sum>0 then server_tps=tick_delta/(tps_dt_sum/1000) end
local updates_per_s=0
if wall_s>0 then updates_per_s=ds.n/wall_s end
local ticks_per_s=0
if wall_s>0 then ticks_per_s=tick_delta/wall_s end
local cpu_ms_per_tick=0
if tick_delta>0 then cpu_ms_per_tick=cpu_s*1000/tick_delta end
local cpu_ms_per_update=0
if ds.n>0 then cpu_ms_per_update=cpu_s*1000/ds.n end
local parts={string.format(
  "frames=%d ticks=%d tick_delta=%d dt_sum_ms=%.6f wall_s=%.6f cpu_s=%.6f server_tps=%.6f updates_per_s=%.6f ticks_per_s=%.6f cpu_ms_per_tick=%.6f cpu_ms_per_update=%.6f",
  ds.n,#M.ticks,tick_delta,dt_sum,wall_s,cpu_s,server_tps,updates_per_s,ticks_per_s,cpu_ms_per_tick,cpu_ms_per_update)}
put("dt",ds,parts)
put("wall",ws,parts)
put("tick",ts,parts)
print("DS_PERF_MEASURE_STOP",table.concat(parts," "))
rawset(_G,"DS_PERF_MEASURE",nil)
""".replace("\n", " ").strip()


def parse_measure_payload(text: str, marker: str = "DS_PERF_MEASURE_STOP") -> dict:
    """Parse key=value metric tokens from a measurement stop line."""
    import re
    for line in reversed(text.splitlines()):
        if marker not in line or "RemoteCommandInput" in line:
            continue
        tail = line.split(marker, 1)[1].strip()
        values: dict = {}
        for token in tail.split():
            if "=" not in token:
                continue
            key, value = token.split("=", 1)
            try:
                values[key] = int(value) if re.fullmatch(r"-?\d+", value) else float(value)
            except ValueError:
                values[key] = value
        if values:
            return values
    return {}

def run_check(proc, script: str, scene: str,
              marker: str = "DS_PERF_CHECK", timeout: float = 30.0) -> dict:
    """Run a scene check script over the stdin console and parse its result."""
    if marker != "DS_PERF_CHECK":
        script = script.replace("DS_PERF_CHECK", marker, 1)
    proc.send_lua(script)
    if proc.logs.wait_any([marker + "\t"], timeout,
                          stop=lambda: not proc.alive()) is None:
        return {}
    return parse_check_line(proc.logs.joined(), scene, marker)


def parse_check_line(text: str, scene: str, marker: str = "DS_PERF_CHECK") -> dict:
    """Parse the last DS_PERF_CHECK line emitted by the scene check script."""
    for line in reversed(text.splitlines()):
        if marker not in line or "RemoteCommandInput" in line:
            continue
        tail = line.split(marker, 1)[1].strip()
        parts = tail.split()
        if scene == "1504":
            if len(parts) < 10:
                continue
            try:
                return {
                    "alive": int(parts[0]),
                    "missing": int(parts[1]),
                    "fighting": int(parts[2]),
                    "eyeturrets_with_target": int(parts[3]),
                    "eyeturrets_latest_cooldown": float(parts[4]),
                    "catapults_with_target": int(parts[5]),
                    "catapults_latest_cooldown": float(parts[6]),
                    "catapults_powered": int(parts[7]),
                    "catapults_active_mode": int(parts[8]),
                    "phase": parts[9],
                }
            except ValueError:
                continue
        if scene == "1060":
            if len(parts) < 6:
                continue
            try:
                return {
                    "alive": int(parts[0]),
                    "missing": int(parts[1]),
                    "lit": int(parts[2]),
                    "on": int(parts[3]),
                    "frozen": int(parts[4]),
                    "phase": parts[5],
                }
            except ValueError:
                continue
    return {}
