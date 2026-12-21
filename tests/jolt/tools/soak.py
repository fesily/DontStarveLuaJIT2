#!/usr/bin/env python3
"""Serial hosted Android Jolt soak; run from the repository root."""
import argparse
import ctypes
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time
import zipfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "android"))
import stress_ab as fixture

from event_matrix import SCENES, sha
from multi_bench import window
from work_metrics import parse_work
from life_metrics import parse_life

game = fixture.enter_game
scenes = fixture.stress_scenes
FAILURE = re.compile(r"\bJ\w+_ERROR\b|LUA ERROR|SCRIPT ERROR|DS_PERF_MEASURE_STOP_ERROR"
                     r"|invalid boat collision|stack traceback:|dst_soak\w*\.lua:\d+:"
                     r"|\[string [^\n]+attempt to", re.I)
WORLD_RESET = re.compile(r"\[instance_0\].*(?:Received world reset request|restart called on \(lua\) instance_0)")


def validate_guest_game(apk):
    # The hosted wrapper uses vtable offsets verified only for this arm64 game.
    name = "lib/arm64-v8a/libDontStarve.so"
    with zipfile.ZipFile(apk) as archive:
        if archive.namelist().count(name) != 1:
            raise ValueError("expected exactly one arm64 game library")
        with archive.open(name) as image:
            digest = hashlib.file_digest(image, "sha256").hexdigest()
    if digest != "72d5ef2ef13b5db14041f897858762f9d7e4d1c89c144e94fd370c3a3f71f478":
        raise ValueError(f"unverified DST guest ABI: {digest}")
    return digest


class TaskInfo(ctypes.Structure):
    _fields_ = [("virtual", ctypes.c_uint64), ("rss", ctypes.c_uint64),
                ("times", ctypes.c_uint64 * 4), ("prefix", ctypes.c_int32 * 9),
                ("threads", ctypes.c_int32), ("suffix", ctypes.c_int32 * 2)]


pidinfo = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True).proc_pidinfo
pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int]
pidinfo.restype = ctypes.c_int


def taskinfo(pid):
    info = TaskInfo()
    if pidinfo(pid, 4, 0, ctypes.byref(info), ctypes.sizeof(info)) != ctypes.sizeof(info):
        return {"rss_bytes": None, "threads": None, "errno": ctypes.get_errno()}
    return {"rss_bytes": info.rss, "threads": info.threads}


def guest_swap_stats(text, start_s, end_s):
    """Mac.apk flushes complete batches only. Keep intervals fully inside the window."""
    start, end = round(start_s * 1e6), round(end_s * 1e6)
    durations = []
    skipped = 0
    for count, raw, stamp in re.findall(
            r"\[frame-trace\] guest-swap n=(\d+) dt_us=([\d,]+) t_end=(\d+\.\d+)", text):
        values = raw.split(",")
        if len(values) != int(count) or not all(values):
            skipped += 1
            continue
        t = round(float(stamp) * 1e6)
        for dt in reversed(values):
            us = int(dt)
            if start <= t - us and t <= end:
                durations.append(us)
            t -= us
    durations.sort()
    n = len(durations)
    result = dict(samples=n, covered_s=sum(durations) / 1e6, skipped_batches=skipped)
    if n:
        for p in (50, 95, 99, 100):
            result[f"p{p}_ms"] = durations[(p * n - 1) // 100] / 1000
        for ms in (100, 250):
            result[f"over_{ms}ms"] = sum(us > ms * 1000 for us in durations)
    return result


class Observer:
    def __init__(self, output, proc):
        self.proc = proc
        self.start = time.monotonic()
        self.next_sample = 0
        self.phase = "startup"
        self.markers = []
        self.lines = []
        self.samples = (output / "samples.jsonl").open("x", buffering=1)
        self.log = (output / "game.log").open(errors="replace")

    def sample(self, label):
        t = time.monotonic() - self.start
        row = dict(elapsed_s=t, pid=self.proc.pid, phase=self.phase, label=label,
                   **taskinfo(self.proc.pid))
        print(json.dumps(row), file=self.samples)
        self.next_sample = t + 5
        return row

    def pump(self):
        while True:
            pos = self.log.tell()
            line = self.log.readline()
            if not line.endswith("\n"):
                self.log.seek(pos)
                break
            self.lines.append(line)
            if "RemoteCommandInput" not in line:
                m = re.search(r"\bSOAK_(\w+)\s+([^\n]+)", line)
                if m:
                    tag, fields = m.groups()
                    if tag == "PREFAB":
                        self.markers.append(dict(label=tag, fields=fields, line=len(self.lines)))
                        continue
                    if tag == "BEGIN":
                        self.phase = f"tick-window-{fields.split()[0]}"
                    row = dict(self.sample(tag), fields=fields, line=len(self.lines))
                    self.markers.append(row)
                    if tag != "CHURN" or int(fields.split()[0]) % 5 == 0:
                        print(f"{tag} {fields} rss={row['rss_bytes']} threads={row['threads']}", flush=True)
        if time.monotonic() - self.start >= self.next_sample and self.proc.poll() is None:
            self.sample("periodic")

    def wait(self, pattern, seconds, offset=0, reject_reset_after=None):
        rx = re.compile(pattern, re.M)
        deadline = time.monotonic() + seconds
        cursor = offset
        while True:
            self.pump()
            for index, line in enumerate(self.lines[cursor:], cursor):
                if reject_reset_after is not None and index >= reject_reset_after and WORLD_RESET.search(line):
                    raise RuntimeError(f"original measurement world reset: {line.strip()}")
                if "RemoteCommandInput" not in line and (match := rx.search(line)):
                    return match
            cursor = len(self.lines)
            if self.proc.poll() is not None:
                raise RuntimeError(f"runtime exited {self.proc.returncode} while waiting for {pattern}")
            if time.monotonic() >= deadline:
                raise TimeoutError(f"timed out at {self.phase} waiting for {pattern}")
            time.sleep(.15)

    def close(self):
        self.pump()
        self.samples.close()
        self.log.close()


def spawn_script(args, scene):
    setup = """
assert(TheWorld.ismastersim and ThePlayer and ThePlayer.HUD)
local player_x, _, player_z = ThePlayer.Transform:GetWorldPosition()
print("SOAK_SPAWN", player_x, player_z)
"""
    if args.protect_player:
        setup += """
local health = assert(ThePlayer.components.health)
health:SetInvincible(true)
assert(health:IsInvincible() and not health:IsDead())
print("SOAK_INVINCIBLE", true)
"""
    return (setup + fixture.scene_spawn(scene, args.fixed_spawn, at_player=args.fixed_spawn is None)
            + """
local x, _, z = ThePlayer.Transform:GetWorldPosition()
print("SOAK_PLAYER", x, z)
rawset(_G, "_ds_soak_center", {wx, wz})
dofile("dst_soak.lua")
""")


def stage(args, root):
    fixture.stage_world(args, root, False)
    scene = scenes.scene_scripts("1504")
    game.stage_lua(root, "dst_soak_spawn.lua", spawn_script(args, scene))
    if args.runtime_smoke:
        staged = game.stage_lua(root, "dst_soak.lua", f"""
local world = assert(TheWorld)
local start = TheSim:GetTick()
world:DoTaskInTime({args.warmup} * FRAMES, function()
    assert(TheWorld == world and ThePlayer)
    assert(rawget(_G, "DST_BULLET_MEASURE") == nil)
    local entities = assert(rawget(_G, "_ds_perf_s1504"))
    assert(#entities == 1504)
    for _, e in ipairs(entities) do assert(e:IsValid() or e.prefab == "butterfly") end
    print("SOAK_RUNTIME_READY", TheSim:GetTick() - start, #entities)
end)
""")
        game.stage_lua(root, "dst_soak_churn.lua", (HERE / "soak_churn.lua").read_text())
        return sha(Path(staged))
    replacements = {
        "PROTECT": "true" if args.protect_player else "false",
        "PHASES": str(args.ticks // args.span), "SPAN": str(args.span),
        "WARMUP_TICKS": str(args.warmup),
        "SCENE_CHECK": scene["check"], "MEASURE_START": scenes.MEASURE_START,
        "MEASURE_STOP": scenes.MEASURE_STOP,
    }
    content = (HERE / "soak.lua").read_text()
    if args.external_wall:
        from multi_overlay import replace
        content = replace(content, "    DST_BULLET_MEASURE(true)\n", "")
        content = replace(content, "    DST_BULLET_MEASURE(false)\n", "")
        replacements.update(MEASURE_START="", MEASURE_STOP="")
        content = 'assert(rawget(_G, "DST_BULLET_MEASURE") == nil)\n' + content
    if args.life_probe:
        content = (HERE / "life_probe.lua").read_text() + "\n" + content
    if args.awake_rocks:
        content = (HERE / "awake_rocks.lua").read_text() + "\n" + content
    replacements["LIFE_START"] = "life_snapshot(0)" if args.life_probe else ""
    replacements["LIFE_REPORT"] = "life_snapshot(i)" if args.life_probe else ""
    if args.frame_probe:
        content = (HERE / "frame_probe.lua").read_text() + "\n" + content
    replacements["WORK_REPORT"] = "work_report(i)" if args.work_clock else ""
    if args.work_clock:
        content = content.replace("-- SOAK_WORK_PROBE", (HERE / "work_probe.lua").read_text())
    replacements["FRAME_START"] = "frame_start()" if args.frame_probe else ""
    replacements["FRAME_STOP"] = "frame_stop(i)" if args.frame_probe else ""
    for key, value in replacements.items():
        content = content.replace(f"SOAK_{key}", value)
    staged = game.stage_lua(root, "dst_soak.lua", content)
    game.stage_lua(root, "dst_soak_churn.lua", (HERE / "soak_churn.lua").read_text())
    return sha(Path(staged))


def drive(obs, log_path, offset=0):
    # The console bootstrap is process-wide; gameplay milestones must be new.
    boot = "".join(line for line in obs.lines[:offset] if any(
        marker in line for marker in ("console vtable hook installed",
                                      "console PLT hook installed", "started 'StreamInput'")))
    old_wait, old_read = game.wait_for, game.read_log

    def read(_path):
        obs.pump()
        return boot + "".join(obs.lines[offset:])

    def wait(_path, pattern, timeout):
        if re.search(pattern, boot):
            return read(_path)
        try:
            obs.wait(pattern, timeout, offset)
            return read(_path)
        except TimeoutError:
            return None

    game.wait_for, game.read_log = wait, read
    try:
        return game.drive_to_gameplay(obs.proc, log_path, 60, 90)
    finally:
        game.wait_for, game.read_log = old_wait, old_read


def rehost(obs, args, result):
    obs.phase = "world-rehost"
    text = "".join(obs.lines)
    contexts = set(re.findall(r"^JCTX (\d+) JWORLD_WINDOW ", text, re.M))
    old, = contexts
    offset = len(obs.lines)
    game.send_console_line(obs.proc, 'print("SOAK_RESTART",TheSim:GetTick()); DoRestart(false)')
    destroyed = obs.wait(rf"^JCTX {old} JDESTROY (\S+ \d+ \d+)", 45, offset)
    result["rehost_old_destroy"] = dict(context=old, fields=destroyed[1])
    result["rehost_screen"] = drive(obs, args.output / "game.log", offset)
    assert result["rehost_screen"] == "HUD"
    replayed = obs.wait(rf"DS_WORLD_REPLAYED\s+{args.session}\b", 5, offset)
    assert replayed
    new_worlds = re.findall(r"^JCTX (\d+) JFIRST (\S+ \d+ \d+)", "".join(obs.lines[offset:]), re.M)
    assert new_worlds and all(ctx != old for ctx, _ in new_worlds)
    result["rehost_new_stepping_contexts"] = new_worlds
    game.send_console_line(obs.proc,
                           'TheWorld:DoTaskInTime(30*FRAMES,function() '
                           'print("SOAK_REHOST_ALIVE",TheSim:GetTick(),ThePlayer~=nil) end)')
    obs.wait(r"SOAK_REHOST_ALIVE\s+\d+\s+true\b", 10, offset)
    result["world_rehost_complete"] = True


def frame_times(chunk, phase, ticks, wall_s):
    zones = {}
    for line in chunk.splitlines():
        if ": JFRAME\t" not in line:
            continue
        index, name, count, seconds = line.split(": JFRAME\t", 1)[1].split()
        if int(index) != phase or name in zones or not 0 <= float(seconds) <= wall_s:
            raise ValueError(f"bad frame record: {line}")
        zones[name] = dict(calls=int(count), ms_per_tick=float(seconds) * 1000 / ticks)
    elapsed = zones.pop("elapsed")
    if elapsed["calls"] or abs(elapsed["ms_per_tick"] * ticks / 1000 - wall_s) > 0.1:
        raise ValueError("frame zone ordering or clock mismatch")
    expected = {"Scheduler", "UpdateRest", "SG", "Brain", "RunStaticScheduler",
                "DrainRPCQueue", "FrontEnd", "Emitter", "UpdateLooper_PostUpdate"}
    if set(zones) != expected or any(z["calls"] <= 0 for z in zones.values()):
        raise ValueError("missing or inactive frame zone")
    for name in ("Scheduler", "UpdateRest", "SG", "Brain"):
        if zones[name]["calls"] != ticks:
            raise ValueError(f"incomplete {name}: {zones[name]['calls']}/{ticks}")
    covered = sum(z["ms_per_tick"] for z in zones.values())
    if covered > elapsed["ms_per_tick"]:
        raise ValueError("overlapping frame zones")
    return dict(zones=zones, covered_ms_per_tick=covered, elapsed_ms_per_tick=elapsed["ms_per_tick"])


def analyze(obs, result, args):
    text = "".join(obs.lines)
    result["anomalies"] = [line.rstrip() for line in obs.lines
                           if "RemoteCommandInput" not in line and FAILURE.search(line)]
    result["world_lifecycles"] = [line.rstrip() for line in obs.lines
                                  if re.search(r"^JCTX \d+ (?:JNEW|JDESTROY|JFIRST) ", line)]
    result["bounds_diagnostics"] = [line.rstrip() for line in obs.lines
                                    if re.search(r"^(?:JCTX \d+ )?JBOUNDS(?:_\w+)? ", line)]
    prefabs = {}
    for marker in obs.markers:
        if marker["label"] == "PREFAB":
            phase, prefab, initial, missing = marker["fields"].split()
            entries = prefabs.setdefault(int(phase), {})
            if prefab in entries:
                result["anomalies"].append(f"duplicate prefab count: phase={phase} prefab={prefab}")
            entries[prefab] = dict(initial=int(initial), missing=int(missing))
    result["prefab_checks"] = prefabs
    begin = [m for m in obs.markers if m["label"] == "BEGIN"]
    end = [m for m in obs.markers if m["label"] == "END"]
    result["check_spawn_and_warmup"] = [
        scenes.parse_check_line(line[line.index("DS_PERF_CHECK"):].strip(), "1504")
        for line in obs.lines[:begin[0]["line"] if begin else len(obs.lines)]
        if "DS_PERF_CHECK" in line and "RemoteCommandInput" not in line]
    result["windows"] = []
    for a, b in zip(begin, end):
        i, tick0, offset0 = map(int, a["fields"].split())
        j, tick1, offset1 = map(int, b["fields"].split())
        chunk = "".join(obs.lines[a["line"]:b["line"]])
        row = dict(phase=i, tick_start=tick0, tick_end=tick1, progress=tick1 - tick0,
                   observed_wall_s=b["elapsed_s"] - a["elapsed_s"], start=a, end=b)
        result["windows"].append(row)
        row["check"] = fixture.parse_check(chunk, "1504", "DS_PERF_CHECK")
        try:
            row["wall_tps"] = row["progress"] / row["observed_wall_s"]
            assert i == j and offset0 == (i - 1) * args.span and offset1 == i * args.span
            if args.external_wall:
                assert i == len(result["windows"]) and tick1 - tick0 == args.span
                assert row["observed_wall_s"] > 0 and a["line"] < b["line"]
                assert not fixture.parse_bullet_metric_lines(chunk)
            else:
                row["metrics"] = metrics = scenes.parse_measure_payload(chunk)
                assert len(fixture.parse_bullet_metric_lines(chunk)) == 1
                native = fixture.derive_bullet_metrics(fixture.parse_bullet_metric_lines(chunk),
                                                      0, 0, metrics["wall_s"], "stock")
                row["physics"] = native
            if args.life_probe:
                row["life"] = parse_life(chunk, i)
            if args.frame_probe:
                row["frame"] = frame_times(chunk, i, args.span, native["native_wall_s"])
            if args.work_clock:
                row["work"] = parse_work(chunk, i, args.span, row["frame"])
            if args.external_wall:
                assert all(not v["missing"] or k == "butterfly" for k, v in prefabs[i].items())
            elif args.arm == "jolt":
                row["jolt"] = window(chunk, native, sparse=True)
            else:
                assert "JCTX " not in chunk and native["world_manifolds"] > 0, "not stock"
            counts = prefabs[i]
            assert {k: v["initial"] for k, v in counts.items()} == {
                k: v["initial"] for k, v in prefabs[-1].items()}
            assert sum(v["initial"] for v in counts.values()) == 1504
            assert all(0 <= v["missing"] <= v["initial"] for v in counts.values())
            assert sum(v["missing"] for v in counts.values()) == row["check"]["missing"]
            assert row["check"]["alive"] + row["check"]["missing"] == 1504
            row["prefabs"] = counts
        except Exception as e:
            row["validation_error"] = repr(e)
    result["measurement_complete"] = (
        len(begin) == len(end) == args.ticks // args.span
        and any(m["label"] == "COMPLETE" and m["fields"].strip() == str(args.ticks) for m in obs.markers))
    rows = result["windows"]
    contexts = {row.get("jolt", {}).get("context") for row in rows}
    result["validated_measurement"] = (
        result["measurement_complete"] and (args.external_wall or args.arm == "stock"
                                             or (None not in contexts and len(contexts) == 1))
        and all(a["tick_end"] == b["tick_start"] for a, b in zip(rows, rows[1:]))
        and all("validation_error" not in row for row in rows)
        and [r.get("alive") for r in result["check_spawn_and_warmup"]] == [1504, 1504]
        and not result["anomalies"])
    result["validated_windows"] = (result["validated_measurement"]
                                   and all(row["check"].get("alive") == 1504 for row in rows))
    if begin and end:
        result["elapsed_window_s"] = end[-1]["elapsed_s"] - begin[0]["elapsed_s"]
        if result.get("frame_trace"):
            origin = result["observer_start_monotonic_s"]
            result["guest_swap"] = guest_swap_stats(
                text, origin + begin[0]["elapsed_s"], origin + end[-1]["elapsed_s"])
    if args.external_wall:
        result["validated_measurement"] = bool(
            result["validated_measurement"] and not result.get("error") and result.get("vm_report")
            and result.get("host_mapped") == (args.arm == "jolt")
            and (not args.protect_player or re.search(r"SOAK_INVINCIBLE\s+true\b", text))
            and (not args.awake_rocks or result.get("awake_rock_guid")))
        result["validated_windows"] &= result["validated_measurement"]
        if result["validated_measurement"]:
            result["external_wall_tps"] = args.ticks / result["elapsed_window_s"]
    result["markers"] = obs.markers
    result["log_sha256"] = sha(args.output / "game.log")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("output", type=Path)
    p.add_argument("--android-root", type=Path, default=Path(game.DEFAULT_ROOT),
                   help="warm Android template copied to the run directory")
    p.add_argument("--ticks", type=int, default=18000)
    p.add_argument("--span", type=int, default=3000)
    p.add_argument("--timeout", type=float, default=1200)
    p.add_argument("--no-wake", action="store_true")
    p.add_argument("--rehost", action="store_true", help="restart and rehost after churn in the same PID")
    p.add_argument("--arm", choices=("jolt", "stock", "builtin"), default="jolt")
    p.add_argument("--adaptive-gc", action="store_true", help="experimental 30 FPS GC scheduling")
    p.add_argument("--frame-trace", action="store_true", help="record Mac.apk presentation intervals")
    p.add_argument("--module", type=Path, help="explicit, hash-bound Android stock/Jolt guest module")
    hosts = p.add_mutually_exclusive_group()
    hosts.add_argument("--host", type=Path, help="non-recording Jolt dylib embedded in --module")
    hosts.add_argument("--flight-host", type=Path, help="diagnostic Jolt dylib, record into the run directory")
    p.add_argument("--protect-player", action="store_true", help="prevent player death during long runs")
    p.add_argument("--legacy-origin", action="store_true", help="replay the old offscreen fixed scene")
    p.add_argument("--measurement-only", action="store_true", help="skip post-measurement churn")
    p.add_argument("--runtime-smoke", action="store_true", help="windowless Jolt startup and object churn only")
    p.add_argument("--external-wall", action="store_true", help="time tick markers outside uninstrumented guests")
    p.add_argument("--frame-probe", action="store_true", help="diagnostic Lua Update phase wall times")
    p.add_argument("--life-probe", action="store_true", help="entity and projectile lifecycle diagnostics")
    p.add_argument("--awake-rocks", action="store_true", help="experiment: disable entity sleep for catapult shots")
    p.add_argument("--work-clock", type=Path, help="second-level diagnostic with embedded thread clock dylib")
    args = p.parse_args()
    if args.arm == "builtin" and (args.module or not args.external_wall):
        p.error("builtin requires --external-wall and no --module")
    if args.external_wall and (not args.measurement_only or (not args.module and args.arm != "builtin") or args.runtime_smoke
                               or args.frame_probe or args.life_probe or args.work_clock or args.flight_host
                               or (args.arm == "jolt" and not args.host)):
        p.error("--external-wall requires --measurement-only, explicit module/host and no probes")
    if args.runtime_smoke and (not args.module or not args.host or args.arm != "jolt" or args.measurement_only
                               or args.rehost or args.protect_player or args.awake_rocks or args.life_probe
                               or args.frame_probe or args.work_clock):
        p.error("--runtime-smoke requires --module and --host without measurement or probe options")
    if args.awake_rocks and (not args.measurement_only or args.flight_host):
        p.error("--awake-rocks requires --measurement-only without flight recording")
    if args.work_clock:
        args.work_clock = args.work_clock.resolve(strict=True)
        args.frame_probe = True
    if args.life_probe and (args.frame_probe or args.flight_host or not args.measurement_only):
        p.error("--life-probe requires --measurement-only without frame/work/flight probes")
    if args.frame_probe and (not args.measurement_only or args.flight_host):
        p.error("--frame-probe requires --measurement-only without flight recording")
    if args.span <= 0 or args.ticks <= 0 or args.ticks % args.span or args.timeout <= 0:
        p.error("ticks must be a positive multiple of span; timeout must be positive")
    snapshot, spawn, args.warmup, _ = SCENES["1504"]
    args.fixed_spawn = tuple(map(float, spawn.split(","))) if args.legacy_origin or args.runtime_smoke else None
    if args.fixed_spawn is None:
        args.protect_player = True
    args.snapshot = Path("builds/fixture-v2") / snapshot
    args.snapshot_sha256 = sha(args.snapshot)
    args.seed = 123456
    if args.arm == "stock" and not args.module:
        p.error("stock requires --module")
    if args.rehost and (args.arm != "jolt" or args.measurement_only):
        p.error("--rehost requires Jolt and post-measurement churn")
    module = None if args.arm == "builtin" else (
        args.module or Path("builds/jolt-force-mod-v1/libbullet282_stock.so")).resolve(strict=True)
    if args.work_clock and os.fsencode(args.work_clock) not in module.read_bytes():
        p.error("thread clock not embedded in guest")
    if (args.host or args.flight_host) and (args.arm != "jolt" or not args.module):
        p.error("explicit host requires a matching Jolt --module")
    host = None if args.arm == "builtin" else (
        args.host or args.flight_host or Path("builds/jolt-force-v1/libdj_backend.dylib")).resolve(strict=True)
    if args.arm == "jolt":
        assert os.fsencode(host) in module.read_bytes()
        if args.runtime_smoke and b"DST_BULLET_MEASURE" in module.read_bytes():
            p.error("runtime smoke requires a windowless guest")
    elif args.arm == "stock":
        assert os.fsencode(host) not in module.read_bytes() and b"JTAKE_ERROR" not in module.read_bytes()
    if args.external_wall and module:
        image = module.read_bytes()
        if any(tag in image for tag in (b"DST_BULLET_MEASURE", b"JRUNTIME ", b"JQUERY ")):
            p.error("external timing requires an uninstrumented runtime module")
        if (b"JTAKE_ERROR" in image) != (args.arm == "jolt"):
            p.error("wrong runtime module for arm")
    apk, base, runtime = (Path(os.path.expanduser(x)).resolve(strict=True) for x in
                          (game.DEFAULT_APK, args.android_root, game.DEFAULT_RUNTIME))
    args.output = args.output.resolve()
    if args.output.is_relative_to(base):
        p.error("output must be outside the Android template")
    args.output.mkdir()
    root = args.output / "android"
    result = dict(ticks_requested=args.ticks, phase_ticks=args.span, timeout_s=args.timeout,
                  arm=args.arm, command=sys.argv, cwd=os.getcwd(), module=str(module) if module else None, android_root=str(base),
                  adaptive_gc=args.adaptive_gc, frame_trace=args.frame_trace,
                  host=str(host) if args.arm == "jolt" else None,
                  module_sha256=fixture.validate_arm64_elf(module) if module else None,
                  host_sha256=sha(host) if args.arm == "jolt" else None,
                  snapshot_sha256=args.snapshot_sha256, runtime_sha256=sha(runtime),
                  scene="1504", fixed_spawn=args.fixed_spawn, world_seed=args.seed,
                  scene_origin="fixed" if args.fixed_spawn else "player", protect_player=args.protect_player,
                  git_head=subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip())
    if args.runtime_smoke:
        result.update(runtime_smoke=True, ticks_requested=0, phase_ticks=0)
    if args.external_wall:
        result.update(external_wall=True, observer_poll_s=.15, driver_sha256=sha(Path(__file__)),
                      warmup_ticks=args.warmup,
                      git_status=subprocess.check_output(["git", "status", "--short"], text=True))
    args.session = re.search(rb'\bsession_identifier="([A-F0-9]{16})"',
                             args.snapshot.read_bytes())[1].decode()
    with apk.open("rb") as f:
        result["apk_sha256"] = hashlib.file_digest(f, "sha256").hexdigest()
    result["game_elf_sha256"] = validate_guest_game(apk)
    started = time.monotonic()
    proc = obs = wake = log = None
    lock = root_locker = None
    try:
        # All persistent writes and logs belong to this run, never to the source Android root.
        root_locker = (args.output.parent / ".jolt-soak.lock").open("a")
        fcntl.flock(root_locker, fcntl.LOCK_EX | fcntl.LOCK_NB)
        lock = root_locker
        if subprocess.run(["pgrep", "-x", "macapk-runtime"], capture_output=True).returncode != 1:
            raise RuntimeError("existing macapk-runtime; no process touched")
        subprocess.run(["cp", "-cR", str(base), str(root)], check=True)
        result["soak_script_sha256"] = stage(args, root)
        result["frame_probe"] = args.frame_probe
        result["life_probe"] = args.life_probe
        result["awake_rocks"] = args.awake_rocks
        if args.work_clock:
            result["work_clock_sha256"] = sha(args.work_clock)
        fixture_plugin = game.build_fixture_plugin(args.output, world_seed=args.seed, adaptive_gc=args.adaptive_gc)
        if not Path(game.DEFAULT_LOADER).is_file():
            raise RuntimeError(f"Android SDK loader not found: {game.DEFAULT_LOADER}")
        result["fixture_preload_sha256"] = sha(Path(fixture_plugin))
        env = game.sdk_runtime_env(game.DEFAULT_LOADER, [fixture_plugin] + ([module] if module else []))
        if args.frame_trace:
            env["MACAPK_FRAME_TRACE"] = "1"
        env["ORCA_BACKGROUND_LAUNCH"] = "1"
        if args.flight_host:
            env["DJ_FLIGHT_PREFIX"] = str(args.output / "flight")
        if not args.no_wake:
            wake = subprocess.Popen(["caffeinate", "-diu"], stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL)
            time.sleep(2)
        log = (args.output / "game.log").open("xb")
        launch = [str(runtime), "--apk", str(apk), "--android-root", str(root)]
        result["runtime_command"] = launch
        proc = subprocess.Popen(launch, stdin=subprocess.PIPE, stdout=log,
                                stderr=subprocess.STDOUT, env=env)
        result["pid"] = proc.pid
        obs = Observer(args.output, proc)
        if args.frame_trace:
            result["observer_start_monotonic_s"] = obs.start
        if module:
            obs.wait(r"\[bullet-full-replace\] installed profile=", 25)
        obs.wait(r"\[android-fixture\] world seed hooked", 10)
        result["screen"] = drive(obs, args.output / "game.log")
        obs.pump()
        text = "".join(obs.lines)
        assert result["screen"] == "HUD"
        if args.flight_host and ("JFLIGHT_OPEN " not in text or "JFLIGHT_ERROR" in text):
            raise RuntimeError("missing or failed flight recorder")
        receipts = [f"DS_WORLD_REPLAYED\t{args.session}"]
        if module:
            receipts.extend(["installed profile=stock ", "world vtable predict slot is module code"])
        elif "[bullet-full-replace]" in text:
            raise RuntimeError("unexpected Bullet replacement")
        if args.adaptive_gc:
            receipts.append("GC_SLICE ")
        if not args.runtime_smoke and not args.external_wall:
            receipts.extend(["stepSimulation hit", "predictUnconstraintMotion hit"])
        for marker in receipts:
            if marker not in text:
                raise RuntimeError(f"missing fixture receipt: {marker}")
        obs.phase = "spawn-warmup"
        game.send_console_line(proc, 'dofile("dst_soak_spawn.lua")')
        obs.wait(r"DS_PERF_SPAWNED\s+1504\b", 120)
        pair = r"\s+(\S+)\s+(\S+)"
        player = obs.wait("SOAK_PLAYER" + pair, 5)
        active = obs.wait(rf"DS_WORLD_ACTIVE\s+{args.session}\s+{args.seed}" + pair, 5)
        result["player_spawn"] = tuple(map(float, obs.wait("SOAK_SPAWN" + pair, 5).groups()))
        result["player_at_scene"] = tuple(map(float, player.groups()))
        result["scene_center"] = tuple(map(float, active.groups()))
        if (not all(map(math.isfinite, result["scene_center"]))
                or result["scene_center"] != (args.fixed_spawn or result["player_at_scene"])):
            raise RuntimeError("unexpected stress scene center")
        if args.runtime_smoke:
            obs.wait(rf"SOAK_RUNTIME_READY\s+{args.warmup}\s+1504\b", 60)
            result["runtime_ready"] = True
        else:
            vm = obs.wait(rf"SOAK_WARMUP\s+{args.warmup}\s+(Lua 5\.1)\s+(function)\s+"
                          r"(table)\s+(LuaJIT 2\.1\.ROLLING)\s+(false)\b", 60)
            result["vm_report"] = list(vm.groups())
        if args.awake_rocks:
            warmup = next(m["line"] for m in obs.markers if m["label"] == "WARMUP")
            shot = re.search(r": JAWAKE_ROCK\t(\d+)\b", "".join(obs.lines[:warmup]))
            if not shot:
                raise RuntimeError("no awake catapult launch during warmup")
            result["awake_rock_guid"] = int(shot[1])
        if args.work_clock:
            obs.wait(r"DS_PERF_MEASURE_START\s+\d+", 10)
        # Record native text mappings before possible failure; no debugger is attached.
        with (args.output / "mapped-text-files.txt").open("x") as maps:
            result["lsof_exit_code"] = subprocess.run(
                ["lsof", "-a", "-p", str(proc.pid), "-d", "txt", "-Fn"], stdout=maps,
                stderr=subprocess.STDOUT, check=False).returncode
        mapped = (args.output / "mapped-text-files.txt").read_text(errors="replace")
        if args.work_clock:
            assert str(args.work_clock) in mapped, "thread clock mapping mismatch"
        result["host_mapped"] = bool(host and str(host) in mapped)
        if not module and any(name in mapped for name in ("libbullet282", "libdj_backend")):
            raise RuntimeError("unexpected replacement module mapped")
        assert result["host_mapped"] == (args.arm == "jolt"), "host mapping mismatch"
        if not args.runtime_smoke:
            began_at = next(m["line"] - 1 for m in obs.markers if m["label"] == "WARMUP")
            obs.wait(rf"SOAK_COMPLETE\s+{args.ticks}\b", args.timeout, reject_reset_after=began_at)
        if not args.measurement_only:
            obs.phase = "object-churn"
            game.send_console_line(proc, 'dofile("dst_soak_churn.lua")')
            done = obs.wait(r"SOAK_CHURN_DONE\s+960\s+960\s+([1-9]\d*)", 90)
            result["game_churn_complete"] = True
            result["churn_callbacks"] = int(done[1])
        if args.rehost:
            rehost(obs, args, result)
        obs.phase = "shutdown"
        game.send_console_line(proc, 'print("SOAK_QUIT",type(c_shutdown)); c_shutdown(false)')
        try:
            proc.wait(timeout=20)
            result["shutdown"] = "game-requested"
        except subprocess.TimeoutExpired:
            result["shutdown"] = "game-quit-timeout"
    except Exception as e:
        result["error"] = f"{type(e).__name__}: {e}"
        print(result["error"], file=sys.stderr)
    except KeyboardInterrupt:
        result["error"] = "KeyboardInterrupt: controller interrupted"
        print(result["error"], file=sys.stderr)
    finally:
        if proc:
            if proc.poll() is None:
                result["controller_sent_signal"] = signal.SIGKILL.name
                proc.kill()
            result["process_exit_code"] = proc.wait(timeout=10)
            result["normal_process_exit"] = (result.get("shutdown") == "game-requested"
                                             and proc.returncode == 0)
            proc.stdin.close()
        if log:
            log.close()
        if wake:
            wake.terminate()
            wake.wait(timeout=5)
        if obs:
            obs.close()
            if args.runtime_smoke:
                result["anomalies"] = [line.rstrip() for line in obs.lines
                                       if "RemoteCommandInput" not in line and FAILURE.search(line)]
                result["log_sha256"] = sha(args.output / "game.log")
                result["runtime_smoke_passed"] = bool(
                    result.get("runtime_ready") and result.get("host_mapped") and result.get("game_churn_complete")
                    and not result["anomalies"] and not result.get("error"))
            else:
                analyze(obs, result, args)
        if lock:
            fcntl.flock(lock, fcntl.LOCK_UN)
        if root_locker:
            root_locker.close()
        result["total_wall_s"] = time.monotonic() - started
        inputs = [(args.snapshot, "snapshot_sha256")]
        if module:
            inputs.append((module, "module_sha256"))
        if args.work_clock and "work_clock_sha256" in result:
            inputs.append((args.work_clock, "work_clock_sha256"))
        if args.arm == "jolt":
            inputs.append((host, "host_sha256"))
        result["inputs_unchanged"] = all(sha(path) == result[key] for path, key in inputs)
        (args.output / "summary.json").write_text(json.dumps(result, indent=2) + "\n")
    required = ["runtime_smoke_passed" if args.runtime_smoke else "validated_windows",
                "normal_process_exit", "inputs_unchanged"]
    if not args.measurement_only:
        required.append("game_churn_complete")
    if args.rehost:
        required.append("world_rehost_complete")
    return 0 if all(result.get(k) for k in required) else 1


if __name__ == "__main__":
    sys.exit(main())
