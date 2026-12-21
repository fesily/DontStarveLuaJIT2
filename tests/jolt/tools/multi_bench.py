"""Run or validate two counterbalanced pairs per scene with the Android fixture."""
import argparse
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import sys

from event_matrix import SCENES, check, launcher, sha

METRICS = ("step_us_per_substep", "server_tps", "cpu_ms_per_tick", "wall_s")


def window(text, row, sparse=False, control=False, ablation=None, blocks=None):
    check(not re.search(r"\bJ\w+_ERROR\b|LUA ERROR|invalid boat collision|"
                        r"\b(?:JFLEET|JTERRAIN|JTAKE)\b", text), "diagnostics or errors")
    check(control == ("DS_CONTACT_REGISTERED" in text), "control mismatch")
    records = re.findall(r"^JCTX (\d+) (\w+) (.+)$", text, re.M)
    selected, = [key for key, tag, _ in records if tag == "JWORLD_WINDOW"]
    stream = [(tag, args) for key, tag, args in records if key == selected]
    tags = [tag for tag, _ in stream]
    start, end = tags.index("JWORLD_WINDOW"), tags.index("JWINDOW_END")
    check(tags.count("JWINDOW_END") == 1 and start < end, "window order")

    def fields(name):
        payload, = [args for tag, args in stream[start:end+1] if tag == name]
        return map(int, payload.split())

    calls, steps, epoch, before = fields("JWORLD_WINDOW")
    final_calls, final_steps = fields("JWINDOW_END")
    budget, single, parallel, delivered = fields("JEVENTS")
    peak, = fields("JPEAK")
    done, = fields("JLIVE_DONE")
    check(budget == (blocks[0] if blocks else 4 if ablation else 0) and epoch == steps and final_steps == done == single + parallel and
          final_calls - calls == row["step_calls"] and final_steps - steps == row["substeps"] and
          delivered >= before and row["world_manifolds"] == 0, "window coverage")
    sent = delivered - before
    info = dict(context=selected, notifications=sent, peak_since_creation=peak)
    if "JFORCE" in tags[start:end]:
        forces, = fields("JFORCE")
        check(0 <= forces <= 8191 * row["substeps"], "force coverage")
        info["force_commands"] = forces
    check(bool(ablation) == ("JABL" in tags), "wrong profile mode")
    check(bool(blocks) == ("JBLOCK" in tags), "wrong block mode")
    if ablation or blocks:
        check((not single if budget == 4 else not parallel) and not sparse and not control and
              "JSPARSE" not in tags, "fixed budget only")
        if blocks:
            payloads = [args for tag, args in stream[start:end+1] if tag == "JBLOCK"]
            info.update(budget=budget, blocks=parse_blocks(payloads, blocks[1], budget, row, sent))
            return info
        profile, = [payload for tag, payload in stream[start:end+1] if tag == "JABL"]
        info.update(parse_profile(profile, ablation, row["substeps"], sent))
        return info
    check(sparse == ("JSPARSE" in tags), "wrong event mode")
    if sparse:
        points, = fields("JSPARSE")
        check(points > 0 and points >= sent, "physical points")
        info.update(physical_points=points, filtered_percent=100 * (1 - sent / points))
    if not sparse or control:
        check(peak > 0 and sent > 0, "no notifications")
    if control:
        registered, = re.findall(r"DS_CONTACT_REGISTERED\s+(\d+)", text)
        calls, = re.findall(r"DS_CONTACT_CALLS\s+(\d+)", text)
        check(int(registered) == 64 and int(calls) > 0, "Lua control")
        info.update(registered=int(registered), lua_calls=int(calls))
    return info


def parse_profile(profile, ablation, steps, sent):
    mode, n, contacts, caller, w1, w2, w3, *times = profile.split()
    points = list(map(int, (caller, w1, w2, w3)))
    emitted = int(contacts)
    check(mode == ablation and len(mode) == 1 and mode in "ABCDEF" and int(n) == steps > 0, "mode/steps")
    check((sum(points) == 0) == (mode == "F") and 0 <= sent <= emitted <= sum(points), "points")
    if mode in "ABE":
        check(emitted == sum(points), "missing output")
    if mode in "CF":
        check(not emitted, "unexpected collection")
    if mode in "AD":
        check(sent == emitted, "missing dispatch")
    if mode in "BCF":
        check(not sent, "unexpected dispatch")
    names = ("update", "gather", "extract", "merge", "sort", "pack", "dispatch")
    stages = {k: float(t) / int(n) for k, t in zip(names, times, strict=True)}
    check(all(0 <= v < float("inf") for v in stages.values()) and
          stages["sort"] <= stages["merge"] and stages["update"] > 0, "stage timing")
    return dict(mode=mode, points_by_thread=points, emitted=emitted, us_per_step=stages)


def parse_blocks(payloads, order, budget, row, sent):
    result = []
    cumulative = 0
    for i, (payload, mode) in enumerate(zip(payloads, order, strict=True), 1):
        calls, ns, count, profile = payload.split(maxsplit=3)
        n = int(profile.split()[1])
        block = parse_profile(profile, mode, n, int(count))
        cumulative += n
        check(int(ns) > 0 and int(calls) > 0 and min(block["points_by_thread"]) >= 0 and
              (budget == 4 or not any(block["points_by_thread"][1:])), "block counters")
        check(i == len(order) or i * 600 <= cumulative * 16 < i * 600 + 16 * 8, "block boundary")
        result.append(dict(block, calls=int(calls), ns=int(ns), steps=n, sent=int(count)))
    check(cumulative == row["substeps"] and sum(b["calls"] for b in result) == row["step_calls"] and
          sum(b["sent"] for b in result) == sent and
          sum(b["ns"] for b in result) // 1000 == row["step_us_total"], "block totals")
    return result


def read(folder, scene, arm, module, control=False, ablation=None, blocks=None, control_ticks=90):
    result = json.loads((folder / "android_stress_results.json").read_text())
    row, = result["runs"]
    meta = result["metadata"]
    _, spawn, warm, ticks = SCENES[scene]
    if control:
        ticks = control_ticks
    log = folder / "logs/stock-round0.log"
    text = log.read_text(errors="replace")
    check(row["success"] and row["module_preloaded"] and row["scene"] == scene and
          row["warmup_ticks"] == warm and row["progress_ticks"] == ticks and
          row["fixed_spawn"] == list(map(float, spawn.split(","))) and
          row["check_initial_alive"] == row["check_start_alive"] == row["check_end_alive"] == int(scene) and
          row["substeps"] == row["predict_calls"] > 0 and
          not any(meta[k] for k in ("collision_diagnostics", "trace_lua_contacts", "lua_contact_control")) and
          Path(row["bullet_module"]) == module.resolve() and sha(module) == row["module_sha256"] and
          "[bullet-full-replace] installed profile=" in text, str(folder))
    info = {k: row[k] for k in METRICS + ("module_sha256", "snapshot_sha256", "world_seed",
                                         "step_calls", "substeps", "step_us_total", "wall_p99_ms",
                                         "wall_max_ms", "wall_over_100ms", "process_exit_code",
                                         "check_end_alive", "progress_ticks")}
    if arm in ("jolt", "full", "sparse"):
        info.update(window(text, row, arm == "sparse", control, ablation, blocks))
        if ablation:
            info.update({key: row[key] for key in ("predict_us_mean", "solve_us_mean", "integrate_us_mean")})
    else:
        check("JCTX " not in text and row["world_manifolds"] > 0 and "LUA ERROR" not in text, "stock")
    return dict(info, log_sha256=sha(log), folder=folder.name)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("root", type=Path)
    p.add_argument("baseline", type=Path)
    p.add_argument("candidate", type=Path)
    p.add_argument("--sparse", action="store_true", help="compare full Jolt against sparse Jolt")
    p.add_argument("--scene", choices=SCENES)
    p.add_argument("--control", action="store_true", help="separate 64-subscriber Lua control, not timing")
    p.add_argument("--summary", type=Path, help="write validated JSON to a new file")
    p.add_argument("--run", action="store_true", help="launch games in a new root before validating")
    args = p.parse_args()
    if args.control and (not args.sparse or args.scene != "1504"):
        p.error("--control requires --sparse --scene 1504")
    base, test = ("full", "sparse") if args.sparse else ("stock", "jolt")
    if args.run:
        args.root.mkdir()
    results = {}
    for scene, (snap, spawn, warm, ticks) in SCENES.items():
        if args.scene and scene != args.scene:
            continue
        pairs = []
        orders = [(test, base), (base, test)]
        if args.control:
            orders = orders[:1]
            ticks = 90
        for index, order in enumerate(orders):
            pair = {}
            for arm in order:
                folder = args.root / f"{scene}-{arm}-{index}"
                module = args.baseline if arm == base else args.candidate
                if args.run:
                    subprocess.run([sys.executable, "-B", *launcher(args.control), "--arms", "stock",
                                    "--stock-module", str(module), "--scene", scene,
                                    "--snapshot", "builds/fixture-v2/" + snap, "--fixed-spawn=" + spawn,
                                    "--warmup-ticks", str(warm), "--ticks", str(ticks),
                                    "--menu-timeout", "60", "--game-timeout", "60", "--output", str(folder)],
                                   env=dict(os.environ, ORCA_BACKGROUND_LAUNCH="1", PYTHONPATH="tests/android"), check=True,
                                   stdout=sys.stderr)
                pair[arm] = read(folder, scene, arm, module, args.control)
            pairs.append(pair)
        for key in ("snapshot_sha256", "world_seed"):
            check(len({run[key] for pair in pairs for run in pair.values()}) == 1, key)
        if args.control:
            results[scene] = dict(control=pairs[0])
            continue
        changes = {k: [100 * (pair[test][k] / pair[base][k] - 1) for pair in pairs] for k in METRICS}
        results[scene] = dict(pairs=pairs, paired_percent=changes,
                              median_percent={k: statistics.median(v) for k, v in changes.items()})
    if args.summary:
        with args.summary.open("x") as out:
            print(json.dumps(results, indent=2, allow_nan=False), file=out)
    else:
        print(json.dumps(results, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
