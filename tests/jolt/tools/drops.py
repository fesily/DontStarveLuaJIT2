"""Compare visible small capsule behavior from launch only, without pose corrections."""
import argparse
import hashlib
import json
import math
from pathlib import Path
import subprocess
import zipfile

from stress_world import check, encode
import trace_world

CASES = ["low", "medium", "high", "throw", "lob", "inelastic", "slide", "throw_slide"]
STEPS = 240


def capture(path):
    run, = json.loads((path / "android_stress_results.json").read_text())["runs"]
    check(run["success"] and run["arm"] == "stock" and run["scene"] == "8" and
          run["substeps"] == STEPS and run["check_start"]["alive"] == run["check_end_alive"] == 8,
          "incomplete fixture")
    check(hashlib.sha256(Path(run["bullet_module"]).read_bytes()).hexdigest() == run["module_sha256"],
          "module changed")
    raw = (path / "logs/stock-round0.log").read_bytes()
    bodies, samples, ids = {}, [], set()
    steps = 0
    for line in raw.decode(errors="replace").splitlines():
        if not line.startswith(("JTRACE_", "JMODEL_BODY ", "JDROP_")):
            continue
        tag, *v = line.split()
        if tag == "JTRACE_STEP":
            check(int(v[0]) == steps and math.isclose(float(v[1]), 1/60, rel_tol=1e-6)
                  and float(v[4]) == -40, line)
            steps += 1
        elif tag == "JTRACE_NEW":
            uid, index = v
        elif tag == "JMODEL_BODY" and (v[2] == "plane" or v[7:9] == ["1024", "32"]):
            check(v[:2] == ["0", index] and uid not in bodies, line)
            bodies[uid] = [0, 0, v[2], *map(int, v[3:10]), *map(float, v[10:])]
            if v[2] != "plane":
                ids.add(uid)
        elif tag.startswith("JDROP_") and v[1] in ids:
            samples.append(["OBS" if tag == "JDROP_POS" else "HIT", *v])
        elif tag == "JTRACE_ERROR" or (tag.startswith("JTRACE_") and tag not in
                                      ("JTRACE_END", "JTRACE_OBS") and v[0] in bodies):
            raise ValueError(f"unexpected input: {line}")
    check(steps == STEPS and len(ids) == 8 and len(bodies) == 9, "missing bodies or steps")
    lanes = sorted(ids, key=lambda k: bodies[k][23])
    check([bodies[k][23] - run["origin"][1] for k in lanes] == list(range(1, 9)), "lane order")
    order = [*(bodies.keys() - ids), *lanes]
    rows = [bodies[k] for k in order]
    for i, row in enumerate(rows):
        row[1] = i
    text, _ = encode(dict(step=0, dt=1/60, count=9, bodies=rows, gravity=[0, -40, 0]), 1)
    source = {k: run[k] for k in ("snapshot_sha256", "module_sha256", "origin", "process_exit_code")}
    return dict(source=source, log_sha256=hashlib.sha256(raw).hexdigest(), ids=lanes,
                initial=dict(zip(order, text.splitlines()[1:], strict=True)), samples=samples)


def replay(exe, data, mode, threads):
    commands = [f"NEW {uid} {desc}" for uid, desc in data["initial"].items()]
    script = [f"{STEPS} {threads} {1/60}", str(len(commands)), *commands, *(["0"] * (STEPS-1))]
    result = subprocess.run([exe, "--drops-stdin", mode], input="\n".join(script) + "\n",
                            text=True, stdout=subprocess.PIPE, check=True)
    return [line.split() for line in result.stdout.splitlines() if not line.startswith("STEP ")]


def summarize(data, samples):
    tracks = {uid: [] for uid in data["ids"]}
    hits = {}
    for tag, step, uid, *xyz in samples:
        step = int(step)
        if tag == "HIT":
            check(1 <= step <= STEPS and uid in tracks, "invalid contact")
            hits.setdefault(uid, step)
        else:
            check(tag == "OBS" and len(xyz) == 3 and step == len(tracks[uid])+1, "missing observation")
            tracks[uid].append(tuple(map(float, xyz)))
    stats = {}
    for case, uid in zip(CASES, data["ids"], strict=True):
        points = tracks[uid]
        check(len(points) == STEPS and uid in hits and all(math.isfinite(v) for p in points for v in p), case)
        x, y, z = zip(*points)
        start = list(map(float, data["initial"][uid].split()[-6:-3]))
        hit = hits[uid]
        stats[case] = dict(hit=hit, peak_after_hit=max(0, max(y[hit-1:])),
                           travel=math.hypot(x[-1]-start[0], z[-1]-start[2]),
                           tail_y=max(map(abs, y[-30:])), tail_travel=math.dist(points[-31], points[-1]))
    return stats


def verify(stock, candidate):
    # Broad visible differences only. Horizontal travel is not a stopping distance on ice.
    for case, ref in stock.items():
        obs = candidate[case]
        peak = obs["peak_after_hit"]
        check(abs(obs["hit"] - ref["hit"]) <= 2 and obs["tail_y"] < .05, (case, obs))
        check(abs(obs["travel"] - ref["travel"]) < .2, (case, obs))
        if case in ("slide", "throw_slide", "inelastic"):
            check(peak < .05 and obs["tail_travel"] < .05, (case, obs))
        else:
            check(peak > .01 and abs(peak - ref["peak_after_hit"]) < .2, (case, obs))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    parser.add_argument("--exe", required=True, type=Path)
    parser.add_argument("--capture", type=Path)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--stress", type=Path)
    args = parser.parse_args()
    archive = args.output / "drops.zip"
    if args.capture:
        data = capture(args.capture)
        summarize(data, data["samples"])
        args.output.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(archive, "x", zipfile.ZIP_DEFLATED) as out:
            out.writestr("drops.json", json.dumps(data))
    else:
        with zipfile.ZipFile(archive) as src:
            data = json.loads(src.read("drops.json"))
    summary = {"stock": summarize(data, data["samples"])}
    for mode, threads in [("native", 1), ("restitution", 1), ("product", 1), ("product", 4)]:
        summary[f"{mode}_{threads}"] = summarize(data, replay(args.exe, data, mode, threads))
    for threads in (1, 4):
        verify(summary["stock"], summary[f"product_{threads}"])
    for case in CASES:
        print(case, *[tuple(round(x, 4) for x in group[case].values()) for group in summary.values()])
    if args.stress:
        with zipfile.ZipFile(args.stress) as src:
            for scene in ("1504", "1060"):
                counts, commands = trace_world.prepare(json.loads(src.read(scene + ".json")))
                for threads in (1, 4):
                    stats, _ = trace_world.replay(args.exe, counts, commands, threads, product=True)
                    summary[f"{scene}_{threads}"] = stats
                    print(scene, threads, stats)
    if not args.check:
        (args.output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")


if __name__ == "__main__":
    main()
