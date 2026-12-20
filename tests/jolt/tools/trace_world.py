"""Capture boundary deltas and compare continuous Jolt behavior, not coordinates."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
import math
from pathlib import Path
from statistics import mean, median, quantiles
import subprocess
import zipfile

from stress_world import CONTACT, FIELDS, check, encode


def parse(path, scene):
    run, = json.loads((path / "android_stress_results.json").read_text())["runs"]
    check(run["success"] and run["scene"] == scene and run["arm"] == "stock" and
          run["check_initial_alive"] == run["check_end_alive"] == int(scene), scene)
    raw = (path / "logs/stock-round0.log").read_bytes()
    check(hashlib.sha256(Path(run["bullet_module"]).read_bytes()).hexdigest() == run["module_sha256"],
          "module changed")
    frames, bodies, new_ids = [], [], []
    pending = None
    for line in raw.decode(errors="replace").splitlines():
        if not line.startswith(("JTRACE_", "JMODEL_")):
            continue
        tag, *v = line.split()
        if tag == "JTRACE_STEP":
            check(len(v) == 5 and int(v[0]) == len(frames) and float(v[4]) == -40 and
                  math.isclose(float(v[1]), 1/60, rel_tol=1e-6), line)
            frame = dict(first=int(v[3]), objects=int(v[2]), commands=[])
            frames.append(frame)
        elif tag == "JTRACE_OBS":
            check(len(v) == 4, line)
            frame.setdefault("observations", []).append([int(v[0]), *map(float, v[1:])])
        elif tag == "JTRACE_NEW":
            check(not pending and len(v) == 2, line)
            pending = tuple(map(int, v))
        elif tag == "JMODEL_BODY":
            check(pending and int(v[0]) == len(frames)-1 and int(v[1]) == pending[1] and len(v) == len(FIELDS), line)
            # Validate the catalog of creation records with the snapshot projector.
            bodies.append([0, len(bodies), v[2], *map(int, v[3:10]), *map(float, v[10:])])
            new_ids.append(pending[0])
            frame["commands"].append(["NEW", pending[0]])
            pending = None
        elif tag == "JTRACE_END":
            check(int(v[0]) == len(frames)-1 and "moving" not in frame and not pending, line)
            frame["moving"] = int(v[1])
        elif tag == "JMODEL_CONTACT":
            check(len(v) == len(CONTACT) and int(v[0]) == len(frames)-1 and "ref" not in frame, line)
            frame["ref"] = dict(zip(CONTACT, map(int, v)))
        else:
            op = tag.removeprefix("JTRACE_")
            check(len(v) == {"DROP": 1, "VEL": 5, "DAMP": 2, "POS": 4, "MASK": 3}.get(op), line)
            check(all(math.isfinite(float(x)) for x in v), line)
            frame["commands"].append([op, int(v[0]), *v[1:]])
    check(len(frames) == run["predict_calls"] == run["substeps"] and len(set(new_ids)) == len(bodies),
          "incomplete trace or reused ID")
    text, _ = encode(dict(step=0, dt=1/60, count=len(bodies), bodies=bodies, gravity=[0, -40, 0]), 1)
    projected = iter(text.splitlines()[1:])
    catalog = {str(uid): None if row[2] == "other" else next(projected) for uid, row in zip(new_ids, bodies)}
    keys = ("world_seed", "snapshot_sha256", "module_sha256", "origin", "warmup_ticks",
            "progress_ticks", "substeps", "active_mean", "manifolds_mean", "check_start", "check_end")
    return dict(scene=scene, source={k: run[k] for k in keys}, log_sha256=hashlib.sha256(raw).hexdigest(),
                catalog=catalog, frames=frames)


def prepare(trace):
    catalog, frames = trace["catalog"], trace["frames"]
    check(len(frames) == trace["source"]["substeps"] > 0 and frames[0]["first"], "missing steps")
    live, seen = set(), set()
    counts, commands = [], []
    for i, frame in enumerate(frames):
        ref = frame["ref"]
        check(ref["frame"] == i and not ref["mesh_points"] and ref["objects"] == frame["objects"]
              and "moving" in frame and (frame["first"] or not frame["commands"]), i)
        batch = []
        for op, uid, *values in frame["commands"]:
            body = catalog[str(uid)]
            if op == "NEW":
                check(uid not in seen, uid)
                seen.add(uid)
                live.add(uid)
                values = [body]
            else:
                check(uid in live, (i, uid))
                if op == "DROP":
                    live.remove(uid)
            if body is not None:
                batch.append(" ".join(map(str, [op, uid, *values])))
        check(len(live) == ref["objects"], (i, len(live), ref["objects"]))
        counts.append(sum(catalog[str(uid)] is not None for uid in live))
        commands.append(batch)
    check(len(seen) == len(catalog), "unreferenced body")
    for key in ("active", "manifolds"):
        check(math.isclose(mean(f["ref"][key] for f in frames), trace["source"][key + "_mean"]), key)
    return counts, commands


def replay(exe, counts, commands, budget, ballistic=(), *, product=False):
    lines = [f"{len(counts)} {budget} 0.0166666675"]
    for batch in commands:
        if ballistic:
            batch = [s for s in batch if not (s.startswith("VEL ") and int(s.split()[1]) in ballistic)]
        lines.extend([str(len(batch)), *batch])
    args = [exe, "--trace-stdin"]
    if product:
        args.append("product")
    out = subprocess.run(args, text=True, input="\n".join(lines)+"\n",
                         stdout=subprocess.PIPE, check=True)
    rows, tracks = [], defaultdict(dict)
    for line in out.stdout.splitlines():
        tag, step, key, *v = line.split()
        if tag == "OBS":
            tracks[int(key)][int(step)] = tuple(map(float, v))
            continue
        check(tag == "STEP" and int(step) == len(rows) and int(key) == counts[int(step)], line)
        speed, extent, below = map(float, v)
        check(0 <= speed < 200 and 0 <= extent < 1024 and below == 0, ("instability", line))
        rows.append((speed, extent))
    check(len(rows) == len(counts), "partial replay")
    return dict(steps=len(rows), speed=max(s for s, _ in rows), extent=max(p for _, p in rows)), tracks


def compare(reference, tracks):
    metrics = defaultdict(list)
    for uid, obs in reference.items():
        # Initial pose is a creation input, not a prediction.
        times = sorted(obs)[1:]
        check(times and all(t in tracks[uid] for t in times), ("missing samples", uid))
        ref, sim = [[track[t] for t in times] for track in (obs, tracks[uid])]
        metrics["peak height"].append(abs(max(p[1] for p in ref) - max(p[1] for p in sim)))
        a, b = [next((i for i, p in enumerate(path) if p[1] <= 0.3), None) for path in (ref, sim)]
        if a is not None and b is not None:
            metrics["arrival steps"].append(abs(times[a] - times[b]))
            metrics["horizontal endpoint"].append(math.dist(ref[a][::2], sim[b][::2]))
            metrics["lowest height"].append(abs(min(p[1] for p in ref) - min(p[1] for p in sim)))
            # Do not infer a bounce if the object disappeared before the next observations.
            if len(times) - max(a, b) >= 4:
                def rise(path, start):
                    heights = [p[1] for p in path[start:start+4]]
                    return max(h - min(heights[:i+1]) for i, h in enumerate(heights))
                metrics["near-ground rise"].append(abs(rise(ref, a) - rise(sim, b)))
    return {name: dict(n=len(v), median=median(v), p95=quantiles(v, n=100, method="inclusive")[94] if len(v)>1 else v[0],
                       maximum=max(v)) for name, v in metrics.items()}


def report(root, exe):
    lines = ["# Continuous stress replay", "",
             "One persistent world per run. Stability only: finite states, speed < 200, "
             "absolute dynamic coordinates < 1024, no dynamic origin below -2. No timing claims.", ""]
    results = {}
    with zipfile.ZipFile(root / "inputs.zip") as archive:
        for scene in ("1504", "1060"):
            trace = json.loads(archive.read(scene + ".json"))
            counts, commands = prepare(trace)
            reference = defaultdict(dict)
            for i, f in enumerate(trace["frames"]):
                for uid, *p in f.get("observations", []):
                    reference[uid][i] = p
            if scene == "1060":
                check(reference and not any(op == "POS" and uid in reference for f in trace["frames"]
                                            for op, uid, *_ in f["commands"]), "missing or corrected tracks")
            ops = Counter(line.split()[0] for batch in commands[1:] for line in batch)
            lines += [f"## {scene}", "", f"After initialization: {dict(ops)}.", "",
                      "| Replay | Steps | Peak speed | Peak absolute coordinate |", "|---|---:|---:|---:|"]
            runs = {}
            for name, budget in [("Driven1", 1), ("Driven4", 4)] + ([("Ballistic", 1)] if reference else []):
                run, tracks = replay(exe, counts, commands, budget, reference if name == "Ballistic" else ())
                runs[name] = run
                lines.append(f"| {name} | {run['steps']} | {run['speed']:.2f} | {run['extent']:.2f} |")
                if reference:
                    run["flight"] = compare(reference, tracks)
            if reference:
                lines += ["", f"### Small capsules ({len(reference)})", "",
                          "Absolute differences for radius 0.2 capsules. Arrival = first observed origin at y <= 0.3, "
                          "not confirmed impact. Driven uses recorded velocity changes. Ballistic omits them on "
                          "watched objects. Neither receives position corrections. Only paired arrivals within "
                          "the original lifetime contribute timing and endpoint errors. Rise is the largest upward "
                          "excursion in the first four near-ground samples, not free bounce; velocity commands can still occur.",
                          "", "| Replay | Metric | Paired | Median | p95 | Max |", "|---|---|---:|---:|---:|---:|"]
                for name, run in runs.items():
                    for metric, v in run["flight"].items():
                        lines.append(f"| {name} | {metric} | {v['n']} | {v['median']:.5g} | "
                                     f"{v['p95']:.5g} | {v['maximum']:.5g} |")
            lines.append("")
            results[scene] = dict(source=trace["source"], changes=ops, runs=runs)
    (root / "summary.json").write_text(json.dumps(results, indent=2))
    (root / "REPORT.md").write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--capture", type=Path, nargs=2, metavar=("RUN1504", "RUN1060"))
    args = parser.parse_args()
    if args.capture:
        traces = [parse(p, s) for p, s in zip(args.capture, ("1504", "1060"))]
        for trace in traces:
            prepare(trace)
        args.root.mkdir(parents=True, exist_ok=False)
        with zipfile.ZipFile(args.root / "inputs.zip", "x", zipfile.ZIP_DEFLATED) as z:
            for trace in traces:
                z.writestr(trace["scene"] + ".json", json.dumps(trace, separators=(",", ":")))
    report(args.root, args.exe.resolve())
