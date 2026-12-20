"""Held-out workload comparison. Keep the previous adaptive thresholds frozen."""
import argparse
import hashlib
import json
import math
from pathlib import Path
import platform
from statistics import mean, median, quantiles
import subprocess
import zipfile

SEEDS = (17, 101, 541, 2027)
CONFIGS = ("J1", "JN", "auto", "fast")
CASES = [(scene, n) for scene in ("burst", "scatter", "traffic") for n in (576, 1024)]
WARM, SAMPLE = 144, 576


def trials():
    for r, seed in enumerate(SEEDS):
        for i, (scene, n) in enumerate(CASES):
            start = (i + r) % len(CONFIGS)
            for mode in ("hash", "consume"):
                for cfg in CONFIGS[start:] + CONFIGS[:start]:
                    yield scene, n, seed, mode, cfg


def filename(case):
    return "-".join(map(str, case)) + ".json"


def collect(root, exe):
    root.mkdir(parents=True, exist_ok=False)
    meta = dict(host=platform.platform(), cpu=platform.processor(),
                sha256=hashlib.sha256(exe.read_bytes()).hexdigest(),
                tests=subprocess.check_output([exe, "--self-test"], text=True),
                warmup=WARM, sample=SAMPLE, order=list(trials()))
    if platform.system() == "Darwin":
        meta["cpu"] = subprocess.check_output(["sysctl", "-n", "machdep.cpu.brand_string"], text=True).strip()
    (root / "manifest.json").write_text(json.dumps(meta, indent=2))
    with zipfile.ZipFile(root / "steps.zip", "x", zipfile.ZIP_DEFLATED, compresslevel=3) as z:
        for i, case in enumerate(trials(), 1):
            scene, n, seed, mode, cfg = case
            cmd = [exe, "--scenario", scene, "--count", str(n), "--seed", str(seed),
                   "--config", cfg, "--threads", "4", "--mode", mode,
                   "--warmup", str(WARM), "--sample", str(SAMPLE)]
            z.writestr(filename(case), subprocess.check_output(cmd))
            if i % 24 == 0:
                print(f"Collected {i} processes", flush=True)


def require(ok, context):
    if not ok:
        raise ValueError(context)


def read(root):
    meta = json.loads((root / "manifest.json").read_text())
    require(meta["order"] == list(map(list, trials())), "trial plan")
    results, refs = {}, {}
    with zipfile.ZipFile(root / "steps.zip") as z:
        for case in trials():
            scene, n, seed, mode, cfg = case
            d = json.loads(z.read(filename(case)))
            steps = d["steps"]
            require((d["scenario"], d["seed"], d["mode"], d["config"], d["warmup"], len(steps)) ==
                    (scene, seed, mode, cfg, WARM, SAMPLE), case)
            require(all(d["checks"].values()) and d["loop_cpu_us"] > 0 and d["loop_wall_us"] > 0, case)
            budgets, points, commands, wall = [], [], [], []
            for j, s in enumerate(steps):
                b = s["update_budget"]
                require(s["step"] == WARM + j and s["substeps"] == 1 and s["active"] == n and
                        s["motions_committed"] == s["alive"] == n + 1 and
                        s["contacts_processed"] == s["contacts"] == s["physical_points"] and
                        not (s["pending_tasks"] or s["motions_skipped"] or s["contacts_skipped"]) and
                        b in {"J1": (1,), "JN": (4,)}.get(cfg, (1, 4)) and s["contact_threads"] <= b and
                        math.isfinite(s["total_us"]) and s["total_us"] > 0, (case, j))
                budgets.append(b)
                points.append(s["physical_points"])
                commands.append(s["commands"])
                wall.append(s["total_us"])
            def match(key, value):
                require(refs.setdefault((n, seed, key), value) == value, (case, key))
            match(("outputs", scene, mode), [(s["motion_hash"], s["contact_hash"]) for s in steps])
            match(("load", scene), points)
            match(("scheduler", scene, cfg), budgets)
            match("traffic" if scene == "traffic" else "relocations", commands)
            if scene == "scatter":
                require(set(points) == {n}, case)
            elif scene == "burst":
                require(min(points) == n and max(points) > 2 * n and commands.count(n * 2) == 24, case)
            else:
                require(max(points) > n and commands.count(n) == SAMPLE // 12, case)
            if mode == "consume":
                p = quantiles(wall, n=100, method="inclusive")
                results.setdefault((scene, n, cfg), []).append(dict(seed=seed,
                    loop=d["loop_wall_us"] / SAMPLE, cpu=d["loop_cpu_us"] / SAMPLE,
                    step=mean(wall), p95=p[94], p99=p[98], points=mean(points),
                    parallel=budgets.count(4), switches=sum(a != b for a, b in zip(budgets, budgets[1:]))))
    return meta, results


def report(root):
    meta, results = read(root)
    lines = ["# Workload transfer test", "", f"{meta['cpu']} / {meta['host']}. "
             "Four paired seeds; 144 warmup and 576 measured steps each. Separate full-hash and "
             "lightweight replays passed across all policies. Only lightweight runs are timed below.",
             "", "Medians across seeds, microseconds per step. Loop and CPU cover the entire sampling "
             "loop including command production and recording. Percentiles cover driver.step only. "
             "Wins count lower loop means vs auto. Pool % is the share of steps assigned four threads.",
             "", "| Scene | N | Policy | Loop | CPU | p95 | p99 | Pool % | Switches | Wins vs auto |",
             "|---|---:|---|---:|---:|---:|---:|---:|---:|---:|"]
    summary = []
    for scene, n in CASES:
        ref = results[scene, n, "auto"]
        for cfg in CONFIGS:
            rows = results[scene, n, cfg]
            m = {key: median(row[key] for row in rows) for key in rows[0] if key != "seed"}
            wins = sum(a["loop"] < b["loop"] for a, b in zip(rows, ref))
            summary.append(dict(scene=scene, count=n, config=cfg, medians=m, runs=rows))
            lines.append(f"| {scene} | {n} | {cfg} | {m['loop']:.2f} | {m['cpu']:.2f} | "
                         f"{m['p95']:.2f} | {m['p99']:.2f} | {m['parallel']/SAMPLE:.1%} | "
                         f"{m['switches']:g} | {wins if cfg != 'auto' else '-'} |")
    (root / "summary.json").write_text(json.dumps(summary, indent=2))
    (root / "REPORT.md").write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    parser.add_argument("--exe", type=Path)
    args = parser.parse_args()
    if args.exe:
        collect(args.root, args.exe.resolve())
    report(args.root)
