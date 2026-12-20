"""Compare persistent serial, four-thread, and adaptive executors on identical inputs."""
import argparse
import hashlib
import json
from pathlib import Path
import platform
from statistics import median, quantiles, mean
import subprocess
import zipfile

CASES = [("small", 256, 100), ("sparse", 1024, 100), ("ground", 4096, 100),
         ("crowd", 1024, 100), ("wave", 512, 100), ("wave", 1024, 100),
         ("wave", 1024, 0)]
CONFIGS = ["J1", "JN", "auto"]
ROUNDS = 5
SAMPLE = 600
WARM = 60


def collect(exe, root):
    root.mkdir(parents=True, exist_ok=False)
    tests = subprocess.check_output([exe, "--self-test"], text=True)
    cpu = platform.processor()
    if platform.system() == "Darwin":
        cpu = subprocess.check_output(["sysctl", "-n", "machdep.cpu.brand_string"], text=True).strip()
    meta = dict(cpu=cpu, os=platform.platform(), sha256=hashlib.sha256(exe.read_bytes()).hexdigest(),
                tests=tests, cases=CASES, rounds=ROUNDS, sample=SAMPLE, warmup=WARM)
    (root / "manifest.json").write_text(json.dumps(meta, indent=2))
    with zipfile.ZipFile(root / "steps.zip", "x", zipfile.ZIP_DEFLATED, compresslevel=3) as archive:
        for r in range(ROUNDS):
            for i, (scene, n, pct) in enumerate(CASES):
                shift = (r + i) % 3
                order = CONFIGS[shift:] + CONFIGS[:shift]
                for mode in (["hash", "consume"] if r == 0 else ["consume"]):
                    for cfg in order:
                        cmd = [exe, "--scenario", scene, "--config", cfg, "--threads", "4",
                               "--mode", mode, "--warmup", str(WARM), "--sample", str(SAMPLE),
                               "--round", str(r), "--subscription", str(pct)]
                        if scene != "small":
                            cmd += ["--count", str(n)]
                        archive.writestr(f"{i}-{mode}-{r}-{cfg}.json", subprocess.check_output(cmd))
            print(f"Completed round {r + 1}/{ROUNDS}", flush=True)


def require(ok, context):
    if not ok:
        raise ValueError(context)


def analyze(root):
    meta = json.loads((root / "manifest.json").read_text())
    require(meta["cases"] == list(map(list, CASES)), "unknown cases")
    lines = ["# Adaptive same-frame scheduling", "",
             f"{meta['cpu']}, {meta['os']}. Five rotated runs per case, 60 warmup + 600 sampled steps. "
             "One separate full-hash replay per configuration. All output and policy checks passed.",
             "", "Times in us. Median of round means and percentiles. Wins count paired mean "
             "decreases vs fixed 1 and fixed 4. Mean includes all transitions. Budget is not worker utilization.",
             "", "| Scene | N | Notify % | Config | Mean | p50 | p95 | p99 | Four-thread steps | Switches | Wins vs 1 / 4 |",
             "|---|---:|---:|---|---:|---:|---:|---:|---:|---:|---|"]
    phase = ["", "## Wave phases", "", "Median of per-round means. Transition windows include relocation and "
             "the first step at the new budget (3 steps entering dense, 5 leaving).",
             "", "| N | Notify % | Config | Spaced | Dense | Transition |",
             "|---:|---:|---|---:|---:|---:|"]
    summary = []
    signatures = {}
    with zipfile.ZipFile(root / "steps.zip") as archive:
        for i, (scene, n, pct) in enumerate(CASES):
            rows = {cfg: [] for cfg in CONFIGS}
            for mode in ("hash", "consume"):
                for r in range(1 if mode == "hash" else ROUNDS):
                    for cfg in CONFIGS:
                        name = f"{i}-{mode}-{r}-{cfg}.json"
                        d = json.loads(archive.read(name))
                        require((d["mode"], d["round"], d["config"], d["scenario"], d["subscription"],
                                 d["warmup"], d["seed"]) == (mode, r, cfg, scene, pct, WARM, 1234), name)
                        require(all(d["checks"][key] for key in ("all_steps_ok", "capacity_ok",
                                "caller_thread_only", "pending_tasks_zero")), name)
                        steps = d["steps"]
                        require(len(steps) == SAMPLE, name)
                        phases = {"spaced": [], "dense": [], "transition": []}
                        for j, s in enumerate(steps):
                            t = (WARM + j) % 300
                            dense = scene == "crowd" or (scene == "wave" and 120 <= t < 240)
                            active = 64 if scene == "sparse" else n
                            points = (3008 if n == 1024 else 1490) if dense else (
                                0 if scene == "small" else active)
                            use_pool = scene in ("crowd", "ground") or (scene == "wave" and 122 <= t < 244)
                            budget = 4 if cfg == "JN" or (cfg == "auto" and use_pool) else 1
                            require(s["step"] == WARM + j and s["active"] == active and
                                    s["motions_committed"] == s["alive"] == n + int(scene != "small") and
                                    s["substeps"] == 1 and s["update_budget"] == budget and
                                    s["physical_points"] == points and s["contact_threads"] <= budget and
                                    s["contacts_processed"] == s["contacts"] == (points if pct else 0) and
                                    not (s["pending_tasks"] or s["contacts_skipped"] or s["motions_skipped"]) and
                                    0 < s["total_us"] < float("inf"), (name, j, s))
                            group = "transition" if 120 <= t < 123 or 240 <= t < 245 else (
                                "dense" if dense else "spaced")
                            phases[group].append(s["total_us"])
                        for key in ("motion_hash", "contact_hash"):
                            sig = [s[key] for s in steps]
                            tag = (scene, n, mode, key, pct if key == "contact_hash" else None)
                            require(signatures.setdefault(tag, sig) == sig, (name, key))
                        if mode == "hash":
                            continue
                        wall = [s["total_us"] for s in steps]
                        budgets = [s["update_budget"] for s in steps]
                        percentiles = quantiles(wall, n=100, method="inclusive")
                        rows[cfg].append(dict(avg=mean(wall), p50=median(wall),
                            p95=percentiles[94], p99=percentiles[98],
                            parallel=budgets.count(4), switches=sum(a != b for a, b in zip(budgets, budgets[1:])),
                            **{k: mean(v) for k, v in phases.items() if v}))
            summary.append(dict(case=CASES[i], rounds=rows))
            for cfg, runs in rows.items():
                m = {k: median(row[k] for row in runs) for k in runs[0]}
                wins = [sum(a["avg"] < b["avg"] for a, b in zip(runs, rows[ref])) for ref in CONFIGS[:2]]
                lines.append(f"| {scene} | {n} | {pct} | {cfg} | {m['avg']:.2f} | {m['p50']:.2f} | "
                             f"{m['p95']:.2f} | {m['p99']:.2f} | {m['parallel']} | {m['switches']} | "
                             + (f"{wins[0]} / {wins[1]}" if cfg == "auto" else "-") + " |")
                if scene == "wave":
                    phase.append(f"| {n} | {pct} | {cfg} | {m['spaced']:.2f} | {m['dense']:.2f} | "
                                 f"{m['transition']:.2f} |")
    (root / "summary.json").write_text(json.dumps(summary, indent=2))
    (root / "REPORT.md").write_text("\n".join(lines + phase) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    parser.add_argument("--exe", type=Path, help="collect a new archive before analysis")
    args = parser.parse_args()
    if args.exe:
        collect(args.exe.resolve(), args.output)
    analyze(args.output)
