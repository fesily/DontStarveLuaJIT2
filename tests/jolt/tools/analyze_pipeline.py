"""Rebuild the report from the archived probes; reject incomplete or inconsistent data."""
import json
import math
from pathlib import Path
from statistics import mean, median, quantiles
import sys
import zipfile

from pipeline import cases, sweep


def require(ok, context):
    if not ok:
        raise ValueError(context)


def read(root):
    meta = json.loads((root / "manifest.json").read_text())
    with zipfile.ZipFile(root / "steps.zip") as archive:
        return validate(meta, lambda name: json.loads(archive.read(name)))


def validate(meta, load):
    plan = list(sweep() if meta["sweep"] else cases())
    require(meta["cases"] == [list(c) for c in plan], "case list changed")
    rounds, warm, n = meta["rounds"], meta["warmup"], meta["sample"]
    require((rounds, warm, n) == ((3, 60, 120) if meta["sweep"] else (5, 120, 600)), "sampling plan")
    signatures = {}
    results = {}
    for i, case in enumerate(plan):
        scene, count, threads, mode, pct, parallel = case
        rows = []
        expected = count or {"heavy": 2048, "small": 256}.get(scene, 1024)
        alive = expected + int(scene != "small")
        expected_points = {"small": 0, "sparse": 64, "crowd": 3008, "mask": expected,
                           "ground": expected, "capsule": expected, "churn": expected}.get(scene)
        if pct < 100:
            # Fixed 1024-body floor fixture: the floor never subscribes.
            expected_points = {0: 0, 1: 12, 10: 106}[pct]
        if mode == "physics":
            expected_points = 0
        for r in range(1 if meta["sweep"] and mode == "hash" else rounds):
            path = f"{r}-{i:03}.json"
            data = load(path)
            require(tuple(data[k] for k in ("scenario", "dynamic_count_arg", "thread_budget",
                                            "mode", "subscription", "parallel_extract")) == case, path)
            require((data["seed"], data["round"], data["warmup"], data["sample"]) == (1234, r, warm, n), path)
            require(all(data["checks"][k] for k in ("all_steps_ok", "caller_thread_only",
                                                    "pending_tasks_zero", "capacity_ok")), path)
            steps = data["steps"]
            require(len(steps) == n, path)
            for j, s in enumerate(steps):
                require(s["step"] == warm + j and s["substeps"] == 1 and s["alive"] == alive and
                        not s["pending_tasks"] and not s["motions_skipped"] and not s["contacts_skipped"] and
                        max(s["extract_threads"], s["contact_threads"]) <= threads and
                        all(math.isfinite(v) and v >= 0 for k, v in s.items() if k.endswith("_us")) and
                        s["total_us"] > 0, (path, j))
                if mode in ("consume", "hash"):
                    require(s["motions_committed"] == alive and
                            s["contacts_processed"] == s["contacts"] == s["buffer_peak"], (path, j))
                if scene == "sparse":
                    require(s["active"] == 64, (path, j, "sleep"))
                if expected_points is None:
                    require(s["buffer_peak"] > 0, (path, j))
                else:
                    require(s["buffer_peak"] == expected_points, (path, j, s["buffer_peak"], expected_points))

            def check(key, fields):
                values = [tuple(s[k] for k in fields) for s in steps]
                ref = signatures.setdefault((scene, count, key), values)
                if ref != values:
                    j = next(j for j in range(n) if values[j] != ref[j])
                    raise ValueError((path, key, warm + j, ref[j], values[j]))

            if mode != "physics":
                check(("points", pct), ["buffer_peak"])
            if mode in ("consume", "hash"):
                check(("motion", mode), ["motion_hash", "active"])
                check(("contact", mode, pct), ["contact_hash"])
            total = [s["total_us"] for s in steps]
            metrics = {k: mean(s[k] for s in steps) for k in steps[0] if k.endswith("_us")}
            metrics.update(p50=median(total), p95=quantiles(total, n=100, method="inclusive")[94],
                           points=mean(s["buffer_peak"] for s in steps), active=mean(s["active"] for s in steps))
            rows.append(metrics)
        results[case] = rows
    return meta, results


def report(root):
    meta, results = read(root)
    lines = ["# Jolt: " + ("ground scaling" if meta["sweep"] else "same-frame pipeline"),
             "", f"{meta['cpu']} / {meta['host']}. Seed 1234. {meta['rounds']} rounds, "
             f"{meta['warmup']} warmup + {meta['sample']} samples per process. Times in microseconds.",
             "", "Validation passed: counts, handles (no skips), per-step full hashes across thread budgets, "
             "and per-step lightweight checksums across measured runs. Hash and consume are separate processes. "
             "Scaling verifies full hashes once per budget. No DST, Lua or Bullet code runs.",
             "", "Round medians of p50 and p95. Deltas use ratios of these medians. Wins count paired p50 decreases. "
             "A plus denotes parallel extraction. All other rows extract serially.", ""]
    summary = []

    def metrics(key):
        return {k: median(row[k] for row in results[key]) for k in results[key][0]}

    lines += ["| Scene | Bodies | Threads | Active | Points/step | p50 | p95 | vs 1 p50 | vs 1 p95 | Wins |",
              "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for key, rows in results.items():
        scene, count, threads, mode, pct, parallel = key
        m = metrics(key)
        summary.append(dict(case=key, rounds=rows, medians=m))
        if mode != "consume" or pct != 100:
            continue
        baseline = (scene, count, 1, mode, pct, False)
        b = metrics(baseline)
        wins = sum(a["p50"] < ref["p50"] for a, ref in zip(rows, results[baseline]))
        bodies = count or {"heavy": 2048, "small": 256}.get(scene, 1024)
        delta = "-" if key == baseline else f"{wins}/{len(rows)}"
        lines.append(f"| {scene} | {bodies} | {threads}{'+' if parallel else ''} | {m['active']:.0f} | "
                     f"{m['points']:.1f} | {m['p50']:.2f} | {m['p95']:.2f} | "
                     f"{m['p50']/b['p50']-1:+.1%} | {m['p95']/b['p95']-1:+.1%} | {delta} |")
    if not meta["sweep"]:
        lines += ["", "## Four-thread breakdown", "",
                  "Serial extraction. Stage columns are medians of round means; empty stages are zero. "
                  "Update includes listener work but not gather. Adjacent rows are independent runs, not additive estimates.",
                  "", "| Scene | Mode | Subscription % | Points | p50 | Update | Gather | Extract | Merge | Motion | Contact |",
                  "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
        for scene in ("heavy", "ground", "crowd"):
            for mode, pct in [(m, 100) for m in ("physics", "collect", "extract", "merge", "consume", "hash")] + (
                    [("consume", p) for p in (0, 1, 10)] if scene == "ground" else []):
                m = metrics((scene, 0, 4, mode, pct, False))
                values = ("points", "p50", "update_us", "gather_us", "extract_us", "merge_us",
                          "commit_motion_us", "commit_contact_us")
                lines.append(f"| {scene} | {mode} | {pct} | " + " | ".join(f"{m[k]:.2f}" for k in values) + " |")
    if not meta["sweep"]:
        lines += ["", "## Paired diagnostics", "",
                  "Median of paired differences (candidate minus reference), in microseconds. "
                  "Commit is the sum of the two per-round mean commit costs.",
                  "", "| Scene | Candidate vs reference | p50 delta | Extract delta | Commit delta |",
                  "|---|---|---:|---:|---:|"]
        for scene in ("heavy", "ground", "crowd"):
            base = results[scene, 0, 4, "consume", 100, False]
            for mode, parallel in (("hash", False), ("consume", True)):
                candidate = results[scene, 0, 4, mode, 100, parallel]
                name = "parallel vs serial extraction" if parallel else "FNV vs lightweight"
                deltas = [median(sum(a[k] - b[k] for k in keys) for a, b in zip(candidate, base))
                          for keys in (("p50",), ("extract_us",), ("commit_motion_us", "commit_contact_us"))]
                lines.append(f"| {scene} | {name} | " + " | ".join(f"{v:+.2f}" for v in deltas) + " |")
    (root / "summary.json").write_text(json.dumps(summary, indent=2))
    (root / "REPORT.md").write_text("\n".join(lines) + "\n")
    print(f"{root}: {sum(len(v) for v in results.values())} runs validated")


if __name__ == "__main__":
    report(Path(sys.argv[1]))
