"""Fixed-budget, window-only event ablation for the hosted 1504 workload."""
import argparse
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys

from multi_bench import SCENES, check, read, sha

ORDER = "ADFE" "DEAF" "EFDA" "FAED"


def paired(rows, budget):
    cycles = []
    for row in rows.values():
        if row["budget"] != budget:
            continue
        for i in range(0, len(row["blocks"]), 4):
            cycle = {b["mode"]: b["ns"] / b["steps"] for b in row["blocks"][i:i+4]}
            check(set(cycle) == set("ADEF"), "incomplete cycle")
            cycles.append(cycle)
    result = {}
    for candidate, base in ("DA", "EA", "FA", "DE"):
        changes = [100 * (c[candidate] / c[base] - 1) for c in cycles]
        result[candidate + "/" + base] = dict(changes=changes, median=statistics.median(changes),
                                              faster=sum(x < 0 for x in changes))
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("root", type=Path)
    p.add_argument("module", type=Path)
    p.add_argument("host", type=Path)
    p.add_argument("--run", action="store_true")
    p.add_argument("--reverse", action="store_true")
    p.add_argument("--blocks", action="store_true", help="balanced within-world crossover, budgets 4/1/1/4")
    p.add_argument("--summary", type=Path)
    args = p.parse_args()
    if args.reverse and args.blocks:
        p.error("--blocks already includes both orders")
    if args.run:
        args.root.mkdir()
    check(str(args.host.resolve()).encode() in args.module.read_bytes(), "wrong host path")
    snapshot, spawn, warm, ticks = SCENES["1504"]
    rows = {}
    order = "ADEBCF"
    runs = {mode: None for mode in (order[::-1] if args.reverse else order)}
    if args.blocks:
        runs = {"forward4": (4, ORDER), "forward1": (1, ORDER),
                "reverse1": (1, ORDER[::-1]), "reverse4": (4, ORDER[::-1])}
    for mode, blocks in runs.items():
        folder = args.root / mode
        if args.run:
            env = dict(os.environ, ORCA_BACKGROUND_LAUNCH="1", DJ_ABLATION=mode)
            if blocks:
                env.update(DJ_BLOCK_BUDGET=str(blocks[0]), DJ_ABLATION=":" + blocks[1])
            subprocess.run([sys.executable, "-B", "tests/android/stress_ab.py", "--arms", "stock",
                            "--stock-module", str(args.module), "--scene", "1504",
                            "--snapshot", "builds/fixture-v2/" + snapshot, "--fixed-spawn=" + spawn,
                            "--warmup-ticks", str(warm), "--ticks", str(ticks),
                            "--menu-timeout", "60", "--game-timeout", "60", "--output", str(folder)],
                           env=env,
                           check=True, stdout=subprocess.DEVNULL)
        row = read(folder, "1504", "full", args.module, ablation=None if blocks else mode, blocks=blocks)
        rows[mode] = row
        if blocks:
            for letter in "ADEF":
                group = [b for b in row["blocks"] if b["mode"] == letter]
                n = sum(b["steps"] for b in group)
                print(mode, letter, n, round(sum(b["ns"] for b in group) / n / 1000),
                      {k: round(sum(b["us_per_step"][k] * b["steps"] for b in group) / n, 1)
                       for k in group[0]["us_per_step"]}, flush=True)
            continue
        print(mode, round(row["step_us_per_substep"]), round(row["server_tps"], 2),
              {k: round(v, 1) for k, v in row["us_per_step"].items()}, flush=True)
    for key in ("snapshot_sha256", "world_seed", "module_sha256"):
        check(len({row[key] for row in rows.values()}) == 1, key)
    summary = dict(host_sha256=sha(args.host), rows=rows)
    if args.blocks:
        summary["paired"] = {budget: paired(rows, budget) for budget in (1, 4)}
        for budget, comparisons in summary["paired"].items():
            for name, values in comparisons.items():
                print(budget, name, round(values["median"], 2), values["faster"], "/", len(values["changes"]))
    if args.summary:
        with args.summary.open("x") as out:
            json.dump(summary, out, allow_nan=False, indent=2)
            out.write("\n")


if __name__ == "__main__":
    main()
