#!/usr/bin/env python3
"""Run the independent Jolt same-frame prototype experiment.

Each configuration/round runs in its own process. The script first runs the
correctness self-test, then interleaves configurations across rounds, computes
per-round p50/p95, cross-round ranges and the paired acceptance verdict.
"""

import argparse
import json
import platform
import statistics
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
DEFAULT_EXE = ROOT / "builds" / "jolt-proto" / "jolt_same_frame_probe"
DEFAULT_OUT = ROOT / "builds" / "jolt-legacy"


def percentile(values, p):
    ordered = sorted(values)
    if not ordered:
        raise ValueError("empty sample")
    if len(ordered) == 1:
        return ordered[0]
    rank = (p / 100.0) * (len(ordered) - 1)
    lower = int(rank)
    upper = min(lower + 1, len(ordered) - 1)
    fraction = rank - lower
    return ordered[lower] * (1.0 - fraction) + ordered[upper] * fraction


def run_one(exe, scenario, config, threads, warmup, sample, round_index, seed):
    command = [
        str(exe),
        "--scenario", scenario,
        "--config", config,
        "--threads", str(threads),
        "--warmup", str(warmup),
        "--sample", str(sample),
        "--round", str(round_index),
        "--seed", str(seed),
    ]
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(
            f"{' '.join(command)} exited {result.returncode}:\n{result.stderr.strip()}"
        )
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError(f"invalid JSON from {' '.join(command)}: {error}") from error
    if payload.get("kind") != "bench":
        raise RuntimeError(f"unexpected payload kind from {' '.join(command)}")
    checks = payload.get("checks", {})
    for key in ("all_steps_ok", "caller_thread_only", "pending_tasks_zero", "capacity_ok"):
        if not checks.get(key):
            raise RuntimeError(f"check {key} failed for {' '.join(command)}: {checks}")
    if not checks.get("motions_consumed"):
        raise RuntimeError(f"motion consumption was not exercised for {' '.join(command)}")
    if scenario == "heavy" and not checks.get("contacts_consumed"):
        raise RuntimeError(f"contact consumption was not exercised for {' '.join(command)}")
    if checks.get("sample_steps") != sample:
        raise RuntimeError(
            f"expected {sample} sample steps, got {checks.get('sample_steps')} for {' '.join(command)}"
        )
    return payload


def round_metrics(payload):
    steps = payload["steps"]
    totals = payload["totals"]
    total_values = [step["total_us"] for step in steps]
    stage_names = [
        "input_us", "update_us", "gather_us", "extract_us", "merge_us",
        "commit_motion_us", "commit_contact_us", "total_us",
    ]
    stages = {
        name: sum(step[name] for step in steps) / len(steps)
        for name in stage_names
    }
    stage_medians = {
        name: statistics.median(step[name] for step in steps)
        for name in stage_names
    }
    return {
        "round": payload["round"],
        "config": payload["config"],
        "scenario": payload["scenario"],
        "thread_budget": payload["thread_budget"],
        "jolt_worker_threads": payload["jolt_worker_threads"],
        "parallel_extract": payload["parallel_extract"],
        "p50_us": percentile(total_values, 50),
        "p95_us": percentile(total_values, 95),
        "steps": len(steps),
        "commit_ratio": totals["commit_ratio"],
        "stage_mean_us": stages,
        "stage_median_us": stage_medians,
        "motions_committed": totals["motions_committed"],
        "motions_skipped": totals["motions_skipped"],
        "contacts_processed": totals["contacts_processed"],
        "contacts_skipped": totals["contacts_skipped"],
        "growths_total": totals["growths_total"],
        "buffer_peak_max": totals["buffer_peak_max"],
        "extract_threads_max": totals["extract_threads_max"],
        "contact_threads_max": totals["contact_threads_max"],
        "tasks_min": totals["tasks_min"],
        "tasks_max": totals["tasks_max"],
        "active_min": totals["active_min"],
        "active_max": totals["active_max"],
        "substeps": totals["substeps"],
        "motion_hashes": [step["motion_hash"] for step in steps],
        "contact_hashes": [step["contact_hash"] for step in steps],
    }


def same_hashes(left, right):
    return left["motion_hashes"] == right["motion_hashes"] and left["contact_hashes"] == right["contact_hashes"]


def fmt(value, digits=2):
    return f"{value:.{digits}f}"


def build_summary(results, scenarios, configs, rounds, args):
    by_key = {}
    for entry in results:
        by_key[(entry["scenario"], entry["config"], entry["round"])] = entry

    summary = {
        "tool": "jolt_same_frame_probe",
        "seed": args.seed,
        "threads": args.threads,
        "warmup": args.warmup,
        "sample": args.sample,
        "rounds": args.rounds,
        "platform": platform.platform(),
        "machine": platform.machine(),
        "scenarios": {},
        "comparisons": {},
        "determinism": {},
    }

    for scenario in scenarios:
        scenario_summary = {}
        for config in configs:
            rows = [by_key[(scenario, config, r)] for r in range(rounds)]
            p50s = [row["p50_us"] for row in rows]
            p95s = [row["p95_us"] for row in rows]
            stage_mean = {
                name: statistics.median(row["stage_mean_us"][name] for row in rows)
                for name in rows[0]["stage_mean_us"]
            }
            stage_median = {
                name: statistics.median(row["stage_median_us"][name] for row in rows)
                for name in rows[0]["stage_median_us"]
            }
            scenario_summary[config] = {
                "rounds": [
                    {
                        "round": row["round"],
                        "p50_us": row["p50_us"],
                        "p95_us": row["p95_us"],
                        "commit_ratio": row["commit_ratio"],
                        "stage_mean_us": row["stage_mean_us"],
                        "stage_median_us": row["stage_median_us"],
                        "motions_committed": row["motions_committed"],
                        "contacts_processed": row["contacts_processed"],
                        "motions_skipped": row["motions_skipped"],
                        "contacts_skipped": row["contacts_skipped"],
                        "growths_total": row["growths_total"],
                        "buffer_peak_max": row["buffer_peak_max"],
                        "extract_threads_max": row["extract_threads_max"],
                        "contact_threads_max": row["contact_threads_max"],
                        "tasks_min": row["tasks_min"],
                        "tasks_max": row["tasks_max"],
                        "active_min": row["active_min"],
                        "active_max": row["active_max"],
                        "substeps": row["substeps"],
                    }
                    for row in rows
                ],
                "p50_median_us": statistics.median(p50s),
                "p50_range_us": [min(p50s), max(p50s)],
                "p95_median_us": statistics.median(p95s),
                "p95_range_us": [min(p95s), max(p95s)],
                "stage_mean_us": stage_mean,
                "stage_median_us": stage_median,
                "commit_ratio_median": statistics.median(row["commit_ratio"] for row in rows),
                "threads": {
                    "budget": rows[0]["thread_budget"],
                    "jolt_workers": rows[0]["jolt_worker_threads"],
                    "extract_max": max(row["extract_threads_max"] for row in rows),
                    "contact_max": max(row["contact_threads_max"] for row in rows),
                },
            }
        summary["scenarios"][scenario] = scenario_summary

    # Determinism of normalized outputs across configurations on the same round.
    for scenario in scenarios:
        per_round = {}
        for r in range(rounds):
            reference = by_key[(scenario, configs[0], r)]
            mismatches = []
            for config in configs[1:]:
                if not same_hashes(reference, by_key[(scenario, config, r)]):
                    mismatches.append(config)
            if mismatches:
                raise RuntimeError(f"{scenario} round {r}: output mismatch: {mismatches}")
            per_round[str(r)] = {
                "reference": configs[0],
                "hash_mismatch_configs": mismatches,
            }
        summary["determinism"][scenario] = per_round

    def compare(baseline, candidate):
        comparison = {}
        for scenario in scenarios:
            base_rows = [by_key[(scenario, baseline, r)] for r in range(rounds)]
            cand_rows = [by_key[(scenario, candidate, r)] for r in range(rounds)]
            p50_deltas = [
                (cand["p50_us"] / base["p50_us"] - 1.0) * 100.0
                for base, cand in zip(base_rows, cand_rows)
            ]
            p95_deltas = [
                (cand["p95_us"] / base["p95_us"] - 1.0) * 100.0
                for base, cand in zip(base_rows, cand_rows)
            ]
            base_median_p50 = statistics.median(row["p50_us"] for row in base_rows)
            cand_median_p50 = statistics.median(row["p50_us"] for row in cand_rows)
            base_median_p95 = statistics.median(row["p95_us"] for row in base_rows)
            cand_median_p95 = statistics.median(row["p95_us"] for row in cand_rows)
            comparison[scenario] = {
                "paired_p50_delta_pct": p50_deltas,
                "paired_p95_delta_pct": p95_deltas,
                "median_p50_base_us": base_median_p50,
                "median_p50_candidate_us": cand_median_p50,
                "median_p50_delta_pct": (cand_median_p50 / base_median_p50 - 1.0) * 100.0,
                "median_p95_base_us": base_median_p95,
                "median_p95_candidate_us": cand_median_p95,
                "median_p95_delta_pct": (cand_median_p95 / base_median_p95 - 1.0) * 100.0,
                "all_rounds_p50_decrease": all(delta < 0.0 for delta in p50_deltas),
            }
        heavy = comparison.get("heavy")
        regular = comparison.get("small")
        stable = False
        if heavy is not None and regular is not None:
            stable = bool(
                heavy["all_rounds_p50_decrease"]
                and regular["median_p95_delta_pct"] <= 5.0
            )
        return comparison, stable

    for baseline, candidate in (("J1", "JN"), ("JN", "JN+"), ("J1", "JN+")):
        if baseline in configs and candidate in configs:
            comparison, stable = compare(baseline, candidate)
            summary["comparisons"][f"{candidate}_vs_{baseline}"] = {
                "stable_gain": stable,
                "scenarios": comparison,
            }

    jn_comparison = summary["comparisons"].get("JN_vs_J1", {})
    jnp_comparison = summary["comparisons"].get("JN+_vs_JN", {})
    jn_vs_j1 = jn_comparison.get("stable_gain", False)
    jnp_vs_jn = jnp_comparison.get("stable_gain", False)

    jn_heavy = jn_comparison.get("scenarios", {}).get("heavy")
    jn_regular = jn_comparison.get("scenarios", {}).get("small")
    jnp_heavy = jnp_comparison.get("scenarios", {}).get("heavy")
    jnp_regular = jnp_comparison.get("scenarios", {}).get("small")

    # Stage-cost attribution: median per-round stage means (candidate - baseline).
    cost_breakdown = {}
    for name, baseline, candidate in (
        ("JN_vs_J1", "J1", "JN"),
        ("JN+_vs_JN", "JN", "JN+"),
    ):
        if baseline not in configs or candidate not in configs:
            continue
        per_scenario = {}
        for scenario in scenarios:
            base = summary["scenarios"][scenario][baseline]["stage_mean_us"]
            cand = summary["scenarios"][scenario][candidate]["stage_mean_us"]
            per_scenario[scenario] = {
                stage: cand[stage] - base[stage]
                for stage in base
            }
        cost_breakdown[name] = per_scenario
    summary["cost_breakdown_us"] = cost_breakdown

    if jnp_vs_jn:
        verdict = "JN+ shows a stable gain over JN: parallel extraction pays off."
    elif jn_vs_j1:
        verdict = (
            "JN meets the stable-gain criterion over J1, but JN+ does not over JN: "
            "keep serial extraction."
        )
    elif summary["comparisons"].get("JN+_vs_J1", {}).get("stable_gain"):
        verdict = "JN+ meets the stable-gain criterion over J1."
    else:
        verdict = (
            "No configuration meets the stable-gain criterion; inspect the paired comparison "
            "table and stage-cost breakdown before widening the adapter."
        )
    summary["decision"] = {
        "jn_vs_j1_stable": bool(jn_vs_j1),
        "jnp_vs_jn_stable": bool(jnp_vs_jn),
        "jn_heavy_p50_delta_pct": jn_heavy["median_p50_delta_pct"] if jn_heavy else None,
        "jn_small_p95_delta_pct": jn_regular["median_p95_delta_pct"] if jn_regular else None,
        "jnp_heavy_p50_delta_pct": jnp_heavy["median_p50_delta_pct"] if jnp_heavy else None,
        "jnp_small_p95_delta_pct": jnp_regular["median_p95_delta_pct"] if jnp_regular else None,
        "stability_rule": (
            f"heavy: all {rounds} paired rounds decrease in p50; "
            "small: median p95 increase <= 5%"
        ),
        "verdict": verdict,
    }
    return summary


def write_markdown(summary, path):
    lines = []
    lines.append("# Jolt same-frame prototype experiment report")
    lines.append("")
    lines.append(f"- Platform: `{summary['platform']}` ({summary['machine']})")
    lines.append(f"- Seed: `{summary['seed']}`, threads budget (including caller): `{summary['threads']}`")
    lines.append(f"- Warmup: `{summary['warmup']}` steps, sample: `{summary['sample']}` steps, rounds: `{summary['rounds']}`")
    lines.append("- Each configuration round ran in a separate process; configurations were interleaved by round.")
    lines.append("- p50/p95 are computed over per-step total wall time (input freeze through last consumption).")
    lines.append("")
    lines.append("## Per-round results")
    lines.append("")
    for scenario, scenario_data in summary["scenarios"].items():
        lines.append(f"### `{scenario}`")
        lines.append("")
        lines.append("| config | round | p50 us | p95 us | commit ratio | extract mean us | update mean us | merge mean us | commit_motion mean us | commit_contact mean us |")
        lines.append("| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
        for config, config_data in scenario_data.items():
            for row in config_data["rounds"]:
                stage = row["stage_mean_us"]
                lines.append(
                    f"| {config} | {row['round']} | {fmt(row['p50_us'])} | {fmt(row['p95_us'])} | "
                    f"{row['commit_ratio']*100:.1f}% | {fmt(stage['extract_us'])} | "
                    f"{fmt(stage['update_us'])} | {fmt(stage['merge_us'])} | "
                    f"{fmt(stage['commit_motion_us'])} | {fmt(stage['commit_contact_us'])} |"
                )
        lines.append("")
        lines.append("| config | p50 median (range) us | p95 median (range) us | commit ratio median | tasks/step | observed extract threads | observed contact threads | motions | contacts | growths | buffer peak |")
        lines.append("| --- | --- | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |")
        for config, config_data in scenario_data.items():
            rows = config_data["rounds"]
            lines.append(
                f"| {config} | {fmt(config_data['p50_median_us'])} ({fmt(config_data['p50_range_us'][0])}-{fmt(config_data['p50_range_us'][1])}) | "
                f"{fmt(config_data['p95_median_us'])} ({fmt(config_data['p95_range_us'][0])}-{fmt(config_data['p95_range_us'][1])}) | "
                f"{config_data['commit_ratio_median']*100:.1f}% | "
                f"{rows[0]['tasks_min']}-{rows[0]['tasks_max']} | {config_data['threads']['extract_max']} | "
                f"{config_data['threads']['contact_max']} | {rows[0]['motions_committed']} | "
                f"{rows[0]['contacts_processed']} | {rows[0]['growths_total']} | {rows[0]['buffer_peak_max']} |"
            )
        lines.append("")

    lines.append("## Paired comparisons")
    lines.append("")
    for name, comparison in summary["comparisons"].items():
        lines.append(f"### {name} (stable gain: `{comparison['stable_gain']}`)")
        lines.append("")
        lines.append("| scenario | median p50 base us | median p50 candidate us | median p50 delta | all round p50 decrease | median p95 delta | paired p50 deltas per round | paired p95 deltas per round |")
        lines.append("| --- | ---: | ---: | ---: | --- | ---: | --- | --- |")
        for scenario, data in comparison["scenarios"].items():
            deltas = ", ".join(f"{d:+.1f}%" for d in data["paired_p50_delta_pct"])
            p95s = ", ".join(f"{d:+.1f}%" for d in data["paired_p95_delta_pct"])
            lines.append(
                f"| {scenario} | {fmt(data['median_p50_base_us'])} | {fmt(data['median_p50_candidate_us'])} | "
                f"{data['median_p50_delta_pct']:+.1f}% | {data['all_rounds_p50_decrease']} | "
                f"{data['median_p95_delta_pct']:+.1f}% | {deltas} | {p95s} |"
            )
        lines.append("")

    lines.append("## Determinism across configurations")
    lines.append("")
    lines.append("Per-step normalized motion/contact hashes are compared across configurations for the same round.")
    lines.append("")
    for scenario, per_round in summary["determinism"].items():
        mismatches = {r: data["hash_mismatch_configs"] for r, data in per_round.items() if data["hash_mismatch_configs"]}
        lines.append(f"- `{scenario}`: " + ("all rounds identical" if not mismatches else f"mismatches: {mismatches}"))
    lines.append("")
    lines.append("## Decision")
    lines.append("")
    lines.append(f"- Stability rule: {summary['decision']['stability_rule']}")
    lines.append(f"- JN vs J1 stable gain: `{summary['decision']['jn_vs_j1_stable']}` "
                 f"(heavy p50 {summary['decision']['jn_heavy_p50_delta_pct']:+.1f}%, "
                 f"small p95 {summary['decision']['jn_small_p95_delta_pct']:+.1f}%)")
    lines.append(f"- JN+ vs JN stable gain: `{summary['decision']['jnp_vs_jn_stable']}` "
                 f"(heavy p50 {summary['decision']['jnp_heavy_p50_delta_pct']:+.1f}%, "
                 f"small p95 {summary['decision']['jnp_small_p95_delta_pct']:+.1f}%)")
    lines.append(f"- Verdict: {summary['decision']['verdict']}")
    lines.append("")
    lines.append("### Stage-cost attribution (candidate minus baseline, median of round means, us)")
    lines.append("")
    lines.append("| comparison | scenario | input | update | extract | merge | commit_motion | commit_contact | total |")
    lines.append("| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for name, scenarios_data in summary.get("cost_breakdown_us", {}).items():
        for scenario, stage in scenarios_data.items():
            lines.append(
                f"| {name} | {scenario} | {stage['input_us']:+.2f} | {stage['update_us']:+.2f} | "
                f"{stage['extract_us']:+.2f} | {stage['merge_us']:+.2f} | "
                f"{stage['commit_motion_us']:+.2f} | {stage['commit_contact_us']:+.2f} | "
                f"{stage['total_us']:+.2f} |"
            )
    lines.append("")
    lines.append("## Notes")
    lines.append("")
    lines.append("- The prototype consumes Bullet-game-like motion and contact workloads on the caller thread; it does not measure DST `SetPosition`, Lua, or Bullet compatibility costs.")
    lines.append("- `tasks` is the number of extraction tasks (one inline serial task or one per slot chunk for JN+).")
    lines.append("- `commit ratio` is `(sum(commit_motion_us) + sum(commit_contact_us)) / sum(total_us)` over the same sample window.")
    lines.append("- Capacity overflow is reported explicitly; default buffers grow and record growth counts.")
    lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", default=str(DEFAULT_EXE), help="prototype executable")
    parser.add_argument("--scenarios", default="small,heavy", help="comma-separated scenarios")
    parser.add_argument("--configs", default="J1,JN,JN+", help="comma-separated configs")
    parser.add_argument("--threads", type=int, default=4, help="thread budget including caller")
    parser.add_argument("--warmup", type=int, default=120)
    parser.add_argument("--sample", type=int, default=600)
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--seed", type=int, default=1234)
    parser.add_argument("--out-dir", default=str(DEFAULT_OUT))
    parser.add_argument("--skip-self-test", action="store_true")
    parser.add_argument("--no-write", action="store_true", help="print report but do not write files")
    args = parser.parse_args()

    exe = Path(args.exe)
    if not exe.exists():
        parser.error(f"executable not found: {exe}")
    scenarios = [item.strip() for item in args.scenarios.split(",") if item.strip()]
    configs = [item.strip() for item in args.configs.split(",") if item.strip()]

    if not args.skip_self_test:
        print("== self-test ==")
        result = subprocess.run([str(exe), "--self-test"], text=True)
        if result.returncode != 0:
            raise SystemExit(result.returncode)
        print()

    results = []
    total_runs = len(scenarios) * len(configs) * args.rounds
    run_index = 0
    for round_index in range(args.rounds):
        offset = round_index % len(configs)
        ordered_configs = configs[offset:] + configs[:offset]
        for scenario in scenarios:
            for config in ordered_configs:
                run_index += 1
                print(
                    f"[{run_index}/{total_runs}] scenario={scenario} config={config} round={round_index}",
                    flush=True,
                )
                payload = run_one(
                    exe, scenario, config, args.threads,
                    args.warmup, args.sample, round_index, args.seed,
                )
                results.append(round_metrics(payload))

    summary = build_summary(results, scenarios, configs, args.rounds, args)
    out_dir = Path(args.out_dir)
    if not args.no_write:
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
        write_markdown(summary, out_dir / "REPORT.md")
        print(f"wrote {out_dir / 'summary.json'} and {out_dir / 'REPORT.md'}")
    else:
        print(json.dumps(summary, indent=2))
    print(summary["decision"]["verdict"])


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        raise SystemExit(1)
