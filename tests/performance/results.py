"""Shared result schema and summary for performance measurements."""

from __future__ import annotations

import csv
import json
import math
import statistics
from pathlib import Path

DEFAULT_METRICS = (
    "worldgen_map_wall_seconds", "worldgen_map_cpu_seconds",
    "server_launch_to_world_seconds", "client_launch_to_inject_seconds",
    "server_startup_cpu_seconds", "client_startup_cpu_seconds",
    "server_during_client_startup_cpu_seconds", "workflow_cpu_seconds",
    "client_launch_to_world_seconds", "workflow_to_ready_seconds",
    "test_total_seconds",
)

DEFAULT_COLUMNS = (
    "label", "vm_type", "round", "warmup", "success", "seed", "worldgen_map_wall_seconds",
    "worldgen_map_cpu_seconds", "worldgen_jit_enabled", "server_launch_to_world_seconds",
    "server_startup_cpu_seconds", "client_startup_cpu_seconds",
    "server_during_client_startup_cpu_seconds", "workflow_cpu_seconds",
    "client_launch_to_inject_seconds", "client_launch_to_world_seconds",
    "workflow_to_ready_seconds", "test_total_seconds", "error",
)


def summarize(records: list[dict], labels: list[str],
              metrics: tuple[str, ...] | list[str] = DEFAULT_METRICS) -> dict:
    measured = [r for r in records if not r["warmup"] and r["success"]]
    summary = {"groups": {}, "comparisons": {}}
    for label in labels:
        rows = [r for r in measured if r["label"] == label]
        summary["groups"][label] = {}
        for metric in metrics:
            values = [row[metric] for row in rows if row.get(metric) is not None]
            if values:
                summary["groups"][label][metric] = {
                    "samples": len(values), "median": statistics.median(values),
                    "min": min(values), "max": max(values),
                }
    baseline = {r["round"]: r for r in measured if r["label"] == labels[0]}
    for label in labels[1:]:
        comparison = {}
        for metric in metrics:
            ratios = [
                row[metric] / baseline[row["round"]][metric]
                for row in measured
                if row["label"] == label and row["round"] in baseline
                and row.get(metric, 0) and row[metric] > 0
                and baseline[row["round"]].get(metric, 0)
            ]
            if ratios:
                ratio = math.exp(statistics.mean(math.log(value) for value in ratios))
                comparison[metric] = {
                    "paired_samples": len(ratios), "geometric_mean_ratio": ratio,
                    "change_percent": (ratio - 1) * 100, "paired_ratios": ratios,
                }
        summary["comparisons"][f"{label}/{labels[0]}"] = comparison
    return summary


def write_results(
    output: Path, metadata: dict, records: list[dict], labels: list[str], *,
    metrics: tuple[str, ...] | list[str] = DEFAULT_METRICS,
    columns: tuple[str, ...] | list[str] = DEFAULT_COLUMNS,
    filename: str = "results.json",
    csv_filename: str = "results.csv",
) -> None:
    payload = {
        "schema_version": 1,
        "metadata": metadata,
        "runs": records,
        "summary": summarize(records, labels, metrics),
    }
    (output / filename).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    with (output / csv_filename).open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(records)
