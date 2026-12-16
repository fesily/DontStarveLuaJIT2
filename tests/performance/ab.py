"""Generic paired A/B benchmark wrapper for performance tools."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Callable, Mapping

from results import write_results

ARM_ENV = {
    "off": {"DS_LUAJIT_CCALL": "0", "DS_LUAJIT_DIRECT_BRIDGE": "0"},
    "direct": {"DS_LUAJIT_CCALL": "0", "DS_LUAJIT_DIRECT_BRIDGE": "1"},
    "ccall": {"DS_LUAJIT_CCALL": "1", "DS_LUAJIT_DIRECT_BRIDGE": "0"},
    "full": {"DS_LUAJIT_CCALL": "1", "DS_LUAJIT_DIRECT_BRIDGE": "1"},
}


def parse_arms(value: str, arms: Mapping[str, Mapping[str, str]] = ARM_ENV) -> list[str]:
    labels = [label.strip() for label in value.split(",") if label.strip()]
    if not labels:
        raise ValueError("at least one arm is required")
    unknown = [label for label in labels if label not in arms]
    if unknown:
        raise ValueError(f"unknown arm(s): {', '.join(unknown)}")
    if len(set(labels)) != len(labels):
        raise ValueError("duplicate arm(s)")
    return labels


def run_ab(
    arms: list[str],
    rounds: int,
    run_arm: Callable[[str, int], dict],
    *,
    output: Path,
    metadata: dict,
    metrics: tuple[str, ...] | list[str],
    columns: tuple[str, ...] | list[str],
    filename: str,
    csv_filename: str,
) -> list[dict]:
    """Run arms in interleaved order and write the shared result schema."""
    records: list[dict] = []
    for round_idx in range(rounds):
        order = list(arms) if round_idx % 2 == 0 else list(reversed(arms))
        for label in order:
            print(f"=== {label} round={round_idx}", flush=True)
            try:
                record = run_arm(label, round_idx)
            except Exception as exc:
                record = {
                    "label": label, "arm": label, "round": round_idx,
                    "warmup": False, "success": False, "error": str(exc),
                }
            records.append(record)
            kind = "RESULT" if record.get("success") else "ERROR"
            print(kind, json.dumps(record), flush=True)
    write_results(
        output, metadata, records, arms,
        metrics=metrics, columns=columns,
        filename=filename, csv_filename=csv_filename,
    )
    return records
