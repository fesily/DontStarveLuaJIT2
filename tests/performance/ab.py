"""Generic paired A/B benchmark wrapper for performance tools."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Callable, Mapping

from results import write_results

# Only switches actually honored by the current tree belong here. Additional
# arms can be injected with --arm-env LABEL=KEY=VALUE[,KEY=VALUE].
DEFAULT_ARM_ENV = {
    "off": {"DS_LUAJIT_DIRECT_BRIDGE": "0"},
    "direct": {"DS_LUAJIT_DIRECT_BRIDGE": "1"},
}


def parse_arm_envs(
    specs: list[str] | tuple[str, ...] | None,
    base: Mapping[str, Mapping[str, str]] | None = None,
) -> dict[str, dict[str, str]]:
    """Merge ``LABEL=KEY=VALUE[,KEY=VALUE]`` specs into an arm-env table."""
    arms = {
        label: {str(key): str(value) for key, value in env.items()}
        for label, env in (base or DEFAULT_ARM_ENV).items()
    }
    for spec in specs or ():
        label, separator, body = spec.partition("=")
        label = label.strip()
        if not separator or not label:
            raise ValueError(
                f"invalid --arm-env {spec!r}; expected LABEL=KEY=VALUE[,KEY=VALUE]"
            )
        env: dict[str, str] = {}
        for item in body.split(","):
            item = item.strip()
            if not item:
                continue
            key, sep, value = item.partition("=")
            key = key.strip()
            if not sep or not key:
                raise ValueError(
                    f"invalid --arm-env {spec!r}; expected LABEL=KEY=VALUE[,KEY=VALUE]"
                )
            env[key] = value
        arms[label] = env
    return arms


def parse_arms(
    value: str,
    arms: Mapping[str, Mapping[str, str]] | None = None,
) -> list[str]:
    labels = [label.strip() for label in value.split(",") if label.strip()]
    if not labels:
        raise ValueError("at least one arm is required")
    available = DEFAULT_ARM_ENV if arms is None else arms
    unknown = [label for label in labels if label not in available]
    if unknown:
        raise ValueError(f"unknown arm(s): {', '.join(unknown)}")
    if len(set(labels)) != len(labels):
        raise ValueError("duplicate arm(s)")
    return labels


def run_ab(
    arms: list[str],
    rounds: int,
    run_arm: Callable[[str, int, dict[str, str]], dict],
    *,
    arm_env: Mapping[str, Mapping[str, str]] | None = None,
    output: Path,
    metadata: dict,
    metrics: tuple[str, ...] | list[str],
    columns: tuple[str, ...] | list[str],
    filename: str,
    csv_filename: str,
) -> list[dict]:
    """Run arms in interleaved order and write the shared result schema."""
    envs = DEFAULT_ARM_ENV if arm_env is None else arm_env
    records: list[dict] = []
    for round_idx in range(rounds):
        order = list(arms) if round_idx % 2 == 0 else list(reversed(arms))
        for label in order:
            env = dict(envs[label])
            print(f"=== {label} round={round_idx} env={env}", flush=True)
            try:
                record = run_arm(label, round_idx, env)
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
