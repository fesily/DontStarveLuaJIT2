"""Attribute a --multi-phases soak without adding nested timers twice."""
import json
import math
from pathlib import Path
import re
import sys


def breakdown(row, chunk, counts=None):
    p = row["physics"]
    context = int(row["jolt"]["context"])
    payload, = re.findall(rf"^JCTX {context} JPHASES (.+)$", chunk, re.M)
    calls, steps, writes, *values = payload.split()
    n = int(steps)
    if not (int(calls) == p["step_calls"] and n == p["substeps"] > 0
            and 0 <= int(writes) <= n * 8191):
        raise ValueError("phase coverage")
    host = dict(zip(("input", "update", "output"), map(float, values[:3]), strict=True))
    commit = dict(zip(("check", "write_aabb", "pairs", "baseline", "enqueue"),
                      (int(v) / 1000 for v in values[3:-1]), strict=True))
    dispatch = int(values[-1]) / 1000
    # Native parent counters are truncated to integral us once per window.
    def residual(total, children):
        rest = total - sum(children)
        if rest < -1:
            raise ValueError("nested timers exceed parent")
        return max(rest, 0)

    solve = n * p["solve_us_mean"]
    integrate = n * p["integrate_us_mean"]
    phases = {k: n * p[k + "_us_mean"] for k in ("predict", "collision", "islands")}
    outer = residual(p["step_us_total"], [*phases.values(), solve, integrate, dispatch])
    phases.update(**host, solve_other=residual(solve, host.values()), **commit,
                  commit_other=residual(integrate, commit.values()), dispatch=dispatch, outer=outer)
    bounds = re.findall(rf"^JCTX {context} JAABB (.+)$", chunk, re.M)
    if bounds:
        record, = bounds
        body, proxy, asleep, equal, both, skipped = map(int, record.split())
        if not (body + proxy == int(values[4]) and 0 <= both <= min(asleep, equal)
                and asleep + equal - both <= int(writes) and skipped in (0, equal)):
            raise ValueError("invalid AABB coverage")
        del phases["write_aabb"]
        phases.update(body=body / 1000, proxy_with_check=proxy / 1000)
        if counts is not None:
            counts.append((int(writes), asleep, equal, both, skipped))
    records = re.findall(rf"^JCTX {context} JOUTER (.+)$", chunk, re.M)
    if records:
        record, = records
        names = ("motion_sync", "pre_tick", "post_tick", "activation", "predictive", "actions")
        detail = dict(zip(names, (int(v) / 1000 for v in record.split()), strict=True))
        phases.update(**detail, outer_other=residual(phases.pop("outer"), detail.values()))
    if not all(math.isfinite(t) and t >= 0 for t in phases.values()):
        raise ValueError("invalid timing")
    return phases


def analyze(folder):
    data = json.loads((folder / "summary.json").read_text())
    if not data["validated_measurement"] or not data["inputs_unchanged"]:
        raise ValueError("invalid soak")
    lines = (folder / "game.log").read_text(errors="replace").splitlines(keepends=True)
    rows = data["windows"]
    counts = []
    parts = [breakdown(r, "".join(lines[r["start"]["line"]:r["end"]["line"]]), counts) for r in rows]
    if any(part.keys() != parts[0].keys() for part in parts):
        raise ValueError("inconsistent phase coverage")
    if counts:
        writes, asleep, equal, both, skipped = map(sum, zip(*counts))
        print(f"writes={writes} asleep={asleep} equal={equal} equal_asleep={both} skipped={skipped}")
    n = sum(r["physics"]["substeps"] for r in rows)
    total = sum(r["physics"]["step_us_total"] for r in rows)
    print(f"{n} substeps, {total/n:.3f} us/substep; window means in us")
    for key in parts[0]:
        us = sum(part[key] for part in parts)
        print(f"{key:16} {us/n:9.3f} {100*us/total:6.2f}%",
              *(f"{part[key]/r['physics']['substeps']:.3f}" for r, part in zip(rows, parts)))


if __name__ == "__main__":
    analyze(Path(sys.argv[1]))
