"""Compare only validated, fully closed, corresponding game soak windows."""
import argparse
import json
from pathlib import Path


def load(folder):
    result = json.loads((folder / "summary.json").read_text())
    samples = [json.loads(line) for line in (folder / "samples.jsonl").read_text().splitlines()]
    if samples:
        assert {s["pid"] for s in samples} == {result["pid"]}
    windows = {}
    for row in result["windows"]:
        phase = row["phase"]
        if row.get("validation_error"):
            continue
        selected = [s for s in samples if s["phase"] == f"tick-window-{phase}"]
        rss = [s["rss_bytes"] for s in selected if s["rss_bytes"] is not None]
        threads = [s["threads"] for s in selected if s["threads"] is not None]
        windows[phase] = {
            "phase": phase, "progress_ticks": row["progress"],
            "tick_start": row["tick_start"], "tick_end": row["tick_end"],
            "alive": row["check"]["alive"], "missing": row["check"]["missing"],
            "prefab_missing": {k: v["missing"] for k, v in row["prefabs"].items() if v["missing"]},
            "day_phase": row["check"]["phase"], "wall_s": row["observed_wall_s"],
            "wall_tps": row["wall_tps"], "server_tps": row["metrics"]["server_tps"],
            "wall_p99_ms": row["metrics"]["wall_p99_ms"], "wall_max_ms": row["metrics"]["wall_max_ms"],
            "step_us_per_substep": row["physics"]["step_us_per_substep"],
            "step_us_max": row["physics"]["step_us_max"], "step_calls": row["physics"]["step_calls"],
            "substeps": row["physics"]["substeps"], "step_us_total": row["physics"]["step_us_total"],
            "dynamic_bodies": row["physics"]["world_dynamic_bodies"],
            "active_bodies": row["physics"]["world_active_bodies"],
            "manifolds": row["physics"]["world_manifolds"],
            "rss_start_mib": row["start"]["rss_bytes"] / 1048576,
            "rss_end_mib": row["end"]["rss_bytes"] / 1048576,
            "rss_range_mib": [min(rss) / 1048576, max(rss) / 1048576] if rss else None,
            "threads_range": [min(threads), max(threads)] if threads else None,
            "samples": len(selected), "jolt": row.get("jolt"),
        }
    return result, windows


def compare(candidate, baseline):
    j, jw = load(candidate)
    b, bw = load(baseline)
    assert j["arm"] == "jolt" and b["arm"] == "stock"
    assert j["host_mapped"] and not b["host_mapped"]
    assert j.get("frame_probe", False) == b.get("frame_probe", False)
    assert j.get("life_probe", False) == b.get("life_probe", False)
    assert j.get("awake_rocks", False) == b.get("awake_rocks", False)
    assert j.get("scene_center") == b.get("scene_center")
    assert j.get("protect_player") == b.get("protect_player")
    if j.get("life_probe") or j.get("awake_rocks") or j.get("frame_probe"):
        assert j["soak_script_sha256"] == b["soak_script_sha256"]
    if j.get("frame_probe"):
        assert j.get("work_clock_sha256") == b.get("work_clock_sha256")
    for key in ("ticks_requested", "phase_ticks", "snapshot_sha256", "scene", "fixed_spawn",
                "world_seed", "runtime_sha256", "game_elf_sha256", "apk_sha256",
                "fixture_preload_sha256", "vm_report"):
        assert j[key] == b[key], key
    assert j["prefab_checks"]["-1"] == b["prefab_checks"]["-1"]
    assert j["prefab_checks"]["0"] == b["prefab_checks"]["0"]
    assert all(r["inputs_unchanged"] for r in (j, b))
    common = sorted(set(jw) & set(bw))
    assert common == list(range(1, len(common) + 1)), "no skipping failed windows"
    if common:
        assert len({jw[i]["jolt"]["context"] for i in common}) == 1
        for arm in (jw, bw):
            assert all(arm[i]["tick_end"] == arm[i + 1]["tick_start"] for i in common[:-1])
    percent = lambda x, y: 100 * (x / y - 1)
    paired = []
    for phase in common:
        a, z = jw[phase], bw[phase]
        assert a["progress_ticks"] == z["progress_ticks"] == j["phase_ticks"]
        paired.append(dict(phase=phase, jolt=a, stock=z, changes={
            k: percent(a[k], z[k]) for k in ("wall_s", "server_tps", "wall_tps", "step_us_per_substep")
        }))
    totals = {}
    for label, windows in (("jolt", jw), ("stock", bw)):
        rows = [windows[i] for i in common]
        if rows:
            ticks = sum(r["progress_ticks"] for r in rows)
            wall = sum(r["wall_s"] for r in rows)
            substeps = sum(r["substeps"] for r in rows)
            totals[label] = dict(ticks=ticks, wall_s=wall, wall_tps=ticks / wall,
                                 substeps=substeps, step_us_per_substep=sum(
                                     r["step_us_total"] for r in rows) / substeps)
    return dict(common_phases=common, paired=paired, aggregate=totals,
                jolt_windows=jw, stock_windows=bw,
                jolt_summary=str(candidate / "summary.json"), stock_summary=str(baseline / "summary.json"))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("jolt", type=Path)
    p.add_argument("stock", type=Path)
    p.add_argument("output", type=Path)
    args = p.parse_args()
    with args.output.open("x") as out:
        json.dump(compare(args.jolt, args.stock), out, indent=2)
        out.write("\n")
