"""Verify a complete paired matrix, including the separate subscription control."""
import json
from pathlib import Path
from statistics import mean
import sys

from event_matrix import MODES, SCENES, read, sha
from stress_world import check


def summarize(root, backend):
    control = read(root / "1504-4-control", "1504", "4", True)
    result = {"backend_sha256": sha(backend), "control": control, "scenes": {}}
    modules = {mode: sha(root / mode / "libbullet282_stock.so") for mode in MODES}
    check(len(set(modules.values())) == len(MODES) and
          control["module_sha256"] == modules["4"], "wrong control or duplicated mode")
    for scene, (snapshot, _, _, _) in SCENES.items():
        digest = sha(Path("builds/fixture-v2") / snapshot)
        if scene == "1504":
            check(control["snapshot_sha256"] == digest, "control snapshot")
        pairs = []
        for index in range(2):
            rows = {}
            for mode in MODES:
                r = read(root / f"{scene}-{mode}-{index}", scene, mode)
                check(r["module_sha256"] == modules[mode] and r["snapshot_sha256"] == digest,
                      "matrix identity")
                rows[mode] = r
            pairs.append(rows)
        comparison = {}
        for mode in MODES:
            values = [p[mode] for p in pairs]
            ratios = [r["step_us_per_substep"] / p["stock"]["step_us_per_substep"]
                      for r, p in zip(values, pairs)]
            comparison[mode] = {
                "physics_change_pct": [round((ratio - 1) * 100, 2) for ratio in ratios],
                "mean_paired_change_pct": round((mean(ratios) - 1) * 100, 2),
                **{key: round(mean(r[key] for r in values), 3)
                   for key in ("step_us_per_substep", "server_tps", "cpu_ms_per_tick")},
            }
        result["scenes"][scene] = {"rounds": pairs, "comparison": comparison}
    return result


if __name__ == "__main__":
    root, backend, output = map(Path, sys.argv[1:])
    summary = summarize(root, backend)
    with output.open("x") as out:
        json.dump(summary, out, indent=2, allow_nan=False)
        out.write("\n")
    for scene, data in summary["scenes"].items():
        print(scene, json.dumps(data["comparison"], indent=2))
