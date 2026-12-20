"""Validate hosted Jolt stress windows and report diagnostic wall times."""
import hashlib
import json
import math
from pathlib import Path
import sys

from stress_world import check

FIELDS = ("epoch base end alive meshes create destroy teleport velocity damping filter contacts "
          "speed extent scan input update output backend").split()


def analyze(path, scene, ticks):
    run, = json.loads((path / "android_stress_results.json").read_text())["runs"]
    expected = run["predict_calls"]
    check(run["scene"] == scene and run["success"] and run["arm"] == "stock" and
          run["progress_ticks"] == ticks and run["substeps"] == expected > 0 and
          run["check_initial_alive"] == run["check_end_alive"] == int(scene), "fixture")
    check(hashlib.sha256(Path(run["bullet_module"]).read_bytes()).hexdigest() == run["module_sha256"],
          "module changed")
    raw = (path / "logs/stock-round0.log").read_bytes()
    rows, objects = [], []
    end = alive = 0
    done = False
    for line in raw.decode(errors="replace").splitlines():
        if line.startswith("JMODEL_CONTACT "):
            _, step, n, *rest = line.split()
            check(int(step) == len(objects) and int(rest[-1]) == 0, line)
            objects.append(int(n))
        if not line.startswith(("JLIVE", "JTRACE_ERROR")):
            continue
        tag, *values = line.split()
        check(not done, line)
        if tag == "JLIVE_DONE":
            check(values == [str(len(rows))], line)
            done = True
            continue
        check(tag == "JLIVE", line)
        r = dict(zip(FIELDS, [*map(int, values[:12]), *map(float, values[12:])], strict=True))
        alive += r["create"] - r["destroy"]
        check(r["epoch"] == len(rows)+1 and r["base"] == end <= r["end"] == len(objects) and
              r["alive"] == alive > 0 and all(n == alive + r["meshes"] for n in objects[end:]) and
              all(math.isfinite(v) and v >= 0 for v in r.values()) and
              r["speed"] < 200 and r["extent"] < 1024, line)
        end = r["end"]
        r["total"] = r["scan"] + r["backend"]
        rows.append(r)
    check(done and end == len(objects) == expected and len(rows) == run["step_calls"], "incomplete")
    regular = rows[1:]
    steps = expected - rows[0]["end"]
    totals = {k: sum(r[k] for r in regular) for k in FIELDS[5:12]}
    check(all(totals[k] for k in ("create", "destroy", "velocity", "contacts")), "empty workload")
    return dict(source={k: run[k] for k in ("module_sha256", "snapshot_sha256", "origin", "warmup_ticks",
                                             "progress_ticks", "process_exit_code")},
                log_sha256=hashlib.sha256(raw).hexdigest(), steps=expected, calls=len(rows),
                first=rows[0], subsequent=totals, regular_steps=steps,
                ranges={k: [min(r[k] for r in rows), max(r[k] for r in rows)]
                        for k in ("alive", "meshes", "speed", "extent")},
                us_per_step={k: round(sum(r[k] for r in regular)/steps, 2) for k in FIELDS[14:] + ["total"]})


if __name__ == "__main__":
    result = {s: analyze(Path(p), s, n) for s, n, p in zip(("1504", "1060"), (300, 150),
                                                          sys.argv[1:3], strict=True)}
    print(json.dumps(result, indent=2))
    if len(sys.argv) == 4:
        with Path(sys.argv[3]).open("x") as out:
            json.dump(result, out, indent=2)
            out.write("\n")
