"""Check the diagnostic Jolt overlay, never interpret its stock phase names as Bullet timings."""
import hashlib
import json
from pathlib import Path
import sys

from stress_world import check


def audit(path, scene):
    run, = json.loads((path / "android_stress_results.json").read_text())["runs"]
    check(run["success"] and run["scene"] == scene, "audit fixture")
    raw = (path / "logs/stock-round0.log").read_bytes()
    counts, points = [], []
    changes = []
    for line in raw.decode(errors="replace").splitlines():
        if line.startswith("JAUDIT"):
            tag, *fields = line.split()
            step, n, direct, enabled, active, force, torque, ccd = map(int, fields)
            check(tag == "JAUDIT" and step == len(counts) and n == direct, line)
            if scene != "8":
                check(not any((n, enabled, active, force, torque, ccd)), line)
            if not counts or counts[-1] != n:
                changes.append([step, n])
            counts.append(n)
        if line.startswith("JMODEL_CONTACT "):
            check(int(line.split()[1]) == len(points), line)
            points.append(int(line.split()[-1]))
    check(len(counts) == len(points) == run["substeps"] > 0, "audit coverage")
    if scene != "8":
        check(not any(points), "mesh contacts in stress window")
    return dict(steps=len(counts), constraints=changes, mesh_points=sum(points),
                module_sha256=run["module_sha256"], log_sha256=hashlib.sha256(raw).hexdigest())


def analyze(path, scene, ticks, warmup):
    run, = json.loads((path / "android_stress_results.json").read_text())["runs"]
    check(run["success"] and run["scene"] == scene and run["progress_ticks"] == ticks and
          run["warmup_ticks"] == warmup and run["module_preloaded"] and
          run["check_initial_alive"] == run["check_end_alive"] == int(scene), "fixture")
    check(hashlib.sha256(Path(run["bullet_module"]).read_bytes()).hexdigest() == run["module_sha256"],
          "module changed")
    raw = (path / "logs/stock-round0.log").read_bytes()
    steps = alive = writes = destroyed = velocities = contacts = 0
    speed = 0.
    done = False
    counts, meshes = [], set()
    for line in raw.decode(errors="replace").splitlines():
        if not line.startswith(("JTAKE", "JLIVE", "JTRACE_ERROR")):
            continue
        check(not done, line)
        if line == f"JLIVE_DONE {steps}":
            done = True
            continue
        tag, *fields, peak = line.split()
        check(tag == "JTAKE", line)
        step, n, mesh, written, created, removed, velocity, hits = map(int, fields)
        steps += 1
        alive += created - removed
        check(steps == step and n == alive and 0 < written <= n and 0 <= float(peak) < 200 and
              min(mesh, created, removed, velocity, hits) >= 0, line)
        counts.append(n)
        meshes.add(mesh)
        writes += written
        destroyed += removed
        velocities += velocity
        contacts += hits
        speed = max(speed, float(peak))
    check(done and steps == run["substeps"] == run["predict_calls"] and
          min(contacts, velocities, destroyed) > 0 and run["world_manifolds"] == 0 and
          run["world_constraints"] == 0 and written == run["world_dynamic_bodies"], "coverage")
    return dict(source={k: run[k] for k in ("module_sha256", "snapshot_sha256", "warmup_ticks",
                                           "progress_ticks", "check_end_alive", "process_exit_code")},
                log_sha256=hashlib.sha256(raw).hexdigest(), steps=steps, calls=run["step_calls"],
                bodies=[min(counts), max(counts)], meshes=sorted(meshes), writes=writes,
                removed=destroyed, velocities=velocities, contacts=contacts, max_speed=speed)


if __name__ == "__main__":
    result = {s: analyze(Path(p), s, ticks, warmup)
              for (s, ticks, warmup), p in zip([("1504", 300, 180), ("1060", 150, 60)],
                                               sys.argv[1:3], strict=True)}
    if len(sys.argv) not in (3, 7):
        sys.exit("expected TAKE1504 TAKE1060 [AUDIT1504 AUDIT1060 AUDIT_DROPS SUMMARY]")
    if len(sys.argv) == 7:
        result["audit"] = {s: audit(Path(p), s) for s, p in zip(("1504", "1060", "8"), sys.argv[3:6])}
        with Path(sys.argv[6]).open("x") as out:
            json.dump(result, out, indent=2)
            out.write("\n")
    print(json.dumps(result, indent=2))
