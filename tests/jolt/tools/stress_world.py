"""Build a value-only world archive from the diagnostic fixture and test cold one-step imports."""
import argparse
from collections import Counter
import hashlib
import json
import math
from pathlib import Path
from statistics import mean
import subprocess
import zipfile

FIELDS = ("frame index kind type children flags state group mask rigid sx sy sz constant "
          "ox oy oz lx ly lz lw x y z qx qy qz qw vx vy vz wx wy wz ax ay az gx gy gz "
          "inv_mass friction restitution linear_damping angular_damping").split()
CONTACT = "frame objects active manifolds nonempty points awake_points mesh_points".split()


def check(condition, message):
    if not condition:
        raise ValueError(message)


def capture(path, scene):
    source = json.loads((path / "android_stress_results.json").read_text())
    run, = source["runs"]
    check(run["success"] and run["arm"] == "stock" and run["scene"] == scene and
          run["check_initial_alive"] == int(scene) and run["check_end_alive"] == int(scene), scene)
    raw = (path / "logs/stock-round0.log").read_bytes()
    check(hashlib.sha256(Path(run["bullet_module"]).read_bytes()).hexdigest() == run["module_sha256"],
          "capture module changed")
    keys = ("world_seed", "snapshot_sha256", "module_sha256", "origin", "warmup_ticks", "progress_ticks",
            "substeps", "active_mean", "manifolds_mean", "solver_iterations", "world_constraints",
            "world_dynamic_bodies", "world_active_bodies", "check_start", "check_end", "process_exit_code")
    model = dict(scene=scene, source={k: run[k] for k in keys}, log_sha256=hashlib.sha256(raw).hexdigest(),
                 fields=FIELDS, frames=[], contacts=[])
    for line in raw.decode(errors="replace").splitlines():
        if not line.startswith("JMODEL_"):
            continue
        tag, *v = line.split()
        if tag == "JMODEL_BEGIN":
            check(len(v) == 6 and int(v[0]) == len(model["frames"]) * 60, line)
            frame = dict(step=int(v[0]), dt=float(v[1]), count=int(v[2]), gravity=list(map(float, v[3:])), bodies=[])
            model["frames"].append(frame)
        elif tag == "JMODEL_BODY":
            check(len(v) == len(FIELDS), line)
            row = [int(v[0]), int(v[1]), v[2], *map(int, v[3:10]), *map(float, v[10:])]
            check(row[:2] == [frame["step"], len(frame["bodies"])] and all(map(math.isfinite, row[10:])), line)
            frame["bodies"].append(row)
        elif tag == "JMODEL_CONTACT":
            check(len(v) == len(CONTACT) and int(v[0]) == len(model["contacts"]), line)
            model["contacts"].append(dict(zip(CONTACT, map(int, v))))
    contacts = model["contacts"]
    check(len(contacts) == run["substeps"] == run["predict_calls"] and
          len(model["frames"]) == math.ceil(len(contacts) / 60), "incomplete measurement")
    for key in ("active", "manifolds"):
        check(math.isclose(mean(c[key] for c in contacts), run[key + "_mean"]), key)
    return model


def encode(frame, budget):
    rows = []
    counts = Counter()
    groups = Counter()
    shapes = Counter()
    check(frame["gravity"] == [0, -40, 0] and math.isclose(frame["dt"], 1 / 60, rel_tol=1e-6), "world")
    check(len(frame["bodies"]) == frame["count"], "body count")
    for idx, row in enumerate(frame["bodies"]):
        check(len(row) == len(FIELDS) and row[:2] == [frame["step"], idx], "body identity")
        check(all(map(math.isfinite, row[10:])), "non-finite body")
        b = dict(zip(FIELDS, row))
        k = b["kind"]
        check(b["rigid"] and b["flags"] in (0, 1) and b["state"] in (1, 2, 3) and
              b["group"] >= 0 and b["mask"] >= 0 and (b["inv_mass"] == 0) == bool(b["flags"]), b)
        if k == "other":
            check(b["type"] == 21 and b["flags"] == 1, b)
            counts["mesh"] += 1
            continue
        check(row[17:21] == row[24:28] == [0, 0, 0, 1] and b["ox"] == b["oz"] == 0 and
              row[31:34] == [0, 0, 0], b)
        if k == "plane":
            check(row[10:17] == [0, 1, 0, 0, 0, 0, 0] and row[21:24] == [0, 0, 0] and b["flags"], b)
        else:
            check(k in ("capsule", "sphere") and b["children"] == 1 and
                  (k != "capsule" or b["sz"] == 1), b)
        dynamic = not b["flags"]
        sleeping = dynamic and b["state"] == 2
        if dynamic:
            check(row[34:40] == [0, 0, 0, 0, -40, 0], b)
            counts["dynamic"] += 1
            counts["awake"] += not sleeping
            counts["moving_xz"] += math.hypot(b["vx"], b["vz"]) > 0.01
        counts[k] += 1
        groups[f"{b['group']}:{b['mask']}"] += 1
        shapes[f"{k}:{b['sx']:.5g}:{b['sy']:.5g}:{b['oy']:.5g}:{b['inv_mass']:.5g}"] += 1
        rows.append([k, int(sleeping), b["group"], b["mask"], b["inv_mass"], b["sx"], b["sy"],
                     b["oy"], *row[41:45], *row[21:24], *row[28:31]])
    check(counts["plane"] == 1 and counts["dynamic"] > 0, counts)
    header = [frame["step"], len(rows), budget, frame["dt"], *frame["gravity"]]
    text = "".join(" ".join(map(str, line)) + "\n" for line in [header, *rows])
    return text, dict(counts=counts, filters=groups, shapes=shapes)


def replay(model, exe):
    contacts = model["contacts"]
    check(len(contacts) == model["source"]["substeps"] > 0 and
          [c["frame"] for c in contacts] == list(range(len(contacts))) and
          [f["step"] for f in model["frames"]] == list(range(0, len(contacts), 60)), "incomplete time series")
    check(model["fields"] == FIELDS and not any(c["mesh_points"] for c in contacts),
          "schema mismatch or unmodeled mesh contacts")
    inputs, details = [], []
    for frame in model["frames"]:
        for budget in (1, 4):
            text, detail = encode(frame, budget)
            inputs.append(text)
        details.append(detail)
    output = subprocess.run([exe, "--world-stdin"], input="".join(inputs), text=True,
                            stdout=subprocess.PIPE, check=True).stdout.splitlines()
    check(len(output) == len(inputs), "missing replay")
    for i, (frame, detail) in enumerate(zip(model["frames"], details)):
        a, b = [list(map(int, line.split())) for line in output[2*i:2*i+2]]
        ref = model["contacts"][frame["step"]]
        check(len(a) == 8 and a[:2] == [frame["step"], 1] and b[:2] == [frame["step"], 4] and
              a[2:] == b[2:], ("thread divergence", a, b))
        check(a[2] + detail["counts"]["mesh"] == frame["count"] == ref["objects"] and
              a[3] == detail["counts"]["awake"] and a[5] > 0, (a, detail["counts"]))
        window = contacts[frame["step"]:frame["step"]+60]
        detail.update(source=ref, imported=a[2], initial_active=a[3], final_active=a[4],
                      window_means={k: mean(c[k] for c in window) for k in CONTACT[1:]},
                      reported_points=a[5], motion_hash=str(a[6]), contact_hash=str(a[7]))
    return details


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--capture", type=Path, nargs=2, metavar=("RUN1504", "RUN1060"))
    args = parser.parse_args()
    root = args.root
    archive = root / "worlds.zip"
    if args.capture:
        models = [capture(path, scene) for path, scene in zip(args.capture, ("1504", "1060"))]
        root.mkdir(parents=True, exist_ok=False)
        with zipfile.ZipFile(archive, "x", zipfile.ZIP_DEFLATED) as z:
            for model in models:
                z.writestr(model["scene"] + ".json", json.dumps(model, separators=(",", ":")))
    lines = ["# DST stress-world reconstruction", "",
             "Mac.apk hosted Android 2.3.1, stock replacement with diagnostics. "
             "Cold one-step imports, not continuous replay or performance measurements. "
             "Each snapshot matched between 1 and 4 threads including full output hashes.", ""]
    summary = {}
    with zipfile.ZipFile(archive) as z:
        for scene in ("1504", "1060"):
            model = json.loads(z.read(scene + ".json"))
            details = replay(model, args.exe.resolve())
            src = model["source"]
            gap = sum(d["reported_points"] for d in details) / sum(d["source"]["awake_points"] for d in details) - 1
            summary[scene] = dict(source=src, snapshots=details, point_delta_fraction=gap)
            lines.extend([f"## {scene}", "",
                          f"Origin {src['origin']}, warmup {src['warmup_ticks']} ticks, "
                          f"{src['progress_ticks']} ticks / {src['substeps']} physics steps. "
                          f"Mean active {src['active_mean']:.1f}; mean cached manifolds {src['manifolds_mean']:.1f}. "
                          f"Sum of Jolt reports vs DST awake points over snapshot steps: {gap:+.2%}.",
                          "", "| Step | Objects | Static meshes omitted | Dynamic | Moving XZ | Awake in | "
                          "DST active | Jolt active | DST cached pts | DST awake pts | Jolt pts |",
                          "|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"])
            for d in details:
                c, s = d["counts"], d["source"]
                values = [s["frame"], s["objects"], c["mesh"], c["dynamic"], c["moving_xz"],
                          d["initial_active"], s["active"], d["final_active"], s["points"],
                          s["awake_points"], d["reported_points"]]
                lines.append("| " + " | ".join(map(str, values)) + " |")
            lines += ["", "Original window means (all substeps, not interpolated from snapshots):", "",
                      "| Steps | Objects | Active | Manifolds | Cached pts | Awake pts | Mesh pts |",
                      "|---|---:|---:|---:|---:|---:|---:|"]
            for d in details:
                start = d["source"]["frame"]
                keys = ("objects", "active", "manifolds", "points", "awake_points", "mesh_points")
                lines.append(f"| {start}-{min(start+59, src['substeps']-1)} | " +
                             " | ".join(f"{d['window_means'][k]:.1f}" for k in keys) + " |")
            lines.append("")
    lines += ["Moving XZ counts dynamic bodies above 0.01 units/s. DST active and contacts are sampled "
              "after collision detection, Jolt active after Update. Awake points exclude dormant-only pairs "
              "and mesh contacts. Jolt points count new/persisted listener reports, not cached points. "
              "These measures expose differences; equality is not a correctness requirement."]
    (root / "summary.json").write_text(json.dumps(summary, indent=2))
    (root / "REPORT.md").write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
