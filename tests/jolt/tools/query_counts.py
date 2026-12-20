"""Check world-scoped query windows and the separate post-window controls."""
import json
from pathlib import Path
import sys


def parse_chunk(chunk, target, steps, names, frozen=False, refreshed=0, *, continuing=False):
    records = {}
    for line in chunk.splitlines():
        if not line.startswith("JQUERY "):
            continue
        _, ctx, label, method, outside, inside = line.split()
        if label in ("gap", "lead"):
            continue
        values = int(outside), int(inside)
        group = records.setdefault((int(ctx), label), {})
        if min(values) < 0 or method in group:
            raise ValueError(line)
        group[method] = values
    if any(set(group) != names for group in records.values()):
        raise ValueError("incomplete query records")
    if continuing and (not frozen or refreshed):
        raise ValueError("invalid continuous freeze")
    control = {} if continuing else records.pop((target, "control"), {})
    expected = {"btCollisionWorld::rayTest", "btDbvtBroadphase::rayTest", "btDbvtBroadphase::aabbTest"}
    if (not continuing and not expected <= control.keys()) or any(
            v != (2 if k == "btDbvt::collideTV" else int(k in expected), 0) for k, v in control.items()):
        raise ValueError("query positive control failed")
    pairs = "btDbvtBroadphase::calculateOverlappingPairs"
    if frozen and not continuing:
        restore = records.pop((target, "restore"), {})
        if refreshed <= 0 or restore.get(pairs) != (1, 0):
            raise ValueError("missing deferred recovery")
        if "btDbvtBroadphase::setAabb" in names and restore["btDbvtBroadphase::setAabb"] != (refreshed, 0):
            raise ValueError("incomplete AABB recovery")
    result = records.get((target, "window"), {})
    if result.get(pairs) != (0, 0 if frozen else steps):
        raise ValueError("unexpected DBVT step coverage")
    if frozen:
        if any(sum(result[name]) for name in expected):
            raise ValueError("unexpected frozen query")
        for method in ("btDbvt::collideTV", "btDbvt::collideTTpersistentStack",
                       "btDbvtBroadphase::setAabb", "btCollisionWorld::updateSingleAabb"):
            if sum(result.get(method, ())):
                raise ValueError("unexpected tree maintenance")
    if any(label != "window" for ctx, label in records):
        raise ValueError("unexpected query group")
    return {ctx: group for (ctx, label), group in records.items()}


def analyze(folder):
    data = json.loads((folder / "summary.json").read_text())
    if not all(data[k] for k in ("validated_measurement", "inputs_unchanged", "host_mapped")):
        raise ValueError("invalid measurement")
    lines = (folder / "game.log").read_text(errors="replace").splitlines(keepends=True)
    manifest = Path(data["module"]).with_name("query_names.inc")
    names = set(json.loads("[" + manifest.read_text() + "]"))
    if len(names) != 20:
        raise ValueError("unexpected query manifest")
    totals = {}
    for row in data["windows"]:
        target = int(row["jolt"]["context"])
        chunk = "".join(lines[row["start"]["line"]:row["end"]["line"]])
        groups = parse_chunk(chunk, target, row["physics"]["substeps"], names)
        if "work" in row:
            queries = row["work"]["query"].values()
            print(row["phase"], target, "FindEntities", sum(q["count"] for q in queries),
                  "returned", sum(q["total"] for q in queries))
        for ctx, group in groups.items():
            for name, (outside, inside) in group.items():
                counts = totals.setdefault((ctx, name), [0, 0])
                counts[0] += outside
                counts[1] += inside
    print("context method outside inside")
    for key, counts in sorted(totals.items()):
        print(*key, *counts)


if __name__ == "__main__":
    analyze(Path(sys.argv[1]))
