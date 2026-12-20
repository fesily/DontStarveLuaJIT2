"""Check one --audit-drops / --boats log against the auto1060 fixture."""
from collections import Counter, defaultdict
import math
from pathlib import Path
import sys


def require(ok, message):
    if not ok:
        raise ValueError(message)


def check(path):
    events = defaultdict(list)
    joints = defaultdict(list)
    objects = {}
    counts = []
    for line in path.read_text(errors="replace").splitlines():
        require("invalid boat collision, removing." not in line and "JAUDIT_ERROR" not in line, line)
        if "JBOAT\t" in line:
            _, event, prefab, guid, helper, x, z = line.split("JBOAT\t")[1].split()
            events[guid].append((event, prefab, int(helper), (float(x), float(z))))
        elif line.startswith("JJOINT "):
            _, step, kind, a, b, sa, sb, ga, gb, x, z, u, v = line.split()
            require((kind, sa, sb, ga, gb) == ("11", "21", "13", "64", "512"), line)
            require(min(int(a), int(b)) >= 0 and (x, z) == (u, v), line)
            joints[int(step)].append((a, b, (float(u), float(v))))
        elif line.startswith("JAUDIT "):
            step, n, raw, enabled, *_ = map(int, line.split()[1:])
            require(step == len(counts) and n == raw == enabled == len(joints[step]), line)
            require(len({uid for row in joints[step] for uid in row[:2]}) == 2 * n, line)
            counts.append(n)
        elif line.startswith("JMODEL_CONTACT "):
            _, step, total, *_ = line.split()
            objects[int(step)] = int(total)

    require(len(counts) == 240 and set(objects) == set(range(240)), "incomplete window")
    require(Counter(rows[0][1] for rows in events.values()) ==
            {"boat": 1, "boat_pirate": 3, "boat_otterden": 28}, "unexpected fleet")
    for rows in events.values():
        expected = ["initial", "sleep"]
        if rows[0][1] == "boat":
            expected += ["start", "wake", "stop", "sleep"]
            require(rows[0][2] != rows[3][2] == rows[4][2], "helper not recreated")
            target = rows[3][3]
        require([row[0] for row in rows] == expected, str(rows))
        for event, _, helper, _ in rows:
            require((helper > 0) == (event in ("initial", "wake", "stop")), str(rows))

    changes = [(i, n) for i, n in enumerate(counts) if not i or n != counts[i - 1]]
    require([n for _, n in changes] == [32, 0, 1, 0], str(changes))
    (_, _), (sleep, _), (bind, _), (stop, _) = changes
    initial = [rows[0][3] for rows in events.values()]
    matches = [min(initial, key=lambda p: math.dist(p, pos)) for _, _, pos in joints[0]]
    error = max(math.dist(pos, match) for (_, _, pos), match in zip(joints[0], matches))
    require(len(set(matches)) == 32 and error < .01, "fleet position mismatch")
    require(all(math.dist(joints[i][0][2], target) < .01 for i in range(bind, stop)), "wrong boat")
    base = objects[sleep]
    require(objects[sleep - 1] == base + 64 and objects[stop] == base, "unexpected unload")
    added = next(i for i in range(sleep, bind + 1) if objects[i] == base + 2)
    print(f"joint changes={changes}, records={sum(counts)}, max XZ error={error:.6g}, "
          f"two extra objects at {added}, binding gap={bind - added} substeps")


if __name__ == "__main__":
    check(Path(sys.argv[1]))
