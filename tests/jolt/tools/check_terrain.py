"""Check the auto1060 x=29 boundary probe, including the simultaneous moving boat."""
import argparse
from collections import Counter
from pathlib import Path

from check_boats import require
from check_boat_live import check_text as check_boats


def check(path, mode, world_churn=False, multi=False):
    lines = path.read_text(errors="replace").splitlines()
    if multi:
        from check_multi import measured
        lines = measured(lines, mode)
    if world_churn:
        require(mode != "stock" and any(s.startswith("JWORLD_WINDOW ") for s in lines), "no startup")
        require(sum("JCHURN_DONE\t8960" in s for s in lines) == 1, "Lua churn")
        slots = [s.split()[1:] for s in lines if s.startswith("JSLOTS ")]
        require(len(slots) == 1, "slot summary")
        created, destroyed, reused, peak, alive = map(int, slots[0])
        require(created - destroyed == alive and created - reused == peak and
                destroyed >= 8960 and 0 < alive <= peak < 8192, "slot accounting")
        print("created/destroyed/reused/peak/alive", *slots[0])
    x = {1: [], 2: [], 3: []}
    hits = Counter()
    terrain = []
    for line in lines:
        if "JSHORE\t" in line:
            i, _, px, py, pz = line.split("JSHORE\t")[1].split()
            x[int(i)].append(float(px))
            require(abs(float(py)) < .1 and abs(float(pz) - 3 * (int(i) - 1)) < .1, line)
        elif "JSHORE_HIT\t" in line:
            i, px, nx, ny, nz = line.split("JSHORE_HIT\t")[1].split()
            require(i in ("1", "2") and abs(float(px) - 29) < .15, line)
            require(float(nx) * (-1 if i == "1" else 1) > .95 and
                    abs(float(ny)) + abs(float(nz)) < .1, line)
            hits[int(i)] += 1
        elif line.startswith("JTERRAIN "):
            terrain.append(list(map(int, line.split()[1:])))
    require(all(len(v) == 24 for v in x.values()) and hits[1] and hits[2], "Lua coverage")
    require(x[1][0] < 27 and x[2][0] > 31 and x[3][0] < 27, "launch")
    require(28.35 < max(x[1]) < 28.7 and 29.3 < min(x[2]) < 29.65 and x[3][-1] > 30, "crossing")
    print(mode, "closest/control", max(x[1]), min(x[2]), x[3][-1], "Lua hits", dict(hits))
    if mode == "stock":
        require(not terrain and not any(s.startswith("JLIVE") for s in lines), "not stock")
        return
    check_boats("\n".join(lines), mode, True, multi)
    require([int(s.split()[1]) for s in lines if s.startswith("JLIVE_DONE ")] == [len(terrain)], "coverage")
    first = next((row[0] for row in terrain if row[1]), None) if multi else 1
    require(first is not None, "no terrain")
    for i, (epoch, meshes, uploads, triangles, _, _) in enumerate(terrain, 1):
        require(epoch == i and meshes == (43 if i >= first else 0), "terrain membership")
        require((uploads, triangles) == ((43, 16764) if i == first else (0, 0)), "upload")
    sides = [sum(row[k] for row in terrain) for k in (4, 5)]
    require(all(sides), "missing Jolt boundary contact")
    print("Jolt boundary points", sides)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("stock", "shadow", "events"))
    parser.add_argument("log", type=Path)
    parser.add_argument("--world-churn", action="store_true")
    parser.add_argument("--multi", action="store_true")
    args = parser.parse_args()
    check(args.log, args.mode, args.world_churn, args.multi)
