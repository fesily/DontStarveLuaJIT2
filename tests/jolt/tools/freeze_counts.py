"""Validate ABBA or --continuous six-window freeze trials."""
import argparse
import json
from pathlib import Path
import re

from query_counts import parse_chunk


def unexpected_missing(prefabs):
    # The original butterflies normally leave at dusk.
    return {k: v["missing"] for k, v in prefabs.items() if k != "butterfly" and v["missing"]}


def analyze(folder, continuous=False, windows=6):
    data = json.loads((folder / "summary.json").read_text())
    if not all(data[k] for k in ("validated_measurement", "inputs_unchanged", "host_mapped")):
        raise ValueError("invalid measurement")
    lines = (folder / "game.log").read_text(errors="replace").splitlines(keepends=True)
    manifest = Path(data["module"]).with_name("query_names.inc")
    names = set(json.loads("[" + manifest.read_text() + "]"))
    rows = data["windows"]
    for row in rows:
        missing = unexpected_missing(row["prefabs"])
        if missing:
            raise ValueError(f"unexpected missing entities: {missing}")
    if not rows or (len(rows) != windows if continuous else len(rows) % 4) or len(names) not in (20, 26):
        raise ValueError("missing windows or query manifest")
    if continuous:
        print("validated_windows", data["validated_windows"], "non_butterfly_intact", True)
        if sum(line.startswith("JPAIRS ") for line in lines) != windows or any("JFREEZE_ERROR" in line for line in lines):
            raise ValueError("invalid continuous log")
    target = int(rows[0]["jolt"]["context"])
    print("phase frozen steps step_us commit_us solve_us creates removes remove_ms restore_ms points")
    totals = [[0] * 6 for _ in range(2)]
    rounds = []
    for i, row in enumerate(rows, 1):
        chunk = "".join(lines[row["start"]["line"]:row["end"]["line"]])
        record, = re.findall(r"^JFREEZE (.+)$", chunk, re.M)
        ctx, block, frozen, refreshed, restore, remove = map(int, record.split())
        p = row["physics"]
        steps = p["substeps"]
        continuing = continuous and i < len(rows)
        if (ctx != target or ctx != int(row["jolt"]["context"]) or block != i
                or frozen != int(continuous or i % 4 in (2, 3))
                or bool(restore) != (frozen and not continuing) or p["world_ccd_bodies"] or p["world_manifolds"]):
            raise ValueError("invalid freeze boundary")
        if continuous:
            pair_line, = re.findall(r"^JPAIRS (.+)$", chunk, re.M)
            world, index, count = map(int, pair_line.split())
            if (world, index) != (ctx, i) or count < 0 or (i > 1 and re.search(
                    rf"^JQUERY {ctx} (gap|lead) ", chunk, re.M)):
                raise ValueError("unexpected freeze interruption")
            missing = {k: v["missing"] for k, v in row["prefabs"].items() if v["missing"]}
            print(f"pairs={count} missing={missing} TPS={row['wall_tps']:.3f}")
        groups = parse_chunk(chunk, ctx, steps, names, frozen, refreshed, continuing=continuing)
        hits = groups[ctx]
        if any(sum(g["btDbvtBroadphase::calculateOverlappingPairs"]) == 0
               for other, g in groups.items() if other != ctx and sum(g["btDbvtBroadphase::collide"])):
            raise ValueError("unexpected non-target DBVT activity")
        adds = sum(hits["btDbvtBroadphase::createProxy"])
        drops = sum(hits["btDbvtBroadphase::destroyProxy"])
        if (adds != sum(hits["btCollisionWorld::addCollisionObject"])
                or drops != sum(hits["btCollisionWorld::removeCollisionObject"])):
            raise ValueError("proxy lifecycle mismatch")
        step, commit, solve = p["step_us_total"], p["integrate_us_mean"], p["solve_us_mean"]
        print(i, frozen, steps, round(step / steps, 2), round(commit, 2), round(solve, 2),
              adds, drops, round(remove / 1e6, 3), round(restore / 1e6, 3), row["jolt"]["physical_points"])
        for j, v in enumerate((steps, step, steps * commit, steps * solve, drops, remove)):
            totals[frozen][j] += v
        if continuous:
            print(f"remove_us={remove/1000/drops if drops else 0:.3f}")
            continue
        if i % 4 == 1:
            rounds.append([[0] * 4 for _ in range(2)])
        for j, v in enumerate((steps, step, row["progress"], row["observed_wall_s"])):
            rounds[-1][frozen][j] += v
    for i, (a, b) in enumerate(rounds, 1):
        print(f"ABBA {i}: step {(b[1]/b[0]/(a[1]/a[0])-1)*100:+.2f}%, "
              f"wall TPS {a[2]/a[3]:.3f} -> {b[2]/b[3]:.3f}")
    for steps, step, commit, solve, drops, remove in (totals[1:] if continuous else totals):
        print(f"{steps} steps: step={step/steps:.3f} commit={commit/steps:.3f} "
              f"solve={solve/steps:.3f} us/step, remove={remove/1000/drops if drops else 0:.3f} us/object")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--continuous", action="store_true")
    analyze(**vars(parser.parse_args()))
