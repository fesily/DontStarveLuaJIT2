"""Check motion coverage on the six-window frozen fixture."""
import json
from pathlib import Path
import re
import sys

import freeze_counts


def parse(chunk, ctx, calls, steps):
    writes, = re.findall(rf"^JCTX {ctx} JWRITES (\d+)$", chunk, re.M)
    rows = []
    for line in re.findall(rf"^JCTX {ctx} JMOTION (.+)$", chunk, re.M):
        i, *values = map(int, line.split())
        syncs, n, active, cold, equal, near, same, both = values
        if (i != len(rows) or min(values) < 0 or active > n or cold + equal + near > n
                or both > min(equal, same) or same + cold + equal - both > n
                or (not syncs and n) or (not i and same)):
            raise ValueError("invalid motion bucket")
        rows.append(values)
    zero, mid, end = rows
    if zero[0] + end[0] != calls or mid[0] + end[0] != steps or not int(writes):
        raise ValueError("motion coverage")
    return int(writes), rows


def analyze(folder):
    freeze_counts.analyze(folder, continuous=True)
    data = json.loads((folder / "summary.json").read_text())
    lines = (folder / "game.log").read_text(errors="replace").splitlines(keepends=True)
    totals = [[0] * 8 for _ in range(3)]
    writes = 0
    for row in data["windows"]:
        p = row["physics"]
        chunk = "".join(lines[row["start"]["line"]:row["end"]["line"]])
        count, buckets = parse(chunk, int(row["jolt"]["context"]), p["step_calls"], p["substeps"])
        writes += count
        print(row["phase"], "writes", count, "setters", sum(b[1] for b in buckets),
              "equal", sum(b[4] for b in buckets))
        for total, bucket in zip(totals, buckets):
            for i, value in enumerate(bucket):
                total[i] += value
    print("writes", writes)
    print("kind syncs setters active cold equal near_nonzero same_call equal_same_call")
    for kind, total in zip(("zero", "mid", "end"), totals):
        print(kind, *total)
    print("all", *map(sum, zip(*totals)))


if __name__ == "__main__":
    analyze(Path(sys.argv[1]))
