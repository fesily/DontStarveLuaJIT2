"""Cross-check sealed output, Bullet body readback and Lua entity observations."""
import json
import math
from pathlib import Path
import sys

import drops
from stress_world import check


def analyze(path):
    data = drops.capture(path)
    ref = json.loads((Path(__file__).resolve().parents[1] / "results/shadow/summary.json").read_text())
    for key in ("snapshot_sha256", "origin"):
        check(data["source"][key] == ref["source"][key], key)
    plane, = set(data["initial"]) - set(data["ids"])
    output, game, hits = {}, {}, []
    published = calls = 0
    done = False
    for line in (path / "logs/stock-round0.log").read_text(errors="replace").splitlines():
        if line.startswith("JREPLACE_POS "):
            _, step, uid, *xyz = line.split()
            key = int(step), uid
            check(key not in output and uid in data["ids"], line)
            output[key] = tuple(map(float, xyz))
        elif line.startswith("JREPLACE_HIT "):
            _, step, a, b, *values = line.split()
            check((a == plane) != (b == plane) and len(values) == 6 and
                  all(math.isfinite(float(x)) for x in values), line)
            hits.append(["HIT", step, b if a == plane else a])
        elif line.startswith("JREPLACE_PUBLISH "):
            step = int(line.split()[1])
            check(published < step <= drops.STEPS, line)
            published = step
            calls += 1
        elif "JGAME_POS\t" in line:
            tick, lane, *xyz = line.split("JGAME_POS\t")[1].split()
            key = int(tick), int(lane)
            check(1 <= key[1] <= 8 and key not in game, line)
            game[key] = math.dist(tuple(map(float, xyz)), output[published, data["ids"][key[1]-1]])
        elif line == "JSHADOW_DONE":
            done = True
        elif line.startswith(("JREPLACE_", "JSHADOW_")) and not line.startswith("JSHADOW_BEGIN "):
            raise ValueError(line)
    check(done and published == drops.STEPS and len(output) == 8 * drops.STEPS, "incomplete")
    for tag, step, uid, *xyz in data["samples"]:
        check(tag == "OBS" and tuple(map(float, xyz)) == output[int(step), uid], (tag, step, uid))
    stats = drops.summarize(data, data["samples"] + hits)
    drops.verify(ref["stock"], stats)
    check(set(game) == {(t, i) for t in range(1, 120) for i in range(1, 9)}, "Lua coverage")
    check(max(game.values()) < .0001, max(game.items(), key=lambda pair: pair[1]))
    return dict(source=data["source"], log_sha256=data["log_sha256"], steps=published,
                publishes=calls, body_samples=len(output), lua_samples=len(game),
                max_lua_error=max(game.values()), contacts=len(hits), behavior=stats)


if __name__ == "__main__":
    text = json.dumps(analyze(Path(sys.argv[1])), indent=2)
    print(text)
    if len(sys.argv) == 3:
        with Path(sys.argv[2]).open("x") as out:
            print(text, file=out)
