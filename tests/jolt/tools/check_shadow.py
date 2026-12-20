"""Check the in-process drop shadow against Bullet from the same run."""
import json
from pathlib import Path
import sys

import drops
from stress_world import check


def analyze(path):
    data = drops.capture(path)
    lines = (path / "logs/stock-round0.log").read_text(errors="replace").splitlines()
    events = [line.removeprefix("JSHADOW_").split() for line in lines if line.startswith("JSHADOW_")]
    check(events and events[0][0] == "BEGIN" and events[-1] == ["DONE"], "shadow incomplete")
    _, selected, excluded, threads = events[0]
    total = int(next(line.split()[3] for line in lines if line.startswith("JTRACE_STEP 0 ")))
    check(int(selected) == 9 and total == 9 + int(excluded) and int(threads) == 4, events[0])
    samples = events[1:-1]
    check(all(row[0] in ("OBS", "HIT") for row in samples), "shadow error")
    stock = drops.summarize(data, data["samples"])
    jolt = drops.summarize(data, samples)
    drops.verify(stock, jolt)
    return dict(source=data["source"], log_sha256=data["log_sha256"], selected=9,
                excluded=int(excluded), thread_budget=int(threads), steps=drops.STEPS,
                contacts=sum(row[0] == "HIT" for row in samples), stock=stock, jolt=jolt)


if __name__ == "__main__":
    result = analyze(Path(sys.argv[1]))
    print(json.dumps(result, indent=2))
    if len(sys.argv) == 3:
        with Path(sys.argv[2]).open("x") as out:
            json.dump(result, out, indent=2)
            out.write("\n")
