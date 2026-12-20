"""Validate a --boats --cargo log; Shadow counts outer calls, Events counts substeps."""
import argparse
import math
from collections import Counter
from pathlib import Path

from check_boats import require


def check(path, mode, sail):
    check_text(path.read_text(errors="replace"), mode, sail)


def check_text(text, mode, sail, multi=False):
    for bad in ("invalid boat collision", "JLIVE_ERROR", "JTAKE_ERROR", "JWORLD_ERROR", "LUA ERROR"):
        require(bad not in text, bad)
    lines = text.splitlines()
    metrics = [dict(field.split("=", 1) for field in line.split()[1:])
               for line in lines if line.startswith("[bullet282-metrics] ")]
    require(len(metrics) == 1 and metrics[0]["invalid"] == "0", "invalid game metrics")
    counts = {int(metrics[0][s + "_calls"]) for s in ("predict", "collision", "islands", "solve", "integrate")}
    require(len(counts) == 1, "inconsistent stage calls")
    steps = counts.pop()
    before = [line.split()[1:] for line in lines if line.startswith("JWORLD_WINDOW ")]
    outer = int(metrics[0]["step_calls"])
    pre_events = 0
    if before:
        require(len(before) == 1 and text.count("JNEW " if multi else "JWORLD_BEGIN ") == 1, "world selection")
        calls, substeps, epochs, pre_events = map(int, before[0])
        require(calls and substeps and epochs == (substeps if mode == "events" else calls), "startup")
        require((pre_events > 0) == (mode == "events"), "startup dispatch")
        outer += calls
        print("startup calls/steps/events", calls, substeps, pre_events)
        if mode == "events" or multi:
            steps += substeps
    fleet = [line.split()[1:] for line in lines if line.startswith("JFLEET ")]
    done = [int(line.split()[1]) for line in lines if line.startswith("JLIVE_DONE ")]
    require(fleet and done == [len(fleet)], "incomplete window")
    changes = []
    peak = hits = 0
    previous = 0
    for i, row in enumerate(fleet, 1):
        epoch, hull, rim, pairs, add, remove = map(int, row[:6])
        require(epoch == i and hull == rim and previous + add - remove == pairs, str(row))
        require(add == max(0, pairs - previous) and remove == max(0, previous - pairs), "pair churn")
        previous = pairs
        if not changes or changes[-1] != (hull, pairs):
            changes.append((hull, pairs))
        gap = float(row[6])
        require(0 <= gap < .1, "drift")
        peak = max(peak, gap)
        if int(row[7]):
            require(pairs == 1, "unexpected rim contact")
            hits += int(row[7])
    expected = [(32, 32), (0, 0), (1, 0), (1, 1), (0, 0)]
    require(changes == ([(0, 0)] if multi else []) + ([(32, 0)] if before else []) + expected, str(changes))
    events = [line.split()[1:] for line in lines if line.startswith("JEVENTS ")]
    if mode == "events":
        require(len(events) == 1 and len(fleet) == steps, "missing takeover")
        _, serial, parallel, delivered = map(int, events[0])
        require(serial + parallel == steps and delivered > pre_events, "callback coverage")
    else:
        live = [line.split() for line in lines if line.startswith("JLIVE ")]
        require(not events and len(live) == len(fleet) == outer
                and int(live[-1][3]) == steps, "missing shadow")

    boats = [line.split("JBOAT\t")[1].split() for line in lines if "JBOAT\t" in line]
    require(Counter(row[1] for row in boats) == {"initial": 32, "sleep": 33, "wake": 1,
                                               "start": 1, "stop": 1}, "Lua fleet")
    ship = [row for row in boats if row[2] == "boat"]
    require([r[1] for r in ship] == ["initial", "sleep", "start", "wake", "stop", "sleep"]
            and len({r[3] for r in ship}) == 1 and ship[0][4] != ship[3][4], "Lua ship")
    callbacks = [line.split("JCARGO_HIT\t")[1].split() for line in lines if "JCARGO_HIT\t" in line]
    require(hits and callbacks, "missing contact")
    for _, helper, nx, ny, nz in callbacks:
        require(helper == ship[3][4] and float(nx) < -.95 and math.hypot(float(ny), float(nz)) < .1,
                "wrong helper or normal")
    samples = [line.split("JCARGO\t")[1].split() for line in lines if "JCARGO\t" in line]
    distances = [math.hypot(float(x), float(z)) for _, x, y, z in samples]
    if sail:
        motion = [line.split("JSAIL\t")[1].split() for line in lines if "JSAIL\t" in line]
        require(len(motion) == 21 and float(motion[-1][1]) < -.2, "no hull travel")
        print("hull dx", motion[-1][1])
    require(len(distances) == 21 and all(d < 4 for d in distances) and distances[0] < 1
            and max(distances) > 3 and distances[-1] < max(distances) - .1, "cargo trajectory")
    print(mode, "epochs", done[0], "gap", peak, "contacts", hits, "Lua", len(callbacks),
          "max/final", max(distances), distances[-1], "events", events)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("shadow", "events"))
    parser.add_argument("log", type=Path)
    parser.add_argument("--sail", action="store_true")
    args = parser.parse_args()
    check(args.log, args.mode, args.sail)
