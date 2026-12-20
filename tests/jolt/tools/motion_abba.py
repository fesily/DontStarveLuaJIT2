"""Validate two motion ABBA rounds within one continuous freeze."""
from collections import Counter
import json
from pathlib import Path
import re
import argparse

import freeze_counts


def parse(chunk, ctx, phase, calls, steps, optimized=False):
    payload, = re.findall(rf"^JCTX {ctx} JMAB (.+)$", chunk, re.M)
    values = list(map(int, payload.split()))
    arm, zero, middle, final, mid, last, saved, rescued, ns = values
    if (min(values) < 0 or arm != int(optimized or phase % 4 in (2, 3)) or not ns
            or zero + final != calls or middle + final != steps or not last
            or bool(middle) != bool(mid) or saved + rescued != arm * mid):
        raise ValueError("invalid sync coverage")
    return arm, Counter(steps=steps, calls=calls, middle=middle, zero=zero, mid=mid, last=last,
                        saved=saved, rescued=rescued, setters=mid + last - saved, motion=ns / 1000)


def describe(c):
    s = c["steps"]
    print(f"steps={s} calls={c['calls']} zero={c['zero']} middle={c['middle']} "
          f"mid={c['mid']} last={c['last']} saved={c['saved']} rescued={c['rescued']} "
          f"setters={c['setters']} motion={c['motion']/s:.3f} step={c['step']/s:.3f} "
          f"solve={c['solve']/s:.3f} TPS={c['ticks']/c['wall']:.3f}")
    if c["timed"]:
        print(f"launches={c['launches']} hits={c['hits']} timed={c['timed']} "
              f"age={c['age']/c['timed']:.3f} old={c['old']} invalid={c['invalid']}")


def analyze(folder, optimized=False):
    freeze_counts.analyze(folder, continuous=True, windows=6 if optimized else 8)
    data = json.loads((folder / "summary.json").read_text())
    lines = (folder / "game.log").read_text(errors="replace").splitlines(keepends=True)
    rounds = [[Counter(), Counter()] for _ in range(2)]
    for i, row in enumerate(data["windows"], 1):
        chunk = "".join(lines[row["start"]["line"]:row["end"]["line"]])
        p = row["physics"]
        arm, counts = parse(chunk, int(row["jolt"]["context"]), i, p["step_calls"], p["substeps"], optimized)
        if optimized and not counts["saved"]:
            raise ValueError("no merged writes in optimized window")
        counts.update(step=p["step_us_total"], solve=p["solve_us_mean"] * p["substeps"],
                      ticks=row["progress"], wall=row["observed_wall_s"])
        if data["life_probe"]:
            r = row["life"]["winona_catapult_projectile"]
            counts.update(launches=r["launches"], hits=r["hits"], timed=r["timed"],
                          age=r["ticks"], old=r["old"], invalid=r["invalid"])
        print(i, "AB"[arm], end=" ")
        describe(counts)
        rounds[(i - 1) // 4][arm].update(counts)
    if optimized:
        print("optimized total")
        describe(rounds[0][1] + rounds[1][1])
        return
    for label, (a, b) in zip(("first", "second", "total"), rounds + [
            [rounds[0][k] + rounds[1][k] for k in range(2)]]):
        if not b["saved"] or not a["mid"]:
            raise ValueError("no coalescing opportunity")
        print(label)
        describe(a)
        describe(b)
        for key in ("motion", "step", "solve", "setters"):
            print(key, f"{100*(b[key]/b['steps']/(a[key]/a['steps'])-1):+.2f}%")
        print("TPS", f"{100*(b['ticks']/b['wall']/(a['ticks']/a['wall'])-1):+.2f}%")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--optimized", action="store_true", help="six continuous merged windows")
    analyze(**vars(parser.parse_args()))
