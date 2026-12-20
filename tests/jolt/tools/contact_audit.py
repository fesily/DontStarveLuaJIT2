"""Audit full dispatch or exercise the same dynamic pairs on the sparse module."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from multi_bench import SCENES, check, read, sha

LAUNCH = """import stress_ab as s, sys, os
from pathlib import Path
m = s.stress_scenes
m.MEASURE_START = Path('tests/jolt/tools/contact_audit.lua').read_text() + '\\n' + s.contact_control('1504') + m.MEASURE_START
if os.environ['DJ_CONTROL_SPARSE'] == '1':
    m.MEASURE_START = 'rawset(_G,"J_CONTROL_SPARSE",true)\\n' + m.MEASURE_START
if os.environ['DJ_MUTATE'] == '1':
    m.MEASURE_START = 'rawset(_G,"J_MUTATE",true)\\n' + m.MEASURE_START
if os.environ['DJ_LATE'] == '1':
    m.MEASURE_START = 'rawset(_G,"J_AUDIT_LATE",true)\\n' + m.MEASURE_START
m.MEASURE_STOP = 'print("DS_CONTACT_CALLS",rawget(_G,"DS_CONTACT_CONTROL").calls)\\n' + m.MEASURE_STOP
sys.exit(s.main())"""


def check_pairs(text):
    pairs = [list(map(int, p)) for p in re.findall(r"JPAIR\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)", text)]
    check([p[0] for p in pairs] == list(range(1, 9)) and
          [sum(1 << i for i, n in enumerate(p[1:]) if n) for p in pairs] == [0, 1, 2, 3, 0, 1, 4, 0]
          and pairs[3][1] == pairs[3][2], "dynamic pair control")
    return pairs


def analyze(text, row):
    prefix = rf"^JCTX {row['context']} "
    probe, = re.findall(prefix + r"JPROBE (.+)$", text, re.M)
    known, calls, matches, callbacks = map(int, probe.split())
    check(known == 1 and calls == matches >= callbacks > 0, "unverified Lua probe")
    cells = {}
    for record in re.findall(prefix + r"JAUDIT (.+)$", text, re.M):
        sample, dispatch, n, lua = map(int, record.split())
        key = f"{sample}:{dispatch}"
        check(key not in cells and 0 <= sample <= 3 and 0 <= dispatch <= 3 and
              n > 0 and 0 <= lua <= n, "invalid audit cell")
        cells[key] = dict(events=n, lua=lua)
    check(sum(c["events"] for c in cells.values()) == row["notifications"] and
          sum(c["lua"] for c in cells.values()) == callbacks, "audit coverage")
    pairs = check_pairs(text)
    check(all(any(k.startswith(str(i) + ":") and c["events"] for k, c in cells.items())
              for i in range(4)), "missing subscription cases")
    return dict(cells=cells, pairs=pairs, matches=matches, callbacks=callbacks,
                would_drop=sum(c["events"] for k, c in cells.items() if k.startswith("0:")),
                missed=sum(c["lua"] for k, c in cells.items() if k.startswith("0:")),
                changed=sum(c["events"] for k, c in cells.items() if k[0] != k[-1]))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("folder", type=Path)
    p.add_argument("module", type=Path)
    p.add_argument("host", type=Path)
    p.add_argument("--run", action="store_true")
    p.add_argument("--sparse", action="store_true", help="test --multi delivery, not a full-stream audit")
    p.add_argument("--mutate", action="store_true", help="resize an inventory ball and remove it on contact")
    p.add_argument("--late", action="store_true", help="challenge: subscribe another pair during dispatch")
    p.add_argument("--summary", type=Path)
    args = p.parse_args()
    check(str(args.host.resolve(strict=True)).encode() in args.module.read_bytes(), "wrong host path")
    snapshot, spawn, warm, ticks = SCENES["1504"]
    if args.run:
        check(not args.folder.exists(), "existing output")
        subprocess.run([sys.executable, "-B", "-c", LAUNCH, "--arms", "stock",
                        "--stock-module", str(args.module), "--scene", "1504",
                        "--snapshot", "builds/fixture-v2/" + snapshot, "--fixed-spawn=" + spawn,
                        "--warmup-ticks", str(warm), "--ticks", str(ticks),
                        "--menu-timeout", "60", "--game-timeout", "60", "--output", str(args.folder)],
                       env=dict(os.environ, ORCA_BACKGROUND_LAUNCH="1", PYTHONPATH="tests/android",
                                DJ_LATE=str(int(args.late)), DJ_CONTROL_SPARSE=str(int(args.sparse)),
                                DJ_MUTATE=str(int(args.mutate))),
                       check=True, stdout=subprocess.DEVNULL)
    row = read(args.folder, "1504", "sparse" if args.sparse else "full", args.module,
               control=True, control_ticks=ticks)
    text = (args.folder / "logs/stock-round0.log").read_text(errors="replace")
    result = dict(row, host_sha256=sha(args.host))
    if args.sparse:
        check(row["notifications"] < row["physical_points"], "no filtering")
        result["pairs"] = check_pairs(text)
    else:
        result["audit"] = analyze(text, row)
    check(("JLATE" in text) == args.late, "late control mismatch")
    check(("JMUTATE" in text) == args.mutate, "mutation control mismatch")
    if args.mutate:
        mutation, = re.findall(r"JMUTATE\s+(\d+)\s+(\d+)\s+(\d+)", text)
        check(mutation == ("0", "1", "0"), "resize/removal control")
        result["mutation"] = dict(before=0, after=1, still_valid=False)
    if args.late:
        late, = re.findall(r"JLATE\s+(\d+)\s+(\d+)", text)
        registrations, received = map(int, late)
        check(registrations > 0 and received > 0, "late control inactive")
        result.update(registrations=registrations, received=received)
    print(result if args.sparse else result["audit"])
    if args.summary:
        with args.summary.open("x") as out:
            json.dump(result, out, allow_nan=False, indent=2)
            out.write("\n")
    if not args.sparse:
        check(not result["audit"]["missed"], "sparse filter would miss Lua calls")


if __name__ == "__main__":
    main()
