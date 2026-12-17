#!/usr/bin/env python3
"""Compare trace output and step timings across Bullet builds."""

import argparse
import csv
import io
import math
import statistics
import subprocess
import sys


def run(program, *args):
    result = subprocess.run([program, *args], capture_output=True)
    if result.returncode:
        raise RuntimeError(
            f"{program} {' '.join(args) or '(no arguments)'} exited "
            f"with status {result.returncode}: {result.stderr.decode(errors='replace').strip()}"
        )
    return result.stdout


def check_trace(first, second, first_name, second_name):
    left = first.splitlines(keepends=True)
    right = second.splitlines(keepends=True)
    if not left or not right:
        raise RuntimeError("--trace output must be non-empty")
    if left != right:
        for index in range(max(len(left), len(right))):
            a = left[index] if index < len(left) else None
            b = right[index] if index < len(right) else None
            if a != b:
                print(
                    f"trace differs at line {index + 1}: "
                    f"{first_name} length={len(a) if a is not None else 'EOF'} "
                    f"{a!r}; {second_name} length={len(b) if b is not None else 'EOF'} "
                    f"{b!r}",
                    file=sys.stderr,
                )
                raise RuntimeError("--trace output mismatch")
    print(f"--trace outputs match: {len(left)} lines")


def parse_csv(output, program):
    try:
        text = output.decode("utf-8")
    except UnicodeDecodeError as error:
        raise RuntimeError(f"{program}: CSV output is not UTF-8") from error
    reader = csv.DictReader(io.StringIO(text))
    required = ["pairs", "step_us", "callbacks"]
    if reader.fieldnames != required:
        raise RuntimeError(f"{program}: expected CSV header {','.join(required)!r}")

    rows = {}
    for line, row in enumerate(reader, 2):
        try:
            pairs = int(row["pairs"])
            step_us = float(row["step_us"])
            callbacks = int(row["callbacks"])
        except (TypeError, ValueError) as error:
            raise RuntimeError(f"{program}: invalid CSV values on line {line}") from error
        if pairs in rows:
            raise RuntimeError(f"{program}: duplicate pairs value {pairs}")
        if not math.isfinite(step_us) or step_us <= 0:
            raise RuntimeError(f"{program}: step_us must be finite and positive on line {line}")
        if callbacks <= 0:
            raise RuntimeError(f"{program}: callbacks must be nonzero on line {line}")
        rows[pairs] = (step_us, callbacks)
    if not rows:
        raise RuntimeError(f"{program}: CSV has no data rows")
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--traces-only", action="store_true", help="compare both traces without timing")
    parser.add_argument("baseline", help="serial benchmark program")
    parser.add_argument("variants", nargs="+", help="other benchmark programs")
    args = parser.parse_args()

    programs = [args.baseline, *args.variants]
    if len(set(programs)) != len(programs):
        parser.error("benchmark paths must be distinct")
    for mode in ("--trace", "--trace-mixed"):
        first_trace = run(args.baseline, mode)
        if len(first_trace.splitlines()) != 96:
            raise RuntimeError(f"{mode} expected 24 steps for each of four pair counts")
        for program in args.variants:
            print(f"{mode} {program}")
            check_trace(first_trace, run(program, mode), args.baseline, program)
    if args.traces_only:
        return

    samples = {program: [] for program in programs}
    for round_index in range(3):
        offset = round_index % len(programs)
        for program in programs[offset:] + programs[:offset]:
            samples[program].append(parse_csv(run(program), program))

    all_runs = [rows for runs in samples.values() for rows in runs]
    if any(rows.keys() != all_runs[0].keys() for rows in all_runs):
        raise RuntimeError("benchmark runs produced different pairs rows")

    for pairs in sorted(all_runs[0]):
        callback_counts = {rows[pairs][1] for rows in all_runs}
        if len(callback_counts) != 1:
            raise RuntimeError(f"callbacks mismatch for pairs={pairs}: {sorted(callback_counts)}")

        print(f"pairs={pairs} callbacks={all_runs[0][pairs][1]}")
        for program in programs:
            median = statistics.median(rows[pairs][0] for rows in samples[program])
            if program == args.baseline:
                baseline = median
            print(f"  {program} {median:.2f} us ({(median / baseline - 1) * 100:+.2f}%)")


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError) as error:
        print(f"error: {error}", file=sys.stderr)
        sys.exit(1)
