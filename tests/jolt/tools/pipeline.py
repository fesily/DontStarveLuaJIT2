"""Run sequential, rotated Jolt probes. Archive each process before analysis."""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import subprocess
import zipfile


def cases():
    for scene in ("heavy", "small", "capsule", "ground", "crowd", "mask", "sparse", "churn"):
        for threads in (1, 4):
            for mode in ("hash", "consume"):
                yield scene, 0, threads, mode, 100, False
        if scene in ("heavy", "ground", "crowd"):
            for mode in ("physics", "collect", "extract", "merge"):
                yield scene, 0, 4, mode, 100, False
            for mode in ("hash", "consume"):
                yield scene, 0, 4, mode, 100, True
        if scene == "ground":
            for pct in (0, 1, 10):
                for mode in ("consume", "hash"):
                    yield scene, 0, 4, mode, pct, False


def sweep():
    for count in (128, 256, 512, 1024, 2048, 4096, 8192):
        for threads in (1, 2, 4, 6, 8):
            for mode in ("hash", "consume"):
                yield "ground", count, threads, mode, 100, False


def run(args, case, index, warmup, sample):
    scene, count, threads, mode, pct, parallel = case
    cmd = [str(args.exe.resolve()), "--scenario", scene, "--config", "JN+" if parallel else "JN",
           "--threads", str(threads), "--mode", mode, "--subscription", str(pct),
           "--round", str(index), "--warmup", str(warmup), "--sample", str(sample),
           "--seed", "1234"]
    if count:
        cmd.extend(["--count", str(count)])
    data = json.loads(subprocess.check_output(cmd))
    data["dynamic_count_arg"] = count
    return data


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("exe", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--sweep", action="store_true")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    plan = list(sweep() if args.sweep else cases())
    rounds, warmup, sample = (3, 60, 120) if args.sweep else (5, 120, 600)
    tests = subprocess.check_output([str(args.exe.resolve()), "--self-test"], text=True)
    meta = dict(host=platform.platform(), cpu=platform.processor(), rounds=rounds, warmup=warmup,
                sample=sample, cases=plan, self_test=tests, sweep=args.sweep,
                executable_sha256=hashlib.sha256(args.exe.read_bytes()).hexdigest())
    if platform.system() == "Darwin":
        meta["cpu"] = subprocess.check_output(["sysctl", "-n", "machdep.cpu.brand_string"], text=True).strip()
    (args.output / "manifest.json").write_text(json.dumps(meta, indent=2))
    # The sweep verifies every thread budget once, then measures only lightweight consumption.
    with zipfile.ZipFile(args.output / "steps.zip", "x", zipfile.ZIP_DEFLATED, compresslevel=3) as archive:
        for r in range(rounds):
            order = list(enumerate(plan))
            offset = len(order) * r // rounds
            order = order[offset:] + order[:offset]
            if r % 2:
                order.reverse()
            for i, case in order:
                if args.sweep and r and case[3] == "hash":
                    continue
                data = run(args, case, r, warmup, sample)
                raw = json.dumps(data, separators=(",", ":")).encode()
                archive.writestr(f"{r}-{i:03}.json", raw)
            print(f"Completed {r + 1}/{rounds}", flush=True)


if __name__ == "__main__":
    main()
