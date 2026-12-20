"""Verify the real commit failure path reports each bound and still traps."""
import argparse
from pathlib import Path
import resource
import signal
import subprocess


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("exe", type=Path)
    p.add_argument("logs", type=Path)
    args = p.parse_args()
    args.logs.mkdir()
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    keys = ("active", "angular", "rotation", "speed", "x", "y", "z", "floor")
    cases = {k: k for k in keys} | {"nan": "speed"}
    for case, key in cases.items():
        completed = subprocess.run([str(args.exe.resolve()), case], capture_output=True, text=True)
        (args.logs / f"{case}.log").write_text(completed.stderr)
        assert completed.returncode == -signal.SIGTRAP, (case, completed.returncode)
        lines = completed.stderr.splitlines()
        line, = [v for v in lines if v.startswith("JBOUNDS ")]
        assert all(f"{k}={int(k == key)}" in line.split() for k in keys), (case, line)
        for expected in (
            "42 slot=1 generation=3 uid=", "JBOUNDS_PRE pos=(1,2,3)",
            "vel=(4,5,6)", "force=(7,8,9)", "radius=0.25 half_height=0.375 offset_y=0.5",
            "mass=2 inv_mass=0.5 group=128 mask=65535", "JBOUNDS_FORCE commands=1 submitted=(1,2,3)",
            "JTAKE_ERROR 42 bounds", "JBOUNDS_PREVIOUS",
        ):
            assert expected in completed.stderr, (case, expected)
        assert lines[-1] == "JTAKE_ERROR 42 bounds"
        print(case, "SIGTRAP; diagnostic verified")


if __name__ == "__main__":
    main()
