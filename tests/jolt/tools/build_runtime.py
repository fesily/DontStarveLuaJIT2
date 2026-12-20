"""Build a hosted Jolt guest without capture scripts or measurement windows."""
import argparse
from pathlib import Path
import sys

from multi_overlay import configure


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--host", required=True, type=Path)
    parser.add_argument("--optimized", action="store_true", help="experimental DBVT freeze and motion batching")
    args = parser.parse_args()
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "android"))
    import build_bullet282_full as builder

    host = args.host.resolve(strict=True)
    output = args.output.resolve()
    output.mkdir(parents=True)
    wrapper, _ = configure(builder, output, builder.WRAPPER_SRC.read_text(), True, host,
                           runtime=True, optimized=args.optimized)
    builder.WRAPPER_SRC = output / "runtime.cc"
    builder.WRAPPER_SRC.write_text(wrapper)
    sys.argv = [sys.argv[0], "--profile", "stock", "--output", str(output), "--jobs", "8"]
    return builder.main()


if __name__ == "__main__":
    sys.exit(main())
