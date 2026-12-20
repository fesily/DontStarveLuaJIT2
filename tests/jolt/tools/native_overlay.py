"""Generate the hosted optimized runtime's Bullet translation units for CTest."""
from pathlib import Path
import sys

from multi_overlay import overlay_sources

if __name__ == "__main__":
    output = Path(sys.argv[1])
    (output / "obj").mkdir(parents=True, exist_ok=True)
    inputs = list(map(Path, sys.argv[2:]))
    generate = overlay_sources(lambda source, parallel: inputs, output, runtime=True, optimized=True)
    generate(inputs[0].parents[3], False)
