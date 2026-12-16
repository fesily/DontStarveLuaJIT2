"""Parse and capture DST engine frame-profiler profile.json data."""

from __future__ import annotations

import json
import statistics
import time
from collections import defaultdict
from pathlib import Path

ZONE_PATHS = {
    "Update": "Update",
    "luaUpdate": "Update/Simulation::luaUpdate",
    "LuaBrain": "Update/Simulation::luaUpdate/LuaBrain",
    "components": "Update/Simulation::luaUpdate/updating components",
    "scheduler": "Update/Simulation::luaUpdate/scheduler",
    "OnTick": "Update/Simulation::luaUpdate/scheduler/scheduler:OnTick",
    "LuaSG": "Update/Simulation::luaUpdate/LuaSG",
    "Physics": "Update/Physics",
}

ZONE_METRICS = (
    "Update", "luaUpdate", "LuaBrain", "components", "scheduler",
    "LuaSG", "Physics", "frames",
)


def parse(path: str | Path):
    events = json.loads(Path(path).read_text(encoding="utf-8"))["traceEvents"]
    stack = []
    frames = []

    def new_node(name, ts):
        return {"name": name, "ts": ts, "dur": 0, "children": []}

    for event in events:
        phase = event.get("ph")
        name = event.get("name")
        ts = event.get("ts", 0)
        if phase == "B":
            if name == "metadata":
                continue
            stack.append(new_node(name, ts))
        elif phase == "E":
            if name == "metadata":
                continue
            idx = None
            for k in range(len(stack) - 1, -1, -1):
                if stack[k]["name"] == name:
                    idx = k
                    break
            if idx is None:
                continue
            node = stack[idx]
            del stack[idx:]
            node["dur"] = ts - node["ts"]
            if stack:
                stack[-1]["children"].append(node)
            elif node["name"] == "Update":
                frames.append(node)
    return frames


def walk(node, path, acc):
    acc[path] += node["dur"]
    for child in node["children"]:
        walk(child, path + "/" + child["name"], acc)


def parse_metrics(
    profile: str | Path, zone_paths: dict[str, str] | None = None,
) -> dict:
    path = Path(profile)
    if not path.is_file():
        raise RuntimeError(f"profile.json missing: {path}")
    frames = parse(path)
    if not frames:
        raise RuntimeError(f"no Update frames in {profile}")
    acc = defaultdict(int)
    for frame in frames:
        walk(frame, "Update", acc)
    avg = {name: value / len(frames) / 1000.0 for name, value in acc.items()}
    paths = zone_paths or ZONE_PATHS
    result = {
        key: round(avg.get(path, 0.0), 3) for key, path in paths.items()
    }
    result["frames"] = len(frames)
    return result


def capture(
    proc, persist_root: str | Path, *, warmup: float = 0.0,
    window: float = 20.0, settle: float = 3.0,
    zone_paths: dict[str, str] | None = None,
) -> dict:
    """Toggle the engine frame profiler around a measurement window."""
    if warmup > 0:
        time.sleep(warmup)
    proc.send_lua("TheSim:ToggleFrameProfiler()")
    time.sleep(window)
    proc.send_lua("TheSim:ToggleFrameProfiler()")
    time.sleep(settle)
    profile = Path(persist_root) / "DoNotStarveTogether" / "profile.json"
    if not profile.exists():
        raise RuntimeError(f"profile.json missing: {profile}")
    result = parse_metrics(profile, zone_paths)
    result["profile"] = str(profile)
    return result


def summarize(path: str | Path, prefix: str = "Update") -> None:
    frames = parse(path)
    if not frames:
        print("no Update frames")
        return
    n = len(frames)
    total = sum(frame["dur"] for frame in frames)
    print(
        f"{path}: frames={n} avg_Update_ms={total / n / 1000:.2f} "
        f"median={statistics.median([frame['dur'] for frame in frames]) / 1000:.2f}"
    )
    acc = defaultdict(int)
    for frame in frames:
        walk(frame, prefix, acc)
    rows = sorted(((value / n / 1000.0, name) for name, value in acc.items()), reverse=True)
    for ms, name in rows:
        depth = name.count("/")
        if depth <= 3:
            print(f"  {name:70s} {ms:8.2f} ms/Update")


if __name__ == "__main__":
    import sys

    for arg in sys.argv[1:]:
        summarize(arg)
        print()
