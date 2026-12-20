"""Decode diagnostic records, preserving full-window and sampled denominators."""
import math


def parse_work(chunk, phase, ticks, frame):
    groups = {name: {} for name in ("cpu", "component", "brain", "query", "query_time",
                                    "due", "periodic", "executed")}
    meta = None
    for line in chunk.splitlines():
        if ": JWORK_META\t" in line:
            index, thread, samples, initial, final, births = map(int, line.split(": JWORK_META\t")[1].split())
            if meta or index != phase or thread <= 0 or samples != (ticks + 30) // 31:
                raise ValueError("bad thread or sample count")
            meta = dict(thread=thread, samples=samples, initial=initial, final=final, create_calls=births)
        elif ": JWORK\t" in line:
            index, group, key, count, total = line.split(": JWORK\t")[1].strip().split("\t")
            count, total = int(count), float(total)
            if (int(index) != phase or key in groups[group] or count <= 0
                    or not math.isfinite(total) or total < 0):
                raise ValueError(f"bad work record: {line}")
            groups[group][key] = dict(count=count, total=total)
    if not meta or any(not groups[k] for k in ("query", "component", "brain", "due", "executed")):
        raise ValueError("missing work measurements")
    if ({k: r["count"] for k, r in groups["query"].items()}
            != {k: r["count"] for k, r in groups["query_time"].items()}):
        raise ValueError("incomplete query timings")
    for kind in ("executed", "periodic"):
        if any(r["count"] > groups["due"][k]["count"] for k, r in groups[kind].items()):
            raise ValueError("task count exceeds due count")
    if set(groups["cpu"]) != set(frame["zones"]) | {"other"}:
        raise ValueError("missing thread CPU zones")
    cpu = sum(v["total"] for v in groups["cpu"].values()) * 1000 / ticks
    if not 0 < cpu <= frame["elapsed_ms_per_tick"] + 0.01:
        raise ValueError("invalid thread CPU total")
    return dict(**meta, thread_ms_per_tick=cpu, **groups)
