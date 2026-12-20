"""Validate per-window entity snapshots and complex projectile calls."""

FIELDS = ("start n near kept launches hits cancels start_active active updating "
          "old asleep invalid low mid high falling still maxage timed ticks animations").split()


def parse_life(chunk, phase):
    rows = {}
    total = None
    for line in chunk.splitlines():
        if ": JLIFE_TOTAL\t" in line:
            index, count = map(int, line.split(": JLIFE_TOTAL\t")[1].split())
            if total is not None or index != phase:
                raise ValueError("invalid lifecycle header")
            total = count
        elif ": JLIFE\t" in line:
            index, key, *values = line.split(": JLIFE\t")[1].split()
            r = dict(zip(FIELDS, map(int, values), strict=True))
            if (int(index) != phase or key in rows or min(r.values()) < 0
                    or max(r["near"], r["kept"], r["active"], r["updating"], r["animations"]) > r["n"]
                    or r["timed"] > r["hits"] or r["old"] > r["active"]
                    or sum(r[k] for k in ("invalid", "low", "mid", "high")) != r["old"]):
                raise ValueError(f"invalid lifecycle row: {line}")
            rows[key] = r
    if not total or sum(r["n"] for r in rows.values()) != total:
        raise ValueError("incomplete entity census")
    return rows
