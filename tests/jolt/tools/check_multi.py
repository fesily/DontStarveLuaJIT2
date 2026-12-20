"""Check all world lifetimes, then isolate the measured world's diagnostic stream."""
from check_boats import require


def measured(lines, mode):
    active, threads, destroyed, epochs = {}, {}, {}, {}
    peak = 0
    selected = end = None
    streams = {}
    shared = []
    for line in lines:
        require(not any(e in line for e in ("JWORLD_ERROR", "JLIVE_ERROR", "JTAKE_ERROR",
                                            "JTRACE_ERROR", "LUA ERROR", "invalid boat collision")), line)
        if not line.startswith("JCTX "):
            shared.append(line)
            continue
        _, key, payload = line.split(" ", 2)
        tag, *args = payload.split()
        if tag == "JNEW":
            require(key not in streams and args[0] not in active.values(), line)
            active[key] = args[0]
            streams[key] = []
            epochs[key] = 0
            peak = max(peak, len(active))
        require(key in active, line)
        if end is None:
            streams[key].append(payload)
        if tag == "JFIRST":
            require(key not in threads, line)
            threads[key] = args[0]
        if tag == "JFLEET":
            epochs[key] += 1
            require(int(args[0]) == epochs[key], line)
        if tag == "JDESTROY":
            require(active.pop(key) == args[0] and key in threads, line)
            require(epochs[key] == int(args[2 if mode == "events" else 1]) > 0, line)
            destroyed[key] = threads[key]
        if tag == "JWORLD_WINDOW":
            require(selected is None and threads[key] in destroyed.values(), line)
            selected = key
        if tag == "JWINDOW_END":
            require(key == selected and end is None, line)
            require(epochs[key] == int(args[1 if mode == "events" else 0]), line)
            end = epochs.copy()
    require(end and len(threads) >= 3 and len(set(threads.values())) >= 2, "world coverage")
    require(epochs[selected] > end[selected], "world stopped at measurement end")
    require(any(threads[k] != threads[selected] and epochs[k] > end.get(k, 0) > 0
                for k in threads), "no independent progress")
    print("instances/peak/destroyed/measured/epochs", len(threads), peak, list(destroyed), selected, epochs)
    return shared + streams[selected]
