def build_tree(events):
    procs = {}  # pid -> {"ppid", "comm", "exe"}
    for e in events:
        if e["type"] == "PROCESS_FORK":
            procs.setdefault(e["child_pid"], {"ppid": e["pid"], "comm": e["comm"], "exe": None})
        elif e["type"] == "PROCESS_EXEC":
            p = procs.setdefault(e["pid"], {"ppid": e["ppid"]})
            p["comm"], p["exe"] = e["comm"], e["exe"]
    return procs


def lineage(procs, pid):
    """[pid, parent, grandparent, ...] with a loop guard."""
    chain = []
    while pid in procs and pid not in chain:
        chain.append(pid)
        pid = procs[pid]["ppid"]
    return chain
