def fmt(e):
    if e["type"] == "NET_CONNECT":
        detail = f"{e.get('dst_ip')}:{e.get('dst_port')}"
    else:
        detail = e.get("path") or e.get("exe") or ""
    return f"{e['timestamp'][11:23]} {e['type']:<13} {e['comm']}({e['pid']}) {detail}"


def around(events, pids, ts_ns, window_s=30, limit=60):
    w = window_s * 10**9
    return [e for e in events if e["pid"] in pids and abs(e["ts_ns"] - ts_ns) < w][:limit]
