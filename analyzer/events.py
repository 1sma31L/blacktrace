import json
from datetime import datetime, timezone


def parse_ts(s):
    base, frac = s.rstrip("Z").split(".")
    sec = int(datetime.fromisoformat(base).replace(tzinfo=timezone.utc).timestamp())
    return sec * 10**9 + int(frac)  # cuz collector always prints 9 digits


def load_events(path):
    events = []
    with open(path, errors="replace") as f:
        for line in f:
            try:
                e = json.loads(line)
                e["ts_ns"] = parse_ts(e["timestamp"])
            except (ValueError, KeyError):
                continue  
            events.append(e)
    events.sort(key=lambda e: (e["ts_ns"], e["tid"]))
    return events
