TMP = ("/tmp/", "/dev/shm/", "/var/tmp/")
SENSITIVE = ("/etc/shadow", "/etc/gshadow", "/etc/sudoers")
RULES = []


def rule(f):
    RULES.append(f)
    return f


def finding(name, sev, e, why):
    return {"rule": name, "sev": sev, "pid": e["pid"], "ts_ns": e["ts_ns"], "why": why}


@rule
def exec_from_tmp(events):
    for e in events:
        if e["type"] == "PROCESS_EXEC" and e["exe"].startswith(TMP):
            yield finding("exec_from_tmp", "high", e, f"executed {e['exe']}")


@rule
def dropper(events):
    """chmod +x on a file then exec of that file within 60 secs."""
    chmods = {}
    for e in events:
        if e["type"] == "FILE_CHMOD" and e["success"] and int(e["mode"], 8) & 0o111:
            chmods[e["path"]] = e["ts_ns"]
        elif e["type"] == "PROCESS_EXEC" and e["ts_ns"] - chmods.get(e["exe"], -10**18) < 60 * 10**9:
            yield finding("dropper", "high", e, f"{e['exe']} made executable, then run")


@rule
def anti_forensics(events):
    ran = set()
    for e in events:
        if e["type"] == "PROCESS_EXEC":
            ran.add(e["exe"])
        elif e["type"] == "FILE_DELETE" and e["success"]:
            p = e["path"]
            if p in ran or p.startswith("/var/log/") or p.endswith(".bash_history"):
                yield finding("anti_forensics", "high", e, f"deleted {p}")


@rule
def sensitive_read(events):
    for e in events:
        if e["type"] == "FILE_OPEN" and (e["path"].startswith(SENSITIVE) or "/.ssh/" in e["path"]):
            result = "ok" if e["success"] else e["error"]
            yield finding("sensitive_read", "medium", e, f"opened {e['path']} ({result})")


@rule
def port_scan(events):
    seen = {}
    for e in events:
        if e["type"] == "NET_CONNECT" and e.get("dst_port"):
            s = seen.setdefault(e["pid"], set())
            s.add((e["dst_ip"], e["dst_port"]))
            if len(s) == 20:
                yield finding("port_scan", "medium", e, "20 distinct destinations contacted")


def run_rules(events):
    found = [f for r in RULES for f in r(events)]
    return sorted(found, key=lambda f: f["ts_ns"])