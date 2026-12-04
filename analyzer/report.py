from collections import Counter

from .process_tree import lineage
from .timeline import around, fmt


def write_report(out, events, findings, procs, sha):
    with open(out, "w") as w:
        w.write(f"# BLACKTRACE report\n\n- sha256: `{sha}`\n- events: {len(events)}\n")
        w.write(f"- types: {dict(Counter(e['type'] for e in events))}\n\n")
        w.write(f"## Findings ({len(findings)})\n\n")

        for f in findings:
            chain = lineage(procs, f["pid"]) or [f["pid"]]
            names = " <- ".join(f"{procs.get(p, {}).get('comm', '?')}({p})" for p in chain)
            w.write(f"### [{f['sev']}] {f['rule']}: {f['why']}\n\nlineage: {names}\n\n```\n")
            for e in around(events, chain, f["ts_ns"]):
                w.write(fmt(e) + "\n")
            w.write("```\n\n")
