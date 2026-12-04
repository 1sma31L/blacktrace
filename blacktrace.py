import argparse
import hashlib
import os
import subprocess
from collections import Counter

from analyzer.correlate import run_rules
from analyzer.events import load_events
from analyzer.process_tree import build_tree
from analyzer.report import write_report

LOG = "evidence/events.jsonl"


def cmd_start(a):
    if a.fresh:
        cmd_clear(a)
    subprocess.run(["make"], check=True)
    try:
        subprocess.run(["sudo", "./build/collector"])  
    except KeyboardInterrupt:
        pass


def cmd_clear(a):
    if not os.path.exists(a.log):
        print("nothing to remove")
    elif a.yes or input(f"delete {a.log}? [y/N] ").lower() == "y":
        os.remove(a.log)
        print("removed", a.log)


def cmd_stats(a):
    events = load_events(a.log)
    print(f"{len(events)} events")
    for (t, ok), n in sorted(Counter((e["type"], e["success"]) for e in events).items()):
        print(f"{n:>8}  {t:<14} {'ok' if ok else 'fail'}")
    print("\ntop processes:")
    for comm, n in Counter(e["comm"] for e in events).most_common(10):
        print(f"{n:>8}  {comm}")


def cmd_analyze(a):
    events = load_events(a.log)
    procs = build_tree(events)
    findings = run_rules(events)
    sha = hashlib.sha256(open(a.log, "rb").read()).hexdigest()

    os.makedirs(os.path.dirname(a.report) or ".", exist_ok=True)
    write_report(a.report, events, findings, procs, sha)
    print(f"{len(events)} events, {len(findings)} findings -> {a.report}")
    raise SystemExit(1 if any(f["sev"] == "high" for f in findings) else 0)


ap = argparse.ArgumentParser(prog="blacktrace")
ap.add_argument("--log", default=LOG, help=f"event log (default {LOG})")
sub = ap.add_subparsers(dest="cmd")

p = sub.add_parser("start", help="build and run the collector")
p.add_argument("--fresh", action="store_true", help="delete the old log first")
p.add_argument("-y", "--yes", action="store_true", default=True)
p.set_defaults(fn=cmd_start)

p = sub.add_parser("clear", help="delete the event log")
p.add_argument("-y", "--yes", action="store_true")
p.set_defaults(fn=cmd_clear)

sub.add_parser("stats", help="event counts").set_defaults(fn=cmd_stats)

p = sub.add_parser("analyze", help="run detections and write a report")
p.add_argument("--report", default="reports/report.md")
p.set_defaults(fn=cmd_analyze)

args = ap.parse_args()
if args.cmd is None:
    args = ap.parse_args(["analyze"])
args.fn(args)
