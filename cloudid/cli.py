"""Command line.

    cloudid simulate logs/                     write a month of sample AWS and Azure logs
    cloudid analyze logs/ -o report.html       detect, build incidents, write the report
    cloudid evaluate --seeds 1001 --count 100  measure accuracy on labelled months
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .catalog import CATALOG
from .pipeline import analyze
from .report import headline, render_html, render_json


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="cloudid", description="Identity threat detection for AWS and Azure audit logs.")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("simulate", help="write a month of sample logs")
    s.add_argument("folder")
    s.add_argument("--seed", type=int, default=7)
    s.add_argument("--no-attacks", action="store_true")
    a = sub.add_parser("analyze", help="detect threats in a folder of logs")
    a.add_argument("logs")
    a.add_argument("-o", "--output", default="report.html")
    a.add_argument("--json", help="also write incidents as JSON")
    a.add_argument("--baseline-days", type=int, default=14, help="days used only for learning (default 14)")
    a.add_argument("--networks", help="CSV of your networks and IP locations")
    a.add_argument("--org", help="JSON with service accounts, aliases and sensitive resources")
    a.add_argument("--title", default="Cloud identity investigation")
    a.add_argument("--fail-on-incident", action="store_true", help="exit code 1 when an incident is found")
    e = sub.add_parser("evaluate", help="measure accuracy on labelled simulated months")
    e.add_argument("--seeds", type=int, default=1001, help="first seed")
    e.add_argument("--count", type=int, default=20)
    e.add_argument("--out", help="write Markdown results here")
    sub.add_parser("detections", help="list detections")
    args = p.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")            # log fields can hold characters the console cannot show

    if args.cmd == "simulate":
        from .simulate import Simulator
        sim = Simulator(args.seed, attacks=not args.no_attacks).run()
        sim.write(args.folder)
        print(f"{sum(map(len, sim.logs.values())):,} events written to {args.folder}")
        print(json.dumps(sim.scenarios, indent=2))
        return 0
    if args.cmd == "evaluate":
        from .evaluate import main as run
        run(args.seeds, args.count, Path(args.out) if args.out else None)
        return 0
    if args.cmd == "detections":
        for rule, d in CATALOG.items():
            print(f"{rule}  {d.title:48} {d.tactic:22} {', '.join(d.techniques)}")
        return 0

    try:
        r = analyze(args.logs, args.baseline_days, args.networks, args.org)
    except (OSError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not r.events:
        print(f"error: no supported logs found in {args.logs}", file=sys.stderr)
        return 2
    Path(args.output).write_text(render_html(r, args.title), encoding="utf-8")
    if args.json:
        Path(args.json).write_text(render_json(r), encoding="utf-8")
    print(f"{len(r.events):,} events, {len(r.alerts)} alerts, {len(r.incidents)} incidents, "
          f"{len(r.review)} single alerts to review")
    if r.start > r.events[-1].ts:
        print(f"warning: the logs are shorter than the {args.baseline_days}-day learning period, so nothing was checked",
              file=sys.stderr)
    for i in r.incidents:
        print(f"  {i.id}  {i.score:3}  {i.severity:8}  {', '.join(i.identities[:3])}: {headline(i)}")
    print(f"report: {args.output}")
    return 1 if args.fail_on_incident and r.incidents else 0
