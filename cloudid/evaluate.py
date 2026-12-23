"""Measure detection quality on simulated months whose attacks are labelled."""
from __future__ import annotations

import tempfile
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from statistics import median

from .detect import Settings
from .pipeline import Result, analyze
from .simulate import BASELINE_DAYS, DAYS, Simulator


def judge(result: Result, sim: Simulator) -> dict:
    """Compare one run with its labels.

    An attack is caught when an incident contains an alert raised on one of its events. An incident with no attack
    event in any alert is a false positive.
    """
    caught, partial, false = {}, set(), []
    for inc in result.incidents:
        hits = {sim.labels[e.id] for a in inc.alerts for e in a.events if e.id in sim.labels}
        if not hits:
            false.append(inc)
        for sid in hits:
            first = min(a.ts for a in inc.alerts if any(sim.labels.get(e.id) == sid for e in a.events))
            started = datetime.fromisoformat(sim.scenarios[sid]["start"])
            minutes = max(0.0, (first - started).total_seconds() / 60)      # logs are truncated to the second
            caught[sid] = min(minutes, caught.get(sid, minutes))
    for a in result.review:
        partial |= {sim.labels[e.id] for e in a.events if e.id in sim.labels}
    return {"caught": caught, "partial": partial - set(caught), "false": false, "alerts": len(result.alerts),
            "incidents": len(result.incidents), "events": len(result.events)}


def evaluate(seeds: range | list[int], settings: Settings | None = None) -> dict:
    total: dict = {"seeds": len(seeds), "events": 0, "alerts": 0, "incidents": 0, "false": 0, "false_why": defaultdict(int),
                   "attacks": {}}
    for seed in seeds:
        sim = Simulator(seed).run()
        with tempfile.TemporaryDirectory() as tmp:
            j = judge(analyze(sim.write(tmp), BASELINE_DAYS, settings=settings), sim)
        for k in ("events", "alerts", "incidents"):
            total[k] += j[k]
        total["false"] += len(j["false"])
        for inc in j["false"]:
            total["false_why"][" + ".join(sorted({a.rule for a in inc.alerts if a.severity != "low"}))] += 1
        for sid, info in sim.scenarios.items():
            row = total["attacks"].setdefault(sid, {"title": info["title"], "runs": 0, "caught": 0, "partial": 0,
                                                    "minutes": []})
            row["runs"] += 1
            row["partial"] += sid in j["partial"]
            if sid in j["caught"]:
                row["caught"] += 1
                row["minutes"].append(j["caught"][sid])
    return total


def to_markdown(t: dict, seeds: str) -> str:
    runs = sum(r["runs"] for r in t["attacks"].values())
    caught = sum(r["caught"] for r in t["attacks"].values())
    true = t["incidents"] - t["false"]
    days = t["seeds"] * (DAYS - BASELINE_DAYS)
    out = [f"Seeds {seeds}: {t['seeds']} simulated months, {t['events']:,} events, {runs} attacks.", "",
           "| Attack | Caught | Alert only | Median time to first alert |", "|---|---:|---:|---:|"]
    for sid, r in sorted(t["attacks"].items()):
        mins = f"{median(r['minutes']):.0f} min" if r["minutes"] else "n/a"
        out.append(f"| {r['title']} | {r['caught']}/{r['runs']} ({r['caught'] / r['runs']:.0%}) | {r['partial']} | {mins} |")
    out += [f"| **All attacks** | **{caught}/{runs} ({caught / runs:.0%})** | "
            f"{sum(r['partial'] for r in t['attacks'].values())} | |", "",
            f"- **Precision:** {true} of {t['incidents']} incidents were real attacks ({true / max(1, t['incidents']):.0%}).",
            f"- **False incidents:** {t['false']} in {days} monitored days, about one every "
            f"{days / max(1, t['false']):.0f} days.",
            f"- **Reduction:** {t['events']:,} events became {t['alerts']:,} alerts and {t['incidents']} incidents.", ""]
    if t["false_why"]:
        out += ["False incidents by the detections that caused them:", ""]
        out += [f"- {CAUSES}: {n}" for CAUSES, n in sorted(t["false_why"].items(), key=lambda x: -x[1])]
    return "\n".join(out) + "\n"


def main(first: int, count: int, out: Path | None = None) -> None:
    text = to_markdown(evaluate(range(first, first + count)), f"{first}-{first + count - 1}")
    if out:
        out.write_text("# Evaluation results\n\n" + text, encoding="utf-8")
    print(text)
