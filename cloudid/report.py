"""Self-contained HTML investigation report, and JSON for other tools.

Log fields are attacker-controlled (user agents, application names, resource names), so everything is escaped.
"""
from __future__ import annotations

import json
from collections import Counter
from html import escape as esc

from .catalog import CATALOG
from .incidents import INCIDENT_SCORE
from .model import SEVERITIES, Alert, Incident
from .pipeline import Result

CSS = """
:root{--ink:#17212b;--soft:#566573;--line:#d9e0e6;--bg:#f4f6f8;--card:#fff;--critical:#a61b2b;--high:#c2570c;
--medium:#8a6d00;--low:#4b6478;--accent:#0b5c7a}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 "Segoe UI",system-ui,sans-serif}
main,header>div{max-width:1120px;margin:0 auto;padding:0 24px}header{background:#10242f;color:#fff;padding:32px 0 28px}
h1{font-size:26px;margin:0 0 4px}header p{margin:0;color:#b9cbd5}h2{font-size:19px;margin:36px 0 12px}
h3{font-size:15px;margin:22px 0 8px}
.nums{display:flex;flex-wrap:wrap;gap:12px 40px;margin-top:22px}.nums b{display:block;font-size:26px;line-height:1.2}
.nums span{color:#b9cbd5;font-size:13px}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:22px 24px;margin:0 0 20px}
.top{display:flex;gap:18px;align-items:flex-start}.score{flex:none;width:64px;text-align:center;color:#fff;border-radius:6px;
padding:8px 0;font-size:24px;font-weight:700;line-height:1.1}.score small{display:block;font-size:11px;font-weight:600}
.critical{background:var(--critical)}.high{background:var(--high)}.medium{background:var(--medium)}.low{background:var(--low)}
.title{font-size:18px;font-weight:650;margin:0}.meta{color:var(--soft);margin:2px 0 0}
.lanes{overflow-x:auto;margin:18px 0 4px}svg text{font:12px "Segoe UI",system-ui,sans-serif}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%}th{text-align:left;font-size:12px;color:var(--soft);
font-weight:600}th,td{padding:7px 12px 7px 0;border-top:1px solid var(--line);vertical-align:top}
.pill{display:inline-block;color:#fff;border-radius:4px;padding:0 7px;font-size:12px;font-weight:600;white-space:nowrap}
.why{color:var(--soft);font-size:13.5px}code{font:12.5px Consolas,ui-monospace,monospace;overflow-wrap:anywhere}
td.t{white-space:nowrap;font-variant-numeric:tabular-nums}ol.plan{padding-left:20px;margin:0}ol.plan li{margin:0 0 10px}
ol.plan code{display:block;background:#eef2f5;padding:6px 10px;border-radius:4px;margin-top:3px}
details summary{cursor:pointer;color:var(--accent);margin-top:14px}a{color:var(--accent)}
footer{color:var(--soft);padding:24px 0 48px;font-size:13px}
"""


def when(ts) -> str:
    return ts.strftime("%d %b %H:%M:%S")


def headline(inc: Incident) -> str:
    ranked = sorted((a for a in inc.alerts if a.severity != "low"), key=lambda a: -SEVERITIES.index(a.severity))
    titles: list[str] = []
    for a in ranked:
        t = CATALOG[a.rule].title
        if t not in titles:
            titles.append(t)
    first = titles[0]
    return first + (f", with {titles[1][0].lower() + titles[1][1:]}" if len(titles) > 1 else "")


def technique_links(ids) -> str:
    return " ".join(f'<a href="https://attack.mitre.org/techniques/{t.replace(".", "/")}/">{t}</a>' for t in ids)


def lanes(inc: Incident) -> str:
    """One row per identity, one numbered dot per alert, in time order. Numbers match the table below it."""
    names = []
    for a in inc.alerts:
        if a.identity not in names:
            names.append(a.identity)
    left, col, row = 190, 58, 40
    width, height = left + col * len(inc.alerts) + 20, row * len(names) + 14
    out = [f'<svg width="{width}" height="{height}" role="img" aria-label="Order of alerts by identity">']
    pos = []
    for i, n in enumerate(names):
        y = 24 + i * row
        out.append(f'<text x="0" y="{y + 4}" fill="#17212b">{esc(n[:28])}</text>'
                   f'<line x1="{left}" y1="{y}" x2="{width - 10}" y2="{y}" stroke="#d9e0e6"/>')
    for i, a in enumerate(inc.alerts):
        pos.append((left + 24 + i * col, 24 + names.index(a.identity) * row))
    out.append('<polyline fill="none" stroke="#7d919e" stroke-width="1.5" points="'
               + " ".join(f"{x},{y}" for x, y in pos) + '"/>')
    for i, (a, (x, y)) in enumerate(zip(inc.alerts, pos), 1):
        out.append(f'<circle cx="{x}" cy="{y}" r="12" fill="var(--{a.severity})"><title>{esc(CATALOG[a.rule].title)}'
                   f'</title></circle><text x="{x}" y="{y + 4}" fill="#fff" text-anchor="middle" font-weight="600">{i}</text>')
    return "".join(out) + "</svg>"


def alert_rows(alerts: list[Alert]) -> str:
    rows = []
    for i, a in enumerate(alerts, 1):
        d = CATALOG[a.rule]
        rows.append(f'<tr><td>{i}</td><td class="t">{when(a.ts)}</td>'
                    f'<td><span class="pill {a.severity}">{a.severity}</span></td><td class="t">{esc(a.identity)}</td>'
                    f'<td><b>{esc(d.title)}</b><br>{esc(a.summary)}<div class="why">{esc(d.why)} <i>{esc(d.check)}</i></div>'
                    f'</td><td>{d.tactic}<br>{technique_links(d.techniques)}</td></tr>')
    return ('<div class="scroll"><table><tr><th>#</th><th>Time (UTC)</th><th>Severity</th><th>Identity</th>'
            '<th>What was seen</th><th>ATT&amp;CK</th></tr>' + "".join(rows) + "</table></div>")


def incident_card(inc: Incident) -> str:
    acts = "".join(
        f'<tr><td class="t">{when(e.ts)}</td><td>{esc(e.identity)}</td><td><code>{esc(e.action)}</code></td>'
        f'<td>{esc(e.outcome)}{" (" + esc(e.reason) + ")" if e.reason else ""}</td><td><code>{esc(e.target[-70:])}</code></td>'
        f'<td>{esc(e.ip)}</td></tr>' for e in inc.activity[:200])
    more = f"<p class='why'>First 200 of {len(inc.activity):,} shown.</p>" if len(inc.activity) > 200 else ""
    plan = "".join(f"<li>{esc(what)}<code>{esc(cmd)}</code></li>" for what, cmd in inc.response)
    where = f" from {esc(', '.join(inc.attacker_ips))}" if inc.attacker_ips else ""
    return (f'<section class="card" id="{inc.id}"><div class="top"><div class="score {inc.severity}">{inc.score}'
            f'<small>{inc.severity}</small></div><div><p class="title">{inc.id}: {esc(headline(inc))}</p>'
            f'<p class="meta">{esc(", ".join(inc.identities))}{where}. {when(inc.start)} to {when(inc.end)} UTC.</p></div></div>'
            f'<div class="lanes">{lanes(inc)}</div>{alert_rows(inc.alerts)}'
            f'<h3>Containment</h3><ol class="plan">{plan}</ol>'
            f'<details><summary>Activity to investigate ({len(inc.activity):,} events)</summary><div class="scroll"><table>'
            f'<tr><th>Time (UTC)</th><th>Identity</th><th>Action</th><th>Result</th><th>Target</th><th>Address</th></tr>'
            f'{acts}</table></div>{more}</details></section>')


def render_html(r: Result, title: str = "Cloud identity investigation") -> str:
    people = len({e.identity for e in r.events})
    techniques = Counter(t for i in r.incidents for a in i.alerts for t in CATALOG[a.rule].techniques)
    nums = "".join(f"<div><b>{v}</b><span>{k}</span></div>" for k, v in (
        ("events read", f"{len(r.events):,}"), ("identities profiled", people), ("alerts", len(r.alerts)),
        ("incidents", len(r.incidents)), ("ATT&amp;CK techniques", len(techniques))))
    span = f"Learning period ends {when(r.start)} UTC. Logs run to {when(r.events[-1].ts)} UTC." if r.events else ""
    cards = "".join(incident_card(i) for i in r.incidents) or '<div class="card">No incidents.</div>'
    files = "".join(f"<tr><td>{esc(k)}</td><td>{esc(v)}</td></tr>" for k, v in r.inventory.items())
    review = alert_rows(r.review) if r.review else "<p>None.</p>"
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
            f'<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
            f'<title>{esc(title)}</title><style>{CSS}</style></head><body><header><div><h1>{esc(title)}</h1><p>{span}</p>'
            f'<div class="nums">{nums}</div></div></header><main><h2>Incidents</h2>{cards}'
            f'<h2>Single alerts to review</h2><div class="card"><p class="why">Each scored below {INCIDENT_SCORE} because only one '
            f'kind of evidence was found. Most are harmless: travel, a VPN, a new duty.</p>{review}</div>'
            f'<h2>Logs read</h2><div class="card"><table>{files}</table></div><footer>Times are UTC.</footer></main></body></html>')


def to_dict(a: Alert) -> dict:
    d = CATALOG[a.rule]
    return {"rule": a.rule, "title": d.title, "severity": a.severity, "identity": a.identity,
            "time": a.ts.isoformat(), "summary": a.summary, "tactic": d.tactic,
            "techniques": list(d.techniques), "event_ids": [e.id for e in a.events]}


def render_json(r: Result) -> str:
    return json.dumps({
        "events": len(r.events),
        "incidents": [{"id": i.id, "score": i.score, "severity": i.severity, "title": headline(i),
                       "identities": i.identities, "attacker_ips": i.attacker_ips, "start": i.start.isoformat(),
                       "end": i.end.isoformat(), "alerts": [to_dict(a) for a in i.alerts],
                       "containment": [{"step": s, "command": c} for s, c in i.response]} for i in r.incidents],
        "review": [to_dict(a) for a in r.review]}, indent=2)
