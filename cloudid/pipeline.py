"""Logs in, incidents out."""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from .detect import Detector, Settings
from .geo import Networks
from .incidents import build
from .model import Alert, Event, Incident
from .normalize import DATA, Normalizer


@dataclass
class Result:
    events: list[Event]
    inventory: dict[str, str]
    start: datetime | None          # detection starts here; everything before is the learning period
    alerts: list[Alert]
    incidents: list[Incident]
    review: list[Alert]


def analyze(logs: Path | str, baseline_days: int = 14, networks: Path | str | None = None,
            org: Path | str | None = None, settings: Settings | None = None) -> Result:
    config = json.loads(Path(org or DATA / "org.json").read_text(encoding="utf-8"))
    events, inventory = Normalizer(Networks(networks), config).load(logs)
    if not events:
        return Result([], inventory, None, [], [], [])
    start = events[0].ts + timedelta(days=baseline_days)
    alerts = Detector(config.get("sensitive_resources", []), start, settings).run(events)
    incidents, review = build(alerts, events)
    return Result(events, inventory, start, alerts, incidents, review)
