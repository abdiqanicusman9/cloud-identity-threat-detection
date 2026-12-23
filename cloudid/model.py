"""Common event, alert and incident types."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

SEVERITIES = ("low", "medium", "high", "critical")
POINTS = {"low": 5, "medium": 20, "high": 35, "critical": 60}


@dataclass(frozen=True)
class Place:
    """Where an IP address is, and what kind of network it belongs to."""
    network: str
    kind: str = "unknown"          # corporate, corporate_vpn, isp, mobile, cloud, hosting, unknown
    country: str = ""
    city: str = ""
    lat: float | None = None
    lon: float | None = None


@dataclass
class Event:
    """One audit record from any provider, in one shape."""
    id: str
    ts: datetime
    provider: str                  # aws | azure
    source: str                    # cloudtrail | signin | audit | activity | resource
    action: str                    # signin, iam:AttachUserPolicy, Add member to role, ...
    identity: str                  # who, the same name across clouds
    is_service: bool = False
    outcome: str = "success"       # success | failure | denied
    reason: str = ""               # bad_password, mfa_denied, ...
    ip: str = ""
    place: Place | None = None
    agent: str = ""
    region: str = ""
    session: str = ""
    read_only: bool = False
    target: str = ""               # resource or identity acted on
    target_identity: str = ""
    details: dict = field(default_factory=dict)
    familiar_network: bool | None = None   # filled in by the detector


@dataclass
class Alert:
    rule: str
    severity: str
    identity: str
    ts: datetime                   # when it was first raised
    summary: str
    events: list[Event]
    links: set[str] = field(default_factory=set)   # other identities this alert involves

    @property
    def ips(self) -> set[str]:
        return {e.ip for e in self.events if e.ip and e.familiar_network is False}


@dataclass
class Incident:
    id: str
    alerts: list[Alert]
    score: int
    severity: str
    identities: list[str]
    attacker_ips: list[str]
    activity: list[Event]          # everything done from the attacker's addresses and sessions
    response: list[tuple[str, str]]

    @property
    def start(self) -> datetime:
        return min(a.ts for a in self.alerts)

    @property
    def end(self) -> datetime:
        return max(e.ts for a in self.alerts for e in a.events)
