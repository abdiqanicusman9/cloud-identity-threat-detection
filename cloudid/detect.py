"""Behavioural detections: learn what is normal for each identity, then flag what is not.

Every event is compared with the identity's profile and only then added to it. Events that raised an alert, and later
events from the same unfamiliar address, are never learned, so an attacker cannot train the baseline by repetition.
"""
from __future__ import annotations

import json
import re
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from fnmatch import fnmatch

from .geo import distance_km
from .model import SEVERITIES, Alert, Event


@dataclass
class Settings:
    """Every threshold in one place."""
    min_history_days: int = 5          # with less history than this, "never seen before" means nothing
    travel_kmh: float = 1000           # airliners cruise at about 900 km/h, faster with a tailwind
    travel_min_km: float = 500
    spray_accounts: int = 5
    spray_accounts_corporate: int = 12  # an office shares one address, so typos add up
    spray_window: timedelta = timedelta(minutes=60)
    mfa_prompts: int = 4
    mfa_window: timedelta = timedelta(minutes=20)
    burst_actions: int = 6
    burst_window: timedelta = timedelta(minutes=15)
    denied_calls: int = 5
    volume_floor: int = 20             # sensitive reads per day that are never worth an alert
    volume_factor: float = 3.0         # times the identity's busiest day so far
    repeat_after: timedelta = timedelta(days=7)


ADMIN_ROLES = {"administratoraccess", "iamfullaccess", "global administrator", "privileged role administrator",
               "privileged authentication administrator", "owner", "user access administrator"}
AWS_GRANTS = {"iam:AttachUserPolicy", "iam:AttachRolePolicy", "iam:AttachGroupPolicy"}
ESCALATION = {"iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion", "iam:UpdateAssumeRolePolicy",
              "iam:PutUserPolicy", "iam:PutRolePolicy", "iam:AddUserToGroup", "iam:UpdateLoginProfile",
              "Microsoft.Authorization/elevateAccess/action"}
CREDENTIAL = {"iam:CreateAccessKey", "iam:CreateLoginProfile", "Add service principal credentials",
              "Update application – Certificates and secrets management"}
NEW_ACCOUNT = {"iam:CreateUser", "Add user", "Add service principal"}
LOG_TAMPER = {"cloudtrail:StopLogging", "cloudtrail:DeleteTrail", "guardduty:DeleteDetector",
              "microsoft.insights/diagnosticsettings/delete"}
SHARE = {"rds:ModifyDBSnapshotAttribute", "ec2:ModifySnapshotAttribute", "s3:PutBucketPolicy", "s3:PutBucketAcl"}
START_COMPUTE = {"ec2:RunInstances", "lambda:CreateFunction", "sagemaker:CreateNotebookInstance"}
RISKY_SCOPES = re.compile(r"\b(Mail|Files|Sites|Directory|User)\.[\w.]*(Read(Write)?\.All|ReadWrite|Read|Send)\b")
IDENTITY_ADMIN = AWS_GRANTS | ESCALATION | CREDENTIAL | NEW_ACCOUNT | {"Add member to role"}


@dataclass
class Profile:
    """What one identity normally does."""
    days: set = field(default_factory=set)
    countries: Counter = field(default_factory=Counter)
    networks: set = field(default_factory=set)
    actions: set = field(default_factory=set)
    regions: set = field(default_factory=set)
    sensitive: set = field(default_factory=set)
    reads: Counter = field(default_factory=Counter)     # sensitive reads per day
    last: Event | None = None                           # last event with a usable position

    def learn(self, e: Event, sensitive_key: str) -> None:
        self.days.add(e.ts.date())
        if e.outcome == "success":
            self.actions.add(e.action)
            if e.region:
                self.regions.add(e.region)
            if e.place:
                self.networks.add(e.place.network)
                if e.place.country and e.place.kind != "corporate_vpn":
                    self.countries[e.place.country] += 1
            if sensitive_key:
                self.sensitive.add(sensitive_key)
                self.reads[e.ts.date()] += 1


class Detector:
    def __init__(self, sensitive: list[str], start: datetime, settings: Settings | None = None):
        """Events before `start` only teach the profiles. Alerts are raised from `start` onwards."""
        self.cfg, self.start = settings or Settings(), start
        self.sensitive_patterns = [p.lower() for p in sensitive]
        self.profiles: dict[str, Profile] = defaultdict(Profile)
        self.alerts: list[Alert] = []
        self.recent: dict[tuple, Alert] = {}
        self.windows: dict[tuple, deque] = defaultdict(deque)
        self.sessions: dict[tuple, Event] = {}
        self.sprayers: dict[str, set[str]] = {}
        self.tainted: set[str] = set()
        self.today: dict[tuple, list[Event]] = defaultdict(list)
        self.raised = False                              # did the event being processed raise anything?

    # ------------------------------------------------------------------ plumbing

    def run(self, events: list[Event]) -> list[Alert]:
        for e in events:
            self.process(e)
        return self.alerts

    def process(self, e: Event) -> None:
        p = self.profiles[e.identity]
        e.familiar_network = self.is_familiar(e, p)
        key = self.sensitive_key(e)
        self.raised = False
        if e.ts >= self.start:
            self.check_all(e, p, key)
        self.remember_session(e)
        if not self.raised and e.ip not in self.tainted:
            p.learn(e, key)
        if e.place and e.place.lat is not None and e.outcome == "success" and not e.is_service \
                and e.place.kind not in {"corporate_vpn", "cloud"}:
            p.last = e

    def is_familiar(self, e: Event, p: Profile) -> bool | None:
        if not e.place:
            return None
        return e.place.kind in {"corporate", "corporate_vpn"} or e.place.network in p.networks

    def sensitive_key(self, e: Event) -> str:
        if e.outcome != "success" or not e.target:
            return ""
        t = e.target.lower()
        for pattern in self.sensitive_patterns:
            if fnmatch(t, pattern):
                return t.split("/", 1)[0] if t.startswith("arn:aws:s3") else t.split("/secrets/")[0]
        return ""

    def raise_alert(self, rule: str, severity: str, e: Event, summary: str, events=None, key="", links=(),
                    identity: str = "", grows: bool = False) -> None:
        """Create an alert, or add to the one already open for the same rule, identity and key.

        `grows` marks summaries that hold a running count, which should follow the latest event.
        """
        self.raised = True
        events, identity = list(events or [e]), identity or e.identity
        slot = (rule, identity, key)
        old = self.recent.get(slot)
        if old and e.ts - old.ts < self.cfg.repeat_after:
            seen = {id(x) for x in old.events}
            old.events += [x for x in events if id(x) not in seen]
            old.links |= set(links) - {identity}
            gap = SEVERITIES.index(severity) - SEVERITIES.index(old.severity)
            if gap > 0 or (gap == 0 and grows):
                old.severity, old.summary = severity, summary
        else:
            old = Alert(rule, severity, identity, e.ts, summary, events, set(links) - {identity, ""})
            self.recent[slot] = old
            self.alerts.append(old)
        if severity in {"high", "critical"} and e.familiar_network is False and e.ip:
            self.tainted.add(e.ip)

    def window(self, key: tuple, e: Event, span: timedelta) -> deque:
        q = self.windows[key]
        q.append(e)
        while q and e.ts - q[0].ts > span:
            q.popleft()
        return q

    def remember_session(self, e: Event) -> None:
        if e.session and e.place and e.outcome == "success" and e.ip not in self.tainted:
            self.sessions.setdefault((e.provider, e.session), e)

    # ------------------------------------------------------------------ detections

    def check_all(self, e: Event, p: Profile, key: str) -> None:
        known = len(p.days) >= self.cfg.min_history_days
        self.session_reuse(e)
        if e.action == "signin":
            self.spraying(e)
            self.mfa_fatigue(e)
        if e.outcome == "success":
            if e.is_service:
                self.service_account(e, p, known)
            else:
                self.travel(e, p, known)
            self.privileges(e, p)
            self.compute_region(e, p, known)
            self.sensitive_data(e, p, key, known)
            self.tampering_and_sharing(e, p)
        if e.provider == "aws" and e.source == "cloudtrail" and known:
            self.discovery(e, p)

    def travel(self, e: Event, p: Profile, known: bool) -> None:
        if not e.place or e.place.kind in {"corporate_vpn", "cloud"}:
            return
        prev = p.last
        if prev and prev.ip != e.ip:
            km = distance_km(prev.place, e.place)
            hours = max((e.ts - prev.ts).total_seconds() / 3600, 1 / 60)
            if km and km > self.cfg.travel_min_km and km / hours > self.cfg.travel_kmh:
                both_known = e.familiar_network and prev.familiar_network
                self.raise_alert("CID-101", "low" if both_known else "medium", e,
                                 f"{prev.place.city} to {e.place.city} ({km:,.0f} km) in {hours * 60:,.0f} minutes",
                                 [prev, e], key=frozenset((prev.place.city, e.place.city)))
        if known and e.place.country and e.place.country not in p.countries:
            hosting = e.place.kind == "hosting"
            self.raise_alert("CID-102", "high" if hosting else "medium", e,
                             f"First activity from {e.place.city}, {e.place.country}"
                             + (f", through a hosting provider ({e.place.network})" if hosting else ""),
                             key=e.place.country)

    def session_reuse(self, e: Event) -> None:
        if not e.session or not e.place or e.outcome != "success":
            return
        first = self.sessions.get((e.provider, e.session))
        if not first or first.place.network == e.place.network or "corporate_vpn" in (first.place.kind, e.place.kind):
            return
        changed_agent = bool(e.agent and first.agent and e.agent != first.agent)
        km = distance_km(first.place, e.place)
        hours = max((e.ts - first.ts).total_seconds() / 3600, 1 / 60)
        too_fast = bool(km and km > self.cfg.travel_min_km and km / hours > self.cfg.travel_kmh)
        abroad = bool(e.place.country and first.place.country and e.place.country != first.place.country)
        hosting = e.place.kind == "hosting" and not e.familiar_network
        signs = sum((changed_agent and not e.familiar_network, too_fast or abroad, hosting))
        if signs == 0:
            return
        detail = f"{first.agent or 'unknown client'} in {first.place.city or first.place.network}, then " \
                 f"{e.agent or 'unknown client'} in {e.place.city or e.place.network}"
        self.raise_alert("CID-105", ("medium", "high", "critical")[signs - 1], e, f"One session: {detail}", [first, e],
                         key=e.session)

    def spraying(self, e: Event) -> None:
        if not e.ip:
            return
        if e.outcome == "failure" and e.reason == "bad_password":
            q = self.window(("spray", e.ip), e, self.cfg.spray_window)
            names = {x.identity for x in q}
            corporate = e.place and e.place.kind in {"corporate", "corporate_vpn"}
            if len(names) >= (self.cfg.spray_accounts_corporate if corporate else self.cfg.spray_accounts):
                self.sprayers[e.ip] = names
                self.raise_alert("CID-103", "medium", e, f"{len(names)} accounts tried from {e.ip}", list(q),
                                 key=e.ip, identity=f"ip:{e.ip}", grows=True)
        elif e.outcome == "success" and e.ip in self.sprayers:
            self.raise_alert("CID-103", "critical", e, f"Sign-in succeeded from {e.ip}, which was spraying passwords",
                             key=e.ip)

    def mfa_fatigue(self, e: Event) -> None:
        key = ("mfa", e.identity)
        if e.outcome == "failure" and e.reason == "mfa_denied":
            q = self.window(key, e, self.cfg.mfa_window)
            if len(q) >= self.cfg.mfa_prompts:
                self.raise_alert("CID-104", "medium", e, f"{len(q)} MFA prompts not approved in a row", list(q), grows=True)
        elif e.outcome == "success":
            q = [x for x in self.windows[key] if e.ts - x.ts <= self.cfg.mfa_window and x.ip == e.ip]
            if len(q) >= self.cfg.mfa_prompts:
                self.raise_alert("CID-104", "high" if e.familiar_network else "critical", e,
                                 f"Sign-in approved after {len(q)} refused MFA prompts", q + [e])
            self.windows[key].clear()

    def privileges(self, e: Event, p: Profile) -> None:
        routine = e.action in p.actions and e.familiar_network is not False
        who = e.target_identity or e.target or "unknown"
        if e.action in AWS_GRANTS or e.action == "Add member to role" \
                or e.action.lower() == "microsoft.authorization/roleassignments/write":
            role = str(e.details.get("policyArn", "")).rsplit("/", 1)[-1] or e.details.get("Role.DisplayName", "") \
                or str(e.details.get("roleDefinitionName", ""))
            if role.lower() in ADMIN_ROLES:
                to_self = who == e.identity
                severity = "critical" if not routine and (to_self or e.familiar_network is False) else \
                    "high" if not routine or to_self else "medium"
                self.raise_alert("CID-201", severity, e, f"{role} given to {'themselves' if to_self else who}",
                                 key=who, links=[who])
        elif e.action in ESCALATION and not routine:
            self.raise_alert("CID-202", "high", e, f"{e.action} on {e.target or 'unknown'}", key=e.action, links=[who])
        elif e.action in CREDENTIAL and who != e.identity and not routine:
            self.raise_alert("CID-203", "high", e, f"New credential added to {who}", key=who, links=[who])
        elif e.action in NEW_ACCOUNT and not routine:
            self.raise_alert("CID-204", "medium", e, f"Account {who} created", key=who, links=[who])
        elif e.action == "Consent to application":
            scopes = str(e.details.get("ConsentAction.Permissions", ""))
            if RISKY_SCOPES.search(scopes):
                self.raise_alert("CID-205", "medium" if e.familiar_network else "high", e,
                                 f"'{e.target}' may now use: {scopes}", key=e.target)

    def discovery(self, e: Event, p: Profile) -> None:
        if e.read_only and e.action not in p.actions:
            q = self.window(("recon", e.identity), e, self.cfg.burst_window)
            names = {x.action for x in q}
            if len(names) >= self.cfg.burst_actions:
                self.raise_alert("CID-301", "high" if len(names) >= 2 * self.cfg.burst_actions else "medium", e,
                                 f"{len(names)} read calls this identity never used before, within "
                                 f"{self.cfg.burst_window.seconds // 60} minutes", list(q), grows=True)
        if e.outcome == "denied":
            q = self.window(("denied", e.identity), e, self.cfg.burst_window)
            if len(q) >= self.cfg.denied_calls and len({x.action for x in q}) >= 3:
                self.raise_alert("CID-302", "medium", e, f"{len(q)} API calls denied", list(q), grows=True)

    def compute_region(self, e: Event, p: Profile, known: bool) -> None:
        if e.action in START_COMPUTE and e.region and e.region not in p.regions:
            size = str(e.details.get("instanceType", ""))
            gpu = size.startswith(("p2", "p3", "p4", "p5", "g4", "g5", "g6"))
            if known or gpu:
                self.raise_alert("CID-303", "high" if gpu else "medium", e, f"{size or e.action} started in {e.region}",
                                 key=e.region)

    def service_account(self, e: Event, p: Profile, known: bool) -> None:
        if not known:
            return
        if e.place and not e.familiar_network:
            hosting = e.place.kind not in {"cloud", "corporate"}
            self.raise_alert("CID-401", "high" if hosting else "medium", e,
                             f"First use from {e.place.network} ({e.ip})", key=e.place.network)
        if e.action in IDENTITY_ADMIN and e.action not in p.actions:
            self.raise_alert("CID-402", "high", e, f"First use of {e.action}", key="iam", links=[e.target_identity])

    def sensitive_data(self, e: Event, p: Profile, key: str, known: bool) -> None:
        if not key or not known:
            return
        name = key.rsplit("/", 1)[-1].rsplit(":", 1)[-1]
        if key not in p.sensitive:
            self.raise_alert("CID-501", "medium" if e.familiar_network else "high", e, f"First access to {name}", key=key)
        rows = self.today[(e.identity, e.ts.date())]
        rows.append(e)
        usual = max((n for d, n in p.reads.items() if d != e.ts.date()), default=0)
        limit = max(self.cfg.volume_floor, self.cfg.volume_factor * usual)
        if len(rows) > limit:
            self.raise_alert("CID-502", "critical" if len(rows) > 3 * limit else "high", e,
                             f"{len(rows)} sensitive objects read in one day; the busiest day before was {usual}",
                             rows, key=str(e.ts.date()), grows=True)

    def tampering_and_sharing(self, e: Event, p: Profile) -> None:
        if e.action in LOG_TAMPER or e.action.lower() in LOG_TAMPER:
            self.raise_alert("CID-304", "critical", e, f"{e.action} on {e.target or 'logging'}", key=e.target)
        if e.action in SHARE:
            text = json.dumps(e.details)
            outside = [str(v) for v in e.details.get("valuesToAdd", [])] if "valuesToAdd" in e.details else []
            public = "all" in outside or re.search(r'Principal\W+(AWS\W+)?\*|AllUsers', text)
            if outside or public:
                self.raise_alert("CID-503", "critical", e, f"{e.target} opened to "
                                 + ("everyone" if public else f"outside account {', '.join(outside)}"), key=e.target)
