"""One attack-shaped case and one innocent look-alike for every detection."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from cloudid.catalog import CATALOG
from cloudid.detect import Detector
from cloudid.geo import Networks
from cloudid.model import Event

T0 = datetime(2026, 11, 2, 9, tzinfo=timezone.utc)
NETS = Networks()
LON, LON_HOME, KL, VPN, NYC = "203.0.113.5", "203.0.113.50", "203.0.113.20", "203.0.113.40", "203.0.113.180"
VPS, CI, CI2 = "192.0.2.20", "198.51.100.5", "198.51.100.50"
SENSITIVE = ["*payroll*", "*vaults/kv-prod*"]


def ev(minute=0.0, action="signin", who="sam", ip=LON, day=10, **kw) -> Event:
    kw.setdefault("source", "signin" if action == "signin" else "cloudtrail" if ":" in action else "audit")
    kw.setdefault("provider", "aws" if kw["source"] == "cloudtrail" else "azure")
    kw.setdefault("agent", "Chrome/Windows")
    return Event(id=f"{who}-{day}-{minute}-{action}", ts=T0 + timedelta(days=day, minutes=minute), action=action,
                 identity=who, ip=ip, place=NETS.lookup(ip), **kw)


def history(who="sam", ip=LON, actions=("signin",), **kw) -> list[Event]:
    return [ev(i, a, who, ip, day=d, **kw) for d in range(8) for i, a in enumerate(actions)]


def run(*events, past=None) -> dict[str, str]:
    det = Detector(SENSITIVE, T0 + timedelta(days=9))
    det.run((history() if past is None else past) + list(events))
    return {a.rule: a.severity for a in det.alerts}


def grant(role="AdministratorAccess", who="sam", to="mallory", **kw):
    return ev(0, "iam:AttachUserPolicy", who, details={"policyArn": f"arn:aws:iam::aws:policy/{role}"}, target=to,
              target_identity=to, **kw)


def fails(n, reason, ip=VPS, names=None, gap=1.0):
    return [ev(i * gap, who=names[i] if names else "sam", ip=ip, outcome="failure", reason=reason) for i in range(n)]


def reads(n, who="sam", day=10, ip=LON):
    return [ev(i / 10, "s3:GetObject", who, ip, day=day, target="arn:aws:s3:::payroll/x", read_only=True) for i in range(n)]


SVC = dict(who="bot", ip=CI, is_service=True)
PAYROLL_PAST = history() + [e for d in range(8) for e in reads(8, day=d)]
ADMIN_PAST = history(actions=("signin", "iam:AttachUserPolicy", "iam:CreateAccessKey", "iam:CreateUser",
                              "iam:CreatePolicyVersion"))
STAFF = [f"user{i}" for i in range(9)]
RECON = [f"iam:List{i}" for i in range(8)]

HITS = {
    "CID-101": lambda: run(ev(0), ev(60, ip=NYC)),
    "CID-102": lambda: run(ev(0, ip=VPS)),
    "CID-103": lambda: run(*fails(6, "bad_password", names=STAFF)),
    "CID-104": lambda: run(*fails(5, "mfa_denied"), ev(6, ip=VPS)),
    "CID-105": lambda: run(ev(0, session="s1"), ev(20, ip=VPS, session="s1", agent="Firefox/Linux")),
    "CID-201": lambda: run(grant()),
    "CID-202": lambda: run(ev(0, "iam:CreatePolicyVersion", target="dev-policy")),
    "CID-203": lambda: run(ev(0, "iam:CreateAccessKey", target_identity="bot")),
    "CID-204": lambda: run(ev(0, "iam:CreateUser", target_identity="helper")),
    "CID-205": lambda: run(ev(0, "Consent to application", target="Sync",
                              details={"ConsentAction.Permissions": "Mail.Read offline_access"})),
    "CID-301": lambda: run(*[ev(i, a, read_only=True) for i, a in enumerate(RECON)]),
    "CID-302": lambda: run(*[ev(i, a, outcome="denied") for i, a in enumerate(RECON)]),
    "CID-303": lambda: run(ev(0, "ec2:RunInstances", region="sa-east-1", details={"instanceType": "p4d.24xlarge"})),
    "CID-304": lambda: run(ev(0, "cloudtrail:StopLogging", target="org-trail")),
    "CID-401": lambda: run(ev(0, "s3:ListBuckets", "bot", VPS, is_service=True), past=history(**SVC)),
    "CID-402": lambda: run(ev(0, "iam:CreateUser", "bot", CI, is_service=True), past=history(**SVC)),
    "CID-501": lambda: run(ev(0, "keyvault:SecretGet", source="resource", target="x/vaults/kv-prod/secrets/db")),
    "CID-502": lambda: run(*reads(40), past=PAYROLL_PAST),
    "CID-503": lambda: run(ev(0, "rds:ModifyDBSnapshotAttribute", target="snap", details={"valuesToAdd": ["9999"]})),
}
MISSES = {
    "CID-101": lambda: run(ev(0), ev(60, ip=VPN), ev(120, ip=LON_HOME)),                    # company VPN is not travel
    "CID-102": lambda: run(ev(0, ip=LON_HOME)),                                             # new network, same country
    "CID-103": lambda: run(*fails(6, "bad_password", ip=LON, names=STAFF)),                 # typos behind the office NAT
    "CID-104": lambda: run(*fails(2, "mfa_denied", ip=LON), ev(3)),                         # missed two prompts
    "CID-105": lambda: run(ev(0, session="s1"), ev(60, ip=LON_HOME, session="s1")),         # laptop taken home
    "CID-201": lambda: run(grant("ReadOnlyAccess")),
    "CID-202": lambda: run(ev(0, "iam:CreatePolicyVersion"), past=ADMIN_PAST),              # does this every day
    "CID-203": lambda: run(ev(0, "iam:CreateAccessKey", target_identity="bot"), past=ADMIN_PAST),
    "CID-204": lambda: run(ev(0, "iam:CreateUser", target_identity="x"), past=ADMIN_PAST),
    "CID-205": lambda: run(ev(0, "Consent to application", details={"ConsentAction.Permissions": "openid profile"})),
    "CID-301": lambda: run(*[ev(i, "s3:ListBuckets", read_only=True) for i in range(30)]),  # many calls, one kind
    "CID-302": lambda: run(*[ev(i, "s3:ListBuckets", outcome="denied") for i in range(9)]),  # one broken script
    "CID-303": lambda: run(ev(0, "ec2:RunInstances", region="eu-west-2"),
                           past=history(actions=("signin", "ec2:DescribeInstances"), region="eu-west-2")),
    "CID-304": lambda: run(ev(0, "cloudtrail:DescribeTrails", read_only=True)),
    "CID-401": lambda: run(ev(0, "s3:ListBuckets", "bot", CI, is_service=True), past=history(**SVC)),
    "CID-402": lambda: run(ev(0, "lambda:UpdateFunctionCode", "bot", CI, is_service=True), past=history(**SVC)),
    "CID-501": lambda: run(*reads(3), past=PAYROLL_PAST),
    "CID-502": lambda: run(*reads(15), past=PAYROLL_PAST),
    "CID-503": lambda: run(ev(0, "s3:PutBucketPolicy", target="b", details={"Principal": {"AWS": "arn:aws:iam::1:root"}})),
}


def test_every_detection_has_both_cases():
    assert set(HITS) == set(MISSES) == set(CATALOG)


@pytest.mark.parametrize("rule", sorted(HITS))
def test_detects(rule):
    assert rule in HITS[rule]()


@pytest.mark.parametrize("rule", sorted(MISSES))
def test_ignores_look_alike(rule):
    assert rule not in MISSES[rule]()


def test_mfa_fatigue_success_from_unknown_network_is_critical():
    assert HITS["CID-104"]()["CID-104"] == "critical"


def test_successful_login_after_spray_is_critical():
    det = Detector([], T0)
    det.run(fails(6, "bad_password", names=STAFF) + [ev(10, who="user8", ip=VPS)])
    assert ("CID-103", "critical", "user8") in {(a.rule, a.severity, a.identity) for a in det.alerts}


def test_running_count_follows_the_attack():
    det = Detector([], T0)
    det.run(fails(9, "bad_password", names=STAFF))
    assert det.alerts[0].summary.startswith("9 accounts")


def test_admin_grant_severity_depends_on_context():
    assert run(grant())["CID-201"] == "high"
    assert run(grant(ip=VPS))["CID-201"] == "critical"
    assert run(grant(to="sam"))["CID-201"] == "critical"
    assert run(grant(), past=ADMIN_PAST)["CID-201"] == "medium"


def test_attacker_cannot_train_the_baseline():
    det = Detector(SENSITIVE, T0 + timedelta(days=9))
    det.run(history() + [ev(i, "signin", ip=VPS, day=10 + i // 50) for i in range(100)])
    assert "PL" not in det.profiles["sam"].countries


def test_no_novelty_alerts_without_enough_history():
    assert run(ev(0, ip=NYC), past=history()[:2]) == {}
