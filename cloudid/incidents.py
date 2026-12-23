"""Group alerts into incidents, score them, and collect what an investigator needs.

Alerts belong together when, within the linking window, they share an identity, an unfamiliar address, or a
"did something to" relation (Alice created a key for the service account that later misbehaved).
"""
from __future__ import annotations

from datetime import timedelta

from .catalog import CATALOG
from .model import POINTS, SEVERITIES, Alert, Event, Incident

LINK_WINDOW = timedelta(hours=48)
INCIDENT_SCORE = 45


def score(alerts: list[Alert]) -> int:
    """0-100. The strongest alert of each evidence family counts once, then families are combined.

    One medium or high alert stays below the incident threshold. Two independent kinds of evidence, or one
    critical alert, cross it.
    """
    best: dict[str, int] = {}
    for a in alerts:
        family = CATALOG[a.rule].family
        best[family] = max(best.get(family, 0), POINTS[a.severity])
    left = 1.0
    for points in best.values():
        left *= 1 - points / 100
    return round(100 * (1 - left))


def severity_of(points: int) -> str:
    return "critical" if points >= 80 else "high" if points >= 60 else "medium" if points >= INCIDENT_SCORE else "low"


def _connected(a: Alert, b: Alert) -> bool:
    a_first, a_last = a.events[0].ts, max(e.ts for e in a.events)
    b_first, b_last = b.events[0].ts, max(e.ts for e in b.events)
    if max(a_first, b_first) - min(a_last, b_last) > LINK_WINDOW:
        return False
    if a.ips & b.ips:
        return True
    if "low" in (a.severity, b.severity):              # routine noise must not glue two cases together
        return False
    return a.identity == b.identity or a.identity in b.links or b.identity in a.links


def group(alerts: list[Alert]) -> list[list[Alert]]:
    parent = list(range(len(alerts)))

    def root(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    for i, a in enumerate(alerts):
        for j in range(i):
            if root(i) != root(j) and _connected(a, alerts[j]):
                parent[root(i)] = root(j)
    out: dict[int, list[Alert]] = {}
    for i, a in enumerate(alerts):
        out.setdefault(root(i), []).append(a)
    return list(out.values())


def attacker_activity(alerts: list[Alert], events: list[Event]) -> tuple[list[str], list[Event]]:
    """Unfamiliar addresses seen in the stronger alerts, and everything done from them around that time."""
    strong = [a for a in alerts if a.severity != "low"]
    ips = {ip for a in strong for ip in a.ips}
    if not strong:
        return [], []
    lo = min(e.ts for a in strong for e in a.events) - LINK_WINDOW
    hi = max(e.ts for a in strong for e in a.events) + LINK_WINDOW
    flagged = {id(e) for a in strong for e in a.events if e.familiar_network is False or not ips}
    return sorted(ips), [e for e in events if lo <= e.ts <= hi and (e.ip in ips or id(e) in flagged)]


def response_plan(alerts: list[Alert], activity: list[Event], ips: list[str]) -> list[tuple[str, str]]:
    """Containment steps in order, with the command for each."""
    rules = {a.rule for a in alerts if a.severity != "low"}
    people, services, created, steps = set(), set(), set(), []
    for a in alerts:
        if a.severity == "low" or a.identity.startswith("ip:"):
            continue
        abused = [e for e in a.events if e.identity == a.identity and e.familiar_network is False]
        for e in abused or a.events:                   # only the clouds that were actually abused
            if e.identity == a.identity:
                (services if e.is_service else people).add((e.identity, e.provider))
        if a.rule in {"CID-201", "CID-204"}:
            created |= {(n, a.events[-1].provider) for n in a.links if a.rule == "CID-204"}
    for name, cloud in sorted(created):
        cmd = f"aws iam list-access-keys --user-name {name}   # then update-access-key --status Inactive for each" \
            if cloud == "aws" else f"az ad user update --id {name}@<tenant> --account-enabled false"
        steps.append((f"Disable the account created during the incident: {name}", cmd))
    for name, cloud in sorted(people - created):
        if cloud == "azure":
            steps.append((f"Revoke every session of {name}, then reset the password",
                          f"Revoke-MgUserSignInSession -UserId {name}@<tenant>"))
        else:
            steps.append((f"Block {name} in AWS while you investigate",
                          f"aws iam attach-user-policy --user-name {name} "
                          "--policy-arn arn:aws:iam::aws:policy/AWSDenyAll"))
    for name, cloud in sorted(services):
        cmd = f"aws iam update-access-key --user-name {name} --access-key-id <key> --status Inactive" \
            if cloud == "aws" else f"az ad app credential list --id <app id of {name}>   # delete unknown keys"
        steps.append((f"Rotate the credentials of service account {name}", cmd))
    if "CID-203" in rules:
        clouds = {a.events[-1].provider for a in alerts if a.rule == "CID-203"}
        steps.append(("Delete the credential that was added to another identity",
                      "az ad app credential delete --id <app id> --key-id <key id>" if "azure" in clouds else
                      "aws iam delete-access-key --user-name <user> --access-key-id <key id>"))
    if "CID-205" in rules:
        steps.append(("Remove the application's consent grant",
                      "Remove-MgOauth2PermissionGrant -OAuth2PermissionGrantId <grant id>"))
    if "CID-304" in rules:
        steps.append(("Turn audit logging back on", "aws cloudtrail start-logging --name <trail>"))
    if "CID-503" in rules:
        steps.append(("Remove the external share",
                      "aws rds modify-db-snapshot-attribute --db-snapshot-identifier <snapshot> "
                      "--attribute-name restore --values-to-remove <account>"))
    if "CID-303" in rules:
        steps.append(("Stop instances started in unused regions", "aws ec2 terminate-instances --region <region> "
                      "--instance-ids <ids>   # snapshot the disks first"))
    secrets = sorted({e.target.split("/")[-1] for e in activity if "/secrets/" in e.target})
    if secrets:
        steps.append((f"Rotate the secrets that were read: {', '.join(secrets)}",
                      "az keyvault secret set --vault-name <vault> --name <secret> --value <new value>"))
    if ips:
        steps.append((f"Block and hunt for {', '.join(ips)}",
                      "search every log source for these addresses over the last 90 days"))
    return steps


def build(alerts: list[Alert], events: list[Event]) -> tuple[list[Incident], list[Alert]]:
    """Returns incidents (highest score first) and the alerts too weak to open one."""
    incidents, leftover = [], []
    for alerts_ in group(alerts):
        points = score(alerts_)
        if points < INCIDENT_SCORE:
            leftover += alerts_
            continue
        alerts_.sort(key=lambda a: a.ts)
        ips, activity = attacker_activity(alerts_, events)
        names: list[str] = []
        for n in [a.identity for a in alerts_ if a.severity != "low"] + [e.identity for e in activity
                                                                      if e.outcome == "success"]:
            if n not in names and not n.startswith("ip:"):
                names.append(n)
        incidents.append(Incident("", alerts_, points, severity_of(points), names, ips, activity,
                                  response_plan(alerts_, activity, ips)))
    incidents.sort(key=lambda i: (-i.score, i.start))
    for n, inc in enumerate(incidents, 1):
        inc.id = f"INC-{n:03d}"
    leftover.sort(key=lambda a: (-SEVERITIES.index(a.severity), a.ts))
    return incidents, leftover
