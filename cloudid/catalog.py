"""What each detection means: title, evidence family, ATT&CK mapping, why it matters, what to do.

`family` is the kind of evidence. Several alerts of one family are treated as one observation when scoring, because
"new country", "impossible travel" and "new network" are usually the same fact seen three ways.
"""
from __future__ import annotations

from typing import NamedTuple


class Detection(NamedTuple):
    title: str
    family: str
    tactic: str
    techniques: tuple[str, ...]
    why: str
    check: str


CATALOG: dict[str, Detection] = {
    "CID-101": Detection(
        "Impossible travel", "access", "Initial Access", ("T1078.004",),
        "The same person was active in two places further apart than a flight could cover in the time between.",
        "Rule out a VPN first. Then compare device, browser and what each location actually did."),
    "CID-102": Detection(
        "Activity from a new country", "access", "Initial Access", ("T1078.004",),
        "This person has never worked from this country during the learning period.",
        "Ask the person or check travel records. A hosting-provider network makes a real trip unlikely."),
    "CID-103": Detection(
        "Password spraying", "credentials", "Credential Access", ("T1110.003",),
        "One address tried passwords against many accounts, staying below each account's lockout limit.",
        "Look for any successful sign-in from the same address, then block it and legacy authentication."),
    "CID-104": Detection(
        "Repeated MFA prompts", "credentials", "Credential Access", ("T1621",),
        "Someone who already has the password is sending MFA prompts and hoping one gets approved.",
        "Ask the user whether they approved a prompt they did not start. Move them to number matching or passkeys."),
    "CID-105": Detection(
        "Session token used from a second environment", "session", "Credential Access", ("T1550.004", "T1539"),
        "A session that began on one device and network continued on a different one. MFA does not stop this, "
        "because the stolen token was issued after MFA.",
        "Revoke all sessions, not only the password. Look for a phishing page or malware on the original device."),
    "CID-201": Detection(
        "Administrator privilege granted", "privilege", "Privilege Escalation", ("T1098.003",),
        "An identity received full administrative rights, from someone who does not normally hand them out or "
        "from an unfamiliar network.",
        "Confirm the change request. If there is none, remove the role and review what the new admin did."),
    "CID-202": Detection(
        "Known privilege escalation path used", "privilege", "Privilege Escalation", ("T1098", "T1548.005"),
        "This call can turn limited rights into full ones, and this identity has never made it before.",
        "Compare the policy or trust document before and after the change."),
    "CID-203": Detection(
        "Credentials added to another identity", "persistence", "Persistence", ("T1098.001",),
        "New keys on another account or service principal survive a password reset of the original victim.",
        "Delete the new credential and check for sign-ins that used it."),
    "CID-204": Detection(
        "New account created by an unusual identity", "persistence", "Persistence", ("T1136.003",),
        "Accounts are normally created by a few administrators. This identity has not done it before.",
        "Disable the account until its owner is confirmed."),
    "CID-205": Detection(
        "Application granted access to company data", "persistence", "Persistence", ("T1528",),
        "The application keeps reading mail or files with its own token, even after the user's password changes.",
        "Check the publisher, revoke the grant and restrict user consent."),
    "CID-301": Detection(
        "Burst of unfamiliar discovery calls", "discovery", "Discovery", ("T1580", "T1087.004", "T1526"),
        "Many different list and describe calls that this identity never makes: what a new intruder does first.",
        "Read the calls in order. They show what the intruder was looking for."),
    "CID-302": Detection(
        "Spike in denied API calls", "discovery", "Discovery", ("T1580",),
        "Someone is testing what these credentials can do.",
        "Check which calls succeeded between the denied ones."),
    "CID-303": Detection(
        "Resources started in a region never used", "impact", "Defense Evasion", ("T1535", "T1496"),
        "Unused regions get less attention, which makes them popular for cryptomining.",
        "Stop the instances and set a service control policy that denies unused regions."),
    "CID-304": Detection(
        "Audit logging disabled", "evasion", "Defense Evasion", ("T1562.008",),
        "Turning off logging hides whatever happens next.",
        "Turn logging back on, then treat the gap as unknown activity."),
    "CID-401": Detection(
        "Service account used from a new network", "service", "Initial Access", ("T1078.004", "T1552"),
        "Workloads run from the same few networks. A new one means the key may be running somewhere else.",
        "Rotate the credential, then search code repositories and build logs for a leak."),
    "CID-402": Detection(
        "Service account doing identity administration", "service", "Privilege Escalation", ("T1078.004", "T1098"),
        "This automation has never managed users, roles or keys before.",
        "Check recent changes to the pipeline. If there are none, treat the key as stolen."),
    "CID-501": Detection(
        "First access to a sensitive resource", "data", "Credential Access", ("T1555.006", "T1530"),
        "This identity never opened this sensitive resource during the learning period.",
        "Ask why it was needed. Rotate any secret that was read."),
    "CID-502": Detection(
        "Unusual volume of sensitive data access", "data", "Collection", ("T1530",),
        "Far more sensitive objects were read in one day than this identity has ever read before.",
        "List the objects, find where they went, and involve HR and legal early if an employee is responsible."),
    "CID-503": Detection(
        "Data shared outside the organisation", "exfiltration", "Exfiltration", ("T1537",),
        "A snapshot or bucket was opened to an outside account or to everyone.",
        "Remove the share now. Assume a copy was made while it was open."),
}
