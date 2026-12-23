# cloud-identity-threat-detection

![tests](https://github.com/abdiqanicusman9/cloud-identity-threat-detection/actions/workflows/tests.yml/badge.svg)

Someone with a stolen password or access key doesn't break into a cloud account. They sign in, and after that
everything they do is a valid API call. Rules that look at one event at a time have a hard time with that.

So this looks at people instead. It reads AWS and Azure logs, learns what each person and service account normally does,
and flags what doesn't fit. Related alerts are joined into one incident with a score, a timeline and the commands to
contain it.

**Demo:** [report for one simulated month](https://abdiqanicusman9.github.io/cloud-identity-threat-detection/), where
7,559 events come down to 5 incidents

![A leaked CI key is used to create an admin account, turn off logging and start GPU servers](docs/img/report.png)

## What it looks for

- **Sign-ins:** impossible travel, new countries, password spraying, repeated MFA prompts, and a session that suddenly
  appears on a second device. MFA doesn't stop that last one.
- **Privileges:** admin roles given out by someone who doesn't normally do it, and IAM calls known to lead to more access.
- **API activity:** a burst of list and describe calls the account never makes, lots of denied calls, servers started in
  a region nobody uses, logging turned off.
- **Service accounts:** a key used from a new network, or automation that starts managing users.
- **Sensitive data:** first access to a vault or bucket, far more reads than usual, snapshots shared outside.

## Running it

Python 3.10 or newer, nothing else to install.

```bash
git clone https://github.com/abdiqanicusman9/cloud-identity-threat-detection
cd cloud-identity-threat-detection
pip install .
cloudid simulate logs                 # a month of sample AWS and Azure logs
cloudid analyze logs -o report.html
```

```
7,559 events, 32 alerts, 5 incidents, 4 single alerts to review
  INC-001   96  critical  ci-deployer, backup-admin: Administrator privilege granted, with audit logging disabled
  INC-002   93  critical  grace.hill, analytics-etl: Session token used from a second environment, with activity from a new country
  ...
```

## How it works

```mermaid
flowchart LR
  A[AWS CloudTrail] --> N[Normalise<br/>one event shape,<br/>one name per person]
  B[Entra ID sign-ins<br/>and audit] --> N
  C[Azure Activity<br/>and Key Vault] --> N
  N --> P[Profile per identity<br/>countries, networks,<br/>actions, data volume]
  P --> D[19 detections]
  D --> G[Link by identity,<br/>address, and who<br/>changed whom]
  G --> S[Score] --> R[Report and JSON]
```

The same call can be fine or terrible depending on who makes it. An admin attaching a policy from the office is a normal
day. A developer who has never done it, doing it from a rented server, is critical.

One strange thing isn't an incident. A new country and impossible travel are really the same fact, so together they only
reach the review list. A new country plus a first look at the production vault does become an incident.

Incidents follow the attacker from account to account. If a stolen CI key creates `backup-admin`, and `backup-admin`
turns off logging, you get one case and not two.

Anything that raised an alert, and anything later from the same address, is never learned as normal. Otherwise an
attacker could just repeat something until it stopped looking odd.

## How well does it work?

The thresholds were set on simulated months 1 to 10, then I ran it once on 100 new ones. "Caught" means the attack
became an incident. "Alert only" means it got as far as the review list.

| Attack | Caught | Alert only | Median time to first alert |
|---|---:|---:|---:|
| Stolen session token used to backdoor a service principal | 100/100 (100%) | 0 | 0 min |
| Password spray, then a foothold through a legacy client | 100/100 (100%) | 0 | 7 min |
| Leaked CI access key used to create an admin user | 100/100 (100%) | 0 | 0 min |
| MFA fatigue on an administrator, then a rogue Global Admin | 100/100 (100%) | 0 | 2 min |
| Insider copies the payroll archive from their usual laptop | 78/100 (78%) | 22 | 3 min |
| One stolen identity used in Azure, then AWS, to copy a database | 100/100 (100%) | 0 | 0 min |
| Quiet intruder behind a residential proxy in the victim's own city | 4/100 (4%) | 72 | 111 min |
| **All attacks** | **582/700 (83%)** | 94 | |

Of the 573 incidents it raised, 565 were real attacks. The 8 false ones all involved an admin making a key for someone
else while something else was unusual, like being on a business trip.

Please don't read 100% as "catches everything". The attacks and the detections come from the same project, so it means
"catches the attacks it was built for", and a real company is messier than ten simulated people.

The misses are more interesting:

- The quiet intruder uses a proxy in the victim's own city, copies their browser and does very little. Nothing stands
  out. To catch that you'd need to know whether the laptop is a company one, and these logs don't say.
- The insider only shows up as a large number of downloads. That's one kind of evidence, so smaller thefts stay on the
  review list.

`cloudid evaluate --seeds 1001 --count 100` repeats the test. The simulated months also include the harmless things that
usually set off alarms: business trips, VPNs, new laptops, night work, forgotten passwords and monthly backups.

## On your own logs

Put the exports in one folder. Formats are detected automatically. You need at least three weeks, because the first 14
days are only used for learning (`--baseline-days` changes that).

| Source | Export |
|---|---|
| AWS CloudTrail | Files from your trail's S3 bucket, unzipped |
| Entra ID sign-ins | Microsoft Graph beta `/auditLogs/signIns` (the beta version includes `sessionId`, needed for stolen tokens) |
| Entra ID audit | Microsoft Graph `/auditLogs/directoryAudits` |
| Azure Activity | `az monitor activity-log list --offset 30d` |
| Key Vault | Diagnostic setting, category `AuditEvent` |

Then copy the two files in [`cloudid/data`](cloudid/data) and edit them. `org.json` lists your service accounts,
sensitive resources and people whose names differ between clouds. `networks.csv` lists your offices, VPN and cloud
ranges. CloudTrail doesn't record locations, so travel detection on AWS depends on that file.

```bash
cloudid analyze my_logs --org org.json --networks networks.csv -o report.html --json incidents.json
```

Only point it at logs you're allowed to look at.

## Detections

| ID | Detection | Tactic | ATT&CK |
|---|---|---|---|
| `CID-101` | Impossible travel | Initial Access | T1078.004 |
| `CID-102` | Activity from a new country | Initial Access | T1078.004 |
| `CID-103` | Password spraying | Credential Access | T1110.003 |
| `CID-104` | Repeated MFA prompts | Credential Access | T1621 |
| `CID-105` | Session token used from a second environment | Credential Access | T1550.004, T1539 |
| `CID-201` | Administrator privilege granted | Privilege Escalation | T1098.003 |
| `CID-202` | Known privilege escalation path used | Privilege Escalation | T1098, T1548.005 |
| `CID-203` | Credentials added to another identity | Persistence | T1098.001 |
| `CID-204` | New account created by an unusual identity | Persistence | T1136.003 |
| `CID-205` | Application granted access to company data | Persistence | T1528 |
| `CID-301` | Burst of unfamiliar discovery calls | Discovery | T1580, T1087.004, T1526 |
| `CID-302` | Spike in denied API calls | Discovery | T1580 |
| `CID-303` | Resources started in a region never used | Defense Evasion | T1535, T1496 |
| `CID-304` | Audit logging disabled | Defense Evasion | T1562.008 |
| `CID-401` | Service account used from a new network | Initial Access | T1078.004, T1552 |
| `CID-402` | Service account doing identity administration | Privilege Escalation | T1078.004, T1098 |
| `CID-501` | First access to a sensitive resource | Credential Access | T1555.006, T1530 |
| `CID-502` | Unusual volume of sensitive data access | Collection | T1530 |
| `CID-503` | Data shared outside the organisation | Exfiltration | T1537 |

Each one has a test with an attack and a test with something harmless that looks similar. All the thresholds are in
`Settings` in [`cloudid/detect.py`](cloudid/detect.py).

## Limits

It has only been run on simulated logs. The record formats are copied from AWS and Microsoft, but expect to tune it on
real ones. It reads exported files, not a live stream. S3 reads only show up if CloudTrail data events are turned on,
and they're off by default. And if an attacker was already there during the learning period, they'll look normal.

The people, companies and IP addresses in the sample data are made up.

MIT licence. [Abdikani Osman](https://www.linkedin.com/in/abdikani-osman-abdalla-abdalla-98b250342)
