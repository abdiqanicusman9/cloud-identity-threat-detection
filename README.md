# Cloud Identity Threat Detection & Investigation

[![tests](https://github.com/abdiqanicusman9/cloud-identity-threat-detection/actions/workflows/tests.yml/badge.svg)](https://github.com/abdiqanicusman9/cloud-identity-threat-detection/actions/workflows/tests.yml)

Attackers who steal a password, session token or access key don't break in, they sign in. Each thing they do next
is a valid API call by a valid account. This tool learns how each person and service account normally behaves across
**AWS and Azure**, flags what doesn't fit, and joins the alerts into scored incidents with an attack path and a
containment plan.

**[Open a sample investigation](https://abdiqanicusman9.github.io/cloud-identity-threat-detection/)**: one simulated
month, 7,559 events reduced to 5 incidents.

![An incident: a leaked CI key is used to create an admin account, disable logging and start GPU servers](docs/img/report.png)

## What it detects

| Problem | How |
|---|---|
| Suspicious sign-ins | Impossible travel, new countries, password spraying, MFA fatigue |
| Stolen tokens | One session appearing on a second device or network, which MFA does not prevent |
| Privilege escalation | Admin roles granted by someone who doesn't usually do it, known IAM escalation calls |
| Unusual API activity | Bursts of discovery calls the identity never makes, spikes in denied calls, unused regions |
| Suspicious service accounts | Automation keys used from a new network, or suddenly managing users and roles |
| Sensitive data | First access to a vault or bucket, far more reads than usual, snapshots shared outside |

## Try it

Python 3.10 or newer, no other dependencies.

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
  INC-003   92  critical  omar.haddad, m365.admin: Repeated MFA prompts, with administrator privilege granted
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

- **Context decides severity.** An admin attaching a policy from the office is routine. The same call from a VPS, by
  someone who has never made it, is critical.
- **One odd thing is not an incident.** Alerts are grouped by kind of evidence. A new country and impossible travel are
  the same fact seen twice, so together they stay in the review list. A new country plus a first look at the
  production vault becomes an incident.
- **Incidents follow the attacker, not the account.** If a stolen CI key creates `backup-admin`, and `backup-admin`
  turns off logging, that is one case.
- **Attackers can't train the baseline.** Activity that raised an alert, and anything later from the same address, is
  never learned as normal.

## How well does it work?

I fixed the thresholds using simulated months 1 to 10, then ran it once on 100 new ones. "Caught" means the attack
became an incident. "Alert only" means it reached the review list but not an incident.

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

- **99% of incidents were real attacks** (565 of 573).
- **8 false incidents in 1,400 days.** Every one involved an admin creating a key for someone else while something
  else was unusual, such as being on a business trip.

**Read these numbers with care.** I wrote both the attacks and the detections, so 100% means "catches the attacks I
thought of", not "catches every attack". Real companies are messier than ten simulated people. The misses teach more:

- **The quiet intruder (4%)** uses a proxy in the victim's own city, copies their browser and does very little. Nothing
  it does is unusual enough. Catching it needs device identity (is this a managed laptop?), which these logs don't show.
- **The insider (78%)** is found by volume alone. One kind of evidence isn't an incident by design, so smaller thefts
  stop at the review list.

Run `cloudid evaluate --seeds 1001 --count 100` to repeat it. The simulator includes the innocent cases that usually
cause false alarms: business trips, company and personal VPNs, new laptops, night work, forgotten passwords, routine
admin changes, monthly backups and build servers moving region.

## Using your own logs

Put exports in one folder. Each record's format is recognised automatically. Use at least three weeks of logs, because
the first 14 days are only used for learning (`--baseline-days` changes this).

| Source | Export |
|---|---|
| AWS CloudTrail | Files from your trail's S3 bucket, unzipped |
| Entra ID sign-ins | Microsoft Graph beta `/auditLogs/signIns` (the beta version includes `sessionId`, needed for stolen tokens) |
| Entra ID audit | Microsoft Graph `/auditLogs/directoryAudits` |
| Azure Activity | `az monitor activity-log list --offset 30d` |
| Key Vault | Diagnostic setting, category `AuditEvent` |

Then describe your environment, starting from copies of the files in [`cloudid/data`](cloudid/data):

- `org.json`: service accounts, sensitive resources, and names that differ between clouds.
- `networks.csv`: your offices, VPN and cloud ranges. CloudTrail has no location, so travel detection on AWS needs
  IP locations here. Entra sign-ins include their own.

```bash
cloudid analyze my_logs --org org.json --networks networks.csv -o report.html --json incidents.json
```

Only analyse logs you are authorised to access.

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

Every detection has a test for the attack and a test for an innocent look-alike, and the tests fail if either is
missing. Thresholds are all in `Settings` in [`cloudid/detect.py`](cloudid/detect.py).

## Limitations

- **Tested on simulated logs only.** The simulator copies the vendors' record formats, but I have not run
  it on a real company's logs yet. Expect to tune it.
- **Batch, not live.** It reads exported files. It does not stream from an event hub.
- **S3 object reads need CloudTrail data events**, which are off by default. Without them, the data volume detection
  sees nothing.
- **An attacker already present during the learning period looks normal.**

All people, companies and IP addresses in the sample data are invented. The addresses come from ranges reserved for
documentation.

MIT licensed. Built by [Abdikani Osman](https://www.linkedin.com/in/abdikani-osman-abdalla-abdalla-98b250342).
