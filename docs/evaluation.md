# Evaluation results

Seeds 1001-1100: 100 simulated months, 754,924 events, 700 attacks.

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

- **Precision:** 565 of 573 incidents were real attacks (99%).
- **False incidents:** 8 in 1400 monitored days, about one every 175 days.
- **Reduction:** 754,924 events became 3,279 alerts and 573 incidents.

False incidents by the detections that caused them:

- CID-101 + CID-102 + CID-203: 2
- CID-203 + CID-401: 2
- CID-102 + CID-203: 2
- CID-203 + CID-501: 1
- CID-102 + CID-203 + CID-401: 1
