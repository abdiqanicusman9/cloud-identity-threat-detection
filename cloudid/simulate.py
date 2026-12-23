"""Generate a month of AWS and Azure audit logs for a fictional company, with labelled attacks mixed in.

Everything is invented: Halden Retail, its staff, and the IP addresses (RFC 5737 documentation ranges).
The same seed always gives the same logs. Attack details (who, from where, how fast, how loud) change with the
seed, so detections can be measured on data they were not tuned on.
"""
from __future__ import annotations

import json
import random
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

START = datetime(2026, 11, 2, tzinfo=timezone.utc)            # a Monday
DAYS, BASELINE_DAYS = 28, 14
DOMAIN, ACCOUNT, TENANT_SUB = "halden.example", "111122223333", "00000000-0000-0000-0000-00000000c10d"

IP_BASE = {"office_lon": ("203.0.113", 0), "office_kl": ("203.0.113", 16), "vpn": ("203.0.113", 32),
           "home_lon": ("203.0.113", 48), "home_man": ("203.0.113", 64), "home_kl": ("203.0.113", 80),
           "home_pen": ("203.0.113", 96), "mob_uk": ("203.0.113", 112), "mob_my": ("203.0.113", 128),
           "paris": ("203.0.113", 144), "tokyo": ("203.0.113", 160), "newyork": ("203.0.113", 176),
           "ci": ("198.51.100", 0), "backup": ("198.51.100", 16), "analytics": ("198.51.100", 32),
           "ci_new": ("198.51.100", 48), "ams": ("192.0.2", 0), "waw": ("192.0.2", 16), "sao": ("192.0.2", 32),
           "chi": ("192.0.2", 48), "proxy_lon": ("192.0.2", 64), "proxy_kl": ("192.0.2", 80), "vpn_sto": ("192.0.2", 96)}
HOSTING = ["ams", "waw", "sao", "chi"]

CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0 Safari/537.36"
EDGE = CHROME + " Edg/142.0"
SAFARI = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18 Safari/605.1.15"
IPHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Version/18 Mobile/15E148 Safari/604.1"
FIREFOX_LINUX = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"
CLI, BOTO, PY = "aws-cli/2.31 md/Botocore", "Boto3/1.40 md/Botocore", "python-requests/2.32"

#        name: (role, office, home, mobile, user agent)
PEOPLE = {
    "alice.reed":   ("admin", "office_lon", "home_lon", "mob_uk", SAFARI),
    "omar.haddad":  ("admin", "office_kl", "home_kl", "mob_my", CHROME),
    "ben.clarke":   ("dev", "office_lon", "home_man", "mob_uk", SAFARI),
    "mei.tan":      ("dev", "office_kl", "home_pen", "mob_my", CHROME),
    "sofia.rossi":  ("dev", "office_lon", "home_lon", "mob_uk", CHROME),
    "daniel.wong":  ("analyst", "office_kl", "home_kl", "mob_my", EDGE),
    "grace.hill":   ("finance", "office_lon", "home_man", "mob_uk", EDGE),
    "farah.aziz":   ("finance", "office_kl", "home_kl", "mob_my", EDGE),
    "liam.price":   ("analyst", "office_lon", "home_lon", "mob_uk", EDGE),
    "nadia.karim":  ("sales", "office_kl", "home_pen", "mob_my", EDGE),
}
DEV_READS = ["ec2:DescribeInstances", "s3:ListBuckets", "logs:FilterLogEvents", "lambda:GetFunction",
             "cloudformation:DescribeStacks", "ecr:DescribeRepositories", "rds:DescribeDBInstances"]
RECON = ["iam:ListUsers", "iam:ListRoles", "iam:ListAttachedUserPolicies", "iam:GetAccountAuthorizationDetails",
         "iam:ListAccessKeys", "sts:GetCallerIdentity", "s3:ListBuckets", "ec2:DescribeInstances",
         "ec2:DescribeSecurityGroups", "ec2:DescribeSnapshots", "rds:DescribeDBInstances", "secretsmanager:ListSecrets",
         "kms:ListKeys", "lambda:ListFunctions", "organizations:DescribeOrganization", "cloudtrail:DescribeTrails",
         "guardduty:ListDetectors", "ssm:DescribeParameters", "sns:ListTopics", "dynamodb:ListTables"]
GRAPH_READ = "Microsoft.Authorization/roleAssignments/read"


class Simulator:
    def __init__(self, seed: int = 7, attacks: bool = True):
        self.r = random.Random(seed)
        self.seed, self.attacks = seed, attacks
        self.logs: dict[str, list[dict]] = defaultdict(list)
        self.labels: dict[str, str] = {}                      # event id -> scenario id
        self.scenarios: dict[str, dict] = {}
        self.n, self.current = 0, ""                          # scenario being written, "" = normal activity
        self.home_ip = {p: self.ip(v[2]) for p, v in PEOPLE.items()}

    # ------------------------------------------------------------------ helpers

    def ip(self, net: str) -> str:
        prefix, base = IP_BASE[net]
        return f"{prefix}.{base + self.r.randint(1, 14)}"

    def eid(self) -> str:
        self.n += 1
        eid = f"{self.r.getrandbits(32):08x}-{self.n:06d}"
        if self.current:
            self.labels[eid] = self.current
        return eid

    def sid(self, prefix: str = "") -> str:
        return prefix + "".join(self.r.choice("ABCDEFGHJKLMNPQRSTUVWXYZ234567") for _ in range(16))

    def at(self, day: int, hour: float) -> datetime:
        return START + timedelta(days=day, hours=hour)

    def step(self, t: datetime, lo: float, hi: float) -> datetime:
        return t + timedelta(seconds=self.r.uniform(lo, hi))

    # ------------------------------------------------------------------ record writers (vendor formats)

    def aws(self, t, who, action, ip, ua, *, params=None, error="", region="eu-west-2", session="", service=False,
            response=None):
        svc, name = action.split(":")
        user = {"type": "IAMUser", "principalId": "AIDA" + who.upper().replace(".", "")[:12],
                "arn": f"arn:aws:iam::{ACCOUNT}:user/{who}", "accountId": ACCOUNT, "userName": who,
                "accessKeyId": session or "AKIA" + who.upper().replace(".", "").replace("-", "")[:12].ljust(12, "X")}
        rec = {"eventVersion": "1.11", "userIdentity": user, "eventTime": t.strftime("%Y-%m-%dT%H:%M:%SZ"),
               "eventSource": f"{svc}.amazonaws.com", "eventName": name, "awsRegion": region, "sourceIPAddress": ip,
               "userAgent": ua, "requestParameters": params, "responseElements": response, "eventID": self.eid(),
               "readOnly": name.startswith(("Get", "List", "Describe", "Filter")), "eventType": "AwsApiCall",
               "recipientAccountId": ACCOUNT}
        if error:
            rec["errorCode"], rec["errorMessage"] = error, "not authorized to perform this operation"
        self.logs["aws_cloudtrail"].append(rec)

    def console(self, t, who, ip, ua, ok=True):
        self.aws(t, who, "signin:ConsoleLogin", ip, ua, region="us-east-1",
                 response={"ConsoleLogin": "Success" if ok else "Failure"})
        self.logs["aws_cloudtrail"][-1]["eventType"] = "AwsConsoleSignIn"

    def signin(self, t, who, ip, ua, code=0, session="", app="Microsoft 365", client="Browser", sp=False):
        rec = {"id": self.eid(), "createdDateTime": t.strftime("%Y-%m-%dT%H:%M:%SZ"), "appDisplayName": app,
               "ipAddress": ip, "clientAppUsed": client, "userAgent": ua, "sessionId": session, "isInteractive": not sp,
               "authenticationRequirement": "singleFactorAuthentication" if sp or client != "Browser"
               else "multiFactorAuthentication", "status": {"errorCode": code}}
        if sp:
            rec["servicePrincipalName"] = who
        else:
            rec["userPrincipalName"] = f"{who}@{DOMAIN}"
        self.logs["entra_signins"].append(rec)

    def audit(self, t, who, activity, target, ip, *, kind="User", props=None, session=""):
        name = f"{target}@{DOMAIN}" if kind == "User" else target
        self.logs["entra_audit"].append({
            "id": self.eid(), "activityDateTime": t.strftime("%Y-%m-%dT%H:%M:%SZ"), "activityDisplayName": activity,
            "category": "RoleManagement" if "role" in activity else "ApplicationManagement", "result": "success",
            "sessionId": session,
            "initiatedBy": {"user": {"userPrincipalName": f"{who}@{DOMAIN}", "ipAddress": ip}},
            "targetResources": [{"type": kind, "displayName": target,
                                 "userPrincipalName": name if kind == "User" else None,
                                 "modifiedProperties": [{"displayName": k, "oldValue": None, "newValue": f'"{v}"'}
                                                        for k, v in (props or {}).items()]}]})

    def activity(self, t, who, op, resource, ip, ok=True, props=None):
        self.logs["azure_activity"].append({
            "eventDataId": self.eid(), "eventTimestamp": t.strftime("%Y-%m-%dT%H:%M:%S.0000000Z"),
            "caller": who if who in SERVICES else f"{who}@{DOMAIN}", "operationName": {"value": op},
            "resourceId": f"/subscriptions/{TENANT_SUB}/{resource}", "status": {"value": "Succeeded" if ok else "Failed"},
            "httpRequest": {"clientIpAddress": ip}, "properties": props or ({} if ok else {"statusCode": "Forbidden"})})

    def vault(self, t, who, op, vault, secret, ip, ua=EDGE):
        claim = {"appid": who} if who in SERVICES else {"upn": f"{who}@{DOMAIN}"}
        self.logs["azure_keyvault"].append({
            "time": t.strftime("%Y-%m-%dT%H:%M:%S.0000000Z"), "category": "AuditEvent", "operationName": op,
            "correlationId": self.eid(), "callerIpAddress": ip, "resultSignature": "OK",
            "resourceId": f"/subscriptions/{TENANT_SUB}/resourcegroups/core/providers/microsoft.keyvault/vaults/{vault}",
            "identity": {"claim": claim},
            "properties": {"id": f"https://{vault}.vault.azure.net/secrets/{secret}", "clientInfo": ua}})

    # ------------------------------------------------------------------ normal activity

    def person_day(self, who, day, place=None, tz_shift=0.0, ua=None):
        role, office, home, mobile, own_ua = PEOPLE[who]
        ua, r = ua or own_ua, self.r
        malaysia = office == "office_kl"
        start = (1.0 if malaysia else 9.0) + tz_shift + r.gauss(0, 0.4)
        work_ip = self.ip(place) if place else (self.ip(office) if r.random() < 0.65 else self.home_ip[who])
        t = self.at(day, max(0.1, start))
        session = self.sid()
        for _ in range(r.choices([0, 1, 2], [85, 12, 3])[0]):                       # mistyped passwords
            self.signin(t, who, work_ip, ua, 50126)
            t = self.step(t, 5, 30)
        for _ in range(r.choices([0, 1, 2], [93, 6, 1])[0]):                        # missed MFA prompts
            self.signin(t, who, work_ip, ua, 500121)
            t = self.step(t, 15, 60)
        self.signin(t, who, work_ip, ua, session=session)
        for app in r.sample(["Outlook", "Teams", "SharePoint", "Salesforce", "Azure Portal"], 2):
            t = self.step(t, 300, 7000)
            self.signin(t, who, work_ip, ua, session=session, app=app)
        if not place and r.random() < 0.5:                                          # phone on the way home
            self.signin(self.at(day, start + r.uniform(8.6, 10)), who, self.ip(mobile), IPHONE, session=self.sid(),
                        app="Outlook Mobile", client="Mobile Apps and Desktop clients")
        t = self.step(self.at(day, start), 600, 3000)
        if role in {"dev", "admin"}:
            key = self.sid("ASIA")
            self.console(t, who, work_ip, ua)
            for _ in range(r.randint(12, 45)):
                t = self.step(t, 20, 900)
                self.aws(t, who, r.choice(DEV_READS), work_ip, ua if r.random() < 0.6 else CLI, session=key,
                         error="AccessDenied" if r.random() < 0.02 else "")
            if r.random() < 0.2:
                self.aws(self.step(t, 30, 600), who, "lambda:UpdateFunctionConfiguration", work_ip, ua, session=key,
                         params={"functionName": "orders-api"})
        if role == "admin":
            self.admin_work(who, t, work_ip, ua, session)
        if role == "finance":
            for _ in range(r.randint(1, 6)):
                t = self.step(t, 200, 5000)
                self.aws(t, who, "s3:GetObject", work_ip, ua, params={
                    "bucketName": "halden-payroll", "key": f"2026/{r.randint(1, 11):02d}/run-{r.randint(1, 40)}.csv"})
            if r.random() < 0.4:
                self.vault(self.step(t, 60, 900), who, "SecretGet", "kv-finance", "bank-portal", work_ip, ua)
        if role == "analyst":
            for _ in range(r.randint(3, 12)):
                t = self.step(t, 100, 3000)
                self.aws(t, who, "s3:GetObject", work_ip, ua, params={
                    "bucketName": "halden-reports", "key": f"daily/{r.randint(1, 300)}.parquet"})

    def admin_work(self, who, t, ip, ua, session):
        r = self.r
        if r.random() < 0.45:
            member = r.choice([p for p in PEOPLE if p != who])
            self.audit(self.step(t, 60, 900), who, "Add member to role", member, ip, session=session,
                       props={"Role.DisplayName": r.choice(["Reports Reader", "Security Reader", "Global Reader"])})
        if r.random() < 0.35:
            self.aws(self.step(t, 60, 900), who, "iam:AttachUserPolicy", ip, CLI, params={
                "userName": r.choice(["ben.clarke", "mei.tan", "sofia.rossi"]),
                "policyArn": "arn:aws:iam::aws:policy/" + r.choice(["ReadOnlyAccess", "AmazonS3ReadOnlyAccess"])})
        if r.random() < 0.3:
            for a in r.sample(RECON[:5], 3):
                t = self.step(t, 20, 200)
                self.aws(t, who, a, ip, CLI)
        if r.random() < 0.15:
            self.aws(self.step(t, 60, 900), who, "iam:CreateAccessKey", ip, CLI,
                     params={"userName": r.choice(["ci-deployer", "billing-sync"])})
        if r.random() < 0.15:
            self.audit(self.step(t, 60, 900), who, "Add service principal credentials", "analytics-etl", ip,
                       kind="ServicePrincipal", session=session)
        if r.random() < 0.25:
            self.vault(self.step(t, 60, 900), who, "SecretGet", "kv-prod", r.choice(["db-main", "smtp"]), ip, ua)

    def service_day(self, day):
        r = self.r
        for i in range(r.randint(3, 9)):                                             # deployments
            t, ip = self.at(day, r.uniform(1, 18)), self.ip("ci")
            for a in ("sts:GetCallerIdentity", "ecr:GetAuthorizationToken", "lambda:UpdateFunctionCode",
                      "cloudformation:DescribeStacks"):
                t = self.step(t, 1, 20)
                self.aws(t, "ci-deployer", a, ip, BOTO, params={"functionName": "orders-api"} if "lambda" in a else None)
        t = self.at(day, 23.0)
        monthly = day in (1, 13, 27)                                                 # large but scheduled
        for i in range(r.randint(20, 30) * (3 if monthly else 1)):
            t = self.step(t, 1, 15)
            self.aws(t, "backup-runner", "s3:GetObject", self.ip("backup"), BOTO,
                     params={"bucketName": "halden-payroll", "key": f"2026/{r.randint(1, 11):02d}/run-{i}.csv"})
        for h in range(0, 24, 3):
            t = self.at(day, h + r.uniform(0, 0.2))
            ip = self.ip("analytics")
            self.signin(t, "analytics-etl", ip, PY, app="Azure Storage", client="", sp=True)
            for _ in range(3):
                t = self.step(t, 2, 40)
                self.activity(t, "analytics-etl", "Microsoft.Storage/storageAccounts/read",
                              "resourcegroups/data/providers/microsoft.storage/storageaccounts/haldenlake", ip)
            self.aws(self.step(t, 5, 60), "billing-sync", "ce:GetCostAndUsage", ip, BOTO)
        for h in range(24):
            self.aws(self.at(day, h + r.uniform(0, 0.9)), "log-shipper", "logs:FilterLogEvents", self.ip("backup"), BOTO)

    def normal(self):
        r = self.r
        people = list(PEOPLE)
        r.shuffle(people)
        traveller, vpn_user, new_phone, on_call = people[:4]
        self.busy = {traveller, vpn_user, new_phone, on_call}
        trip_start, trip_to = r.randint(15, 18), r.choice(["paris", "tokyo", "newyork"])
        vpn_day, phone_day, call_day = r.randint(16, 25), r.randint(15, 25), r.randint(16, 25)
        for day in range(DAYS):
            if (START + timedelta(days=day)).weekday() < 5:
                for who in PEOPLE:
                    if r.random() < 0.05:
                        continue                                                     # day off
                    if who == traveller and trip_start < day <= trip_start + 3:
                        self.person_day(who, day, place=trip_to, tz_shift=2)         # business trip
                        continue
                    self.person_day(who, day)
                    if who == new_phone and day == phone_day:                        # new laptop
                        self.signin(self.at(day, 11), who, self.home_ip[who], FIREFOX_LINUX, session=self.sid())
                    if r.random() < 0.10:                                            # company VPN: another country
                        self.signin(self.at(day, 12), who, self.ip("vpn"), PEOPLE[who][4], session=self.sid())
                    if who == vpn_user and day == vpn_day:                           # consumer VPN at home
                        self.signin(self.at(day, 12.5), who, self.ip("vpn_sto"), PEOPLE[who][4], session=self.sid())
                    if who == on_call and day == call_day:                           # urgent work at night
                        self.signin(self.at(day, 22.5 if "kl" not in PEOPLE[who][1] else 17.5), who,
                                    self.home_ip[who], PEOPLE[who][4], session=self.sid(), app="Azure Portal")
            self.service_day(day)
        t = self.at(20, 14)                                                          # build agents move region
        for a in ("sts:GetCallerIdentity", "lambda:UpdateFunctionCode"):
            self.aws(t, "ci-deployer", a, self.ip("ci_new"), BOTO, params={"functionName": "orders-api"})

    # ------------------------------------------------------------------ attacks

    def begin(self, sid: str, title: str, victim: str, day: int, hour: float) -> datetime:
        self.current = sid
        t = self.at(day, hour)
        self.scenarios[sid] = {"title": title, "identity": victim, "start": t.isoformat()}
        return t

    def pick(self, *roles: str) -> str:
        pool = [p for p, v in PEOPLE.items() if v[0] in roles and p not in self.victims]
        who = self.r.choice(pool)
        self.victims.add(who)
        return who

    def last_session(self, who: str, before: datetime) -> tuple[str, str]:
        """The victim's real session, as stolen by an adversary-in-the-middle phishing page."""
        rows = [x for x in self.logs["entra_signins"] if x.get("userPrincipalName") == f"{who}@{DOMAIN}"
                and x["sessionId"] and x["createdDateTime"] < before.strftime("%Y-%m-%dT%H:%M:%SZ")]
        row = max(rows, key=lambda x: x["createdDateTime"])
        return row["sessionId"], row["userAgent"]

    def attack_all(self):
        r = self.r
        self.victims: set[str] = set()
        days = r.sample([15, 16, 17, 18, 21, 22, 23, 24, 25], 7)
        self.token_theft(days[0])
        self.password_spray(days[1])
        self.leaked_key(days[2])
        self.mfa_fatigue(days[3])
        self.insider(days[4])
        self.cross_cloud(days[5])
        self.quiet_intruder(days[6])
        self.current = ""

    def token_theft(self, day):
        r, who = self.r, self.pick("finance", "dev")
        t = self.begin("A1", "Stolen session token used to backdoor a service principal", who, day, r.uniform(10, 16))
        session, ua = self.last_session(who, t)
        ip, ua = self.ip(r.choice(HOSTING)), ua if r.random() < 0.5 else FIREFOX_LINUX
        self.signin(t, who, ip, ua, session=session, app="Azure Portal")
        for secret in r.sample(["db-main", "smtp", "stripe-key", "sp-analytics", "vpn-psk"], r.randint(2, 5)):
            t = self.step(t, 20, 300)
            self.vault(t, who, "SecretGet", "kv-prod", secret, ip, ua)
        t = self.step(t, 60, 900)
        self.audit(t, who, "Add service principal credentials", "analytics-etl", ip, kind="ServicePrincipal",
                   session=session)
        t = self.step(t, 120, 3000)
        self.signin(t, "analytics-etl", ip, PY, app="Azure Storage", client="", sp=True)
        for _ in range(r.randint(2, 8)):
            t = self.step(t, 3, 60)
            self.activity(t, "analytics-etl", "Microsoft.Storage/storageAccounts/listKeys/action",
                          "resourcegroups/data/providers/microsoft.storage/storageaccounts/haldenlake", ip)

    def password_spray(self, day):
        r, who = self.r, self.pick("sales", "analyst")
        t = self.begin("A2", "Password spray, then a foothold through a legacy client", who, day, r.uniform(0, 5))
        ip = self.ip(r.choice(HOSTING))
        targets = [p for p in PEOPLE if p != who]
        r.shuffle(targets)
        for p in targets[: r.randint(5, 9)]:
            self.signin(t, p, ip, PY, 50126, client="IMAP4", app="Office 365 Exchange Online")
            t = self.step(t, 20, 200)
        self.signin(t, who, ip, PY, session=self.sid(), client="IMAP4", app="Office 365 Exchange Online")
        t = self.step(t, 300, 2400)
        self.audit(t, who, "Consent to application", "PDF Sync Helper", ip, kind="ServicePrincipal",
                   props={"ConsentAction.Permissions": "Mail.Read Files.Read.All offline_access"})

    def leaked_key(self, day):
        r, who = self.r, "ci-deployer"
        t = self.begin("A3", "Leaked CI access key used to create an admin user", who, day, r.uniform(0, 23))
        ip = self.ip(r.choice(HOSTING))
        for a in r.sample(RECON, r.randint(6, 18)):
            self.aws(t, who, a, ip, CLI, error="AccessDenied" if r.random() < 0.45 else "")
            t = self.step(t, 1, 45)
        user = r.choice(["svc-support", "aws-monitor", "backup-admin"])
        for a, p in (("iam:CreateUser", {"userName": user}),
                     ("iam:AttachUserPolicy", {"userName": user,
                                               "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}),
                     ("iam:CreateAccessKey", {"userName": user})):
            t = self.step(t, 10, 200)
            self.aws(t, who, a, ip, CLI, params=p)
        t = self.step(t, 200, 4000)
        if r.random() < 0.7:
            self.aws(t, user, "cloudtrail:StopLogging", ip, CLI, params={"name": "org-trail"})
        for i in range(r.randint(1, 4)):
            t = self.step(t, 20, 300)
            self.aws(t, user, "ec2:RunInstances", ip, CLI, region=r.choice(["ap-east-1", "sa-east-1"]),
                     params={"instanceType": "p4d.24xlarge"})

    def mfa_fatigue(self, day):
        r, who = self.r, self.pick("admin")
        t = self.begin("A4", "MFA fatigue on an administrator, then a rogue Global Admin", who, day, r.uniform(0, 23))
        net = r.choice(HOSTING + ["proxy_lon" if "lon" in PEOPLE[who][1] else "proxy_kl"])
        ip, session = self.ip(net), self.sid()
        for _ in range(r.randint(4, 14)):
            self.signin(t, who, ip, CHROME, 500121)
            t = self.step(t, 15, 80)
        self.signin(t, who, ip, CHROME, session=session, app="Azure Portal")
        user = r.choice(["it.helpdesk2", "svc.sync", "m365.admin"])
        t = self.step(t, 60, 900)
        self.audit(t, who, "Add user", user, ip, session=session)
        t = self.step(t, 20, 200)
        self.audit(t, who, "Add member to role", user, ip, session=session,
                   props={"Role.DisplayName": "Global Administrator"})
        t = self.step(t, 60, 3000)
        self.signin(t, user, ip, CHROME, session=self.sid(), app="Azure Portal")

    def insider(self, day):
        r, who = self.r, self.pick("finance")
        t = self.begin("A5", "Insider copies the payroll archive from their usual laptop", who, day,
                       r.uniform(12, 15) if "lon" in PEOPLE[who][1] else r.uniform(5, 8))
        for i in range(r.randint(25, 160)):
            t = self.step(t, 1, 20)
            self.aws(t, who, "s3:GetObject", self.home_ip[who], PEOPLE[who][4],
                     params={"bucketName": "halden-payroll", "key": f"2026/{r.randint(1, 11):02d}/run-{i}.csv"})

    def cross_cloud(self, day):
        r, who = self.r, self.pick("dev")
        t = self.begin("A6", "One stolen identity used in Azure, then AWS, to copy a database", who, day, r.uniform(0, 23))
        ip = self.ip(r.choice(HOSTING))
        self.signin(t, who, ip, FIREFOX_LINUX, session=self.sid(), app="Azure Portal")
        t = self.step(t, 60, 900)
        self.activity(t, who, GRAPH_READ, "providers/microsoft.authorization", ip)
        t = self.step(t, 100, 3000)
        key = self.sid("ASIA")
        self.console(t, who, ip, FIREFOX_LINUX)
        for a in ["ec2:DescribeSnapshots", "rds:DescribeDBSnapshots", "secretsmanager:ListSecrets"][: r.randint(1, 3)]:
            t = self.step(t, 10, 100)
            self.aws(t, who, a, ip, FIREFOX_LINUX, session=key)
        t = self.step(t, 60, 900)
        self.aws(t, who, "rds:ModifyDBSnapshotAttribute", ip, FIREFOX_LINUX, session=key, params={
            "dBSnapshotIdentifier": "customers-prod", "attributeName": "restore", "valuesToAdd": ["999988887777"]})

    def quiet_intruder(self, day):
        """Deliberately hard: same city, same browser, few actions, spread over hours."""
        r, who = self.r, self.pick("analyst", "sales", "dev")
        lon = "lon" in PEOPLE[who][1]
        t = self.begin("A7", "Quiet intruder behind a residential proxy in the victim's own city", who, day,
                       r.uniform(10, 13) if lon else r.uniform(2, 5))
        ip, ua = self.ip("proxy_lon" if lon else "proxy_kl"), PEOPLE[who][4]
        self.signin(t, who, ip, ua, session=self.sid(), app="Outlook")
        for _ in range(r.randint(1, 3)):
            t = self.step(t, 1800, 7000)
            if r.random() < 0.6:
                self.vault(t, who, "SecretGet", "kv-prod", "vpn-psk", ip, ua)
            else:
                self.signin(t, who, ip, ua, session=self.sid(), app="SharePoint")

    # ------------------------------------------------------------------ output

    def run(self) -> "Simulator":
        self.normal()
        if self.attacks:
            self.attack_all()
        return self

    def write(self, folder: Path | str) -> Path:
        folder = Path(folder)
        folder.mkdir(parents=True, exist_ok=True)
        wrap = {"aws_cloudtrail": "Records", "entra_signins": "value", "entra_audit": "value",
                "azure_activity": "", "azure_keyvault": "records"}
        clock = {"aws_cloudtrail": "eventTime", "entra_signins": "createdDateTime", "entra_audit": "activityDateTime",
                 "azure_activity": "eventTimestamp", "azure_keyvault": "time"}
        for name, key in wrap.items():
            rows = sorted(self.logs[name], key=lambda x: x[clock[name]])
            (folder / f"{name}.json").write_text(json.dumps({key: rows} if key else rows), encoding="utf-8")
        return folder


SERVICES = {"ci-deployer", "backup-runner", "analytics-etl", "billing-sync", "log-shipper"}
