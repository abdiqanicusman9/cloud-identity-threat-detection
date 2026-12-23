"""Turn AWS CloudTrail, Entra ID and Azure logs into one event shape.

Supported records (the format of each record is recognised from its keys):
  * AWS CloudTrail                      {"Records": [...]}
  * Entra ID sign-in logs               {"value": [...]} from Microsoft Graph /auditLogs/signIns
  * Entra ID directory audit logs       {"value": [...]} from Microsoft Graph /auditLogs/directoryAudits
  * Azure Activity log                  [...] from `az monitor activity-log list`
  * Azure Key Vault diagnostic logs     {"records": [...]} with category AuditEvent
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path

from .geo import Networks
from .model import Event, Place

DATA = Path(__file__).parent / "data"
ENTRA_REASONS = {50126: "bad_password", 50053: "locked_out", 500121: "mfa_denied", 50074: "mfa_required"}
DENIED = {"AccessDenied", "AccessDeniedException", "Client.UnauthorizedOperation", "UnauthorizedOperation"}


def parse_ts(value: str) -> datetime:
    value = re.sub(r"(\.\d{6})\d+", r"\1", value.replace("Z", "+00:00"))    # Azure uses 7-digit fractions
    value = re.sub(r"\.(\d{1,5})(?=[+-]|$)", lambda m: "." + m[1].ljust(6, "0"), value)
    dt = datetime.fromisoformat(value)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def agent_family(ua: str) -> str:
    """Reduce a user agent to something stable across version updates, e.g. 'Chrome/Windows'."""
    low = (ua or "").lower()
    for key, name in (("aws-cli", "aws-cli"), ("boto3", "boto3"), ("terraform", "terraform"), ("python", "python"),
                      ("azurecli", "azure-cli"), ("curl", "curl"), ("go-http", "go"), ("edg/", "Edge"),
                      ("firefox", "Firefox"), ("chrome", "Chrome"), ("safari", "Safari")):
        if key in low:
            break
    else:
        return low[:30]
    os_name = next((o for k, o in (("windows", "Windows"), ("iphone", "iPhone"), ("android", "Android"),
                                   ("mac os", "macOS"), ("linux", "Linux")) if k in low), "")
    return f"{name}/{os_name}" if os_name else name


class Normalizer:
    def __init__(self, networks: Networks | None = None, org: dict | None = None):
        self.networks = networks or Networks()
        self.org = org or json.loads((DATA / "org.json").read_text(encoding="utf-8"))
        self.services = {s.lower() for s in self.org.get("service_identities", [])}
        self.aliases = {k.lower(): v.lower() for k, v in self.org.get("aliases", {}).items()}

    def identity(self, raw: str) -> str:
        """alice@corp.example (Azure) and user/alice (AWS) are the same person."""
        name = (raw or "unknown").strip().lower()
        if name in self.aliases:
            return self.aliases[name]
        return name.split("@")[0].rsplit("/", 1)[-1]

    # ------------------------------------------------------------------ dispatch

    def normalize(self, rec: dict) -> Event | None:
        if not isinstance(rec, dict):
            return None
        if "eventSource" in rec and "eventName" in rec:
            ev = self._cloudtrail(rec)
        elif "createdDateTime" in rec and "status" in rec:
            ev = self._signin(rec)
        elif "activityDisplayName" in rec:
            ev = self._audit(rec)
        elif "eventTimestamp" in rec and "operationName" in rec:
            ev = self._activity(rec)
        elif "category" in rec and "time" in rec:
            ev = self._resource(rec)
        else:
            return None
        ev.agent = agent_family(ev.agent)
        ev.is_service = ev.is_service or ev.identity in self.services
        ev.place = ev.place or self.networks.lookup(ev.ip)
        return ev

    # ------------------------------------------------------------------ AWS

    def _cloudtrail(self, r: dict) -> Event:
        who = r.get("userIdentity") or {}
        kind = who.get("type", "")
        if kind == "Root":
            raw = "aws-root"
        elif kind == "AssumedRole":
            issuer = ((who.get("sessionContext") or {}).get("sessionIssuer") or {}).get("userName", "")
            session_name = who.get("arn", "").rsplit("/", 1)[-1]
            raw = session_name if "@" in session_name else issuer or session_name
        else:
            raw = who.get("userName") or who.get("invokedBy") or who.get("principalId") or "unknown"
        req = r.get("requestParameters") or {}
        res = r.get("responseElements") or {}
        name, error = r["eventName"], r.get("errorCode", "")
        action = "signin" if name == "ConsoleLogin" else f"{r['eventSource'].split('.')[0]}:{name}"
        outcome = "denied" if error in DENIED else "failure" if error else "success"
        reason = error
        if name == "ConsoleLogin" and res.get("ConsoleLogin") == "Failure":
            outcome, reason = "failure", "bad_password"
        target = ""
        if req.get("bucketName"):
            target = f"arn:aws:s3:::{req['bucketName']}/{req.get('key', '')}".rstrip("/")
        else:
            for key in ("secretId", "snapshotId", "dBSnapshotIdentifier", "roleName", "policyArn", "userName", "name",
                        "functionName"):
                if req.get(key):
                    target = str(req[key])
                    break
        key_id = who.get("accessKeyId", "")
        target_user = req.get("userName", "")
        if name == "CreateAccessKey" and not target_user:
            target_user = raw
        return Event(id=r.get("eventID", ""), ts=parse_ts(r["eventTime"]), provider="aws", source="cloudtrail",
                     action=action, identity=self.identity(raw), outcome=outcome, reason=reason,
                     ip=r.get("sourceIPAddress", ""), agent=r.get("userAgent", ""), region=r.get("awsRegion", ""),
                     session=key_id if key_id.startswith("ASIA") else "",
                     read_only=bool(r.get("readOnly", name.startswith(("Get", "List", "Describe", "Head")))),
                     target=target, target_identity=self.identity(target_user) if target_user else "", details=req)

    # ------------------------------------------------------------------ Azure

    def _signin(self, r: dict) -> Event:
        code = int((r.get("status") or {}).get("errorCode") or 0)
        sp = r.get("servicePrincipalName")
        loc = r.get("location") or {}
        geo = loc.get("geoCoordinates") or {}
        ip = r.get("ipAddress", "")
        place = self.networks.lookup(ip)
        if place and place.kind == "unknown" and loc.get("countryOrRegion"):    # Entra did the geolocation for us
            place = Place(place.network, "unknown", loc["countryOrRegion"], loc.get("city", ""),
                          geo.get("latitude"), geo.get("longitude"))
        return Event(id=r.get("id", ""), ts=parse_ts(r["createdDateTime"]), provider="azure", source="signin",
                     action="signin", identity=self.identity(sp or r.get("userPrincipalName", "")),
                     is_service=bool(sp), outcome="success" if code == 0 else "failure",
                     reason=ENTRA_REASONS.get(code, str(code) if code else ""), ip=ip, place=place,
                     agent=r.get("userAgent", ""), session=r.get("sessionId") or "",
                     target=r.get("appDisplayName", ""),
                     details={"client": r.get("clientAppUsed", ""),
                              "authentication": r.get("authenticationRequirement", "")})

    def _audit(self, r: dict) -> Event:
        by = r.get("initiatedBy") or {}
        user, app = by.get("user") or {}, by.get("app") or {}
        details: dict = {}
        for tgt in r.get("targetResources") or []:
            for p in tgt.get("modifiedProperties") or []:
                details[p.get("displayName", "")] = str(p.get("newValue") or "").strip('"')
        tgt = (r.get("targetResources") or [{}])[0]
        name = tgt.get("userPrincipalName") or tgt.get("displayName") or ""
        details["target_type"] = tgt.get("type", "")
        return Event(id=r.get("id", ""), ts=parse_ts(r["activityDateTime"]), provider="azure", source="audit",
                     action=r["activityDisplayName"],
                     identity=self.identity(user.get("userPrincipalName") or app.get("displayName") or ""),
                     is_service=bool(app and not user), outcome="success" if r.get("result") == "success" else "failure",
                     ip=user.get("ipAddress") or "", session=r.get("sessionId") or "", target=name,
                     target_identity=self.identity(name) if tgt.get("type") in {"User", "ServicePrincipal"} else "",
                     details=details)

    def _activity(self, r: dict) -> Event:
        op, status = r["operationName"], r.get("status")
        op = op.get("value", "") if isinstance(op, dict) else str(op)
        status = status.get("value", "") if isinstance(status, dict) else str(status or "")
        code = str((r.get("properties") or {}).get("statusCode", ""))
        denied = status == "Failed" and code in {"Forbidden", "403", ""}
        return Event(id=r.get("eventDataId", ""), ts=parse_ts(r["eventTimestamp"]), provider="azure", source="activity",
                     action=op, identity=self.identity(r.get("caller", "")),
                     outcome="denied" if denied else "failure" if status == "Failed" else "success",
                     ip=(r.get("httpRequest") or {}).get("clientIpAddress", ""), target=r.get("resourceId", ""),
                     read_only=op.lower().endswith("/read"), details=r.get("properties") or {})

    def _resource(self, r: dict) -> Event:
        claims = (r.get("identity") or {}).get("claim") or {}
        raw = next((v for k, v in claims.items() if k.endswith("/upn") or k == "upn"), "") or claims.get("appid", "")
        props = r.get("properties") or {}
        ok = str(r.get("resultSignature") or "OK") in {"OK", "200"}
        name = r.get("operationName", "")
        secret = str(props.get("id", "")).split("/secrets/")[-1] if "/secrets/" in str(props.get("id", "")) else ""
        return Event(id=r.get("correlationId", ""), ts=parse_ts(r["time"]), provider="azure", source="resource",
                     action=f"keyvault:{name}", identity=self.identity(raw), outcome="success" if ok else "denied",
                     ip=r.get("callerIpAddress", ""), agent=props.get("clientInfo", ""),
                     target=r.get("resourceId", "") + (f"/secrets/{secret}" if secret else ""),
                     read_only=name.endswith(("Get", "List")), details=props)

    # ------------------------------------------------------------------ files

    def load(self, path: Path | str) -> tuple[list[Event], dict[str, str]]:
        """Load one file or a folder of .json/.jsonl logs. Returns events in time order and a per-file summary."""
        path = Path(path)
        files = [path] if path.is_file() else sorted(p for p in path.rglob("*") if p.suffix in {".json", ".jsonl"})
        events, inventory = [], {}
        for f in files:
            text = f.read_text(encoding="utf-8-sig")
            try:
                doc = json.loads(text)
            except json.JSONDecodeError:
                try:
                    doc = [json.loads(line) for line in text.splitlines() if line.strip()]
                except json.JSONDecodeError as exc:
                    inventory[f.name] = f"unreadable: {exc.msg}"
                    continue
            if isinstance(doc, dict):
                doc = doc.get("Records") or doc.get("value") or doc.get("records") or [doc]
            got, bad = [], 0
            for rec in doc:
                try:
                    ev = self.normalize(rec)
                except (KeyError, ValueError, TypeError, AttributeError):
                    ev = None
                if ev:
                    got.append(ev)
                else:
                    bad += 1
            kinds = ", ".join(sorted({e.source for e in got})) or "no supported records"
            inventory[f.name] = f"{len(got):,} events ({kinds})" + (f", {bad} skipped" if bad else "")
            events += got
        events.sort(key=lambda e: e.ts)
        return events, inventory
