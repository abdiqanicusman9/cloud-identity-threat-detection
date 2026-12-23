import json
from datetime import datetime, timezone

import pytest

from cloudid.geo import Networks, distance_km
from cloudid.normalize import Normalizer, agent_family, parse_ts

N = Normalizer()


def trail(**kw):
    base = {"eventSource": "iam.amazonaws.com", "eventName": "ListUsers", "eventTime": "2026-11-02T09:00:00Z",
            "eventID": "1", "awsRegion": "eu-west-2", "sourceIPAddress": "203.0.113.5", "userAgent": "aws-cli/2.31",
            "userIdentity": {"type": "IAMUser", "userName": "Alice.Reed", "accessKeyId": "ASIAEXAMPLE"}}
    return {**base, **kw}


@pytest.mark.parametrize("raw", ["2026-11-02T09:00:00Z", "2026-11-02T09:00:00.0000000Z", "2026-11-02T09:00:00.0+00:00"])
def test_timestamps(raw):
    assert parse_ts(raw) == datetime(2026, 11, 2, 9, tzinfo=timezone.utc)


def test_same_person_in_both_clouds():
    aws = N.normalize(trail())
    azure = N.normalize({"id": "2", "createdDateTime": "2026-11-02T09:00:00Z", "status": {"errorCode": 0},
                         "userPrincipalName": "alice.reed@halden.example", "ipAddress": "203.0.113.5"})
    assert aws.identity == azure.identity == "alice.reed"
    assert aws.session == "ASIAEXAMPLE" and aws.read_only and aws.place.city == "London"


def test_assumed_role_uses_the_person_or_the_role():
    who = {"type": "AssumedRole", "arn": "arn:aws:sts::1:assumed-role/Admin/bob@corp.example",
           "sessionContext": {"sessionIssuer": {"userName": "Admin"}}}
    assert N.normalize(trail(userIdentity=who)).identity == "bob"
    who = {"type": "AssumedRole", "arn": "arn:aws:sts::1:assumed-role/Deploy/i-0abc",
           "sessionContext": {"sessionIssuer": {"userName": "Deploy"}}}
    assert N.normalize(trail(userIdentity=who)).identity == "deploy"


def test_denied_and_failed_console_login():
    assert N.normalize(trail(errorCode="AccessDenied")).outcome == "denied"
    e = N.normalize(trail(eventSource="signin.amazonaws.com", eventName="ConsoleLogin",
                          responseElements={"ConsoleLogin": "Failure"}))
    assert (e.action, e.outcome, e.reason) == ("signin", "failure", "bad_password")


def test_entra_location_is_used_for_unknown_networks():
    e = N.normalize({"id": "2", "createdDateTime": "2026-11-02T09:00:00Z", "status": {"errorCode": 500121},
                     "userPrincipalName": "a@b", "ipAddress": "100.64.9.9",
                     "location": {"city": "Oslo", "countryOrRegion": "NO",
                                  "geoCoordinates": {"latitude": 59.9, "longitude": 10.7}}})
    assert (e.place.country, e.place.lat, e.reason) == ("NO", 59.9, "mfa_denied")


def test_role_grant_audit_record():
    e = N.normalize({"id": "3", "activityDateTime": "2026-11-02T09:00:00Z", "result": "success",
                     "activityDisplayName": "Add member to role",
                     "initiatedBy": {"user": {"userPrincipalName": "omar@x", "ipAddress": "203.0.113.20"}},
                     "targetResources": [{"type": "User", "userPrincipalName": "eve@x", "modifiedProperties": [
                         {"displayName": "Role.DisplayName", "newValue": '"Global Administrator"'}]}]})
    assert (e.identity, e.target_identity, e.details["Role.DisplayName"]) == ("omar", "eve", "Global Administrator")


def test_bad_records_are_counted_not_fatal(tmp_path):
    (tmp_path / "a.json").write_text(json.dumps({"Records": [trail(), {"eventSource": "x", "eventName": "y"}, {"z": 1}, 5]}))
    (tmp_path / "b.json").write_text("{not json")
    (tmp_path / "c.jsonl").write_text(json.dumps(trail()) + "\n" + json.dumps(trail()) + "\n")
    events, inv = N.load(tmp_path)
    assert len(events) == 3 and "3 skipped" in inv["a.json"] and "unreadable" in inv["b.json"]


def test_lookup_and_distance():
    nets = Networks()
    assert nets.lookup("cloudtrail.amazonaws.com") is None
    assert nets.lookup("100.64.1.2").network == "100.64.1.0/24"
    km = distance_km(nets.lookup("203.0.113.5"), nets.lookup("203.0.113.180"))
    assert 5500 < km < 5640                                          # London to New York is about 5,570 km


def test_agent_family_ignores_versions():
    a = "Mozilla/5.0 (Windows NT 10.0) Chrome/{}.0 Safari/537.36"
    assert agent_family(a.format(141)) == agent_family(a.format(142)) == "Chrome/Windows"
