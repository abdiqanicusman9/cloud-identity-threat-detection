import json

import pytest

from cloudid.cli import main
from cloudid.evaluate import judge
from cloudid.incidents import INCIDENT_SCORE, score
from cloudid.model import Alert
from cloudid.pipeline import analyze
from cloudid.report import render_html
from cloudid.simulate import Simulator


@pytest.fixture(scope="module")
def month(tmp_path_factory):
    sim = Simulator(7).run()
    return sim, analyze(sim.write(tmp_path_factory.mktemp("logs")))


def test_loud_attacks_become_incidents(month):
    sim, result = month
    assert {"A1", "A2", "A3", "A4", "A6"} <= set(judge(result, sim)["caught"])


def test_incident_follows_the_attacker_to_the_new_account(month):
    _, result = month
    case = next(i for i in result.incidents if "ci-deployer" in i.identities)
    assert "backup-admin" in case.identities and len(case.attacker_ips) == 1
    assert any("backup-admin" in step for step, _ in case.response)


def test_clean_months_stay_quiet(tmp_path):
    incidents = [i for seed in range(1, 6)
                 for i in analyze(Simulator(seed, attacks=False).run().write(tmp_path / str(seed))).incidents]
    assert len(incidents) <= 2                                        # five months, ten people


def test_simulator_is_reproducible():
    assert Simulator(3).run().logs == Simulator(3).run().logs
    assert Simulator(3).run().logs != Simulator(4).run().logs


def test_labels_are_not_in_the_logs(month):
    sim, _ = month
    assert not any(k in json.dumps(sim.logs) for k in ("scenario", "label", "attack"))


def test_scoring_needs_two_kinds_of_evidence(month):
    a = lambda rule, sev: Alert(rule, sev, "x", None, "", [])
    assert score([a("CID-102", "high")]) < INCIDENT_SCORE
    assert score([a("CID-102", "high"), a("CID-101", "medium")]) < INCIDENT_SCORE       # both are about location
    assert score([a("CID-102", "high"), a("CID-501", "medium")]) >= INCIDENT_SCORE
    assert score([a("CID-304", "critical")]) >= INCIDENT_SCORE


def test_report_escapes_log_content(month):
    _, result = month
    bad = "<script>alert(1)</script>"
    alert, event = result.incidents[0].alerts[0], result.incidents[0].activity[0]
    old = alert.summary, event.target
    alert.summary = event.target = bad
    page = render_html(result, title=bad)
    alert.summary, event.target = old
    assert "<script" not in page and "&lt;script&gt;" in page


def test_cli(tmp_path, capsys):
    logs, out, js = tmp_path / "logs", tmp_path / "r.html", tmp_path / "r.json"
    assert main(["simulate", str(logs)]) == 0
    assert main(["analyze", str(logs), "-o", str(out), "--json", str(js), "--fail-on-incident"]) == 1
    data = json.loads(js.read_text(encoding="utf-8"))
    assert data["incidents"][0]["score"] >= data["incidents"][-1]["score"] and "INC-001" in capsys.readouterr().out
    assert main(["analyze", str(tmp_path / "nothing"), "-o", str(out)]) == 2
    assert main(["analyze", str(logs), "-o", str(out), "--baseline-days", "90"]) == 0
    assert "nothing was checked" in capsys.readouterr().err
