"""ASG ledger hygiene: writer attribution, one severity vocabulary, finding-id
shape, and the two backlog signals (stale high-severity findings, capabilities
nobody consumes)."""
import datetime as dt
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "automation"))

import asg  # noqa: E402


@pytest.fixture
def target(tmp_path, monkeypatch):
    monkeypatch.setenv("VAULT_ROOT", str(tmp_path))
    monkeypatch.setattr(asg, "vault_root", lambda: tmp_path)
    monkeypatch.delenv("BB_ACTOR", raising=False)
    monkeypatch.delenv("CLAUDE_CODE_SESSION_ID", raising=False)
    (tmp_path / "01 - Targets" / "acme").mkdir(parents=True)
    asg.append_event("acme", "genesis", profile="web", phase="recon")
    asg.append_event("acme", "surface", name="GET /api/x", untested=True)
    return "acme"


def _events(tmp_path_target):
    path = asg.ledger_path(tmp_path_target)
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def test_events_name_the_writer_only_when_it_is_known(target, monkeypatch):
    assert "actor" not in _events(target)[-1]          # unknown stays unknown
    monkeypatch.setenv("CLAUDE_CODE_SESSION_ID", "0123456789abcdef")
    asg.append_event(target, "surface", name="GET /api/y", untested=True)
    assert _events(target)[-1]["actor"] == "claude-code:01234567"
    monkeypatch.setenv("BB_ACTOR", "operator")
    asg.append_event(target, "surface", name="GET /api/z", untested=True)
    assert _events(target)[-1]["actor"] == "operator"


@pytest.mark.parametrize("bad", ["a b", "../x", "x/y", "-lead", "x", "a" * 81, "id;rm"])
def test_malformed_finding_id_is_refused(target, bad):
    result = asg.record_finding(target, bad, resolves=["GET /api/x"])
    assert result["ok"] is False and "格式" in result["reason"]


@pytest.mark.parametrize("good", ["ACME-026", "acme-redirect-uri-bypass", "F_1.2"])
def test_existing_id_styles_are_accepted(target, good):
    assert asg.record_finding(target, good, resolves=["GET /api/x"])["ok"] is True


@pytest.mark.parametrize("written,stored", [
    ("critical", "P1"), ("High", "P2"), ("medium", "P3"), ("low", "P4"),
    ("info", "P5"), ("p2", "P2"), ("P3", "P3"), ("weird", "weird")])
def test_severity_is_stored_in_one_vocabulary(target, written, stored):
    asg.record_finding(target, "F-1", resolves=["GET /api/x"], severity=written)
    finding = next(e for e in _events(target) if e.get("type") == "finding")
    assert finding["severity"] == stored


def _age(target, finding_id, days):
    """Rewrite the finding's timestamps: the ledger has no API for backdating."""
    path = asg.ledger_path(target)
    old = (dt.datetime.now().astimezone() - dt.timedelta(days=days)).isoformat(timespec="seconds")
    lines = []
    for line in path.read_text().splitlines():
        event = json.loads(line)
        if event.get("finding_id") == finding_id:
            event["at"] = old
        lines.append(json.dumps(event, ensure_ascii=False))
    path.write_text("\n".join(lines) + "\n")


def test_stale_high_lists_old_p1_p2_and_ranks_tested_p1_first(target):
    asg.record_finding(target, "OLD-P2", severity="high")
    asg.record_finding(target, "OLD-P1", severity="P1")
    asg.advance_finding(target, "OLD-P1", "tested", reason="ran", observation_kind="data_access")
    asg.record_finding(target, "OLD-P4", severity="P4")
    asg.record_finding(target, "NEW-P1", severity="P1")
    for fid in ("OLD-P2", "OLD-P1", "OLD-P4"):
        _age(target, fid, 30)

    rows = asg.stale_high_findings(target)
    assert [r["finding_id"] for r in rows] == ["OLD-P1", "OLD-P2"]
    assert rows[0]["state"] == "tested" and rows[0]["age_days"] >= 29

    status = asg.status(target)
    assert status["findings_high_stale"] == 2
    assert status["findings_high_stale_tested"] == 1


def test_withdrawn_or_verified_high_finding_is_not_stale(target):
    asg.record_finding(target, "GONE", severity="P1")
    asg.advance_finding(target, "GONE", "withdrawn", reason="not reproducible")
    _age(target, "GONE", 30)
    assert asg.stale_high_findings(target) == []


def test_tested_finding_without_severity_is_counted(target):
    asg.record_finding(target, "NOSEV")
    asg.advance_finding(target, "NOSEV", "tested", reason="ran", observation_kind="data_access")
    assert asg.findings_without_severity(target) == ["NOSEV"]
    assert asg.status(target)["findings_without_severity"] == 1


def test_capability_is_unspent_until_a_hypothesis_requires_it(target, tmp_path):
    proof = {"kind": "observation", "text": "GET /api/x returned the admin record"}
    asg.add_hypothesis(target, "h1", requires=[])
    asg.record_verdict(target, "h1", "confirmed", evidence=proof, provides=["P:auth=admin"])
    assert asg.capabilities_unspent(target) == ["P:auth=admin"]
    assert asg.status(target)["capabilities_unspent"] == 1
    asg.add_hypothesis(target, "h2", requires=["P:auth=admin"])
    assert asg.capabilities_unspent(target) == []


def test_long_free_text_evidence_does_not_make_the_target_unreadable(target):
    # A path-shaped sentence longer than NAME_MAX: probing it as a file raises
    # ENAMETOOLONG. It must resolve to "no proof", not crash every reader.
    from evidence_refs import artifact_path, evidence_resolves
    text = "preload.js: " + "window.addEventListener('DOMContentLoaded') " * 20
    assert artifact_path(text) is None
    evidence_resolves(text)                    # must return, not raise
    asg.add_hypothesis(target, "h-long", requires=[])
    asg.record_verdict(target, "h-long", "confirmed", evidence=text, provides=["P:x=y"])
    assert asg.status(target)["target"] == "acme"
