"""Per-surface depth: what was exercised on a surface, and the negative-closure
rule that a surface with must-test classes cannot be closed without naming any."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "automation"))

import asg  # noqa: E402
import asg_depth  # noqa: E402


@pytest.fixture
def target(tmp_path, monkeypatch):
    monkeypatch.setenv("VAULT_ROOT", str(tmp_path))
    monkeypatch.setattr(asg, "vault_root", lambda: tmp_path)
    (tmp_path / "01 - Targets" / "acme").mkdir(parents=True)
    # The CLI subprocess resolves the technique packs from VAULT_ROOT.
    packs = Path("09 - Knowledge Base") / "Pattern - Surface to Must-Test Technique Packs.md"
    (tmp_path / packs).parent.mkdir(parents=True)
    (tmp_path / packs).write_text((ROOT / packs).read_text(encoding="utf-8"), encoding="utf-8")
    asg.append_event("acme", "genesis", profile="web", phase="exploit")
    asg.append_event("acme", "surface", name="POST /upload", untested=True, node_type="upload-form")
    asg.append_event("acme", "surface", name="api.acme.com", untested=True, node_type="host")
    return "acme"


def _cli(tmp_path, *args):
    return subprocess.run([sys.executable, str(ROOT / "automation/asg.py"), *args],
                          capture_output=True, text=True,
                          env={"PATH": "/usr/bin:/bin", "VAULT_ROOT": str(tmp_path)})


def test_node_type_decides_which_classes_apply():
    assert "upload-insecure-files" in asg_depth.applicable_classes("upload-form")
    assert asg_depth.applicable_classes("host") == []
    assert asg_depth.applicable_classes("") == []


def test_record_reduces_the_missing_classes(target):
    before = asg_depth.view(target, "POST /upload")["surfaces"][0]
    assert before["missing_classes"] == before["applicable_classes"] != []
    result = asg_depth.record(target, "POST /upload", classes="upload-insecure-files",
                              verbs="post,put", identities="anon,user", note="shell.php.jpg stored, served as image")
    assert result["ok"] and "upload-insecure-files" not in result["still_missing"]
    row = asg_depth.view(target, "POST /upload")["surfaces"][0]
    assert row["verbs"] == ["POST", "PUT"] and row["write_verb_tested"] is True
    assert row["identities"] == ["anon", "user"]


def test_short_class_name_satisfies_the_pack_name(target):
    asg.append_event(target, "surface", name="GET /q", untested=True, node_type="param")
    applicable = asg_depth.view(target, "GET /q")["surfaces"][0]["applicable_classes"]
    assert "sqli-sql-injection" in applicable
    asg_depth.record(target, "GET /q", classes="sqli", note="quote and boolean pair: no difference")
    assert "sqli-sql-injection" not in asg_depth.view(target, "GET /q")["surfaces"][0]["missing_classes"]


def test_unknown_surface_and_empty_record_are_refused(target):
    assert asg_depth.record(target, "POST /nope", classes="sqli")["ok"] is False
    assert asg_depth.record(target, "POST /upload")["ok"] is False


def test_status_counts_a_surface_closed_without_any_class_record(target):
    assert asg.status(target)["surfaces_settled_shallow"] == 0      # untested is not shallow
    asg.append_event(target, "surface", name="POST /upload", untested=False)
    assert asg.status(target)["surfaces_settled_shallow"] == 1
    asg_depth.record(target, "POST /upload", classes="upload-insecure-files", note="extension matrix rejected")
    status = asg.status(target)
    assert status["surfaces_settled_shallow"] == 0 and status["surfaces_with_depth_record"] == 1


def test_negative_closure_needs_classes_or_an_explicit_waiver(target, tmp_path):
    asg.add_hypothesis(target, "h-up", requires=[])
    base = ("record-verdict", target, "h-up", "refuted", "--resolves", "POST /upload",
            "--vuln-class", "upload-insecure-files")
    blocked = _cli(tmp_path, *base)
    assert blocked.returncode == 1 and "--classes-tested" in blocked.stderr
    assert asg.surface_state(target)["POST /upload"] == "untested"   # nothing was written

    allowed = _cli(tmp_path, *base, "--classes-tested", "upload-insecure-files", "--verbs-tested", "POST")
    assert allowed.returncode == 0, allowed.stderr
    row = asg_depth.view(target, "POST /upload")["surfaces"][0]
    assert row["tested_classes"] == ["upload-insecure-files"] and row["verbs"] == ["POST"]


def test_waiver_is_recorded_and_a_typeless_surface_is_not_gated(target, tmp_path):
    asg.add_hypothesis(target, "h-w", requires=[])
    waived = _cli(tmp_path, "record-verdict", target, "h-w", "refuted", "--resolves", "POST /upload",
                  "--vuln-class", "upload-insecure-files", "--depth-waive", "static asset, no handler")
    assert waived.returncode == 0, waived.stderr
    events = [json.loads(line) for line in asg.ledger_path(target).read_text().splitlines()]
    assert any(e.get("depth_waive") == "static asset, no handler" for e in events)

    asg.add_hypothesis(target, "h-host", requires=[])
    host = _cli(tmp_path, "record-verdict", target, "h-host", "refuted", "--resolves", "api.acme.com",
                "--vuln-class", "information-disclosure")
    assert host.returncode == 0, host.stderr


def test_classes_live_in_the_coverage_ledger_not_in_a_second_store(target):
    import coverage_matrix
    asg_depth.record(target, "POST /upload", classes="upload-insecure-files", verbs="POST",
                     evidence="poc/upload/matrix.txt")
    grid = coverage_matrix.matrix(target)["grid"]["POST /upload"]
    assert grid["upload-insecure-files"]["outcome"] == "no_issue_found"
    events = [json.loads(line) for line in asg.ledger_path(target).read_text().splitlines()]
    depth = [e for e in events if e.get("type") == "surface_depth"]
    assert depth and all("classes" not in e for e in depth)


def test_negative_class_result_needs_a_stated_basis_and_followup_stays_open(target):
    assert asg_depth.record(target, "POST /upload", classes="upload-insecure-files")["ok"] is False
    blocked = asg_depth.record(target, "POST /upload", classes="upload-insecure-files", result="blocked")
    assert blocked["ok"] and "upload-insecure-files" in blocked["still_missing"]


def test_a_finding_on_the_surface_counts_as_that_class_tested(target):
    asg.record_finding(target, "F-UP", resolves=["POST /upload"], vuln_class="upload-insecure-files")
    row = asg_depth.view(target, "POST /upload")["surfaces"][0]
    assert "upload-insecure-files" in row["tested_classes"]
