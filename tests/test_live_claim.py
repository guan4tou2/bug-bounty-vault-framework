"""live_claim.py -- live target-resource mutex across concurrent agents.

Integration test: it drives the real active_sessions dir (the script derives it
from the repo root and offers no override, matching start_session.py), but only
under a unique throwaway target slug, and force-releases every lock it made in
teardown.
"""
import os
import subprocess
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "automation" / "live_claim.py"


def run(session, *args):
    return subprocess.run(
        ["python3", str(SCRIPT), *args],
        cwd=ROOT, text=True, capture_output=True, check=False,
        env={"PATH": os.environ["PATH"],
             "CLAUDE_CODE_SESSION_ID": session, "CLAUDE_MODEL": "test"},
    )


@pytest.fixture
def slug():
    s = f"zzzlivetest{uuid.uuid4().hex[:8]}"
    yield s
    for res in ("acct-a", "acct-b", "test-acct-alice", "endpoint-foo"):
        run("cleanup", "release", s, res, "--force")


def test_live_resource_mutex(slug):
    # A claims the shared account.
    a = run("sessA", "claim", slug, "acct-a", "--note=idor")
    assert a.returncode == 0, a.stdout + a.stderr
    assert "CLAIMED (live)" in a.stdout

    # B cannot take the SAME resource (exit 2).
    b = run("sessB", "claim", slug, "acct-a")
    assert b.returncode == 2, b.stdout + b.stderr
    assert "sessA" in b.stdout

    # B CAN take a DIFFERENT resource (no prefix collision).
    b2 = run("sessB", "claim", slug, "acct-b")
    assert b2.returncode == 0, b2.stdout + b2.stderr


def test_release_is_ownership_checked(slug):
    a = run("sessA", "claim", slug, "acct-a")
    assert a.returncode == 0

    # Another session is refused (exit 2), lock survives.
    r = run("sessB", "release", slug, "acct-a")
    assert r.returncode == 2, r.stdout + r.stderr
    assert "REFUSED" in r.stdout
    assert run("sessA", "status", slug, "acct-a").stdout.startswith("HELD")

    # The owner releases cleanly (exit 0).
    r2 = run("sessA", "release", slug, "acct-a")
    assert r2.returncode == 0, r2.stdout + r2.stderr
    assert run("sessA", "status", slug, "acct-a").stdout.startswith("FREE")


def test_self_reclaim_is_idempotent(slug):
    a = run("sessA", "claim", slug, "acct-a")
    assert a.returncode == 0
    # Same session claiming the same resource refreshes in place, exit 0.
    a2 = run("sessA", "claim", slug, "acct-a")
    assert a2.returncode == 0, a2.stdout + a2.stderr
    assert "CLAIMED (live)" in a2.stdout


def test_slash_and_space_fold_without_nesting(slug):
    # "test acct/alice" folds to one flat id; it must not nest a scope under acct-b.
    a = run("sessA", "claim", slug, "test acct/alice")
    assert a.returncode == 0, a.stdout + a.stderr
    assert "test-acct-alice" in a.stdout
    # acct-b is a sibling, not a child -> no conflict.
    b = run("sessA", "claim", slug, "acct-b")
    assert b.returncode == 0, b.stdout + b.stderr
