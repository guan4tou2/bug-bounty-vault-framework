import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _guard(claude_dir, state_file, budget, now="2026-11-30T10:30:00+00:00", quiet=False):
    args = [
        "python3", str(ROOT / "automation" / "claude_usage_audit.py"), "guard",
        "--claude-dir", str(claude_dir), "--state-file", str(state_file),
        "--budget", str(budget), "--now", now,
    ]
    if quiet:
        args.append("--quiet")
    return subprocess.run(args, cwd=ROOT, text=True, capture_output=True, check=False)


def test_usage_guard_graduated_wrapup_crosses_and_does_not_nag(tmp_path):
    claude_dir = tmp_path / ".claude"
    project = claude_dir / "projects" / "-tmp-p"
    project.mkdir(parents=True)
    # weighted = input + cache_create + output + cache_read*0.1 = 1000+5000+4000+10000 = 20000
    (project / "s.jsonl").write_text(
        json.dumps({
            "type": "assistant", "timestamp": "2026-11-30T10:00:00Z",
            "sessionId": "s1", "requestId": "r1",
            "message": {"id": "m1", "model": "claude-opus-4-8", "usage": {
                "input_tokens": 1000, "cache_creation_input_tokens": 5000,
                "cache_read_input_tokens": 100000, "output_tokens": 4000}},
        }) + "\n", encoding="utf-8")
    state = tmp_path / "tier.json"

    assert "WRAP-UP" not in _guard(claude_dir, state, 0).stdout        # unset budget: silent
    assert "WRAP-UP" not in _guard(claude_dir, state, 100000).stdout   # 20%: normal
    assert "SOFT WRAP-UP" in _guard(claude_dir, state, 23000).stdout   # ~87%: cross to soft
    assert "WRAP-UP" not in _guard(claude_dir, state, 23000, quiet=True).stdout  # same tier: no nag
    assert "HARD WRAP-UP" in _guard(claude_dir, state, 21000).stdout   # ~95%: escalate
    _guard(claude_dir, state, 100000, quiet=True)                      # drop re-arms
    assert "SOFT WRAP-UP" in _guard(claude_dir, state, 23000).stdout   # soft emits again
