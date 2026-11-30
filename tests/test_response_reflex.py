"""response_reflex: a known response signal puts the first checks in context once."""
import json
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "automation"))

import response_reflex as rr  # noqa: E402


@pytest.mark.parametrize("command,output,expected", [
    ("curl -i https://t.example/admin", "HTTP/1.1 403 Forbidden\n", ["forbidden"]),
    ("curl -i -X PUT https://t.example/a", "HTTP/2 405 \nallow: GET\n", ["method"]),
    ("curl 'https://t.example/s?q=zzmarker9'", "<p>results for zzmarker9</p>", ["reflected"]),
    ("curl 'https://t.example/i?id=1%27'", "You have an error in your SQL syntax", ["sql-error"]),
    ("curl -i https://t.example/x", "HTTP/1.1 500 \nTraceback (most recent call last)", ["server-error"]),
    ("curl -i https://t.example/ok", "HTTP/1.1 200 OK\n{}", []),
    ("curl -i http://localhost:8080/admin", "HTTP/1.1 403 Forbidden", []),     # own lab
    ("ls", "HTTP/1.1 403 Forbidden", []),
])
def test_signals(command, output, expected):
    assert rr.signals(command, output) == expected


def _hook(session, command, stdout):
    payload = json.dumps({"session_id": session, "tool_name": "Bash",
                          "tool_input": {"command": command}, "tool_response": {"stdout": stdout}})
    return subprocess.run(["bash", str(ROOT / "automation/response_reflex_hook.sh")],
                          input=payload, text=True, capture_output=True,
                          env={"PATH": "/usr/bin:/bin", "VAULT_PYTHON": sys.executable})


def test_hook_adds_context_once_per_session_and_never_blocks():
    session = "test-" + uuid.uuid4().hex
    first = _hook(session, "curl -i https://t.example/admin", "HTTP/1.1 403 Forbidden")
    assert first.returncode == 0
    out = json.loads(first.stdout)["hookSpecificOutput"]
    assert out["hookEventName"] == "PostToolUse" and "X-Original-URL" in out["additionalContext"]
    again = _hook(session, "curl -i https://t.example/other", "HTTP/1.1 403 Forbidden")
    assert again.returncode == 0 and again.stdout == ""
    rr._seen_path(session).unlink(missing_ok=True)


def test_hook_is_silent_for_commands_that_send_no_request():
    done = _hook("test-" + uuid.uuid4().hex, "ls -la", "HTTP/1.1 403 Forbidden")
    assert done.returncode == 0 and done.stdout == ""
