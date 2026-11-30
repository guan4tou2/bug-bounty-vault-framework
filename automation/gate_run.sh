#!/usr/bin/env bash
# gate_run.sh <gate-script> — run one PreToolUse gate and record a block.
#
# Why: gate-events.jsonl was written by only a few gates, each in its own way, so
# "how often does this gate block" had no answer for the rest, and a gate nobody
# triggers looked the same as a gate that works. This wrapper is the
# single place that records a block (exit 2) for every shell gate. It changes
# nothing about the gate: same stdin, same stdout/stderr, same exit code.
#
# The gate path stays a full `automation/<name>.sh` argument on purpose: harness
# invariants and the OpenCode plugin find gates by that string in settings.json.
set -uo pipefail
GATE="${1:-}"
[[ -n "$GATE" && -f "$GATE" ]] || exit 0
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INPUT=$(cat)
ERR=$(mktemp "${TMPDIR:-/tmp}/gate-run.XXXXXX") || ERR=""
if [[ -n "$ERR" ]]; then
  printf '%s' "$INPUT" | bash "$GATE" 2>"$ERR"
  rc=$?
  cat "$ERR" >&2
else
  printf '%s' "$INPUT" | bash "$GATE"
  rc=$?
fi
if [[ "$rc" -eq 2 ]]; then
  session=""
  [[ "$INPUT" =~ \"session_id\":\ ?\"([A-Za-z0-9-]+)\" ]] && session="${BASH_REMATCH[1]:0:8}"
  tool=""
  [[ "$INPUT" =~ \"tool_name\":\ ?\"([A-Za-z0-9_.-]+)\" ]] && tool="${BASH_REMATCH[1]}"
  reason=""
  [[ -n "$ERR" ]] && reason=$(grep -m1 -v '^[[:space:]]*$' "$ERR" 2>/dev/null | tr -d '"\\\r\n\t' | cut -c1-160)
  name=$(basename "$GATE"); name="${name%.sh}"
  log="$DIR/active_sessions/gate-events.jsonl"
  mkdir -p "$(dirname "$log")" 2>/dev/null
  printf '{"at": "%s", "gate": "%s", "action": "block", "tool": "%s", "session": "%s", "reason": "%s", "source": "gate_run"}\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%S+00:00)" "$name" "$tool" "$session" "$reason" >>"$log" 2>/dev/null || true
fi
[[ -n "$ERR" ]] && rm -f "$ERR"
exit "$rc"
