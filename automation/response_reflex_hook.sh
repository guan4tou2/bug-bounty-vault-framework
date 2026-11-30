#!/usr/bin/env bash
# PostToolUse(Bash) wrapper for response_reflex.py. Advisory: always exits 0.
# Bash decides first whether the command made an HTTP request, so other Bash
# calls do not start Python.
set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INPUT=$(cat)
case "$INPUT" in
  *curl*|*httpx*) ;;
  *) exit 0 ;;
esac
PY=""
for c in "${VAULT_PYTHON:-}" python3.13 python3.12 python3.11 python3 python; do
  [[ -z "$c" ]] && continue
  command -v "$c" >/dev/null 2>&1 && { PY="$c"; break; }
done
[[ -z "$PY" ]] && exit 0
printf '%s' "$INPUT" | "$PY" "$SCRIPT_DIR/response_reflex.py" 2>/dev/null || true
exit 0
