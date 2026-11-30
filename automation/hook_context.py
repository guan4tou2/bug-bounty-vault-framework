#!/usr/bin/env python3
"""Turn a hook's plain-text advice into `additionalContext` JSON.

Why: for PostToolUse, plain stdout/stderr from a hook that exits 0
does not reach the model (Claude Code hooks reference: only UserPromptSubmit,
SessionStart and a few others pass plain stdout through; PostToolUse needs
`hookSpecificOutput.additionalContext`, or exit 2 for stderr). Advisory hooks
here printed plain text and exited 0, so their advice was written for a reader
that never saw it.

Usage in settings.json:  <advisory command> 2>&1 | python3 automation/hook_context.py PostToolUse
Empty input prints nothing. Always exits 0.
"""
import json
import sys


def main() -> int:
    event = sys.argv[1] if len(sys.argv) > 1 else "PostToolUse"
    text = sys.stdin.read().strip()
    if text:
        print(json.dumps({"hookSpecificOutput": {
            "hookEventName": event, "additionalContext": text[:4000]}}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
