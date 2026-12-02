---
name: bb-context-handoff
description: Use when session context is low, work needs checkpointing, takeover is needed, user says almost full / summarize progress / handoff / checkpoint / context low / takeover / take over, or a long bug bounty session reaches a natural handoff point.
---

# Bug Bounty — Context Window Management + Takeover Protocol

> **Promoted from AGENTS.md (the bb-context-handoff skill) to a standalone skill (2026-05-16):** A handoff is a high-risk operation — done incorrectly it causes loss of work-in-progress. A standalone skill forces the full process to run.

## When to Trigger a Handoff

**The LLM cannot sense how many tokens remain.** Trigger on any of the following:

| Trigger | Situation |
|---|---|
| Explicit user request | "running out of context / summarize progress / handoff / checkpoint / takeover" |
| Natural LLM milestone | Finished writing a report, completed a large PoC, confirmed or ruled out a hypothesis — natural breakpoint |
| Structural check | Same session has run >= 30 turns or >= 1.5 hours — check whether a handoff is appropriate |
| System signal | Claude Code displays a context warning |
| Budget approaching | `<total_tokens>` in system reminder drops below 2M — start wrap-up: persist findings, write HANDOFF, do NOT start new deep analysis |

## Budget Awareness (adapted from Decepticon step budget middleware)

The model receives a `<total_tokens>` count in system reminders. Use this as a budget gauge:

| Remaining tokens | Action |
|---|---|
| > 5M | Normal operation |
| 2M–5M | Finish current task, do not start new deep analysis or chain exploration |
| < 2M | **Wrap-up mode**: persist all findings to disk, write HANDOFF.md, produce final summary. Do not invoke new subagents. |
| < 1M | Emergency: write HANDOFF.md immediately with whatever state exists |

When in wrap-up mode, the priority order is:
1. Write unsaved findings/attempts to vault
2. Update CHAIN_GRAPH.md if chain state changed
3. Write HANDOFF.md with in-progress block
4. Produce session summary for user

## Handoff Process (current session — context nearly full)

### Step 1: Verify lock is alive

```bash
jq . automation/active_sessions/<scope>.lock
# Check last_heartbeat is recent; update if needed:
python3 -c "
import json, datetime, pathlib
p = pathlib.Path('automation/active_sessions/<scope>.lock')
d = json.loads(p.read_text())
d['last_heartbeat'] = datetime.datetime.utcnow().strftime('%Y-%m-%dT%H:%M:%SZ')
p.write_text(json.dumps(d, indent=2))
"
```

Ensure the lock is still alive. A stale lock may be claimed by another session using `--force`.

### Step 2: Do NOT release the lock

Leave it for the takeover session to claim with `--takeover`; otherwise another session may grab it.

### Step 3: Write an In-Progress block to HANDOFF.md

Edit `workspace/workshop/<target>/HANDOFF.md` and add:

```markdown
<!-- BEGIN_INPROGRESS — written by the handoff process; a new dump will overwrite this block -->
## In-Progress (session <short-id> → next session takeover)

> Handoff time: <ISO timestamp>
> Reason: <context-low / explicit-handoff / milestone>
> Model: <claude-sonnet-4-6 / claude-opus-4-7>
> Scope: <lock scope>
> resume_state: <continue = mid-task, resume straight from "In progress → next" below | blocked = stuck on a blocker, clear the live-state/unfinished-checklist first | milestone-complete = milestone done, pick a new direction>
> ↳ The takeover session's FIRST decision (resume / unblock / pick-new) is a one-line lookup here — don't re-read the whole file to infer it; pair it with "next" = a precise, copy-pasteable command. If the last action was "wait for the user to answer" and it was answered, mark milestone-complete so the takeover session doesn't re-ask.

### Completed (do not redo)
- [x] ...

### In Progress (takeover session's first step)
- [ ] **next**: <command / URL precise enough to copy-paste and execute>

### Confirmed hypotheses
- ...

### Ruled-out hypotheses
- ...

### Pending decisions (confirm in takeover session)
- ...

### Artifact Handles
> Large tool outputs (scan results, logs, source dumps, HTTP transcripts) live ON DISK — context keeps only 1-line handles. This is what survives compaction; the takeover session re-reads from disk, not from the (compacted) conversation.
- `workspace/workshop/<target>/poc/scan-<n>.json` — <size> — <one-line content fingerprint, e.g. "nuclei run @ 2026-10-17T03:20Z, 14 hits, 3 critical">
- ...

### File locations
- workspace/workshop/<target>/recon/...
- Vault 01 - Targets/<t>/Findings/Finding - <t> - <ID>.md

### DO NOT do (avoid repeating)
- ...
<!-- END_INPROGRESS -->
```

### Artifact Handle Discipline (write big outputs to disk BEFORE the handoff)

> Borrowed from DeerFlow 2.0's "tool-artifact handles survive compaction" pattern. The conversation context is lossy (compaction truncates mid-session); the filesystem is not. A handle is a pointer that stays valid across compaction.

Rules for the whole session, not just handoff time:

1. **Persist-then-summarize.** Any tool output you may need later (scan JSON, source-map dump, crawl results, fuzz logs) gets written to `workspace/workshop/<target>/` (e.g. `poc/`, `recon/`) as a file the moment you have it. The conversation keeps only a 1-line handle: `path — size — content fingerprint`.
2. **Fingerprint, don't trust.** The handle must carry a verifiable fingerprint (line/hit count, timestamp, first bytes). On takeover, verify the fingerprint before relying on the file — a half-written file from a crashed session must be detected, not silently trusted. If mismatched: treat as degraded input (see Takeover Step 3) and regenerate rather than guess.
3. **Handles replace re-runs.** The In-Progress block lists handles, not raw data. Re-running a 20-minute scan because the summary got compacted away is the failure this prevents.
4. **Never inline big outputs into HANDOFF.md.** It is read at every session start; a 200-line paste defeats the token-light brief.

### Step 4: Commit and close

```bash
git add workspace/workshop/<target>/HANDOFF.md
git commit -m "[handoff] <target>: context-low @ <milestone>"
```

## Takeover Process (new session)

### Step 1: Read the environment

```bash
bash automation/check_active_sessions.sh
cat workspace/workshop/<target>/HANDOFF.md
```

### Step 2: Check the `## In-Progress` block

**If an In-Progress block exists:**

```bash
bash automation/claim.sh <scope> --takeover --owner=<new model>
# claim.sh verifies that HANDOFF.md contains BEGIN_INPROGRESS; rejects if not found.
# On success, moves the previous session lock to _expired/<scope>.takeover-from-<sid>
```

**If no In-Progress block exists:** use `claim.sh <scope>` for a normal claim (the previous session completed naturally; this is not a takeover scenario).

**If HANDOFF.md itself is missing, empty, or looks truncated/corrupted** (previous session crashed mid-write, or context was reset before it could write a handoff block) — do not block and do not guess. This is a degraded-input case, not an error to stop on:
1. Reconstruct minimal context yourself from durable sources instead: `RECON_DB.md` (Attack Surface section + tail of the Operation Log) and `git log --oneline --grep "<target>:" -20`.
2. Proceed with a normal (non-takeover) `claim.sh <scope>` — there is no In-Progress block to take over.
3. Say so explicitly in your first message to the user (Step 3 below), e.g. "No clean handoff found for `<target>` — reconstructed context from RECON_DB.md + git log instead," so the user knows a continuity gap exists rather than assuming a clean handoff happened.

### Step 3: First message to the user

```
Takeover from session `<previous-id>`. Immediate next step: `<first item from In-Progress>`
```

### Step 4: Update In-Progress as work proceeds

The In-Progress block can be updated at any point during work (replace content between the BEGIN/END markers). The markers isolate this block; other automation scripts will not touch it.

### Step 5: After all In-Progress items are complete

Delete the block content (keep the markers but leave the content empty), then run vault-sync to write `## Last Completed Session`.

## `--takeover` vs `--force`

| Option | Purpose | HANDOFF.md requirement |
|---|---|---|
| `--takeover` | Cooperative handoff (previous session context full, left handoff notes) | Must have BEGIN_INPROGRESS block |
| `--force` | Forced grab (previous session crashed, expired without auto-cleanup, left no handoff) | No check; risk of data loss |

## Manual Operations for Abnormal Terminations

| Situation | Action |
|---|---|
| Session ended but `session_end_checklist.sh` was not run | `bash automation/release.sh <scope>` to release manually |
| Lock expired 30+ minutes ago and still in active_sessions/ (sweep did not fire) | `bash automation/release.sh --all` to clear all + notify maintenance |
| Want to see recent history | `git log --oneline --grep "<target>:" -20` (HANDOFF.md does not store Recent Activity to avoid accidental `git add -A` inclusion) |
| Vault Dashboard out of sync | Update `00 - Dashboard/Dashboard.md` manually (or implement a regen script) |

## Quick Reference Commands

```bash
# See what is currently active
bash automation/check_active_sessions.sh

# See recent activity for <target> (replaces Recent Activity)
git log --oneline --grep "<target>:" -20

# Inspect a single lock
jq . automation/active_sessions/<scope>.lock
```

## Cross-reference

- automation/start_session.py (claim + brief)
- automation/end_session.py (checklist + release)
- automation/check_vault.py (health check)
- automation/claim.sh / release.sh (bash wrappers)
- automation/templates/HANDOFF_template.md
- skill bb-triage-response (if the handoff coincides with a pending triage response)
