# Changelog

## Unreleased

### Test depth and ledger hygiene — 2026-11-30

- Added per-surface depth records (`asg.py record-depth`, `asg.py depth`): the vulnerability classes, HTTP verbs and identities actually exercised on a surface. Classes are written to the existing surface × risk_area coverage ledger; verbs and identities use a `surface_depth` event. A `refuted` verdict that closes a surface with must-test classes now needs `--classes-tested`, with an explicit `--depth-waive '<reason>'` escape that stays in the ledger.
- Added the `Pattern - Surface to Must-Test Technique Packs` note that `technique_pack.py` parses. Without it no surface had applicable classes.
- Added `write_test_plan.py`: one authorization request for all pending write-type tests on a target, surfaced in the human queue of `next_work.py`.
- Added `response_reflex.py` (PostToolUse): when a response shows 401/403, 405, a reflected parameter, a database error or a 5xx, the first checks for that signal are added to context once per session. Advisory only.
- Added `hunt_depth_metrics.py`: requests per path, write-verb share, authenticated share, payload classes, skill loads and specialist dispatch, read from local session transcripts.
- Ledger hygiene: new events carry `actor` when the writer is known; `record-finding` refuses malformed ids and stores severity as P1..P5; `asg.py stale-high` and new `status` fields report undecided P1/P2 findings, findings without severity and confirmed capabilities no hypothesis requires. `next_work.py` ranks the undecided high-severity findings first.
- Added `gate_run.sh` so every PreToolUse shell gate records a block in `gate-events.jsonl`, and `gate_events_report.py` to list per-gate counts and gates with no events. Added `hook_context.py` to turn plain advisory output into `additionalContext`, which is the form a PostToolUse hook needs for the model to see it.
- Fixed `evidence_refs.artifact_path` raising on a free-text value longer than the file-name limit, which made the whole target unreadable.

### Scoped planning, credential resources and supplemental research — 2026-11-17

- Hardened applicability boundaries: unknown credential ownership stays pending until evidence-backed binding; unknown product versions can be researched but cannot support method adoption. Added account-wide rolling validation limits, persistent lock signals across token expiry, and credential-source copy/hash withholding before model processing.

- Added cycle-safe impact traversal over recorded evidence, EFSM/delivery/research links, credential use and explicit revision-pinned dependencies. Only affected work/delivery is paused or marked stale; history and unrelated records remain readable.
- Added evidence-gap work tied to existing goal criteria. A checked discriminating-test proposal enters exploration review; original criterion acceptance alone resolves the gap.
- Unified preview and dispatch admission, added exact declared-comparison deduplication across IDs, and exposed observed model/tool/gap metrics. Missing provider token/cost telemetry remains unknown.
- Added protected credential references with OS keyring support, opt-in structured JSON ingress, identity/permission validation, controlled injection, expiry/revocation/lock handling and evidence-backed bounded recovery. Credential permissions never promote Findings.
- Added supplemental research work: local KB lookup, explicit public-only queries, configured source-reading providers, pinned primary-source receipts, version/applicability review and test proposals. Snippets and empty search results cannot establish target conclusions.
- Updated README diagrams and operator contracts. OS keyring, real search providers, generic password login and representative research-quality/total-token effects remain outside the claimed fixture acceptance.

### Research continuation and reassessment — 2026-11-17

- Fixed successful obstruction comparisons getting stuck before independent verification. Separate fresh TEST/CONTROL evidence now yields supported, not-supported, or needs-evidence research results without promoting Findings.
- Fixed waiting research with stale evidence: fresh external evidence and changed conditions restore work while preserving history and consumed budgets.
- Partitioned ready, waiting and human queues before selecting three cards; waiting parent hypotheses no longer re-enter through legacy path/intent projections. Preserved the public `items` alias.
- Connected capability-routed dispatch to `run_hunt`, `hunt_live` and a production CLI. Added durable work/result receipts, original authorization checks, shared-state reconciliation and explicit interrupted-work settlement. Generic work types still require native adapters.
- Connected exploration proposals to evidence-linked adopt/reject review and normal hypothesis planning, preserving prerequisites and execution gates.
- Added scoped, event-driven reassessment with deterministic inventory, trigger/version deduplication, semantic-event cooldown, stale-result rejection and checked atomic plan decisions. Ordering suggestions expire with their evidence and do not override repair/authorization classes. No Finding verification or running-command cancellation authority is added.
- Updated README architecture diagrams, dispatch/recovery documentation and reassessment contracts. Added isolated real-process CLI comparisons and continuation/reassessment regressions; representative research-quality/token improvements and universal GUI execution remain unverified.

### Evidence-driven research execution — 2026-11-17

- Updated the README architecture diagram and the detailed Ring 3 execution diagram to show ASG/EFSM separation, scheduling/work cards, gated tools, evidence validation, report delivery and optional adapter positions. Kept the broader learning cycle separate from the execution loop.

- Added shared ASG obstruction records and versioned work cards: establish normal CONTROL, discriminate unknown causes, compare bounded alternatives, retain inconclusive results, and persist budget stops with recovery conditions. Rewording a diagnosis or changing an obstruction ID cannot reset a hypothesis's history or budget.
- Added controlled TEST/CONTROL execution with durable lifecycle receipts, cancellation, heartbeat/recovery handling, and program-policy checks. Completed steps resume from matching artifacts; uncertain execution requires reconciliation. Scope, platform, approval and safety boundaries cannot become bypass targets.
- Added native Nmap XML/Nuclei JSONL imports, exact record references, immutable evidence hashes, actor/context-aware identity and repeat-import protection. Background candidate analysis remains advisory, uses explicit processing policy, and expires when evidence or its canonical role changes.
- Added conditional user-flow models, separate planned/actual/reproduced traces, bounded declarative EFSM predicates and optional GraphWalker 1.0.4 offline planning. Paths and product guards never grant execution authority or prove security coverage.
- Added read-only Attack Flow export with pinned official schemas, offline validation and explicit pending-state labels. The public bundle contains schema sources and licenses, not operational attack records.
- Added synthetic Harness evaluation, resumable opt-in model comparison, an owned loopback browser fixture, evidence-condition checks, scoped failure memory, and no-progress stopping. No model calls, scanner execution or external services run by default.
- Integrated the new state into ASG Markdown/snapshots, continuation and next-work selection, retained the public round-log callback, and shortened shared obstruction instructions after adding behavior tests. Included only generic code, synthetic tests and portable documentation; private runtime artifacts and evaluation transcripts remain excluded.

See [research pipeline](docs/scan-pipeline.md), [flow models](docs/flow-model.md),
[obstruction/work-card contract](docs/blocked-research.md) and [evaluation](docs/harness-evaluation.md).

### ASG research provenance

- Goals with acceptance criteria, work intents, sourced facts, hints, and expandable digests share the existing ASG ledger and canonical Finding identities.
- Typed lineage links record decomposition, derivation, outputs, prerequisites, and criterion proofs. Changed evidence or acceptance definitions invalidates affected proofs; summaries retain their original records.
- Research work appears in session continuation, next-work selection, bounded test workers, Markdown, snapshots, and a deterministic research Canvas. Plain-language research returns to the native runner without executing its text as a command.
- Existing targets remain opt-in. Legacy event metadata, confidence behavior, Finding phases, and the public workflow are retained; no private targets, runtime state, or evidence are included.

### Generic checks and generators back-ported from a private working vault

- `automation/check_workspace_boundary.sh` — structural guard: only scaffolding tracked under `workspace/`, no
  process directories at the repo root, no archives/binaries tracked (allowlist via `BOUNDARY_ALLOW_REGEX`).
- `automation/check_poc_controls.sh` — flags PoCs that print a verdict but carry no control group / calibration /
  version stamp, so a negative result can be told apart from "the tool was broken". Fails by default; explicit
  `no-control-needed:` escape hatch. Self-checked by synthetic fixtures (`tests/test_poc_controls_gate.py`).
- `automation/check_scope_channel.py` — every active target must record where findings are delivered
  (`Platform:`/`Program URL:` in SCOPE.md, or `platform:`/`channel:` on the canonical Target page).
- `automation/generate_findings_index.sh` — generates `FINDINGS_QUICK_REF.md` (workshop + vault copy, de-duplicated by
  `finding_id`, `<!-- MANUAL -->` blocks preserved). The dedup flow already reads this file, but until now only
  `init_target.sh` wrote an empty skeleton and nothing kept it up to date.
- `automation/vault_backup_config.sh` — backs up user-level `~/.claude` config. Every file is scanned for
  secret-shaped strings (private keys, JWTs, provider tokens, webhook URLs, bearer headers) BEFORE it is copied; a
  hit — or a failed scan — means the file is not copied and the script exits 1. `settings.json` is written as a
  sanitized copy (hooks, sandbox, env, apiKeyHelper and mcpServers dropped; home path → `$HOME`; IP addresses and
  long opaque values refused). The destination is git-ignored by default so a public fork cannot publish it by accident.
- KB: `Checklist - Pre-Submission Validation` gains the "verify every link of a chain" rule; `Pattern - Electron Custom
  Scheme Handler Injection` gains the three characters that silently break a payload carried in a URL parameter.
- All new checks are wired into `run_checks.sh` and covered by tests.

### Agents, skill, knowledge base, templates

- Agents: `cvss-adversary` (adversarial review of a score; never produces a vector —
  scoring stays the `bb-cvss-score` skill), `detection-rule-writer` (verified Finding →
  passive blue-team detection rules).
- Skill: `bb-ai-audit` (AI / LLM / agentic / MCP products; platform layer before model
  layer; "model said" ≠ "system did").
- Knowledge base: `Pattern - JWT Clock Tolerance Bypass`, `Pattern - CDN Origin Discovery
  via Subnet Scan`, `Checklist - Post-Primitive Exploitation`, `Checklist - Target
  Feasibility Pre-Screen`, `Checklist - Submission State Integrity`, `Checklist -
  Subagent Pre-Flight`.
- Templates: `Template - Cleanup Ledger` (the template `cleanup_ledger_gate.sh` points
  users to; saved as `Cleanup Ledger - <target>.md`), `Template - Attack Narrative`.
- Fixes: `cleanup_ledger_gate.sh` status parse works on BSD sed (macOS) and is tested;
  `check_harness_invariants.sh` finds a runner that has pytest (uv fallback) instead of
  reporting a false red; `HANDOFF_template.md` gains Continuation Point, Parked Items and
  stable lead/task IDs; the red-teaming playbook has a platform-neutral name.

## v0.1.9 — 2026-10-04

### Three more generic gates (context hygiene / MCP flood / PoC durability)

- `automation/context_intake_gate.sh` — PreToolUse(Read). During recon/map/exploit
  phases, blocks reading target deliverables (Findings/, Submissions/, Attempts/, Attack
  Chains/) into context — old prose contradicts the ledger and the model follows the
  prose. Allowed in report/foothold phases. Reads phase from asg.py; fails open with no
  phase. Override: `BB_CONTEXT_OK=1` (logged). Wired.
- `automation/mcp_output_gate.sh` — PreToolUse(MCP). Blocks Burp send tools without
  `max_response_length` and DOM-dumping evaluate_script — a "decide the size consciously"
  gate, not a cap. Override per call: `"_bb_raw_ok": true`. Wired on the Burp/chrome tools.
- `automation/poc_path_gate.sh` — PreToolUse(Bash). While a target claim is held, blocks
  writing a PoC/script to an ephemeral path (/tmp, $TMPDIR, scratchpad excepted) — a PoC
  that vanishes at session end is the start of fake verification. Override: `BB_ALLOW_TMP=1`.
  Wired.

Not ported (would ship inert or untested): `roe_gate` and `recon_completeness_gate`
depend on `genesis_lib` (not in the framework) and would fail open always;
`proactive_hunt_gate`'s detection is tuned to a specific language and needs a calibrated
rewrite, not a translation.

## v0.1.8 — 2026-10-03

### Activate shipped-but-unwired gates + handoff secret gate

Six gate scripts already shipped in `automation/` but were never wired into
`.claude/settings.json`, so they never ran. All six fail open on benign input (they only
act on their specific condition), verified before wiring:

- `engage_gate.sh`, `phase_gate.sh`, `surface_map_gate.sh` → PreToolUse(Bash)
- `wiki_before_web_gate.sh` → PreToolUse(WebSearch|WebFetch) (new matcher)
- `finding_write_gate.sh` → PostToolUse(Write|Edit)
- `cleanup_ledger_gate.sh` → Stop

**Added:**
- `automation/handoff_secret_gate.sh` — PreToolUse(Write). Blocks writing a HANDOFF.md
  whose body contains a raw secret (JWT / Bearer token / PEM private key); points to the
  codename-based handoff instead. Override: `BB_HANDOFF_OVERRIDE=1`. Wired.

## v0.1.7 — 2026-10-03

### Three universal gates back-ported from downstream hunting

All three catch a failure that recurred despite an always-loaded prose rule — the
LL-317 shape: the rule is invisible at the instant it is broken, so only a hook present
at that instant actually stops it.

**Added:**
- `automation/git_add_gate.sh` — PreToolUse(Bash). Blocks `git add -A` / `--all` / `.`
  (stage-everything forms) in a shared single working tree, where they sweep in other
  sessions' in-flight edits. Allows explicit paths / `-p` / `-u <path>`. Override:
  `BB_ALLOW_GIT_ADD_ALL=1`. Wired into the Bash hook chain.
- `automation/subagent_scope_gate.sh` — PreToolUse(Agent|Task). Universal default:
  refuses to dispatch a subagent told to send packets (curl/wget/Burp-send); packets
  stay on the main thread (audit chain, rate visibility, authorization boundary —
  LL-338). Desk work (parse landed files, read proxy_history, review, draft) is not
  matched. Override per-dispatch: `BB_SUBAGENT_NET_OK=1`. New Agent|Task matcher wired.
- `automation/check_asg_note_contradictions.py` — a surface note that claims a READ
  (IDOR/oracle/leaks/enumerate) on a WRITE-semantic endpoint is flagged, so nobody
  enumerates a write endpoint on the strength of a mislabel. Reuses
  `risk_tier.classify_text`. Wired into `run_checks.sh` asg category.
- `automation/shell_write_gate.sh` — PreToolUse(Bash). Blocks shell edits to durable
  doc/source files (`cat >`, heredoc, `sed -i`, `echo >>`, and `python3 - <<PY` with a
  file write inside), steering to the Edit/Write tools. Narrow scope (data/output
  extensions, temp paths, `tee`, and command-fed heredocs are exempt). Override:
  `BB_ALLOW_SHELL_WRITE=1`. Wired into the Bash hook chain.
- `automation/redact_evidence.py` — redact third-party identity (names, company names,
  tenant/id numbers) from raw responses before they enter version control, keeping
  structure (status, counts, field names). Handles nested escaped JSON and has a
  self-test. Key-name matching always lags, so run a format scan (national/tax ID, phone,
  card) as a second pass.

**Docs / methodology:**
- `09 - Knowledge Base/Reference Card - Passive Recon is Always In-Scope.md` + a scope
  note in `CLAUDE.md` — scope gates WHERE you send traffic (active testing), not WHAT you
  read from public sources (passive recon: web archive, app reversing, parsing an
  already-downloaded JS bundle, CT logs, public GitHub, dorks). This does NOT loosen the
  strict in-scope boundary — the instant a request reaches a target host it is active.
- `bb-surface-mapping` recon floor — JS bundle / large-file analysis defaults to a desk
  subagent (main thread fetches to disk, subagent parses the landed file): keeps multi-MB
  raw content and parse noise out of the main context.
- First two entries in `Lessons Learned.md`: gate the shipped artifact not its source;
  proxy signals (status code / counts / memory / stale notes) are not truth.

**Vendor-form submission subsystem (generalized, English, vendor-agnostic):**
- `automation/form_to_docx.py` — render FORM markdown into a copy of YOUR vendor's Word
  form (`--template` required, no default). Language-agnostic section detection (a section
  with `###` subheadings = prose rows, else a key/value table), configurable image field
  and filename prefix. Embeds screenshots, strips filenames from body and image metadata,
  and removes any media/thumbnail inherited from the template (so one finding's screenshot
  can't leak into another report).
- `automation/check_docx_package.py` — gate the shipped docx, not its md source: stale vs
  source, stray filenames in body/metadata, unattached-file promises, explanatory padding,
  screenshot-field-but-no-image. Phrase lists default to English, env-overridable. Wired
  into `run_checks.sh` report category.
- `automation/check_submission_layout.py` — enforce the Submissions/ folder conventions
  (no duplicate batches, archive beside not inside the folder, no orphan evidence, sent
  FORM not left in a pending folder). Wired into `run_checks.sh` report category.
- `automation/mark_submitted.sh` — after sending, flip FORM status + submitted_date,
  rename the batch folder to -submitted, log a ledger event (don't rely on memory).
- `09 - Knowledge Base/Playbook - Vendor Form Submission.md` — the end-to-end process
  tying the tools and gates together, with "adapting to your vendor form" notes.
- `09 - Knowledge Base/Reference Card - Report Writing Standard.md` — the content
  discipline: only the form's fields, evidence field holds evidence, don't promise
  unattached files, answer three questions and delete the rest, "re-test" vs
  "verification", lean length, one-root-cause-one-report.

### Strategy effectiveness feedback loop + deterministic hypothesis templates

Closes the UCCU-inspired auto-improvement loop: the hunt loop now records which
thinking strategy each hypothesis used, correlates strategies with verdict outcomes,
and injects per-strategy effectiveness stats into the next proposal prompt — so the
LLM self-adjusts toward strategies that actually find bugs on this target.

**Added:**
- `automation/thinking_strategies.py` — 7 meta-cognitive strategies (ARCHITECTURE_CONFUSION,
  FEATURE_INTERACTION, TRUST_INHERITANCE, DEFENSE_INVERSION, IMPLICIT_STATE,
  CHAIN_ESCALATION, SEMANTIC_GAP) + `compute_strategy_stats()` feedback loop +
  `format_strategies()` with inline effectiveness tags and ranking + methodology
  hint loader from KB
- `automation/hyp_templates.py` — deterministic hypothesis templates that seed
  coverage-first hypotheses (for held capabilities and untested surfaces) before
  burning the LLM replan budget; runs as a free pre-pass in autodrive
- `tests/test_thinking_strategies.py` — 16 tests covering stats computation,
  format rendering, effectiveness injection, and ledger strategy recording
- `tests/test_hyp_templates.py` — template expansion and dedup tests
- `automation/hunt_run.py` — the single top-level run entry that composes the
  autonomous hunt loop: lock → load → autodrive → save → release → project.
  Wires all orchestration pieces (dispatch, propose, rank, persist, KB) into
  one call with a coarse claim + fine ledger lock

**Changed:**
- `automation/hunt_loop.py` — `add_hypothesis()` accepts optional `strategy` parameter
  for the feedback loop
- `automation/logic_vuln_loop.py` — `LogicHypothesis` gains `strategy` field
- `automation/hunt_autodrive.py` — deterministic templater runs before LLM propose
  in replan (doesn't burn replan budget); hypothesis always registered on ledger
  with strategy (moved outside `if kb_tags:` guard)
- `automation/hunt_live.py` — strategies section rebuilt per-round with fresh
  effectiveness stats; strategy recorded on hypothesis object; templater wired
  into `run_live()`

## v0.1.5 — 2026-09-12

### ASG single-authority hunt loop (event-sourced) becomes main; legacy CGT loop branched

Replaces the CGT-centric hunt-loop as the reference architecture with an event-sourced
Attack Surface Graph: one append-only ledger is the single source of truth, and the
capability set / ready-vs-blocked partition / verdict state are pure projections over it
(least-fixed-point, so a capability withdraws when its supporting verdict is refuted).

New `automation/` modules (with tests): `hunt_loop` (capsule projection + invariants),
`asg` (ledger + Markdown/snapshot projections + filename resolver + single append path),
`hunt_autodrive` (read → select → dispatch → control-comparison oracle → replan),
`hunt_live` (autodrive as a self-driving loop through a `spawn` seam; capability-chaining
and KB-primed proposals), `logic_vuln_loop` (control-comparison judge — the anti-hallucination
core: ran_ok ≠ confirmed), `hunt_worker`/`hunt_lock`/`hunt_session`/`kb_connector`/
`hunt_integration`, and `lesson_candidates` (auto-draft LL candidates from the ledger for
human promotion). The prior CGT-centric loop is preserved on branch `legacy/cgt-hunt-loop`;
`Reference Card - Hunt Loop Architecture` is reconciled to mark CGT pin/traverse + P/R
tagging as opt-in and point here.


## v0.1.4 — 2026-06-24

### KB effect loop (measure retrieval, not just capture)

Adds the reverse loop the seed was missing: capture was one-directional, so there
was no evidence for which KB/templates actually help hunting. Three measurements —
`kb_roi.sh` (Finding `helped_by:` provenance → credited vs prune-candidate KB),
`surface_kb.sh` (tech fingerprint → point-of-need Pattern/Playbook), and
`check_shelfware.sh` (template instance count → unused-template detection). Finding
template gains a `helped_by:` field; AGENTS.md §Knowledge-Capture documents the loop;
`session_brief.sh` surfaces `surface_kb` at session start. Mechanical detection, LLM
judgment — nothing auto-deletes.

## v0.1.3 — 2026-06-11

### Explore-first front gate + closed-loop architecture doc

Backports the private vault's most-emphasized discipline — map the attack surface vuln-agnostically *before* pattern-matching, then enforce full OWASP coverage — which the public seed had been missing. Also documents the four-ring closed loop explicitly to prevent recurring "is this a loop?" and "which repo does X go in?" confusion.

**Added:**
- `.claude/skills/bb-surface-mapping` — vuln-agnostic attack-surface mapping, the FRONT gate of the hunting ring (counters the streetlight effect)
- `.claude/skills/bb-web-vuln-scan` — OWASP Top 10 coverage + injection matrix + version→CVE + WAF-bypass discipline (runs after surface mapping)
- `.claude/skills/bb-exploit-chain` — the 6-question chaining gate run on any finding before moving to the next system (escalate exposures instead of stopping at first finding); closes the last methodology gap vs the private vault
- `.claude/skills/bb-tool-setup` — establishes the Ring 2 tool layer (clone the bbflow tool or wire your own scanner) and verifies its `candidates.jsonl` actually feeds the loop; makes "bring your own tools" an AI-actionable, do-it-now step instead of a passive note
- `bbflow/setup.md` — step-by-step, agent-followable guide for establishing the tool layer and wiring its output into the candidate lifecycle
- `docs/architecture-closed-loop.md` — the four-ring loop (wiki ⇄ hunters ⇄ hunting ⇄ learning), the explore-first rationale, the framework-vs-tool-vs-private-vault repo boundary, and the public←private migration direction

**Changed:**
- `docs/workflow.md` — candidate lifecycle now shows the surface-map front gate + coverage gate between Recon and Candidate; gate list and lifecycle steps updated
- `docs/architecture.md` — added the "explore-first hunting (anti-streetlight)" design principle
- `README.md` — architecture diagram shows the hunter ring (bring-your-own, e.g. bbflow) and the front gates; skill count 13 → 16; tool-layer setup pointer
- `docs/workflow.md` — added a "Tool Layer (Ring 2)" section + tool-layer gate so candidates are actually generated before hunting
- `.claude/agents/bbflow-runner.md` — Step 0 checks the tool layer exists and routes to `bb-tool-setup` instead of blindly failing on a fresh machine
- `tests/test_public_skeleton.py` — guards the new skills
- **Repositioned as LLM-agent-operated by design** — README intro + LLM Integration section now present agent operation as the primary mode (manual Obsidian = fallback), since the skills/gates are the operating interface
- Added a rendered **mermaid four-ring loop diagram** to README and `docs/architecture-closed-loop.md` (closing ④→① edge highlighted); the ASCII version is kept as a collapsible plain-text fallback
- **Documentation sync pass** — propagated the front gate + tool layer + exploit-chain + LLM-first framing through every spec/walkthrough that had drifted: `AGENTS.md` §3e.1/§0b, `AGENTS_QUICK.md`, `docs/session-lifecycle.md`, `docs/getting-started.md`, `docs/post-clone-checklist.md`, `docs/sop.md`, `docs/fresh-start.md`, and `templates/candidate-review.md` (added the 6-question exploit-chain block). Updated the post-clone positioning test to match.
- Regenerated `.codex` / `.gemini` mirrors via `automation/sync_codex_skills.py`

## v0.1.2 — 2026-06-02

### Seed content + onboarding

Adds usable starter content so a fresh clone has something to look at and learn from.

**Added:**
- `docs/getting-started.md` — full clone → recon → Finding → Submission walkthrough
- `01 - Targets/_example/` — a filled-in sample Finding + Submission (ACME-001 IDOR) so the dashboards render on first open
- `00 - Dashboard/Kanban Board.md` — master workflow board (Kanban plugin)
- KB seeds: `Pattern - SSRF`, `Pattern - Subdomain Takeover`, `Playbook - Recon`, `Checklist - Pre-Submission Validation`

**Changed:**
- `00 - Dashboard/Dashboard.md` — Dataview queries reconciled to the real frontmatter schema (P1-P5 severity, `discovered_date`) + added open-findings and severity-count views
- README Knowledge Base section updated for the expanded seed set

## v0.1.1 — 2026-05-23

### Candidate Lifecycle Skills

Added 6 lifecycle gate skills and 1 agent to formalize the candidate-to-submission pipeline.

**Added:**
- `.claude/skills/` — 6 new lifecycle skills:
  - `bb-scope-safety-check` — scope + safety gate before live verification
  - `bb-attack-chain-review` — chain potential assessment
  - `bb-evidence-readiness` — evidence completeness gate
  - `bb-attempt-recorder` — negative result preservation
  - `bb-submission-readiness` — final gate before report
  - `bb-knowledge-capture` — reusable learning capture
- `.claude/agents/attack-chain-deep-dive.md` — deep analysis agent for complex chains
- `09 - Knowledge Base/Reference Card - Testing Safety Rules.md` — safety quick reference
- `09 - Knowledge Base/Reference Card - Knowledge Capture Quality Rubric.md` — KB quality rubric
- `AGENTS.md §3e.1` — candidate lifecycle gates specification
- Codex + Gemini skill mirrors auto-synced

**Changed:**
- Skill count: 7 → 13; agent count: 5 → 6
- `CLAUDE.md` — skill trigger table expanded with 6 new entries
- `AGENTS_QUICK.md` — candidate lifecycle pipeline diagram added
- Private data safety test strengthened (case-insensitive + expanded forbidden list)

## v0.1.0 — 2026-05-22

### Public Seed Release

Initial public seed for an Obsidian vault-as-top-level bug bounty workflow framework.

This release contains architecture, workflow, SOP, templates, optional LLM entrypoints, and seed scanner configuration. It intentionally excludes private targets, findings, report drafts, screenshots, scan output, credentials, and personal knowledge-base content.

**Added:**
- Obsidian numbered folders: `00 - Dashboard/`, `01 - Targets/`, `01 - Dorks/`, `07 - Templates/`, `09 - Knowledge Base/`, `10 - Meta/`
- `.claude/agents/` — specialized agents (bbflow-runner, cvss-auto-scorer, pre-recon, report-writer, vault-sync)
- `.claude/skills/` — workflow skills (version-cve-precheck, dedup-finding, cve-citation, form-writer, context-handoff, triage-response, incident-response)
- `.codex/skills/` + `.gemini/skills/` — mirrored from Claude (source of truth)
- `automation/` — session lifecycle scripts (init_target.sh, start_session.py, end_session.py, check_vault.py, claim.sh, release.sh)
- `tools/` — scanner seed configs (Nuclei templates, Osmedeus profiles, BBOT presets)
- `_automation/lint_frontmatter.py` — pre-commit frontmatter validation
- `07 - Templates/` — 14 Obsidian templates (Finding, Submission, Target, Pattern, Kanban, etc.)
- `09 - Knowledge Base/` — 3 seed Patterns (IDOR, CORS, OAuth) + Lessons Learned + Wiki Schema
- `01 - Targets/_example/` — full target subfolder tree
- `STRUCTURE.md` — directory tree + naming conventions + frontmatter schema
- `VAULT_QUICK.md` — vault-level quick reference
- `docs/post-clone-checklist.md` — optional setup checklist after cloning

**Positioning:**
- Obsidian is the primary vault interface.
- LLM use is optional; Claude Code, Codex, and Gemini entrypoints are included for users who want them.
- VPS or another isolated runner is recommended for aggressive scanning, but not required for note-taking, templates, or low-risk local validation.
- Users are expected to grow their own private vault from this public seed.
