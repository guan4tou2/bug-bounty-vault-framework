#!/usr/bin/env python3
"""Per-surface test depth: which vulnerability classes, HTTP verbs and identities
were actually exercised on a surface.

Why: the ledger records that a surface was settled, not how hard it was tested.
Surface coverage can look normal while most paths received a single request, write
verbs were almost never sent and whole vulnerability classes were never tried. A
surface closed by one anonymous GET and a surface closed after the full must-test
pack were the same row.

One store per fact. Which CLASS was tested on a surface is a `coverage` event, the
surface × risk_area ledger that coverage_matrix.py already owns; this
module writes and reads that, it does not keep a second copy. Verbs and identities
have no home there, so they go in a `surface_depth` event. Both are declarations of
work done, like an observation: no proof of a vulnerability, no capability granted.
`applicable` comes from the technique packs for the surface's node type, so the gap
is computed, not remembered.
"""
from __future__ import annotations

from pathlib import Path

import asg
import coverage_matrix
import technique_pack

EVENT = "surface_depth"
WRITE_VERBS = ("POST", "PUT", "PATCH", "DELETE")
RESULTS = ("negative", "positive", "blocked", "inconclusive")
# record-depth result → coverage outcome. Only a negative closes a cell; a positive
# becomes a finding (which marks the cell `reported`), so here it stays open.
_OUTCOME = {"negative": "no_issue_found", "positive": "needs_follow_up",
            "blocked": "needs_follow_up", "inconclusive": "needs_follow_up"}
# Outcomes that answer the question for a class. `needs_follow_up` does not.
_ANSWERED = {"reported", "no_issue_found", "ruled_out", "not_applicable"}
# Node types that carry no input to attack; a class pack does not apply to them.
_NO_INPUT_TYPES = {"", "host", "subdomain", "domain", "version-banner", "port"}


def _csv(value) -> list[str]:
    if isinstance(value, (list, tuple, set)):
        items = value
    else:
        items = str(value or "").split(",")
    return [str(v).strip() for v in items if str(v).strip()]


def applicable_classes(node_type: str, packs=None) -> list[str]:
    """Must-test classes for a node type. Uses each pack's SPECIFIC types when it
    declares them, so a generic `endpoint` does not inherit every class."""
    node_type = (node_type or "").strip().lower()
    if node_type in _NO_INPUT_TYPES:
        return []
    packs = packs if packs is not None else technique_pack.load_packs()
    # `endpoint` and `param` take input, so every pack that lists them applies.
    # `service` is usually a host or product name: it takes no pack on its own.
    generic = node_type in ("endpoint", "param")
    if node_type == "service":
        return []
    out = []
    for pack in packs:
        specific = [t.lower() for t in pack.get("specific_types") or []]
        listed = [t.lower() for t in pack.get("node_types") or []]
        types = listed if (generic or not specific) else specific
        if node_type in types and pack["skill"] not in out:
            out.append(pack["skill"])
    return sorted(out)


def record(target, surface: str, *, classes=(), verbs=(), identities=(),
           result: str = "negative", evidence: str | None = None, note: str | None = None) -> dict:
    """Record what was exercised on a surface that exists in the ledger."""
    surface = str(surface).strip()
    known = asg.surface_state(target)
    if surface not in known:
        return {"ok": False, "reason": f"unknown surface {surface!r}; add it with add-surface first"}
    classes = sorted({asg.canonical_vuln_class(c) for c in _csv(classes)})
    verbs = sorted({v.upper() for v in _csv(verbs)})
    identities = sorted(set(_csv(identities)))
    if not (classes or verbs or identities):
        return {"ok": False, "reason": "give at least one of --classes, --verbs, --identities"}
    if result not in RESULTS:
        return {"ok": False, "reason": f"--result must be one of {RESULTS}"}
    if classes and result == "negative" and not (evidence or note):
        # Same rule as coverage_matrix.record: an empty cell must not read as a clean
        # target without a stated basis.
        return {"ok": False, "reason": "a negative class result needs --evidence <ref> or --note '<what was sent and seen>'"}
    events: list[tuple[str, dict]] = [
        ("coverage", {"surface": surface, "risk_area": c, "outcome": _OUTCOME[result],
                      "reason": str(note or ""), "cites": str(evidence or "")})
        for c in classes]
    if verbs or identities:
        data = {"name": surface, "verbs": verbs, "identities": identities, "result": result}
        if evidence:
            data["evidence_ref"] = str(evidence)
        events.append((EVENT, data))
    asg.append_events(target, events)
    return {"ok": True, "surface": surface, "classes": classes, "verbs": verbs,
            "identities": identities, "result": result,
            "still_missing": view(target, surface)["surfaces"][0]["missing_classes"]}


def _class_matches(applicable: str, tested: set[str]) -> bool:
    """`sqli` satisfies `sqli-sql-injection`: operators write the short name."""
    if applicable in tested:
        return True
    head = applicable.split("-")[0]
    return any(t == head or t.startswith(head + "-") or applicable.startswith(t + "-") for t in tested)


def view(target, surface: str | None = None) -> dict:
    """Depth per surface: applicable vs tested classes, verbs, identities."""
    events = asg._events_of(target)
    states = asg.surface_state(target)
    node_types: dict[str, str] = {}
    depth: dict[str, dict] = {}
    for event in events:
        if event.get("type") == "surface" and event.get("name") is not None:
            node_type = str(event.get("node_type") or "").strip().lower()
            if node_type:
                node_types[str(event["name"])] = node_type
        elif event.get("type") == EVENT:
            row = depth.setdefault(str(event.get("name")),
                                   {"classes": set(), "verbs": set(), "identities": set(), "records": 0})
            row["verbs"].update(event.get("verbs") or [])
            row["identities"].update(event.get("identities") or [])
            row["records"] += 1
    # Classes come from the coverage ledger: explicit verdicts, plus findings whose
    # vuln_class resolves the surface (coverage_matrix counts those as `reported`).
    cells = {key: "reported" for key in coverage_matrix._finding_cells(events)}
    cells.update({key: cell["outcome"] for key, cell in coverage_matrix._coverage_events(events).items()})
    for (name, risk), outcome in cells.items():
        row = depth.setdefault(name, {"classes": set(), "verbs": set(), "identities": set(), "records": 0})
        row["records"] += 1
        if outcome in _ANSWERED:
            row["classes"].add(risk)
    packs = technique_pack.load_packs()
    rows = []
    for name, state in states.items():
        if surface is not None and name != surface:
            continue
        row = depth.get(name, {"classes": set(), "verbs": set(), "identities": set(), "records": 0})
        applicable = applicable_classes(node_types.get(name, ""), packs)
        missing = [c for c in applicable if not _class_matches(c, row["classes"])]
        rows.append({
            "surface": name, "state": state, "node_type": node_types.get(name, ""),
            "applicable_classes": applicable,
            "tested_classes": sorted(row["classes"]),
            "missing_classes": missing,
            "verbs": sorted(row["verbs"]),
            "write_verb_tested": bool(set(row["verbs"]) & set(WRITE_VERBS)),
            "identities": sorted(row["identities"]),
            "records": row["records"],
        })
    return {"target": asg._basename(target), "surfaces": rows}


def summary(target) -> dict:
    """Counts for `asg.py status`. A settled surface is shallow when class packs
    apply to it and no class was ever recorded as tested."""
    rows = view(target)["surfaces"]
    settled = [r for r in rows if r["state"] not in ("untested", "inconclusive")]
    with_classes = [r for r in settled if r["applicable_classes"]]
    return {
        "surfaces_with_depth_record": sum(1 for r in rows if r["records"]),
        "surfaces_settled_shallow": sum(1 for r in with_classes if not r["tested_classes"]),
        "surfaces_settled_single_identity": sum(
            1 for r in settled if r["records"] and len(r["identities"]) < 2),
        "surfaces_write_verb_tested": sum(1 for r in rows if r["write_verb_tested"]),
    }


def closure_gap(target, surfaces, declared_classes=()) -> dict[str, list[str]]:
    """For a negative closure: surfaces whose must-test classes have no record at all.

    One recorded class is enough to pass. The gate asks for a named list of what was
    tested, not for the full pack: the remaining classes stay visible in `depth`."""
    declared = {asg.canonical_vuln_class(c) for c in _csv(declared_classes)}
    gaps = {}
    for name in surfaces:
        rows = view(target, name)["surfaces"]
        if not rows:
            continue
        row = rows[0]
        if row["applicable_classes"] and not (row["tested_classes"] or declared):
            gaps[name] = row["applicable_classes"]
    return gaps
