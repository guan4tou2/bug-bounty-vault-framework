#!/usr/bin/env python3
"""Per-gate counts from gate-events.jsonl: which gates block, warn, or never fire.

A gate with zero events in the window is either never reached or not working;
both need a look. A gate that mostly warns is asking to be either relaxed or
made to block: a warning nobody acts on costs context and changes nothing.

Usage: automation/uvrun python3 automation/gate_events_report.py [--days 30] [--json]
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import json
import re
import sys
from pathlib import Path

VAULT_ROOT = Path(__file__).resolve().parents[1]
LOG = VAULT_ROOT / "automation" / "active_sessions" / "gate-events.jsonl"
SETTINGS = VAULT_ROOT / ".claude" / "settings.json"


def wired_gates() -> list[str]:
    """Gate scripts named by the PreToolUse hooks in settings.json."""
    try:
        hooks = json.loads(SETTINGS.read_text(encoding="utf-8")).get("hooks", {})
    except (OSError, ValueError):
        return []
    names: list[str] = []
    for group in hooks.get("PreToolUse", []):
        for hook in group.get("hooks", []):
            for name in re.findall(r"automation/(\w+)\.(?:sh|py)", hook.get("command", "")):
                if name != "gate_run" and name not in names:
                    names.append(name)
    return names


def collect(days: int) -> dict:
    since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)).isoformat()
    counts: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    try:
        lines = LOG.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        lines = []
    for line in lines:
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if str(event.get("at", "")) < since:
            continue
        # A gate that logs its own block is also logged by gate_run; count it once.
        gate, action = str(event.get("gate")), str(event.get("action"))
        if action == "block" and event.get("source") == "gate_run" and counts[gate]["block_self"]:
            continue
        if action == "block" and event.get("source") != "gate_run":
            counts[gate]["block_self"] += 1
        counts[gate][action] += 1
    rows = []
    for gate in sorted(set(wired_gates()) | set(counts)):
        c = counts.get(gate, collections.Counter())
        rows.append({"gate": gate, "block": c["block"], "warn": c["warn"],
                     "override": c["override"], "allow": c["allow"],
                     "wired": gate in wired_gates()})
    return {"window_days": days, "gates": rows,
            "silent": [r["gate"] for r in rows if r["wired"] and not (r["block"] or r["warn"])]}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--days", type=int, default=30)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    data = collect(args.days)
    if args.json:
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return 0
    print(f"=== gate 事件（近 {args.days} 天）===")
    print(f"  {'gate':<32}{'block':>7}{'warn':>7}{'override':>10}")
    for row in sorted(data["gates"], key=lambda r: -(r["block"] + r["warn"])):
        if row["block"] or row["warn"] or row["override"]:
            print(f"  {row['gate']:<32}{row['block']:>7}{row['warn']:>7}{row['override']:>10}")
    print(f"  視窗內沒有任何事件的已接線 gate：{len(data['silent'])} 個")
    if data["silent"]:
        print("    " + "、".join(data["silent"]))
        print("    （gate_run.sh 接上之前的 block 不在紀錄內）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
