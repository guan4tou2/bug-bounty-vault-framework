#!/usr/bin/env python3
"""live_claim.py -- mutex for LIVE TARGET-SIDE RESOURCES across concurrent agents.

`start_session.py` (claim.sh) locks WRITE SCOPES: who edits which target's files.
This is the orthogonal axis: two agents working different vuln-classes on the same
target can still collide on the same TARGET-SIDE resource -- one shared test
account, one rate-limited endpoint, one service that must not be hit concurrently.
This claims that resource so the other agent waits or picks another, instead of two
agents racing the same live asset.

It is NOT a new lock format. It reuses the active_sessions/*.lock registry and the
exact conflict rules of start_session.py, under a reserved scope namespace
`_live/<target>/<resource>`. So the existing tooling lists it alongside scope
claims and the same mkdir mutex serialises claim creation. Distinct resources
never prefix-collide; the same resource is an exact-match conflict. Flat ids only --
'/' and spaces in <resource> are folded to '-'.

Unlike start_session.py, release here is ownership-checked: a lock that records a
cc_session is released only by that session (or with --force). A lock with no
recorded session is releasable by anyone, matching the framework's permissive
default. There is no heartbeat/sweep in the public framework, so a stale live lock
is cleared by its holder, by --force, or by deleting the _live/*.lock file.

Usage:
    python3 automation/live_claim.py claim   <target> <resource> [--owner NAME] [--eta-minutes N] [--note "..."] [--force]
    python3 automation/live_claim.py release <target> <resource> [--force]
    python3 automation/live_claim.py list    [<target>]
    python3 automation/live_claim.py status  <target> <resource>

Exit: 0 = ok, 2 = resource already held by another session / release refused, 1 = usage.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import uuid
from datetime import datetime, timezone, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ACTIVE_DIR = ROOT / "automation" / "active_sessions"
EXPIRED_DIR = ACTIVE_DIR / "_expired"
# Same atomic mkdir mutex start_session.py uses, so a live-claim and a scope-claim
# never interleave their conflict-check -> write against the same registry.
CLAIM_MUTEX = ACTIVE_DIR / ".claim.lock.d"


def flat_id(s: str) -> str:
    """Fold '/' and whitespace to '-', then keep only a safe id charset."""
    s = re.sub(r"[/\s]+", "-", s.strip())
    s = re.sub(r"[^A-Za-z0-9._-]", "", s)
    return s


def scope_for(target: str, resource: str) -> str:
    return f"_live/{flat_id(target)}/{flat_id(resource)}"


def safe_scope(scope: str) -> str:
    return scope.replace("/", "--")


def lock_path(scope: str) -> Path:
    return ACTIVE_DIR / f"{safe_scope(scope)}.lock"


def load_lock(path: Path) -> dict | None:
    try:
        return json.loads(path.read_text())
    except (FileNotFoundError, json.JSONDecodeError):
        return None


def conflicts_with(scope: str) -> list[Path]:
    """Lock files whose scope conflicts with `scope` (exact / either-way prefix)."""
    out = []
    for lock_file in ACTIVE_DIR.glob("*.lock"):
        data = load_lock(lock_file)
        if not data:
            continue
        existing = data.get("scope", "")
        if (existing == scope
                or scope.startswith(existing + "/")
                or existing.startswith(scope + "/")):
            out.append(lock_file)
    return out


def _cc_session() -> str:
    return os.environ.get("CLAUDE_CODE_SESSION_ID", "") or os.environ.get("SESSION_ID", "")


def _owned_by_me(data: dict) -> bool:
    """A lock with no recorded cc_session is releasable by anyone (framework
    default); otherwise only by the session whose id it carries."""
    cc = data.get("cc_session") or ""
    if not cc:
        return True
    return bool(_cc_session()) and cc == _cc_session()


def _acquire_mutex(timeout: float = 10.0, stale: float = 60.0) -> None:
    deadline = time.time() + timeout
    while True:
        try:
            os.mkdir(CLAIM_MUTEX)
            return
        except FileExistsError:
            try:
                if time.time() - os.stat(CLAIM_MUTEX).st_mtime > stale:
                    os.rmdir(CLAIM_MUTEX)
                    continue
            except FileNotFoundError:
                continue
            if time.time() > deadline:
                raise TimeoutError(f"could not acquire claim mutex within {timeout}s")
            time.sleep(0.1)


def _release_mutex() -> None:
    try:
        os.rmdir(CLAIM_MUTEX)
    except FileNotFoundError:
        pass


def _holder_line(data: dict) -> str:
    cc = (data.get("cc_session") or "")[:12]
    note = data.get("note") or ""
    return (f"  resource={data.get('resource', '?')} owner={data.get('owner', '?')}"
            f" session={cc or '-'} heartbeat={data.get('last_heartbeat', '?')}"
            + (f" note={note}" if note else ""))


def cmd_claim(args: argparse.Namespace) -> int:
    scope = scope_for(args.target, args.resource)
    res_id = flat_id(args.resource)
    ACTIVE_DIR.mkdir(parents=True, exist_ok=True)
    EXPIRED_DIR.mkdir(parents=True, exist_ok=True)

    _acquire_mutex()
    try:
        conflicts = conflicts_with(scope)
        if conflicts and not args.force:
            # If every conflict is MY own prior lock on this resource, refresh it.
            mine = all(_owned_by_me(load_lock(c) or {}) and (load_lock(c) or {}).get("cc_session")
                       for c in conflicts)
            if not mine:
                print("BLOCKED: live resource held by another session "
                      "(wait for release, or claim a different resource):")
                for c in conflicts:
                    print(_holder_line(load_lock(c) or {}))
                return 2

        now = datetime.now(timezone.utc)
        lock_data = {
            "session_id": uuid.uuid4().hex[:16],
            "owner": args.owner,
            "model": os.environ.get("CLAUDE_MODEL", "unknown"),
            "scope": scope,
            "target": flat_id(args.target),
            "kind": "live-resource",
            "resource": res_id,
            "note": args.note or "",
            "claimed_at": now.isoformat(),
            "last_heartbeat": now.isoformat(),
            "expected_release": (now + timedelta(minutes=args.eta_minutes)).isoformat(),
            "host": os.uname().nodename,
            "cc_session": _cc_session() or None,
        }
        lp = lock_path(scope)
        # Refresh-in-place when it is already my lock; else atomic create.
        if lp.exists() and _owned_by_me(load_lock(lp) or {}):
            lp.write_text(json.dumps(lock_data, indent=2) + "\n")
        else:
            try:
                fd = os.open(lp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
            except FileExistsError:
                if not args.force:
                    print(f"BLOCKED: lock already exists: {lp.name}")
                    return 2
                lp.write_text(json.dumps(lock_data, indent=2) + "\n")
            else:
                with os.fdopen(fd, "w") as fh:
                    fh.write(json.dumps(lock_data, indent=2) + "\n")
    finally:
        _release_mutex()

    print(f"CLAIMED (live): {flat_id(args.target)}/{res_id}")
    print(f"  scope: {scope}  (release: python3 automation/live_claim.py release {args.target} {res_id})")
    if args.note:
        print(f"  note:  {args.note}")
    return 0


def cmd_release(args: argparse.Namespace) -> int:
    scope = scope_for(args.target, args.resource)
    lp = lock_path(scope)
    if not lp.exists():
        print(f"(already free): {scope}")
        return 0
    data = load_lock(lp) or {}
    if not args.force and not _owned_by_me(data):
        print("REFUSED: this live lock belongs to another session (--force to override):")
        print(_holder_line(data))
        return 2
    EXPIRED_DIR.mkdir(parents=True, exist_ok=True)
    lp.rename(EXPIRED_DIR / f"{lp.name}.{int(time.time())}.released")
    print(f"RELEASED (live): {scope}")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    prefix = "_live/"
    if args.target:
        prefix = f"_live/{flat_id(args.target)}/"
    any_held = False
    for lock_file in sorted(ACTIVE_DIR.glob("*.lock")):
        data = load_lock(lock_file)
        if not data:
            continue
        sc = data.get("scope", "")
        if sc.startswith(prefix):
            any_held = True
            print(sc)
            print(_holder_line(data))
    if not any_held:
        print(f"(no live resources held{': ' + args.target if args.target else ''})")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    scope = scope_for(args.target, args.resource)
    lp = lock_path(scope)
    if lp.exists():
        print(f"HELD: {scope}")
        print(_holder_line(load_lock(lp) or {}))
    else:
        print(f"FREE: {scope}")
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description="Mutex for live target-side resources across concurrent agents.")
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("claim", help="claim a live resource")
    c.add_argument("target")
    c.add_argument("resource")
    c.add_argument("--owner", default=os.environ.get("CLAUDE_MODEL", "claude"))
    c.add_argument("--eta-minutes", type=int, default=60)
    c.add_argument("--note", default="")
    c.add_argument("--force", action="store_true")
    c.set_defaults(func=cmd_claim)

    r = sub.add_parser("release", help="release a live resource")
    r.add_argument("target")
    r.add_argument("resource")
    r.add_argument("--force", action="store_true")
    r.set_defaults(func=cmd_release)

    l = sub.add_parser("list", help="list held live resources")
    l.add_argument("target", nargs="?", default="")
    l.set_defaults(func=cmd_list)

    s = sub.add_parser("status", help="HELD / FREE for one resource")
    s.add_argument("target")
    s.add_argument("resource")
    s.set_defaults(func=cmd_status)

    args = p.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
