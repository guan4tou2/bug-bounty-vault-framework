#!/usr/bin/env python3
"""Local Claude usage audit from ~/.claude JSONL logs."""
from __future__ import annotations

import argparse
import json
import os
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


@dataclass
class Bucket:
    requests: int = 0
    input_tokens: int = 0
    cache_create: int = 0
    cache_read: int = 0
    output_tokens: int = 0
    first: datetime | None = None
    last: datetime | None = None
    models: Counter[str] = field(default_factory=Counter)
    cwd: str = ""

    @property
    def raw_tokens(self) -> int:
        return self.input_tokens + self.cache_create + self.cache_read + self.output_tokens

    def add(self, ts: datetime, model: str, cwd: str, usage: dict[str, Any]) -> None:
        self.requests += 1
        self.input_tokens += token_int(usage.get("input_tokens"))
        self.cache_create += cache_create_tokens(usage)
        self.cache_read += token_int(usage.get("cache_read_input_tokens"))
        self.output_tokens += token_int(usage.get("output_tokens"))
        if model:
            self.models[model] += 1
        if cwd and not self.cwd:
            self.cwd = cwd
        self.first = ts if self.first is None or ts < self.first else self.first
        self.last = ts if self.last is None or ts > self.last else self.last


def token_int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def cache_create_tokens(usage: dict[str, Any]) -> int:
    direct = token_int(usage.get("cache_creation_input_tokens"))
    if direct:
        return direct
    cache = usage.get("cache_creation")
    if isinstance(cache, dict):
        return sum(token_int(v) for v in cache.values())
    return 0


def parse_ts(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        seconds = float(value) / 1000 if value > 10_000_000_000 else float(value)
        return datetime.fromtimestamp(seconds, tz=timezone.utc)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(text)
        except ValueError:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    return None


def iter_jsonl(path: Path):
    try:
        with path.open("r", encoding="utf-8", errors="ignore") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    continue
    except OSError:
        return


def usage_from(obj: dict[str, Any]) -> dict[str, Any]:
    message = obj.get("message") if isinstance(obj.get("message"), dict) else {}
    usage = message.get("usage") or obj.get("usage") or {}
    return usage if isinstance(usage, dict) else {}


def message_from(obj: dict[str, Any]) -> dict[str, Any]:
    msg = obj.get("message")
    return msg if isinstance(msg, dict) else {}


def raw_from_usage(usage: dict[str, Any]) -> int:
    return (
        token_int(usage.get("input_tokens"))
        + cache_create_tokens(usage)
        + token_int(usage.get("cache_read_input_tokens"))
        + token_int(usage.get("output_tokens"))
    )


def command_from_tool_use(item: Any) -> str | None:
    if not isinstance(item, dict):
        return None
    if item.get("type") != "tool_use" or item.get("name") != "Bash":
        return None
    input_obj = item.get("input")
    if not isinstance(input_obj, dict):
        return None
    cmd = input_obj.get("command")
    return cmd if isinstance(cmd, str) and cmd.strip() else None


def shorten_command(command: str, limit: int = 160) -> str:
    one_line = " ".join(command.split())
    if len(one_line) > limit:
        return one_line[: limit - 3] + "..."
    return one_line


def fmt_num(value: int) -> str:
    return f"{value:,}"


def fmt_dt(value: datetime | None) -> str:
    if value is None:
        return "-"
    return value.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%MZ")


def fmt_hours(hours: float) -> str:
    return str(int(hours)) if float(hours).is_integer() else str(hours)


def collect_window(claude_dir: Path, since: datetime, until: datetime):
    sessions: dict[str, Bucket] = defaultdict(Bucket)
    models: dict[str, Bucket] = defaultdict(Bucket)
    commands: Counter[str] = Counter()
    seen: set[str] = set()

    projects = claude_dir / "projects"
    for path in projects.glob("**/*.jsonl") if projects.exists() else []:
        for obj in iter_jsonl(path):
            if obj.get("type") != "assistant":
                continue
            ts = parse_ts(obj.get("timestamp"))
            if ts is None or ts < since or ts > until:
                continue
            msg = message_from(obj)
            usage = usage_from(obj)
            if raw_from_usage(usage) <= 0:
                continue
            key = obj.get("requestId") or msg.get("id") or obj.get("uuid") or f"{path}:{ts.isoformat()}"
            if key in seen:
                continue
            seen.add(str(key))
            session_id = str(obj.get("sessionId") or "unknown")
            model = str(msg.get("model") or obj.get("model") or "unknown")
            cwd = str(obj.get("cwd") or "")
            sessions[session_id].add(ts, model, cwd, usage)
            models[model].add(ts, model, cwd, usage)
            content = msg.get("content")
            if isinstance(content, list):
                for item in content:
                    cmd = command_from_tool_use(item)
                    if cmd:
                        commands[shorten_command(cmd)] += 1

    status_probes = 0
    history = claude_dir / "history.jsonl"
    for obj in iter_jsonl(history):
        ts = parse_ts(obj.get("timestamp"))
        if ts is None or ts < since or ts > until:
            continue
        display = str(obj.get("display") or "")
        if "/status" in display or display.strip() == "status":
            status_probes += 1

    return sessions, models, commands, status_probes


def print_window(claude_dir: Path, hours: float, now: datetime, limit: int) -> None:
    since = now - timedelta(hours=hours)
    sessions, models, commands, status_probes = collect_window(claude_dir, since, now)
    total = Bucket()
    for bucket in sessions.values():
        total.requests += bucket.requests
        total.input_tokens += bucket.input_tokens
        total.cache_create += bucket.cache_create
        total.cache_read += bucket.cache_read
        total.output_tokens += bucket.output_tokens

    print(f"Window: last {fmt_hours(hours)}h ({fmt_dt(since)} -> {fmt_dt(now)})")
    print(
        "requests: {req}  raw_tokens: {raw}  input: {inp}  cache_create: {cc}  cache_read: {cr}  output: {out}  status probes: {status}".format(
            req=fmt_num(total.requests),
            raw=fmt_num(total.raw_tokens),
            inp=fmt_num(total.input_tokens),
            cc=fmt_num(total.cache_create),
            cr=fmt_num(total.cache_read),
            out=fmt_num(total.output_tokens),
            status=fmt_num(status_probes),
        )
    )

    print("\nTop sessions:")
    print("raw_tokens  cache_read  requests  first              last               session       models  cwd")
    for session_id, bucket in sorted(sessions.items(), key=lambda kv: kv[1].raw_tokens, reverse=True)[:limit]:
        model_list = ",".join(m for m, _ in bucket.models.most_common(3)) or "-"
        print(
            f"{fmt_num(bucket.raw_tokens):>10}  {fmt_num(bucket.cache_read):>10}  {bucket.requests:>8}  {fmt_dt(bucket.first):<17}  {fmt_dt(bucket.last):<17}  {session_id[:12]:<12}  {model_list}  {bucket.cwd}"
        )

    print("\nModels:")
    print("raw_tokens  cache_read  requests  model")
    for model, bucket in sorted(models.items(), key=lambda kv: kv[1].raw_tokens, reverse=True)[:limit]:
        print(f"{fmt_num(bucket.raw_tokens):>10}  {fmt_num(bucket.cache_read):>10}  {bucket.requests:>8}  {model}")

    print("\nTop commands:")
    if not commands:
        print("(none)")
    else:
        for command, count in commands.most_common(limit):
            print(f"{count:>4}  {command}")
    print("")


def parse_now(value: str | None) -> datetime:
    if value:
        dt = parse_ts(value)
        if dt is not None:
            return dt
        raise SystemExit(f"invalid --now value: {value}")
    return datetime.now(timezone.utc)


# ---- Usage-aware graduated wrap-up (ported concept from ARTEX-CC's usage-aware
# Agent lifecycle: soft wrap-up at ~85%, hard wrap-up at ~95% of a 5h budget).
# Divergence: the real Anthropic 5h ceiling is NOT exposed to us, so this guards
# against an operator-calibrated BB_USAGE_BUDGET, and it weights cache_read down
# (raw_tokens is cache_read-dominated — 96% in practice — and cache reads cost a
# fraction of fresh tokens, so counting them at full weight makes any % meaningless).
# No budget set => silent (never nags on an uncalibrated guess).

TIER_RANK = {"normal": 0, "soft": 1, "hard": 2}


def weighted_tokens(bucket: Bucket, cache_read_weight: float) -> int:
    """Effective tokens against a usage budget: fresh input + cache writes + output
    at full weight, cache reads discounted (they barely count against the limit)."""
    return (bucket.input_tokens + bucket.cache_create + bucket.output_tokens
            + int(bucket.cache_read * cache_read_weight))


def collect_weighted(claude_dir: Path, since: datetime, until: datetime,
                     cache_read_weight: float, mtime_filter: bool = True) -> int:
    """Sum weighted tokens in [since, until]. When mtime_filter is on (the real-time
    Stop-hook path) it reads only JSONL files whose mtime is within the window
    (+1h slack) so the call stays cheap. It must be OFF whenever `until` is a
    simulated time (--now in tests/replay), since file mtimes are real wall-clock
    and would wrongly exclude the fixture files."""
    total = Bucket()
    projects = claude_dir / "projects"
    slack = since.timestamp() - 3600
    seen: set[str] = set()
    for path in projects.glob("**/*.jsonl") if projects.exists() else []:
        if mtime_filter:
            try:
                if path.stat().st_mtime < slack:
                    continue
            except OSError:
                continue
        for obj in iter_jsonl(path):
            if obj.get("type") != "assistant":
                continue
            ts = parse_ts(obj.get("timestamp"))
            if ts is None or ts < since or ts > until:
                continue
            usage = usage_from(obj)
            if raw_from_usage(usage) <= 0:
                continue
            msg = message_from(obj)
            key = obj.get("requestId") or msg.get("id") or obj.get("uuid") or f"{path}:{ts.isoformat()}"
            if key in seen:
                continue
            seen.add(str(key))
            total.add(ts, "", "", usage)
    return weighted_tokens(total, cache_read_weight)


def read_tier(state_file: Path) -> str:
    try:
        return json.loads(state_file.read_text(encoding="utf-8")).get("tier", "normal")
    except (OSError, ValueError):
        return "normal"


def write_tier(state_file: Path, tier: str, now: datetime, pct: float) -> None:
    try:
        state_file.parent.mkdir(parents=True, exist_ok=True)
        state_file.write_text(json.dumps(
            {"tier": tier, "at": now.isoformat(), "pct": round(pct, 3)}) + "\n",
            encoding="utf-8")
    except OSError:
        pass


WRAP_MSG = {
    "soft": ("[usage] 5h window ~{pct}% (weighted {w:,}/{b:,}). SOFT WRAP-UP: start closing out "
             "— save research results and evidence, update HANDOFF, release claims you no "
             "longer need; avoid opening new attack surfaces."),
    "hard": ("[usage] 5h window ~{pct}% (weighted {w:,}/{b:,}). HARD WRAP-UP: stop new claims / "
             "lease renewals and new attack surfaces; close out only — save evidence, write a "
             "handoff (automation/short_session_handoff.sh), release.sh. Resume after the quota resets."),
}


def guard(claude_dir: Path, *, hours: float, budget: int, soft: float, hard: float,
          now: datetime, state_file: Path, cache_read_weight: float, quiet: bool,
          mtime_filter: bool = True) -> int:
    """Emit a graduated wrap-up warning when the rolling window crosses a threshold.
    Advisory only (always exit 0): a hard blocker here could block the wrap-up itself,
    so this warns loudly and the session complies — matching the vault's other gates."""
    if budget <= 0:
        if not quiet:
            print("[usage] BB_USAGE_BUDGET not set; wrap-up guard is silent. "
                  "Set it (calibrate from the 5h ceiling you observe via /status) to enable.")
        return 0
    since = now - timedelta(hours=hours)
    w = collect_weighted(claude_dir, since, now, cache_read_weight, mtime_filter=mtime_filter)
    pct = w / budget
    tier = "hard" if pct >= hard else "soft" if pct >= soft else "normal"
    prev = read_tier(state_file)
    # Emit only on escalation (normal→soft→hard) so it does not nag every turn; a
    # drop back under soft (window rolled off / reset) re-arms it.
    if TIER_RANK[tier] > TIER_RANK[prev]:
        print(WRAP_MSG[tier].format(pct=round(pct * 100), w=w, b=budget))
    if tier != prev:
        write_tier(state_file, tier, now, pct)
    elif not quiet and tier != "normal":
        print(WRAP_MSG[tier].format(pct=round(pct * 100), w=w, b=budget))
    return 0


def default_state_file(claude_dir: Path) -> Path:
    root = os.environ.get("BB_VAULT_ROOT") or os.environ.get("CLAUDE_PROJECT_DIR")
    base = Path(root) / ".state" if root else claude_dir
    return base / "usage_guard_tier.json"


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit local Claude usage from ~/.claude JSONL logs")
    parser.add_argument("--claude-dir", default=os.path.expanduser("~/.claude"))
    parser.add_argument("--hours", type=float, action="append", help="Window in hours. May be repeated. Default: 1 and 5.")
    parser.add_argument("--now", help="Override current time for tests, e.g. 2026-06-27T01:50:00+00:00")
    parser.add_argument("--limit", type=int, default=10)

    sub = parser.add_subparsers(dest="cmd")
    g = sub.add_parser("guard", help="graduated usage wrap-up: warn at soft/hard thresholds of a budget")
    g.add_argument("--claude-dir", default=os.path.expanduser("~/.claude"))
    g.add_argument("--hours", type=float, default=5.0)
    g.add_argument("--budget", type=int,
                   default=int(os.environ.get("BB_USAGE_BUDGET", os.environ.get("BB_USAGE_BUDGET_TOKENS", "0")) or 0),
                   help="weighted-token budget for the window (BB_USAGE_BUDGET). 0 = silent.")
    g.add_argument("--soft", type=float, default=float(os.environ.get("BB_USAGE_SOFT", "0.85")))
    g.add_argument("--hard", type=float, default=float(os.environ.get("BB_USAGE_HARD", "0.95")))
    g.add_argument("--cache-read-weight", type=float,
                   default=float(os.environ.get("BB_USAGE_CACHE_READ_WEIGHT", "0.1")))
    g.add_argument("--state-file", default=None)
    g.add_argument("--now")
    g.add_argument("--quiet", action="store_true")

    args = parser.parse_args()

    if args.cmd == "guard":
        claude_dir = Path(args.claude_dir).expanduser()
        state = Path(args.state_file) if args.state_file else default_state_file(claude_dir)
        return guard(claude_dir, hours=args.hours, budget=args.budget, soft=args.soft,
                     hard=args.hard, now=parse_now(args.now), state_file=state,
                     cache_read_weight=args.cache_read_weight, quiet=args.quiet,
                     mtime_filter=args.now is None)

    claude_dir = Path(args.claude_dir).expanduser()
    now = parse_now(args.now)
    windows = args.hours or [1.0, 5.0]

    print(f"Claude Usage Audit: {claude_dir}")
    for index, hours in enumerate(windows):
        if index:
            print("=" * 96)
        print_window(claude_dir, hours, now, args.limit)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
