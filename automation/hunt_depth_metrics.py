#!/usr/bin/env python3
"""Hunting-depth metrics from local Claude Code session transcripts.

The ledger measures bookkeeping (surfaces recorded, findings filed). It does not
measure how hard a surface was tested, so only bookkeeping gets optimised. This
tool reads the session transcripts on this machine and reports the depth side:
requests per path, write verbs, authenticated share, payload classes, skill
loads, specialist dispatch, and gate overrides.

Read-only. Prints counts only: no command text, URL path, header or host name.
Limits: requests are parsed from `curl` in Bash commands and from HTTP MCP tools
with a regular expression, so every number is an estimate; a header passed in a
shell variable is not seen as authenticated; OpenCode and Codex sessions are not
read.

Usage:
  automation/uvrun python3 automation/hunt_depth_metrics.py [--days 30] [--json]
      [--project-dir <dir under ~/.claude/projects>]...
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import json
import os
import re
import statistics
import sys
from pathlib import Path
from urllib.parse import urlparse

VAULT_ROOT = Path(__file__).resolve().parents[1]
PROJECTS = Path.home() / ".claude" / "projects"

NOISE = re.compile(
    r"localhost|127\.0\.0\.1|0\.0\.0\.0|github|pypi|anthropic|googleapis|npmjs|example\.(com|org)"
    r"|ifconfig|ipinfo|icanhazip|nvd\.nist|cve\.org|hackerone|bugcrowd|claude\.|astral|docker"
    r"|crates|golang|mitre|\$\{?\w+")
PAYLOADS = {
    "sqli": r"(?i)union[\s+%20/*]+select|'\s*or\s*'?1|sleep\(\d|%27|waitfor delay|pg_sleep|' *--",
    "xss": r"(?i)<script|onerror=|alert\(|%3cscript|<svg|javascript:",
    "path-traversal": r"\.\./|%2e%2e|\.\.%2f",
    "ssti": r"\{\{.*\}\}|\$\{\d+\*\d+\}|<%=",
    "command-injection": r"(?i);\s*(id|whoami|sleep|cat /etc)|\|\s*(id|whoami)\b|`(id|whoami)`|\$\((id|whoami|sleep)",
    "xxe": r"(?i)<!ENTITY|<!DOCTYPE[^>]*\[",
    "deserialization": r'rO0AB|O:\d+:"|aced0005|__proto__|!!python',
    "nosql": r"\$ne|\$gt|\$regex|\[\$",
    "ssrf": r"(?i)169\.254\.169\.254|metadata\.google|gopher://",
}
OVERRIDES = ("BB_ALLOW_TMP", "BB_ALLOW_SHELL_WRITE", "BB_ALLOW_LIVE", "BB_RISK=",
             "BB_SKIP_COVERAGE_GATE", "BB_INLINE_SCAN_OK", "--no-verify")
DEPTH_SKILLS = ("bb-surface-mapping", "bb-web-vuln-scan", "bb-idor-coverage",
                "bb-attack-chain-review", "bb-exploit-chain")
DEPTH_AGENTS = ("attack-chain-deep-dive", "web-hunter", "pre-recon", "probe-runner",
                "endpoint-interest-scorer", "cvss-adversary", "report-writer")
DEPTH_SCRIPTS = ("technique_pack", "class_coverage", "capability_view", "next_work", "kb_search")
CURL_SPLIT = re.compile(r"(?:(?<=\s)|^|[;&|('\"])(?=(?:bb-)?curl\s)")


def project_slug(path: Path) -> str:
    return re.sub(r"[^A-Za-z0-9]", "-", str(path))


def default_dirs() -> list[Path]:
    # Sessions start in the vault or in its parent directory; both hold hunting work.
    return [PROJECTS / project_slug(p) for p in (VAULT_ROOT, VAULT_ROOT.parent)]


def tool_calls(dirs: list[Path], since: str):
    seen: set[str] = set()
    for base in dirs:
        if not base.is_dir():
            continue
        for path in base.rglob("*.jsonl"):
            try:
                handle = path.open(errors="replace")
            except OSError:
                continue
            with handle:
                for line in handle:
                    if '"tool_use"' not in line:
                        continue
                    try:
                        row = json.loads(line)
                    except ValueError:
                        continue
                    if str(row.get("timestamp", ""))[:10] < since:
                        continue
                    content = (row.get("message") or {}).get("content")
                    if not isinstance(content, list):
                        continue
                    for block in content:
                        if not isinstance(block, dict) or block.get("type") != "tool_use":
                            continue
                        if block.get("id") in seen:
                            continue
                        seen.add(block.get("id"))
                        yield row.get("sessionId"), block.get("name") or "", block.get("input") or {}


def curl_requests(command: str):
    for part in CURL_SPLIT.split(command):
        if not re.match(r"(?:bb-)?curl\s", part):
            continue
        url = re.search(r"https?://[^\s'\"\\)]+", part)
        if not url or NOISE.search(url.group(0)[:80]):
            continue
        explicit = re.search(r"(?:-X\s*|--request[ =])[\"']?([A-Z]+)", part)
        if explicit:
            method = explicit.group(1)
        elif re.search(r"\s-[a-zA-Z]*I\b", part):
            method = "HEAD"
        elif re.search(r"\s(-d|--data\S*|--json|-F|--form)\b", part):
            method = "POST"
        else:
            method = "GET"
        auth = bool(re.search(
            r"(?i)-H\s*[\"']?(cookie|authorization|x-api-key|x-auth\S*)\s*:|\s-b\s|\s-u\s|--cookie", part))
        parsed = urlparse(url.group(0))
        yield parsed.netloc, parsed.path or "/", method, auth, part


def collect(dirs: list[Path], days: int) -> dict:
    since = (dt.date.today() - dt.timedelta(days=days)).isoformat()
    tools: collections.Counter = collections.Counter()
    skills: collections.Counter = collections.Counter()
    skill_via: collections.Counter = collections.Counter()
    agents: collections.Counter = collections.Counter()
    overrides: collections.Counter = collections.Counter()
    scripts: collections.Counter = collections.Counter()
    payloads: collections.Counter = collections.Counter()
    methods: collections.Counter = collections.Counter()
    paths: collections.Counter = collections.Counter()
    hosts: set[str] = set()
    sessions: set[str] = set()
    requests = authed = 0

    def add_request(host, path, method, auth, text):
        nonlocal requests, authed
        requests += 1
        authed += bool(auth)
        methods[method] += 1
        hosts.add(host)
        paths[(host, path)] += 1
        for name, pattern in PAYLOADS.items():
            if re.search(pattern, text):
                payloads[name] += 1

    for session, name, data in tool_calls(dirs, since):
        sessions.add(session)
        tools[name] += 1
        if name == "Skill":
            skills[str(data.get("skill"))] += 1
            skill_via["skill"] += 1
        elif name == "Read":
            match = re.search(r"/skills/([^/]+)/SKILL\.md$", str(data.get("file_path") or ""))
            if match:
                skills[match.group(1)] += 1
                skill_via["read"] += 1
        elif name == "Agent":
            agents[str(data.get("subagent_type") or "(default)")] += 1
        elif name == "Bash":
            command = str(data.get("command") or "")
            for key in OVERRIDES:
                if key in command:
                    overrides[key.rstrip("=")] += 1
            for script in re.findall(r"automation/(\w+)\.(?:py|sh)", command):
                scripts[script] += 1
            if "curl" in command:
                for request in curl_requests(command):
                    add_request(*request)
        elif "http_send" in name or name.endswith("curl_probe"):
            url = str(data.get("url") or data.get("target") or "")
            if url.startswith("http"):
                parsed = urlparse(url)
                text = json.dumps(data, ensure_ascii=False)
                add_request(parsed.netloc, parsed.path or "/", str(data.get("method") or "GET").upper(),
                            bool(re.search(r"(?i)cookie|authorization", text)), text)

    per_path = list(paths.values())
    writes = sum(methods[m] for m in ("PUT", "PATCH", "DELETE"))
    edits = tools["Edit"] + tools["Write"]
    all_skills = {p.parent.name for p in (VAULT_ROOT / ".claude" / "skills").rglob("SKILL.md")}
    return {
        "window_days": days, "since": since,
        "sessions": len(sessions), "tool_calls": sum(tools.values()),
        "requests": requests, "hosts": len(hosts), "paths": len(paths),
        "requests_per_path_median": statistics.median(per_path) if per_path else 0,
        "paths_requested_once_pct": round(100 * sum(1 for n in per_path if n == 1) / len(per_path), 1) if per_path else 0,
        "paths_requested_10_plus": sum(1 for n in per_path if n >= 10),
        "methods": dict(methods.most_common()),
        "write_verb_pct": round(100 * writes / requests, 2) if requests else 0,
        "authenticated_pct": round(100 * authed / requests, 1) if requests else 0,
        "payload_classes": {name: payloads[name] for name in PAYLOADS},
        "payload_classes_zero": sorted(name for name in PAYLOADS if not payloads[name]),
        "skills_defined": len(all_skills),
        "skills_loaded_distinct": len(set(skills) & all_skills),
        "skill_loads": dict(skill_via),
        "depth_skill_loads": {name: skills[name] for name in DEPTH_SKILLS},
        "agent_dispatch_total": sum(agents.values()),
        "depth_agent_dispatch": {name: agents[name] for name in DEPTH_AGENTS},
        "depth_script_runs": {name: scripts[name] for name in DEPTH_SCRIPTS},
        "edits_and_writes": edits,
        "edits_per_request": round(edits / requests, 2) if requests else None,
        "gate_overrides": dict(overrides.most_common()),
    }


def render(m: dict) -> str:
    def line(label, value):
        return f"  {label:<28} {value}"
    out = [f"=== 挖洞深度指標（近 {m['window_days']} 天，自 {m['since']}）===",
           line("sessions／工具呼叫", f"{m['sessions']}／{m['tool_calls']}"),
           line("HTTP 請求（估計）", f"{m['requests']}　host {m['hosts']}　路徑 {m['paths']}"),
           line("每路徑請求中位數", m["requests_per_path_median"]),
           line("只打 1 次的路徑", f"{m['paths_requested_once_pct']}%"),
           line("打 ≥10 次的路徑", m["paths_requested_10_plus"]),
           line("寫入動詞（PUT/PATCH/DELETE）", f"{m['write_verb_pct']}%"),
           line("帶認證的請求", f"{m['authenticated_pct']}%（下限估計）"),
           line("payload 類別筆數", "、".join(f"{k} {v}" for k, v in m["payload_classes"].items())),
           line("從未出現的 payload 類別", "、".join(m["payload_classes_zero"]) or "無"),
           line("skill 載入種類", f"{m['skills_loaded_distinct']}/{m['skills_defined']}　{m['skill_loads']}"),
           line("深度 skill 載入", "、".join(f"{k} {v}" for k, v in m["depth_skill_loads"].items())),
           line("專用角色派工", "、".join(f"{k} {v}" for k, v in m["depth_agent_dispatch"].items())
                + f"（派工總數 {m['agent_dispatch_total']}）"),
           line("深度腳本執行", "、".join(f"{k} {v}" for k, v in m["depth_script_runs"].items())),
           line("寫檔／請求", f"{m['edits_and_writes']}／{m['requests']}"
                + (f"（{m['edits_per_request']} 倍）" if m["edits_per_request"] is not None else "")),
           line("閘覆寫", "、".join(f"{k} {v}" for k, v in m["gate_overrides"].items()) or "無"),
           "  註：請求數由 curl 與 HTTP MCP 工具以正則估計；不含 OpenCode／Codex session。"]
    return "\n".join(out)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--days", type=int, default=30)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--project-dir", action="append", default=[],
                    help="directory name under ~/.claude/projects (repeatable)")
    args = ap.parse_args()
    dirs = [PROJECTS / d for d in args.project_dir] or default_dirs()
    metrics = collect(dirs, args.days)
    print(json.dumps(metrics, ensure_ascii=False, indent=2) if args.json else render(metrics))
    return 0


if __name__ == "__main__":
    sys.exit(main())
