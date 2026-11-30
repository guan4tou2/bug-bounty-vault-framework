#!/usr/bin/env python3
"""PostToolUse(Bash) hook: when an HTTP response shows a known signal, put the
first checks for that signal in front of the model at that moment.

Why: the technique knowledge lives in skills, and skills are loaded by a trigger
table that is easy to skip while requests are being sent. A response that says 403
or echoes a
parameter is the moment the check is cheapest, so the hint is delivered there
instead of waiting for someone to open the skill.

Advisory only: always exits 0 and never blocks. It adds context; it grants no
authorization and changes no scope. Each signal is hinted once per session so the
same advice does not fill the context.
"""
from __future__ import annotations

import json
import os
import re
import sys
import tempfile
from pathlib import Path
from urllib.parse import parse_qsl, urlparse

LOCAL = re.compile(r"localhost|127\.0\.0\.1|\[::1\]|0\.0\.0\.0")
URL = re.compile(r"https?://[^\s'\"\\)]+")
STATUS = re.compile(r"HTTP/[\d.]+\s+(\d{3})|(?:^|[\s:=])(?:status|http_code|code)[\"'=:\s]+(\d{3})\b", re.I | re.M)
SQL_ERROR = re.compile(
    r"SQL syntax|ORA-\d{5}|PG::|psycopg2|SQLSTATE\[|unterminated quoted string|"
    r"Microsoft OLE DB|sqlite3\.OperationalError|You have an error in your SQL", re.I)
STACK = re.compile(
    r"Traceback \(most recent call last\)|at [\w.$]+\([\w.]+\.java:\d+\)|"
    r"System\.\w+Exception|Fatal error: Uncaught|node_modules/|Whitelabel Error Page", re.I)

HINTS = {
    "forbidden": (
        "回應是 401/403。換面之前先試：\n"
        "1. 路徑正規化：`/x/.`、`//x`、`/x;/`、`/%2e/x`、結尾 `/` 或 `.json`\n"
        "2. 換 HTTP 方法；`X-HTTP-Method-Override`\n"
        "3. 路由標頭：`X-Original-URL`、`X-Rewrite-URL`、`X-Forwarded-For: 127.0.0.1`\n"
        "4. 同一端點的其他 API 版本（v1/v2/internal）與大小寫\n"
        "5. 換身分：已持有的每個 token／角色都帶一次\n"
        "被擋也要記：`asg.py add-surface … --blocked-by <cap>`，並用 record-depth 記測過的手法。"),
    "method": (
        "回應是 405。先查這個端點允許的方法（`Allow` 標頭、OPTIONS），"
        "並確認替代方法的操作語意與授權範圍；寫入類方法走 write_test_plan.py 的集中授權。"),
    "reflected": (
        "請求裡的參數值出現在回應內容。當下檢查（XSS 與模板注入）："
        "\n"
        "1. 回應的 Content-Type 與反射位置（HTML 內文／屬性／script／JSON）\n"
        "2. 送 `{{7*7}}`、`${7*7}`、`<%= 7*7 %>`：出現 49 代表模板求值\n"
        "3. 送 `\"'<>` 看哪些字元被編碼\n"
        "結果用 record-depth 記（--classes xss,ssti；陰性也記）。"),
    "sql-error": (
        "回應含資料庫錯誤訊息。當下檢查（SQL injection）：單引號與雙引號的差異、"
        "布林對照（`AND 1=1` 對 `AND 1=2`）、每個參數逐一測。先用讀取型 payload；"
        "時間延遲與堆疊查詢屬於 service-impact，先確認授權。結果用 record-depth --classes sqli 記。"),
    "server-error": (
        "回應是 5xx 或含 stack trace。當下檢查：是哪個輸入觸發、"
        "錯誤是否洩漏路徑／版本／SQL、同一輸入是否讓認證或授權檢查被跳過（fail-open）。"
        "記下觸發條件；5xx 持續出現時停手，依 bb-incident-response 處理。"),
}


def _seen_path(session: str) -> Path:
    return Path(tempfile.gettempdir()) / f"bb-response-reflex-{re.sub(r'[^A-Za-z0-9-]', '', session)[:40]}.json"


def signals(command: str, output: str) -> list[str]:
    """Signals present in one command/response pair, most specific first."""
    urls = [u for u in URL.findall(command) if not LOCAL.search(u)]
    if not urls or not output:
        return []
    found = []
    codes = {a or b for a, b in STATUS.findall(output)}
    if SQL_ERROR.search(output):
        found.append("sql-error")
    for url in urls:
        for _, value in parse_qsl(urlparse(url).query):
            if len(value) >= 6 and re.fullmatch(r"[A-Za-z0-9_-]+", value) and value in output:
                found.append("reflected")
                break
        if "reflected" in found:
            break
    if codes & {"401", "403"}:
        found.append("forbidden")
    if "405" in codes:
        found.append("method")
    if any(code.startswith("5") for code in codes) or STACK.search(output):
        found.append("server-error")
    return found


def main() -> int:
    try:
        event = json.loads(sys.stdin.read())
    except ValueError:
        return 0
    if event.get("tool_name") != "Bash" or os.environ.get("BB_NO_REFLEX") == "1":
        return 0
    command = str((event.get("tool_input") or {}).get("command") or "")
    if "curl" not in command and "httpx" not in command:
        return 0
    response = event.get("tool_response")
    if isinstance(response, dict):
        output = "\n".join(str(response.get(k) or "") for k in ("stdout", "stderr", "output"))
    else:
        output = str(response or "")
    found = signals(command, output[:200_000])
    if not found:
        return 0
    path = _seen_path(str(event.get("session_id") or "nosession"))
    try:
        seen = set(json.loads(path.read_text()))
    except (OSError, ValueError):
        seen = set()
    fresh = [name for name in found if name not in seen]
    if not fresh:
        return 0
    try:
        path.write_text(json.dumps(sorted(seen | set(fresh))))
    except OSError:
        pass
    text = "\n\n".join(HINTS[name] for name in fresh[:2])
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PostToolUse",
        "additionalContext": "[response-reflex · 提示，不是授權；每種訊號每個 session 只提示一次]\n" + text,
    }}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
