#!/usr/bin/env python3
"""One authorization request for all pending write-type tests on a target.

Why: a write test needs authorization first, and nothing collected the pending
ones, so they were skipped one by one without a decision and write verbs ended up
almost untested. This tool lists every surface that
accepts a state change and has no write-verb depth record, plus the write actions
the unattended loop deferred, so the operator decides once.

Read-only. It sends nothing and authorizes nothing: the output is a request.

Usage: automation/uvrun python3 automation/write_test_plan.py <target> [--json]
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import asg  # noqa: E402
import asg_depth  # noqa: E402

WRITE_LABEL = re.compile(r"^\s*(POST|PUT|PATCH|DELETE)\b", re.I)
WRITE_TYPES = {
    "upload-form": "上傳自有的無害檔案，再讀回確認儲存與解譯行為",
    "import-endpoint": "匯入自有的小型測試檔，確認解析與物件歸屬檢查",
    "admin-function": "以低權限身分呼叫管理功能，對象限自有測試資源",
    "config-field": "修改自有租戶的設定欄位，再還原",
    "integration-config": "新增指向自有接收端的整合設定，再刪除",
    "webhook-config": "新增指向自有接收端的 webhook，再刪除",
    "form-field": "以自有帳號送出表單，確認伺服器端驗證",
    "stored-field": "寫入自有資源的欄位，再讀回確認輸出編碼",
}
DESTRUCTIVE = re.compile(r"^\s*DELETE\b|delete|remove|destroy|purge|reset|revoke", re.I)


def plan(target: str) -> dict:
    rows = []
    for surface in asg_depth.view(target)["surfaces"]:
        if surface["write_verb_tested"] or surface["state"] == "blocked":
            continue
        label, node_type = surface["surface"], surface["node_type"]
        verb = WRITE_LABEL.match(label)
        if not verb and node_type not in WRITE_TYPES:
            continue
        rows.append({
            "surface": label, "node_type": node_type, "state": surface["state"],
            "verb": verb.group(1).upper() if verb else "POST/PUT",
            "test": WRITE_TYPES.get(node_type, "以自有帳號對自有資源執行這個寫入操作，再讀回確認授權檢查"),
            "risk": "service_impact" if DESTRUCTIVE.search(label) else "writes",
        })
    rows.sort(key=lambda r: (r["risk"] != "writes", r["state"] != "untested", r["surface"]))
    deferred = [{"hyp_id": q.get("hyp_id"), "risk": q.get("risk"), "action": q.get("action"),
                 "surface": q.get("surface")} for q in asg.needs_human_go_queue(target)]
    return {"target": target, "write_surfaces": rows, "deferred_actions": deferred,
            "counts": {"write_surfaces": len(rows),
                       "service_impact": sum(1 for r in rows if r["risk"] == "service_impact"),
                       "deferred_actions": len(deferred)}}


def render(data: dict) -> str:
    counts = data["counts"]
    out = [f"# 寫入類測試授權請求 — {data['target']}", "",
           f"待決定：{counts['write_surfaces']} 個可寫入的面沒有寫入動詞的測試紀錄"
           f"（其中 {counts['service_impact']} 個可能影響服務或刪除資料），"
           f"另有 {counts['deferred_actions']} 個自動流程延後的寫入動作。", "",
           "請對每一組回覆：核准／只在 sandbox-replay 重現／不測。未回覆的項目維持不測。", ""]
    for risk, title in (("writes", "## A. 一般寫入（自有帳號、自有資源，可還原）"),
                        ("service_impact", "## B. 可能影響服務或刪除資料（預設不測，需逐項核准）")):
        group = [r for r in data["write_surfaces"] if r["risk"] == risk]
        if not group:
            continue
        out += [title, "", "| # | 面 | 型別 | 動詞 | 測試內容 | 目前狀態 |", "|---|---|---|---|---|---|"]
        out += [f"| {i} | {r['surface']} | {r['node_type'] or '—'} | {r['verb']} | {r['test']} | {r['state']} |"
                for i, r in enumerate(group, 1)]
        out.append("")
    if data["deferred_actions"]:
        out += ["## C. 自動流程延後的動作", "", "| 假設 | 風險 | 動作 | 面 |", "|---|---|---|---|"]
        out += [f"| {d['hyp_id']} | {d['risk']} | {d['action']} | {d['surface'] or '—'} |"
                for d in data["deferred_actions"]]
        out.append("")
    out += ["## 核准後的執行規則", "",
            "1. 只用自有帳號與自有資源；每個寫入都留還原步驟（engagement 另記 Cleanup Ledger）。",
            "2. 出口照 SCOPE：有 `registered_ip` 的 program 只走註冊出口。",
            "3. 指令前綴 `BB_RISK=writes`（B 組用 `BB_RISK=service_impact`），由 `curl_gate.sh` 記錄。",
            f"4. 每個面測完用 `asg.py record-depth {data['target']} '<面>' --verbs <動詞> --identities <身分>` 記錄，陰性也記。",
            "5. 不能碰客戶系統的項目改派 `sandbox-replay`，在本機隔離環境重現。"]
    return "\n".join(out)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    data = plan(args.target)
    print(json.dumps(data, ensure_ascii=False, indent=2) if args.json else render(data))
    return 0


if __name__ == "__main__":
    sys.exit(main())
