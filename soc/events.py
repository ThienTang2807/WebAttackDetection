"""Chuẩn log SOC: JSON (kiểu ECS) và CEF. Escape đầy đủ để chống log injection."""
from __future__ import annotations

import ipaddress
import json
from datetime import datetime, timezone
from typing import Any

METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
CEF_SEVERITY = {"Low": 3, "Medium": 5, "High": 8, "Critical": 10}


def _clean(value: Any, limit: int) -> str:
    return "".join(c for c in str(value) if c.isprintable())[:limit]


def request_context(declared: Any, peer_ip: str, user_agent: str) -> dict[str, str]:
    """`declared` là ngữ cảnh client khai (IP giả lập...). Chỉ dùng để ghi log."""
    declared = declared if isinstance(declared, dict) else {}
    try:
        src_ip = str(ipaddress.ip_address(str(declared.get("src_ip", peer_ip))))
    except ValueError:
        src_ip = peer_ip
    method = str(declared.get("method", "POST")).upper()
    return {"src_ip": src_ip, "peer_ip": peer_ip,
            "user_agent": _clean(declared.get("user_agent", user_agent), 256),
            "http_method": method if method in METHODS else "OTHER",
            "endpoint": _clean(declared.get("endpoint", "/api/analyze"), 256)}


def to_json(event: dict[str, Any]) -> str:
    record = {"@timestamp": datetime.now(timezone.utc).isoformat(), "event.kind": "alert",
              "event.dataset": "ai_waf.detection", **event}
    return json.dumps(record, ensure_ascii=False, separators=(",", ":"))


def _header(value: Any) -> str:
    return str(value).replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _extension(value: Any) -> str:
    return (str(value).replace("\\", "\\\\").replace("=", "\\=")
            .replace("\r", "\\r").replace("\n", "\\n"))


def to_cef(row: dict[str, Any]) -> str:
    severity = CEF_SEVERITY.get(row.get("severity"), 0)
    header = "|".join(_header(v) for v in (
        "CEF:0", "VKU", "AI-WAF", "1.0", row.get("label"), f"{row.get('label')} detection", severity))
    fields = {"rt": row.get("created_at"), "src": row.get("src_ip"),
              "requestMethod": row.get("http_method"), "request": row.get("endpoint"),
              "requestClientApplication": row.get("user_agent"), "act": row.get("action"),
              "externalId": row.get("request_id"), "cn1Label": "riskScore", "cn1": row.get("risk_score"),
              "cs1Label": "techniques", "cs1": row.get("techniques")}
    return header + "|" + " ".join(f"{k}={_extension(v)}" for k, v in fields.items() if v is not None)
