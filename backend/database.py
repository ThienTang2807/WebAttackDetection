"""Lưu lịch sử phân tích bằng SQLite."""
import re
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

from soc.event_analysis import classify_alert

SCHEMA = """
CREATE TABLE IF NOT EXISTS analysis_history (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    payload    TEXT NOT NULL,
    label      TEXT NOT NULL CHECK (label IN ('Benign','SQLi','XSS')),
    confidence REAL
)
"""
SOC_COLUMNS = ("request_id", "session_id", "status", "priority",
               "alert_status")
# Trạng thái đích -> các trạng thái được phép chuyển từ đó
TRANSITIONS = {"reviewed": ("open",), "resolved": ("open", "reviewed")}
# Che giá trị nhạy cảm trước khi lưu (dạng key=value)
SECRET = re.compile(
    r"(?i)\b(password|passwd|pwd|token|access_token|session(?:id)?|"
    r"cookie|api_?key)=([^&\s]+)")


def _connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=5)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(path: str) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with closing(_connect(path)) as conn, conn:
        conn.execute(SCHEMA)
        # Nâng cấp database cũ: thêm cột còn thiếu, giữ nguyên dữ liệu
        existing = {row["name"] for row in conn.execute(
            "PRAGMA table_info(analysis_history)")}
        for column in SOC_COLUMNS:
            if column not in existing:
                conn.execute(
                    f"ALTER TABLE analysis_history ADD COLUMN {column} TEXT")


def redact(text: str) -> str:
    return SECRET.sub(r"\1=[REDACTED]", text)


def save(path: str, payload: str, label: str,
         confidence: float | None, *, request_id: str = "",
         session_id: str = "", status: str = "completed") -> int:
    """Lưu một sự kiện kèm metadata SOC và trả về event_id."""
    decision = classify_alert(label, confidence)
    with closing(_connect(path)) as conn, conn:
        cursor = conn.execute(
            "INSERT INTO analysis_history (payload, label, confidence, "
            "request_id, session_id, status, priority, alert_status) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (redact(payload), label, confidence, request_id, session_id,
             status, decision["priority"], decision["alert_status"]))
        return cursor.lastrowid


def history(path: str, limit: int = 100) -> list[dict[str, Any]]:
    with closing(_connect(path)) as conn:
        rows = [dict(row) for row in conn.execute(
            "SELECT * FROM analysis_history ORDER BY id DESC LIMIT ?",
            (limit,))]
    for row in rows:  # bản ghi cũ chưa có trường SOC
        if row["priority"] is None or row["alert_status"] is None:
            decision = classify_alert(row["label"], row["confidence"])
            row["priority"] = row["priority"] or decision["priority"]
            row["alert_status"] = (row["alert_status"]
                                   or decision["alert_status"])
    return rows


def update_alert_status(path: str, event_id: int, new_status: str) -> bool:
    """Chuyển trạng thái cảnh báo; False nếu không hợp lệ."""
    allowed = TRANSITIONS.get(new_status)
    if not allowed:
        return False
    marks = ", ".join("?" * len(allowed))
    with closing(_connect(path)) as conn, conn:
        cursor = conn.execute(
            "UPDATE analysis_history SET alert_status = ? WHERE id = ? "
            "AND label != 'Benign' "
            f"AND COALESCE(alert_status, 'open') IN ({marks})",
            (new_status, event_id, *allowed))
        return cursor.rowcount == 1


def stats(path: str) -> dict[str, int]:
    result = {"Benign": 0, "SQLi": 0, "XSS": 0}
    with closing(_connect(path)) as conn:
        for row in conn.execute(
                "SELECT label, COUNT(*) n FROM analysis_history "
                "GROUP BY label"):
            result[row["label"]] = row["n"]
    return result
