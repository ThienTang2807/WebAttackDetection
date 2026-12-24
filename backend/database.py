"""Lưu lịch sử phân tích bằng SQLite."""
import re
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS analysis_history (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    payload    TEXT NOT NULL,
    label      TEXT NOT NULL CHECK (label IN ('Benign','SQLi','XSS')),
    confidence REAL
)
"""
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


def redact(text: str) -> str:
    return SECRET.sub(r"\1=[REDACTED]", text)


def save(path: str, payload: str, label: str,
         confidence: float | None) -> None:
    with closing(_connect(path)) as conn, conn:
        conn.execute(
            "INSERT INTO analysis_history (payload, label, confidence) "
            "VALUES (?, ?, ?)", (redact(payload), label, confidence))


def history(path: str, limit: int = 100) -> list[dict[str, Any]]:
    with closing(_connect(path)) as conn:
        rows = conn.execute(
            "SELECT * FROM analysis_history ORDER BY id DESC LIMIT ?",
            (limit,))
        return [dict(row) for row in rows]


def stats(path: str) -> dict[str, int]:
    result = {"Benign": 0, "SQLi": 0, "XSS": 0}
    with closing(_connect(path)) as conn:
        for row in conn.execute(
                "SELECT label, COUNT(*) n FROM analysis_history "
                "GROUP BY label"):
            result[row["label"]] = row["n"]
    return result
