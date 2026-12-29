"""SOC unit and SQLite integration tests for the current backend contract."""
import logging
import sqlite3
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import create_app  # noqa: E402
from backend import database, detection  # noqa: E402
from soc.alert import send_alert  # noqa: E402
from soc.event_analysis import (analyze_history, classify_alert, correlate_alerts,
                                explain_decision, summarize_events)  # noqa: E402
from soc.logging import record_analysis, update_alert  # noqa: E402


@pytest.fixture
def database_path(tmp_path):
    path = str(tmp_path / "soc.db")
    database.init_db(path)
    return path


@pytest.mark.parametrize(
    "label,confidence,priority,alert_status,should_alert",
    [
        ("Benign", 0.99, "INFO", "not_applicable", False),
        ("SQLi", None, "REVIEW", "open", True),
        ("SQLi", 0.60, "NORMAL", "open", True),
        ("XSS", 0.85, "HIGH", "open", True),
    ],
)
def test_classify_alert(label, confidence, priority, alert_status, should_alert):
    decision = classify_alert(label, confidence)
    assert decision["priority"] == priority
    assert decision["alert_status"] == alert_status
    assert decision["should_alert"] is should_alert


@pytest.mark.parametrize(
    "label,confidence",
    [("Unknown", 0.5), ("XSS", -0.01), ("SQLi", 1.01)],
)
def test_classify_alert_rejects_invalid_values(label, confidence):
    with pytest.raises(ValueError):
        classify_alert(label, confidence)


def test_record_analysis_uses_current_database_api_and_redacts(
    database_path, caplog
):
    raw_payload = "q=test&password=do-not-log-this"
    caplog.set_level(logging.INFO, logger="soc.logging")

    result = record_analysis(
        database_path, raw_payload, "SQLi", 0.90,
        request_id="request-1", session_id="session-1")

    row = database.history(database_path, limit=1)[0]
    assert result["event_id"] == row["id"]
    assert row["request_id"] == "request-1"
    assert row["session_id"] == "session-1"
    assert row["status"] == "completed"
    assert row["priority"] == "HIGH"
    assert row["alert_status"] == "open"
    assert result["priority"] == "HIGH"
    assert row["label"] == "SQLi"
    assert "password=[REDACTED]" in row["payload"]
    assert "do-not-log-this" not in caplog.text
    assert "request-1" in caplog.text
    assert "session-1" in caplog.text


def test_send_alert_logs_metadata_without_payload(caplog):
    raw_payload = "<script>secret-marker</script>"
    caplog.set_level(logging.WARNING, logger="soc.alert")

    alert = send_alert(
        raw_payload, "XSS", 0.90, event_id=None,
        request_id="request-2", session_id="session-2")

    assert alert is not None
    assert alert["priority"] == "HIGH"
    assert "request-2" in caplog.text
    assert "session-2" in caplog.text
    assert "secret-marker" not in caplog.text


def test_send_alert_skips_benign_events(caplog):
    caplog.set_level(logging.WARNING, logger="soc.alert")
    assert send_alert("ordinary input", "Benign", 0.99) is None
    assert "SOC_ALERT" not in caplog.text


def test_summarize_events_derives_legacy_soc_fields():
    summary = summarize_events([
        {"label": "Benign", "confidence": 0.99,
         "created_at": "2026-01-02T12:00:00Z"},
        {"label": "SQLi", "confidence": 0.90,
         "created_at": "2026-01-02T13:00:00Z"},
        {"label": "XSS", "confidence": 0.60,
         "created_at": "2026-01-03T00:00:00Z"},
    ])

    assert summary["total"] == 3
    assert summary["labels"] == {"Benign": 1, "SQLi": 1, "XSS": 1, "CMDi": 0,
                                 "PathTraversal": 0, "SSTI": 0, "XXE": 0}
    assert summary["priorities"] == {
        "HIGH": 1, "NORMAL": 1, "REVIEW": 0, "INFO": 1}
    assert summary["alert_statuses"] == {
        "open": 2, "reviewed": 0, "resolved": 0,
        "false_positive": 0, "not_applicable": 1}
    assert [day["date"] for day in summary["daily"]] == [
        "2026-01-02", "2026-01-03"]


def test_summarize_events_preserves_persisted_workflow_state():
    summary = summarize_events([
        {"label": "XSS", "confidence": 0.99, "priority": "NORMAL",
         "alert_status": "reviewed", "created_at": "2026-01-02T12:00:00Z"}
    ])

    assert summary["priorities"]["NORMAL"] == 1
    assert summary["priorities"]["HIGH"] == 0
    assert summary["alert_statuses"]["reviewed"] == 1


def test_analyze_history_reads_more_than_default_history_limit(database_path):
    with sqlite3.connect(database_path) as conn:
        conn.executemany(
            "INSERT INTO analysis_history (payload, label, confidence) "
            "VALUES (?, ?, ?)",
            [(f"row-{i}", "Benign", 0.99) for i in range(105)],
        )

    summary = analyze_history(database_path)
    assert summary["total"] == 105
    assert summary["labels"]["Benign"] == 105


def test_update_alert_returns_false_when_backend_api_is_missing(
    database_path, caplog, monkeypatch
):
    monkeypatch.delattr(database, "update_alert_status")
    caplog.set_level(logging.WARNING, logger="soc.logging")
    assert update_alert(database_path, event_id=5, new_status="reviewed") is False
    assert "SOC_ALERT_STATUS_UNAVAILABLE" in caplog.text


def test_update_alert_uses_backend_api_when_available(
    database_path, monkeypatch
):
    calls = []

    def updater(path, event_id, status):
        calls.append((path, event_id, status))
        return True

    monkeypatch.setattr(database, "update_alert_status", updater, raising=False)
    assert update_alert(database_path, event_id=7, new_status="reviewed") is True
    assert calls == [(database_path, 7, "reviewed")]


def test_alert_status_transitions(database_path):
    event_id = database.save(database_path, "x", "SQLi", 0.9)
    assert update_alert(database_path, event_id, "reviewed")
    assert update_alert(database_path, event_id, "resolved")
    assert not update_alert(database_path, event_id, "reviewed")
    benign = database.save(database_path, "y", "Benign", 0.9)
    assert not update_alert(database_path, benign, "resolved")


def test_correlate_alerts_uses_5_minute_window_and_source_ip():
    rows = [
        {"id": 1, "label": "SQLi", "created_at": "2026-01-02T12:00:00Z",
         "src_ip": "203.0.113.7", "risk_score": 70, "severity": "High"},
        {"id": 2, "label": "XSS", "created_at": "2026-01-02T12:04:59Z",
         "src_ip": "203.0.113.7", "risk_score": 90, "severity": "Critical"},
        {"id": 3, "label": "SQLi", "created_at": "2026-01-02T12:05:01Z",
         "src_ip": "203.0.113.7", "risk_score": 50, "severity": "Medium"},
        {"id": 4, "label": "Benign", "created_at": "2026-01-02T12:00:01Z",
         "src_ip": "203.0.113.7"},
    ]
    incidents = correlate_alerts(rows)
    assert [incident["event_ids"] for incident in incidents] == [[3], [1, 2]]
    assert incidents[1]["severity"] == "Critical"
    assert incidents[1]["ip_basis"] == "src_ip"

    high_confidence = explain_decision(
        {"action": "Monitored", "detection_source": "ml", "confidence": 1.0,
         "risk_score": 85, "techniques": []}, block_threshold=0.9649)
    assert "thiếu dấu hiệu corroboration" in high_confidence
    assert "Critical" in high_confidence
    below_threshold = explain_decision(
        {"action": "Monitored", "confidence": 0.9636, "risk_score": 87},
        block_threshold=0.9649)
    assert "thấp hơn ngưỡng chặn" in below_threshold


def test_old_database_is_migrated(tmp_path):
    path = str(tmp_path / "old.db")
    with sqlite3.connect(path) as conn:
        conn.execute(database.SCHEMA)
        conn.execute("INSERT INTO analysis_history (payload, label, "
                     "confidence) VALUES ('a', 'XSS', 0.9)")
    database.init_db(path)
    assert database.history(path)[0]["priority"] == "HIGH"
    assert database.update_alert_status(path, 1, "reviewed")


def test_route_stores_soc_metadata(tmp_path, monkeypatch):
    monkeypatch.setattr(detection, "analyze",
                        lambda p: {"label": "XSS", "confidence": 0.9})
    path = str(tmp_path / "app.db")
    client = create_app({"DATABASE": path, "AUTH_REQUIRED": False}).test_client()
    assert client.post("/api/analyze", json={"payload": "a"}).status_code == 200
    row = database.history(path)[0]
    assert row["request_id"] and row["session_id"]
    assert row["priority"] == "HIGH"
