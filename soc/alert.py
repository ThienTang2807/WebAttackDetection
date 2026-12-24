"""Phát cảnh báo có cấu trúc khi mô hình dự đoán SQLi hoặc XSS."""
import json
import logging

from soc.event_analysis import classify_alert

logger = logging.getLogger(__name__)


def send_alert(payload: str, label: str, confidence: float | None,
               event_id: int | None = None, request_id: str = "",
               session_id: str = "") -> dict | None:
    """Ghi cảnh báo metadata-only; không đưa payload vào app log."""
    del payload  # Bản đã che nằm trong SQLite, raw payload không đi vào alert.
    decision = classify_alert(label, confidence)
    if not decision["should_alert"]:
        return None
    alert = {
        "event_id": event_id,
        "request_id": request_id,
        "session_id": session_id,
        "label": label,
        "confidence": confidence,
        "priority": decision["priority"],
        "status": decision["alert_status"],
        "queue_reason": decision["queue_reason"],
    }
    logger.warning("SOC_ALERT %s", json.dumps(alert, ensure_ascii=False,
                                               separators=(",", ":")))
    return alert
