"""Lớp ghi sự kiện SOC dựa trên lịch sử SQLite hiện có của ứng dụng."""
import logging as std_logging
from typing import Any

from backend import database
from soc.event_analysis import classify_alert

logger = std_logging.getLogger(__name__)


def record_analysis(database_path: str, payload: str, label: str,
                    confidence: float | None, request_id: str,
                    session_id: str) -> dict[str, Any]:
    """Redact rồi lưu một sự kiện; không ghi payload thô vào log ứng dụng."""
    decision = classify_alert(label, confidence)
    event_id = database.save(
        database_path, payload, label, confidence,
        request_id=request_id, session_id=session_id,
        status="completed", priority=decision["priority"],
        alert_status=decision["alert_status"])
    logger.info("SOC_EVENT id=%s label=%s priority=%s status=completed",
                event_id, label, decision["priority"])
    return {"event_id": event_id, **decision}


def update_alert(database_path: str, event_id: int,
                 new_status: str) -> bool:
    """Record the supported alert workflow transition."""
    changed = database.update_alert_status(database_path, event_id, new_status)
    if changed:
        logger.info("SOC_ALERT_STATUS id=%s status=%s", event_id, new_status)
    return changed
