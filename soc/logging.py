"""Lớp ghi sự kiện SOC dựa trên lịch sử SQLite hiện có của ứng dụng."""
import logging as std_logging
from typing import Any

from backend import database
from soc.event_analysis import classify_alert

logger = std_logging.getLogger(__name__)


def record_analysis(database_path: str, payload: str, label: str,
                    confidence: float | None, request_id: str,
                    session_id: str,
                    meta: dict[str, Any] | None = None) -> dict[str, Any]:
    """Save the event and return its ID without logging the payload."""
    decision = classify_alert(label, confidence)
    event_id = database.save(
        database_path, payload, label, confidence,
        request_id=request_id, session_id=session_id, meta=meta)
    logger.info(
        "SOC_EVENT request_id=%s session_id=%s label=%s priority=%s "
        "status=completed",
        request_id, session_id, label, decision["priority"])
    return {"event_id": event_id, **decision}


def update_alert(database_path: str, event_id: int,
                 new_status: str, analyst: str | None = None) -> bool:
    """Update alert state when the backend exposes the required API."""
    updater = getattr(database, "update_alert_status", None)
    if not callable(updater):
        logger.warning(
            "SOC_ALERT_STATUS_UNAVAILABLE event_id=%s; "
            "backend.update_alert_status is not implemented",
            event_id)
        return False
    extra = (analyst,) if analyst else ()
    changed = updater(database_path, event_id, new_status, *extra)
    if changed:
        logger.info("SOC_ALERT_STATUS id=%s status=%s", event_id, new_status)
    return changed
