"""Cầu nối giữa backend, Hybrid Engine và module SOC."""
import logging
from typing import Any

from engine import hybrid
from soc.alert import send_alert

logger = logging.getLogger(__name__)


class ModelUnavailable(RuntimeError):
    """Model chưa sẵn sàng hoặc không xử lý được đầu vào."""


def analyze(payload: str) -> dict[str, Any]:
    try:
        return hybrid.analyze(payload)
    except Exception as exc:
        logger.exception("Lỗi phân tích")
        raise ModelUnavailable("Model không xử lý được đầu vào.") from exc


def alert(payload: str, label: str, confidence: float | None,
          event_id: int | None = None, request_id: str = "", session_id: str = "") -> None:
    """Gửi cảnh báo; lỗi SOC không được làm hỏng kết quả phân tích."""
    if label == "Benign":
        return
    try:
        send_alert(payload, label, confidence, event_id=event_id,
                   request_id=request_id, session_id=session_id)
    except Exception:
        logger.exception("Lỗi gửi cảnh báo")
