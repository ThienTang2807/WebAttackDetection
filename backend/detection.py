"""Nối backend với model (Bảo Quốc) và module SOC (Trung Kiên).

Hợp đồng đề xuất:
  machine_learning/predict.py: predict(payload: str)
      -> {"label": "Benign"|"SQLi"|"XSS", "confidence": float 0..1 | None}
      (tự gọi preprocessing của Văn Khánh bên trong)
  soc/alert.py: send_alert(payload: str, label: str, confidence) -> None
"""
import importlib
import logging
from typing import Any, Callable

logger = logging.getLogger(__name__)
LABELS = {"Benign", "SQLi", "XSS"}


class ModelUnavailable(RuntimeError):
    """Model chưa sẵn sàng hoặc trả kết quả sai định dạng."""


def _load(module: str, name: str) -> Callable[..., Any] | None:
    try:
        return getattr(importlib.import_module(module), name, None)
    except Exception:  # module của thành viên khác có thể đang lỗi
        logger.exception("Không nạp được %s", module)
        return None


def analyze(payload: str) -> dict[str, Any]:
    predict = _load("machine_learning.predict", "predict")
    if predict is None:
        raise ModelUnavailable("Model chưa được tích hợp.")
    try:
        result = predict(payload)
        label = result["label"]
        confidence = result.get("confidence")
        if confidence is not None:
            confidence = float(confidence)
            if not 0 <= confidence <= 1:
                raise ValueError("confidence ngoài khoảng 0..1")
        if label not in LABELS:
            raise ValueError("nhãn không hợp lệ")
    except Exception as exc:
        logger.exception("Lỗi dự đoán")
        raise ModelUnavailable("Model không xử lý được đầu vào.") from exc
    return {"label": label, "confidence": confidence}


def alert(payload: str, label: str, confidence: float | None,
          event_id: int | None = None, request_id: str = "",
          session_id: str = "") -> None:
    """Gửi cảnh báo; lỗi SOC không được làm hỏng kết quả phân tích."""
    send = _load("soc.alert", "send_alert")
    if send is None or label == "Benign":
        return
    try:
        send(payload, label, confidence, event_id=event_id,
             request_id=request_id, session_id=session_id)
    except Exception:
        logger.exception("Lỗi gửi cảnh báo")
