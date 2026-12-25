"""Quy tắc ưu tiên SOC và thống kê lịch sử sự kiện."""
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any, Iterable

LABELS = {"Benign", "SQLi", "XSS"}


def classify_alert(label: str, confidence: float | None) -> dict[str, Any]:
    """Map nhãn mô hình thành mức ưu tiên xử lý, không phải mức thiệt hại."""
    if label not in LABELS:
        raise ValueError("Nhãn không hợp lệ.")
    if confidence is not None and not 0 <= float(confidence) <= 1:
        raise ValueError("Confidence phải nằm trong khoảng 0..1.")
    if label == "Benign":
        return {"should_alert": False, "priority": "INFO",
                "alert_status": "not_applicable",
                "queue_reason": "Mô hình phân loại Benign."}
    if confidence is None or float(confidence) < 0.60:
        priority = "REVIEW"
        reason = "Nhãn tấn công có confidence thấp hoặc không có confidence."
    elif float(confidence) >= 0.85:
        priority = "HIGH"
        reason = "Nhãn tấn công có confidence từ 0.85."
    else:
        priority = "NORMAL"
        reason = "Nhãn tấn công có confidence từ 0.60 đến dưới 0.85."
    return {"should_alert": True, "priority": priority,
            "alert_status": "open", "queue_reason": reason}


def summarize_events(events: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Summarize stored events and derive missing initial SOC fields."""
    rows = list(events)
    labels = Counter(row.get("label", "") for row in rows)
    priorities: Counter[str] = Counter()
    states: Counter[str] = Counter()
    by_day: dict[str, Counter[str]] = defaultdict(Counter)
    for row in rows:
        # The current database schema stores label/confidence but may not yet
        # store SOC fields. Derive their initial values when absent, while
        # preserving persisted workflow values when the extended schema exists.
        decision = classify_alert(row.get("label", ""), row.get("confidence"))
        priorities[row.get("priority", decision["priority"])] += 1
        states[row.get("alert_status", decision["alert_status"])] += 1
        raw = str(row.get("created_at", ""))
        try:
            stamp = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            day = stamp.astimezone(timezone.utc).date().isoformat()
        except (ValueError, TypeError):
            continue
        by_day[day][row.get("label", "")] += 1
    return {
        "total": len(rows),
        "labels": {name: labels[name] for name in ("Benign", "SQLi", "XSS")},
        "priorities": {name: priorities[name]
                       for name in ("HIGH", "NORMAL", "REVIEW", "INFO")},
        "alert_statuses": {name: states[name]
                           for name in ("open", "reviewed", "resolved",
                                        "not_applicable")},
        "daily": [{"date": day, "Benign": counts["Benign"],
                   "SQLi": counts["SQLi"], "XSS": counts["XSS"],
                   "total": sum(counts.values())}
                  for day, counts in sorted(by_day.items())[-14:]],
    }


def analyze_history(database_path: str) -> dict[str, Any]:
    """Load all stored events and return a dashboard-ready summary."""
    from backend.database import history
    # backend.database.history currently requires an integer LIMIT. The largest
    # signed SQLite integer effectively returns every stored row.
    return summarize_events(history(database_path, limit=(1 << 63) - 1))
