"""Quy tắc ưu tiên SOC, giải thích hành động và thống kê sự kiện."""
import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any, Iterable

LABELS = ("Benign", "SQLi", "XSS", "CMDi", "PathTraversal", "SSTI", "XXE")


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
        "labels": {name: labels[name] for name in LABELS},
        "priorities": {name: priorities[name]
                       for name in ("HIGH", "NORMAL", "REVIEW", "INFO")},
        "alert_statuses": {name: states[name]
                           for name in ("open", "reviewed", "resolved",
                                        "false_positive", "not_applicable")},
        "daily": [{"date": day, **{name: counts[name] for name in LABELS},
                   "total": sum(counts.values())}
                  for day, counts in sorted(by_day.items())[-14:]],
    }


def explain_decision(event: dict[str, Any],
                     block_threshold: float | None = None) -> str:
    """Explain the stored WAF action without treating risk as probability."""
    action = event.get("action") or "Unknown"
    source = event.get("detection_source") or "unknown"
    # Ngưỡng chặn so với P(tấn công) = 1 - P(Benign). Bản ghi cũ chỉ có confidence,
    # khi đó chính là P(tấn công).
    probability = event.get("attack_probability")
    if probability is None:
        probability = event.get("confidence")
    score = event.get("risk_score")
    techniques = event.get("techniques") or []

    if isinstance(techniques, str):
        try:
            techniques = json.loads(techniques)
        except (TypeError, ValueError):
            techniques = []
    if action == "Blocked" and source == "rule":
        matched = ", ".join(techniques) if techniques else "rule của WAF"
        return f"Đã chặn vì khớp dấu hiệu rule: {matched}."
    if action == "Blocked" and source == "evasion_limit":
        return "Đã chặn vì payload vượt giới hạn giải mã/chuẩn hóa an toàn."
    if action == "Blocked" and source in ("hybrid", "ml"):
        return "Đã chặn theo hybrid policy vì rule mạnh hoặc model đạt ngưỡng chặn cùng dấu hiệu corroboration."
    if action == "Blocked":
        return "Đã chặn theo quyết định của bộ phát hiện; kiểm tra payload chuẩn hóa và log endpoint để xác nhận tác động."
    if action == "Monitored":
        known = isinstance(probability, (int, float)) and block_threshold is not None
        if known and probability >= block_threshold:
            reason = (f"Xác suất tấn công của model {probability:.4f} đã đạt ngưỡng chặn "
                      f"{block_threshold:.4f} nhưng thiếu dấu hiệu corroboration đủ mạnh.")
        elif known:
            reason = (f"Xác suất tấn công của model {probability:.4f} thấp hơn ngưỡng chặn "
                      f"{block_threshold:.4f}; tín hiệu đủ mức theo dõi nhưng chưa đủ điều kiện chặn.")
        else:
            reason = "Tín hiệu vượt ngưỡng theo dõi nhưng chưa đủ dữ liệu để xác định điều kiện chặn."
        if isinstance(score, (int, float)) and score >= 85:
            return (f"{reason} Điểm rủi ro {score}/100 tạo mức Critical, nhưng mức độ và hành động "
                    "được tính riêng; cần xác nhận chính sách với nhóm phụ trách WAF.")
        return reason
    if action == "Allowed":
        return "Không có đủ dấu hiệu để cảnh báo hoặc chặn request này."
    return "Chưa có dữ liệu giải thích cho hành động của sự kiện."


def correlate_alerts(events: Iterable[dict[str, Any]],
                     window_seconds: int = 300) -> list[dict[str, Any]]:
    """Group non-Benign alerts by reported source IP in fixed 5-minute windows.

    ``src_ip`` may be demo/user supplied, so grouping is only a triage aid and
    must never be used by itself as evidence for blocking or containment.
    """
    if window_seconds < 0:
        raise ValueError("window_seconds không được âm.")

    def parse_time(event: dict[str, Any]) -> datetime | None:
        try:
            value = datetime.fromisoformat(str(event.get("created_at", "")).replace("Z", "+00:00"))
            return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
        except (TypeError, ValueError):
            return None

    alerts = [dict(event) for event in events if event.get("label") != "Benign"]
    alerts.sort(key=lambda event: (parse_time(event) or datetime.min.replace(tzinfo=timezone.utc),
                                   int(event.get("id") or 0)))
    groups: list[dict[str, Any]] = []
    latest_by_ip: dict[str, dict[str, Any]] = {}
    for event in alerts:
        ip = event.get("src_ip") or event.get("peer_ip")
        stamp = parse_time(event)
        if not ip or stamp is None:
            groups.append({"ip": ip or "Không rõ", "ip_basis": "unknown",
                           "events": [event]})
            continue
        key = str(ip)
        group = latest_by_ip.get(key)
        if group is None or (stamp - group["_first"]).total_seconds() > window_seconds:
            group = {"ip": key,
                     "ip_basis": "src_ip" if event.get("src_ip") else "peer_ip",
                     "events": [], "_first": stamp}
            groups.append(group)
            latest_by_ip[key] = group
        group["events"].append(event)

    severity_order = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}
    result = []
    for group in groups:
        rows = group["events"]
        rows.sort(key=lambda event: (parse_time(event) or datetime.min.replace(tzinfo=timezone.utc),
                                     int(event.get("id") or 0)))
        first, last = rows[0], rows[-1]
        severity = max((event.get("severity") or "Low" for event in rows),
                       key=lambda value: severity_order.get(value, 0))
        result.append({
            "incident_id": f"INC-{min(int(event.get('id') or 0) for event in rows)}",
            "ip": group["ip"], "ip_basis": group["ip_basis"],
            "started_at": first.get("created_at"), "last_seen": last.get("created_at"),
            "count": len(rows), "severity": severity,
            "max_risk_score": max((event.get("risk_score") or 0 for event in rows), default=0),
            "labels": list(dict.fromkeys(event.get("label") for event in rows)),
            "event_ids": [event.get("id") for event in rows], "events": rows,
        })
    result.sort(key=lambda incident: incident.get("last_seen") or "", reverse=True)
    return result


def analyze_history(database_path: str) -> dict[str, Any]:
    """Load all stored events and return a dashboard-ready summary."""
    from backend.database import history
    # backend.database.history currently requires an integer LIMIT. The largest
    # signed SQLite integer effectively returns every stored row.
    return summarize_events(history(database_path, limit=(1 << 63) - 1))
