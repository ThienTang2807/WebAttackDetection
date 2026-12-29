"""Risk score 0-100. Đây là HEURISTIC minh bạch cho SOC triage, không phải xác suất."""
from __future__ import annotations

DESTRUCTIVE = {"Stacked Queries", "File Access (INTO OUTFILE/LOAD_FILE)", "Cookie Theft"}
RULE_FLOOR = {"strong": 0.80, "weak": 0.35}


def score(p_attack: float | None, hits: list, depth: int) -> tuple[int, dict[str, float]]:
    """Trả về (điểm, bảng phân rã) để giảng viên/analyst kiểm tra được từng thành phần."""
    floor = max((RULE_FLOOR[h.rule.level] for h in hits), default=0.0)
    base = 85 * max(p_attack or 0.0, floor)
    suspicious = base >= 30
    parts = {
        "detection": round(base, 1),
        "obfuscation": float(min(depth * 5, 15)) if suspicious else 0.0,
        "impact": 10.0 if any(h.rule.technique in DESTRUCTIVE for h in hits) else 0.0,
        "corroboration": 5.0 if (p_attack or 0) >= 0.5 and floor >= 0.8 else 0.0,
    }
    return int(round(min(100.0, sum(parts.values())))), parts


def severity(risk: int) -> str:
    if risk >= 85:
        return "Critical"
    if risk >= 60:
        return "High"
    return "Medium" if risk >= 30 else "Low"
