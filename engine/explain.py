"""XAI không phụ thuộc loại mô hình.

1. Token: occlusion (họ LIME) - xóa từng token / cụm 3 token, đo mức giảm P(attack).
2. Đặc trưng thủ công: thay từng đặc trưng bằng trung bình của mẫu Benign (ablation).
Mọi biến thể được dự đoán theo MỘT batch để giữ độ trễ thấp.
"""
from __future__ import annotations

import re

import numpy as np
from scipy import sparse

from preprocessing.feature_extraction import FEATURE_NAMES

_TOKEN = re.compile(r"</?\w+|\w+|[^\w\s]")
MAX_UNITS = 64
MIN_DROP = 0.02


def _attack_probability(model, probabilities: np.ndarray) -> np.ndarray:
    return 1.0 - probabilities[:, list(model.classes_).index("Benign")]


def _units(text: str) -> list[tuple[int, int]]:
    spans = [m.span() for m in _TOKEN.finditer(text)]
    step = max(1, -(-len(spans) // MAX_UNITS))  # payload dài: gộp token
    return [(spans[i][0], spans[min(i + step, len(spans)) - 1][1]) for i in range(0, len(spans), step)]


def token_attribution(model, text: str, top_k: int = 5) -> list[dict]:
    units = _units(text)
    if not units:
        return []
    windows = [(i, 1) for i in range(len(units))] + [(i, 3) for i in range(len(units) - 2)]
    variants = [text] + [text[:units[i][0]] + " " + text[units[i + n - 1][1]:] for i, n in windows]
    # Chuỗi rỗng sau khi xóa vẫn hợp lệ đối với pipeline.
    p = _attack_probability(model, model.predict_proba(variants))
    weights = np.zeros(len(units))
    for (i, n), prob in zip(windows, p[1:]):
        drop = max(0.0, p[0] - prob) / n
        weights[i:i + n] = np.maximum(weights[i:i + n], drop)
    if weights.max() < MIN_DROP:
        # Bằng chứng dư thừa: xóa 1-3 token không đổi gì -> hỏi ngược lại.
        return sufficient_fragments(model, text, units)
    keep = sorted(np.argsort(weights)[::-1][:top_k])
    merged: list[list] = []
    for index in keep:
        if weights[index] < max(MIN_DROP / 2, 0.25 * weights.max()):
            continue
        start, end = units[index]
        if merged and start - merged[-1][1] <= 1:
            merged[-1][1] = end
            merged[-1][2] = max(merged[-1][2], weights[index])
        else:
            merged.append([start, end, weights[index]])
    return [{"token": text[s:e], "start": s, "end": e, "weight": round(float(w), 4), "source": "ml"}
            for s, e, w in merged]


def sufficient_fragments(model, text: str, units: list, top_k: int = 2) -> list[dict]:
    """Đoạn ngắn nào ĐỨNG MỘT MÌNH đã đủ làm mô hình kết luận tấn công?"""
    spans = []
    for size in (3, 6):
        for i in range(max(1, len(units) - size + 1)):
            spans.append((units[i][0], units[min(i + size, len(units)) - 1][1]))
    p = _attack_probability(model, model.predict_proba([text[s:e] for s, e in spans]))
    chosen: list[tuple[int, int, float]] = []
    # Xác suất cao trước, cùng mức thì đoạn ngắn trước.
    for i in sorted(range(len(spans)), key=lambda i: (-round(float(p[i]), 2), spans[i][1] - spans[i][0])):
        start, end = spans[i]
        if p[i] < 0.5 or len(chosen) == top_k:
            break
        if all(end <= s or start >= e for s, e, _ in chosen):
            chosen.append((start, end, float(p[i])))
    return [{"token": text[s:e], "start": s, "end": e, "weight": round(w, 4), "source": "ml_sufficiency"}
            for s, e, w in sorted(chosen)]


def feature_contributions(model, payload: str, baseline: list[float], top_k: int = 5) -> list[dict]:
    """Đóng góp của đặc trưng thủ công; yêu cầu Pipeline(features, classifier)."""
    steps = getattr(model, "named_steps", {})
    if not {"features", "classifier"} <= set(steps) or len(baseline) != len(FEATURE_NAMES):
        return []
    row = sparse.csr_matrix(steps["features"].transform([payload])).toarray()[0]
    first = row.size - len(FEATURE_NAMES)
    batch = np.tile(row, (len(FEATURE_NAMES) + 1, 1))
    for offset, value in enumerate(baseline):
        batch[offset + 1, first + offset] = value
    classifier = steps["classifier"]
    p = _attack_probability(classifier, classifier.predict_proba(sparse.csr_matrix(batch)))
    deltas = p[0] - p[1:]
    order = np.argsort(np.abs(deltas))[::-1][:top_k]
    return [{"feature": FEATURE_NAMES[i], "contribution": round(float(deltas[i]), 4)}
            for i in order if abs(deltas[i]) >= 0.005]
