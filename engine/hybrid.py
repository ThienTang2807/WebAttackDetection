"""Điều phối: chuẩn hóa -> whitelist -> signature -> ML -> quyết định -> giải thích."""
from __future__ import annotations

import json
import re
import time
from functools import lru_cache
from pathlib import Path

import joblib
from threadpoolctl import threadpool_limits

from engine import explain, risk, rules
from preprocessing.preprocessing import preprocess

MODEL_DIR = Path(__file__).resolve().parents[1] / "machine_learning" / "models"
# Cú pháp cần có để "thoát ngữ cảnh". Không có nó và không khớp rule thì ML chỉ được Monitor.
_SYNTAX = re.compile(r"['\"<>();=`|#]|--|/\*|%[0-9a-fA-F]{2}|\.\.[/\\]|\{\{|\{%|&&")
# Khai báo DTD của XML: '...">' + '<doc>' ở đây không phải thoát thuộc tính HTML.
_XML_DTD = re.compile(r"<!ENTITY\b|<!DOCTYPE\b[^>\[]{0,200}?(?:\b(?:SYSTEM|PUBLIC)\b|\[)", re.I)


@lru_cache(maxsize=1)
def load_model():
    # Chỉ nạp artifact tin cậy của dự án (pickle có thể thực thi mã).
    model = joblib.load(MODEL_DIR / "best_model.pkl")
    for estimator in _walk(model):
        if getattr(estimator, "n_jobs", None) not in (None, 1):
            estimator.n_jobs = 1  # 1 request/lần: song song hóa chỉ thêm overhead
    return model


def _walk(model):
    yield model
    for _, child in getattr(model, "steps", []):
        yield from _walk(child)
    for child in getattr(model, "estimators_", []):
        if hasattr(child, "predict_proba"):
            yield child


@lru_cache(maxsize=1)
def load_config() -> dict:
    """Ngưỡng và baseline được chọn trên VALIDATION khi train."""
    path = MODEL_DIR / "engine_config.json"
    config = {"block_threshold": 0.85, "monitor_threshold": 0.50, "feature_baseline": []}
    if path.is_file():
        config.update(json.loads(path.read_text(encoding="utf-8")))
    return config


def _ml(payload: str) -> dict[str, float]:
    """Xác suất của toàn bộ nhãn mà model hỗ trợ (7 nhãn với model hiện tại)."""
    model = load_model()
    with threadpool_limits(limits=1):
        probabilities = dict(zip(model.classes_, model.predict_proba([payload])[0]))
    return {str(name): float(value) for name, value in probabilities.items()}


def _attack_label(probabilities: dict[str, float], strong: list, hits: list) -> str:
    """Rule mạnh quyết định loại; còn lại theo model (rule yếu chỉ dùng khi model nghiêng về Benign)."""
    if strong:
        return strong[0].rule.category
    if hits and max(probabilities, key=probabilities.get) == "Benign":
        return hits[0].rule.category
    return max((name for name in probabilities if name != "Benign"), key=probabilities.get)


def analyze(payload: str, *, fast_path: bool = True, with_explanation: bool = True) -> dict:
    started = time.perf_counter()
    config = load_config()
    pre = preprocess(payload)
    whitelisted = rules.is_whitelisted(payload)
    hits = [] if whitelisted else rules.scan(pre.text, pre.squashed)
    strong = [h for h in hits if h.rule.level == "strong"]
    p_attack, probabilities = None, None

    if whitelisted:
        action, source = "Allowed", "whitelist"
    elif pre.truncated:
        action, source = "Blocked", "evasion_limit"
    elif strong and fast_path:
        action, source = "Blocked", "rule"
    else:
        probabilities = _ml(payload)
        p_attack = 1.0 - probabilities["Benign"]
        source = "hybrid" if hits else "ml"
        corroborated = bool(hits) or bool(_SYNTAX.search(pre.text))
        if strong or (p_attack >= config["block_threshold"] and corroborated):
            action = "Blocked"
        elif p_attack >= config["monitor_threshold"] or (hits and p_attack >= 0.25):
            action = "Monitored"
        else:
            action = "Allowed"

    if action == "Allowed":
        label, hits = "Benign", []
        confidence = 1.0 if probabilities is None else probabilities["Benign"]
    else:
        # Chặn vì vượt giới hạn giải mã: vẫn hỏi model để đặt nhãn, nhưng không báo xác suất.
        naming, naming_hits = strong, hits
        if _XML_DTD.search(pre.text) and all(h.rule.rule_id == "X004" for h in strong):
            # Vẫn chặn/giữ kỹ thuật khớp, nhưng để model đặt tên (thường là XXE).
            naming, naming_hits = [], [h for h in hits if h.rule.rule_id != "X004"]
        if naming:
            label = naming[0].rule.category
        else:
            label = _attack_label(probabilities or _ml(payload), [], naming_hits)
        # Xác suất của đúng nhãn hiển thị; None khi chặn bằng rule: không bịa xác suất.
        confidence = None if probabilities is None else probabilities[label]
    # Điểm rủi ro của request được cho qua không được cộng phần thưởng từ rule.
    risk_score, breakdown = risk.score(p_attack, hits, pre.depth)
    if pre.truncated:
        risk_score = max(risk_score, 70)
    inference_ms = (time.perf_counter() - started) * 1000

    highlights = [{"token": pre.text[h.start:h.end], "start": h.start, "end": h.end,
                   "weight": 1.0, "source": f"rule:{h.rule.rule_id}"}
                  for h in hits if h.start >= 0]
    contributions = []
    if with_explanation and action != "Allowed":
        model = load_model()
        with threadpool_limits(limits=1):
            highlights += explain.token_attribution(model, pre.text)
            contributions = explain.feature_contributions(model, payload, config["feature_baseline"])

    return {
        "label": label,
        "confidence": None if confidence is None else round(float(confidence), 4),
        "attack_probability": None if p_attack is None else round(float(p_attack), 4),
        "action": action,
        "detection_source": source,
        "risk_score": risk_score,
        "risk_breakdown": breakdown,
        "severity": risk.severity(risk_score),
        "matched_techniques": list(dict.fromkeys(h.rule.technique for h in hits)),
        "normalized_payload": pre.text,
        "highlighted_tokens": highlights,
        "feature_contributions": contributions,
        "obfuscation_depth": pre.depth,
        "decoding_layers": list(pre.layers),
        "inference_time_ms": round(inference_ms, 2),
        "explanation_time_ms": round((time.perf_counter() - started) * 1000 - inference_ms, 2),
    }
