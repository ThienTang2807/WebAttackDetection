"""Đánh giá hệ thống: test giữ riêng, bộ lẩn tránh, Red Team, độ trễ, độ trung thực XAI.

    python testing/evaluate_waf.py            -> reports/waf_evaluation.json
Lưu ý: bộ lẩn tránh do nhóm tự sinh bằng đúng các kỹ thuật decoder hỗ trợ (không phải bài
kiểm tra mù); Red Team đã được xem nhiều lần nên chỉ còn giá trị hồi quy.
"""
import base64
import json
import random
import sys
from pathlib import Path
from urllib.parse import quote

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from engine import hybrid  # noqa: E402
from machine_learning.data import load_raw  # noqa: E402

ENCODERS = {
    "double_url": lambda t: quote(quote(t, safe=""), safe=""),
    "base64": lambda t: base64.b64encode(t.encode()).decode(),
    "html_entity": lambda t: "".join(c if c.isalnum() else f"&#{ord(c)};" for c in t),
    "unicode_escape": lambda t: "".join(c if c.isalnum() else f"\\u{ord(c):04x}" for c in t),
    "sql_comment": lambda t: t.replace(" ", "/**/"),
}


def evaluate(frame: pd.DataFrame) -> dict:
    results = [hybrid.analyze(p, with_explanation=False) for p in frame.payload]
    attack = (frame.label != "Benign").to_numpy()
    out = {"rows": len(frame)}
    for name, flagged in (
            ("hybrid_flag", [r["action"] != "Allowed" for r in results]),
            ("hybrid_block", [r["action"] == "Blocked" for r in results])):
        flagged = np.array(flagged)
        out[name] = {
            "recall": round(float(flagged[attack].mean()), 4) if attack.any() else None,
            "fpr": round(float(flagged[~attack].mean()), 4) if (~attack).any() else None}
    times = [r["inference_time_ms"] for r in results]
    out["latency_ms"] = {"p50": round(float(np.median(times)), 2),
                         "p95": round(float(np.percentile(times, 95)), 2)}
    out["rule_fast_path_share"] = round(float(np.mean([r["detection_source"] == "rule" for r in results])), 4)
    return out


def ml_only(frame: pd.DataFrame) -> dict:
    """Model thuần (argmax), không rule, không ngưỡng."""
    model = hybrid.load_model()
    flagged = np.array(model.predict(frame.payload)) != "Benign"
    attack = (frame.label != "Benign").to_numpy()
    return {"recall": round(float(flagged[attack].mean()), 4) if attack.any() else None,
            "fpr": round(float(flagged[~attack].mean()), 4) if (~attack).any() else None}


def faithfulness(payloads: list[str]) -> dict:
    """So token được tô với MỘT ĐOẠN LIỀN ngẫu nhiên cùng độ dài.

    necessity  : P giảm bao nhiêu khi XÓA đoạn đó (cao = tốt)
    sufficiency: P còn bao nhiêu khi CHỈ GIỮ đoạn đó (cao = tốt)
    """
    model, rng = hybrid.load_model(), random.Random(2026)
    scores: dict[str, list] = {}
    for payload in payloads:
        r = hybrid.analyze(payload, fast_path=False)
        text = r["normalized_payload"]
        for method in ("ml", "ml_sufficiency"):
            spans = [(t["start"], t["end"]) for t in r["highlighted_tokens"] if t["source"] == method]
            if not spans:
                continue
            length = sum(e - s for s, e in spans)
            start = rng.randrange(max(1, len(text) - length + 1))
            variants = [text]
            for chosen in (spans, [(start, start + length)]):
                mask = [any(s <= i < e for s, e in chosen) for i in range(len(text))]
                variants.append("".join(" " if m else c for c, m in zip(text, mask)))
                variants.append("".join(c for c, m in zip(text, mask) if m) or " ")
            p = 1 - model.predict_proba(variants)[:, 0]
            scores.setdefault(method, []).append((p[0] - p[1], p[2], p[0] - p[3], p[4]))
    names = ("necessity_highlight", "sufficiency_highlight", "necessity_random", "sufficiency_random")
    return {method: {"cases": len(v), "of": len(payloads),
                     **{n: round(float(x), 4) for n, x in zip(names, np.mean(v, axis=0))}}
            for method, v in scores.items()}


def main() -> None:
    data = load_raw()
    manifest = pd.read_csv(ROOT / "machine_learning/models/split_manifest.csv")
    test = data[data.id.isin(manifest.id[manifest.split == "test"])]
    base = pd.concat([test[test.label == k].sample(n, random_state=7)
                      for k, n in (("Benign", 200), ("SQLi", 100), ("XSS", 100))])
    sets = {"test_sample": base,
            "redteam": pd.read_csv(ROOT / "testing/redteam_cases.csv", keep_default_na=False)
            .rename(columns={"expected_label": "label"})}
    for name, encode in ENCODERS.items():
        frame = base.copy()
        frame["payload"] = frame.payload.map(encode)
        sets[f"evasion_{name}"] = frame
    report = {}
    for name, frame in sets.items():
        report[name] = {**evaluate(frame), "ml_only": ml_only(frame)}
        print(name, json.dumps(report[name]), flush=True)
    report["xai_faithfulness"] = faithfulness(base[base.label != "Benign"].payload.tolist())
    print(report["xai_faithfulness"])
    (ROOT / "reports/waf_evaluation.json").write_text(json.dumps(report, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
