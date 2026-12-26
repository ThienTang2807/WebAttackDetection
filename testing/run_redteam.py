"""Chạy bộ test red team trên mô hình của nhóm và ghi lại False Positive / False Negative.

    python testing/run_redteam.py
    python testing/run_redteam.py --predictor machine_learning.predict:predict --update-report

Hàm dự đoán nhận 1 chuỗi payload GỐC (chưa decode) và trả về một trong các dạng:
    "SQLi"    |    ("SQLi", 0.97)    |    {"label": "SQLi", "confidence": 0.97}

Kết quả (chỉ được tạo khi mô hình chạy thật):
    testing/redteam_results.csv    dự đoán của từng ca
    testing/redteam_summary.json   chỉ số + cấu hình thí nghiệm
    docs/pentest_report.md         phần kết quả, nếu có --update-report

Payload chỉ được truyền vào hàm Python dưới dạng chuỗi; script không gửi request nào.
"""
import argparse
import collections
import csv
import datetime
import hashlib
import importlib
import json
import pathlib
import platform
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from machine_learning.data import LABELS

ALIASES = {label.lower(): label for label in LABELS}
ALIASES.update({"normal": "Benign", "norm": "Benign", "sql injection": "SQLi"})
BEGIN, END = "<!-- RESULTS:BEGIN -->", "<!-- RESULTS:END -->"


def load_predictor(spec):
    module, _, func = spec.partition(":")
    try:
        fn = getattr(importlib.import_module(module), func or "predict", None)
    except Exception as e:
        sys.exit(f"[DỪNG] Không nạp được {spec}: {type(e).__name__}: {e}\nChưa có kết quả nào được ghi.")
    if not callable(fn):
        sys.exit(f"[DỪNG] {module} chưa có hàm '{func or 'predict'}' (mô hình chưa được bàn giao?).\n"
                 "Chưa có kết quả nào được ghi.")
    return fn


def normalize(out):
    conf = None
    if isinstance(out, dict):
        out, conf = out.get("label", out.get("prediction")), out.get("confidence")
    elif isinstance(out, (tuple, list)) and len(out) == 2:
        out, conf = out
    label = ALIASES.get(str(out).strip().lower())
    if label is None:
        raise ValueError(f"nhãn không hợp lệ: {out!r}, cần một trong {LABELS}")
    return label, None if conf is None else float(conf)


def outcome(expected, predicted):
    if expected == predicted:
        return "correct"
    if expected == "Benign":
        return "false_positive"
    return "false_negative" if predicted == "Benign" else "wrong_attack_type"


def ratio(a, b):
    return round(a / b, 4) if b else None


def summarize(rows):
    cm = {e: {p: sum(r["expected_label"] == e and r["predicted_label"] == p for r in rows) for p in LABELS} for e in LABELS}
    per = {}
    for l in LABELS:
        tp, exp, pred = cm[l][l], sum(cm[l].values()), sum(cm[e][l] for e in LABELS)
        p, r = ratio(tp, pred), ratio(tp, exp)
        per[l] = {"support": exp, "precision": p, "recall": r, "f1": ratio(2 * tp, pred + exp)}
    n = collections.Counter(r["outcome"] for r in rows)
    attacks = len(rows) - per["Benign"]["support"]
    groups = collections.defaultdict(list)
    for r in rows:
        groups[(r["expected_label"], r["sample_type"])].append(r["outcome"] == "correct")
    return {"total": len(rows), "accuracy": ratio(n["correct"], len(rows)),
            "false_positive": n["false_positive"], "false_positive_rate": ratio(n["false_positive"], per["Benign"]["support"]),
            "false_negative": n["false_negative"], "false_negative_rate": ratio(n["false_negative"], attacks),
            "wrong_attack_type": n["wrong_attack_type"], "per_class": per, "confusion_matrix": cm,
            "by_type": [{"label": l, "sample_type": t, "total": len(v), "correct": sum(v)}
                        for (l, t), v in sorted(groups.items())]}


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_sealed(path, cases):
    """Check the organizer's manifest before calling the predictor."""
    manifest = json.loads((ROOT / "testing/sealed_test_manifest.json").read_text(encoding="utf-8"))
    if (sha256(path) != manifest["sha256"] or len(cases) != manifest["total"]
            or collections.Counter(c["expected_label"] for c in cases) != manifest["expected_label"]):
        raise SystemExit("Sealed benchmark does not match its manifest")
    model_dir = ROOT / "machine_learning/models"
    meta = json.loads((model_dir / "training_metadata.json").read_text(encoding="utf-8"))
    if sha256(model_dir / "best_model.pkl") != meta["model_sha256"]:
        raise SystemExit("Model does not match its training metadata")


def config(args):
    try:
        commit = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True,
                                check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        commit = None
    models = sorted(p for p in (ROOT / "machine_learning" / "models").glob("*") if p.is_file())
    return {"run_at": datetime.datetime.now().astimezone().isoformat(timespec="seconds"), "predictor": args.predictor,
            "git_commit": commit, "cases_sha256": sha256(args.cases),
            "model_files": {p.name: sha256(p) for p in models},
            "python": platform.python_version(), "os": platform.platform()}


def cell(text, limit=110):
    """Payload đặt trong bảng Markdown: thoát ký tự để trình xem không render thành HTML."""
    text = text if len(text) <= limit else text[:limit] + "…"
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    for ch in "\\`*_[]|":
        text = text.replace(ch, f"&#{ord(ch)};")
    return text.replace("\n", " ").replace("\r", " ")


def markdown(summary, cfg, rows):
    s, out = summary, []
    out += [f"Chạy lúc {cfg['run_at']}, hàm `{cfg['predictor']}`, commit `{cfg['git_commit']}`, "
            f"{s['total']} ca. Cấu hình đầy đủ: `testing/redteam_summary.json`.", "",
            "| Chỉ số | Giá trị |", "|---|---|", f"| Accuracy | {s['accuracy']} |",
            f"| False positive (Benign bị báo tấn công) | {s['false_positive']} (tỉ lệ {s['false_positive_rate']}) |",
            f"| False negative (tấn công bị bỏ sót) | {s['false_negative']} (tỉ lệ {s['false_negative_rate']}) |",
            f"| Nhầm loại tấn công | {s['wrong_attack_type']} |", "",
            "| Lớp | Số ca | Precision | Recall | F1 |", "|---|---|---|---|---|"]
    out += [f"| {l} | {v['support']} | {v['precision']} | {v['recall']} | {v['f1']} |" for l, v in s["per_class"].items()]
    out += ["", "| Thực tế \\ Dự đoán | " + " | ".join(LABELS) + " |", "|---|---|---|---|"]
    out += [f"| {e} | " + " | ".join(str(s["confusion_matrix"][e][p]) for p in LABELS) + " |" for e in LABELS]
    out += ["", "| Lớp | Loại mẫu | Đúng / Tổng |", "|---|---|---|"]
    out += [f"| {g['label']} | {g['sample_type']} | {g['correct']}/{g['total']} |" for g in s["by_type"]]
    for kind, title in (("false_positive", "False positive"), ("false_negative", "False negative"),
                        ("wrong_attack_type", "Nhầm loại tấn công")):
        bad = [r for r in rows if r["outcome"] == kind]
        out += ["", f"**{title}: {min(len(bad), 10)} ví dụ đầu trên tổng {len(bad)}**", ""]
        if bad:
            out += ["| Ca | Payload | Thực tế | Dự đoán | Confidence |", "|---|---|---|---|---|"]
            out += [f"| {r['case_id']} | {cell(r['payload'])} | {r['expected_label']} | {r['predicted_label']} | "
                    f"{r['confidence']} |" for r in bad[:10]]
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--predictor", default="machine_learning.predict:predict", help="module:hàm")
    ap.add_argument("--cases", type=pathlib.Path, default=ROOT / "testing" / "redteam_cases.csv")
    ap.add_argument("--out", type=pathlib.Path, default=ROOT / "testing")
    ap.add_argument("--report", type=pathlib.Path, default=ROOT / "docs" / "pentest_report.md")
    ap.add_argument("--update-report", action="store_true", help="ghi kết quả vào phần đánh dấu trong báo cáo")
    args = ap.parse_args()

    sealed = args.cases.name == "redteam_multi_sealed.csv"
    if sealed:
        if args.update_report or args.predictor != "machine_learning.predict:predict":
            sys.exit("Use the frozen predictor and keep sealed examples out of the public report")
        if args.out == ROOT / "testing":
            args.out = ROOT / "testing/sealed_results"
        if (args.out / "redteam_results.csv").exists():
            sys.exit("Sealed results already exist in this directory")
    with open(args.cases, encoding="utf-8", newline="") as f:
        cases = list(csv.DictReader(f))
    if not cases or any(c["expected_label"] not in LABELS for c in cases):
        sys.exit("Empty benchmark or unsupported expected label")
    if sealed:
        verify_sealed(args.cases, cases)
    predict = load_predictor(args.predictor)
    rows = []
    for c in cases:
        try:
            label, conf = normalize(predict(c["payload"]))
        except Exception as e:
            sys.exit(f"[DỪNG] Lỗi ở ca {c['case_id']}: {type(e).__name__}: {e}\nChưa có kết quả nào được ghi.")
        rows.append({**{k: c[k] for k in ("case_id", "payload", "expected_label", "sample_type", "encoding")},
                     "predicted_label": label, "confidence": "" if conf is None else round(conf, 4),
                     "outcome": outcome(c["expected_label"], label)})

    summary, cfg = summarize(rows), config(args)
    args.out.mkdir(parents=True, exist_ok=True)
    with open(args.out / "redteam_results.csv", "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, rows[0].keys(), quoting=csv.QUOTE_ALL, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    (args.out / "redteam_summary.json").write_text(
        json.dumps({"config": cfg, **summary}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if args.update_report:
        text = args.report.read_text(encoding="utf-8")
        head, tail = text.split(BEGIN)[0], text.split(END)[1]
        args.report.write_text(f"{head}{BEGIN}\n{markdown(summary, cfg, rows)}\n{END}{tail}", encoding="utf-8")
    print(json.dumps({k: v for k, v in summary.items() if k != "by_type"}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    main()
