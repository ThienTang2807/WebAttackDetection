"""Phân nhóm lỗi red team (Đức Hoàng).

Đọc testing/redteam_results.csv (dự đoán từng ca) và tập train, in số liệu dùng
trong docs/pentest_report.md, mục 5. Không nạp mô hình, chỉ dùng thư viện chuẩn.

    python testing/analyze_errors.py
"""
import csv
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from preprocessing.feature_extraction import extract_features  # noqa: E402
from preprocessing.preprocessing import transform  # noqa: E402

SP = r"(?:\s|\+)+"  # khoảng trắng, kể cả khi được viết thành dấu +
SQLI_PATTERNS = {
    "INTO OUTFILE": rf"\binto{SP}outfile\b",
    "IS [NOT] NULL": rf"\bis{SP}(?:not{SP})?null\b",
    "DROP": r"\bdrop\b",
    "SHUTDOWN": r"\bshutdown\b",
    "DELETE": r"\bdelete\b",
    "LOAD DATA / LOAD XML": rf"\bload{SP}(?:data|xml)\b",
}
BENIGN_PATTERNS = {
    "Có thẻ HTML": r"<\s*/?\s*[a-z]",
    "Có từ union hoặc select": r"\b(?:union|select)\b",
    "Có -- hoặc /*": r"--|/\*",
}


def read(path):
    with open(ROOT / path, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def analyze():
    rows = read("testing/redteam_results.csv")
    for r in rows:
        r["text"] = transform(r["payload"]).lower()
        r["wrong"] = r["expected_label"] != r["predicted_label"]
        r["kw"] = int(extract_features(r["payload"])["sql_keyword_hits"])
        r["url"] = bool(re.search(r"%[0-9a-fA-F]{2}", r["payload"]))
        r["plus"] = "+" in r["payload"] and " " not in r["payload"].strip()
    sqli = [r for r in rows if r["expected_label"] == "SQLi"]
    benign = [r for r in rows if r["expected_label"] == "Benign"]

    split = {r["id"]: r["split"] for r in read("machine_learning/models/split_manifest.csv")}
    train = {label: [transform(r["payload"]).lower() for r in read(f"dataset/raw/{name}_payloads.csv")
                     if split[r["id"]] == "train"]
             for label, name in (("SQLi", "sqli"), ("XSS", "xss"), ("Benign", "benign"))}

    def rate(items):
        items = list(items)
        return sum(r["wrong"] for r in items), len(items)

    def seen(pattern, label):
        return sum(bool(re.search(pattern, t)) for t in train[label])

    def table(patterns, cases):
        return {name: {"sai": rate(r for r in cases if re.search(p, r["text"])),
                       "train": {k: seen(p, k) for k in train},
                       "ca": [r["case_id"] for r in cases if r["wrong"] and re.search(p, r["text"])]}
                for name, p in patterns.items()}

    enc = [r for r in sqli if r["url"]]
    return {
        "Bỏ sót SQLi theo số từ khóa SQL": {
            n: rate(r for r in sqli if min(r["kw"], 3) == k)
            for k, n in enumerate(("0", "1", "2", "từ 3"))},
        "Bỏ sót SQLi theo mã hóa URL": {
            f"{'0 từ khóa' if z else 'từ 1 từ khóa'}, {'có' if u else 'không'} mã hóa":
            rate(r for r in sqli if (r["kw"] == 0) == z and r["url"] == u)
            for z in (True, False) for u in (False, True)},
        "SQLi có mã hóa URL, khoảng trắng viết thành +": {
            n: rate(r for r in enc if r["plus"] == v) for n, v in (("có", True), ("không", False))},
        "Mẫu câu SQLi": table(SQLI_PATTERNS, sqli),
        "Mẫu câu Benign": table(BENIGN_PATTERNS, benign),
    }


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    for title, group in analyze().items():
        print(f"\n{title} (sai/tổng)")
        for name, v in group.items():
            wrong, total = v["sai"] if isinstance(v, dict) else v
            extra = f" | train: {v['train']} | {', '.join(v['ca'])}" if isinstance(v, dict) else ""
            print(f"  {name}: {wrong}/{total} = {wrong / total:.1%}{extra}")


if __name__ == "__main__":
    main()
