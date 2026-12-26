"""Sinh reports/ML_REPORT.md từ số đo thật.  python testing/full_report.py"""
import json
import logging
import platform
import sys
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import classification_report, confusion_matrix, roc_auc_score
from werkzeug.serving import make_server

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from app import create_app  # noqa: E402
from engine import hybrid  # noqa: E402
from machine_learning.data import LABELS, load_raw  # noqa: E402

# Dữ liệu SẠCH nhưng khó. Không dùng để train hay chỉnh ngưỡng.
HARD_CLEAN = {
    "apostrophe": ["I'm looking for a men's jacket", "It's Tom's book, isn't it?", "O'Brien and D'Angelo", "Don't drop the table lamp", "We're open 'til 9 or later", "She said 'yes' and left", "rock 'n' roll", "The '90s were fun"],
    "sql_english": ["Please select a date from the calendar", "The union will select a new leader", "Order by Friday or pay more", "Where can I update my profile?", "Delete from your cart if you change your mind", "1 or 2 people = same price", "Drop me a line; I'll insert it later", "Sleep well and benchmark tomorrow"],
    "code": ["for (let i = 0; i < n; i++) { sum += a[i]; }", "if (x == 1 || y == 2) return;", "print(f\"Hello {name}\")", "const url = `/api/items?id=${id}`;", "SELECT is a SQL keyword used to read data", "git commit -m \"fix: handle null\"", "#include <stdio.h>", "a = [x**2 for x in range(10)] # squares"],
    "html": ["<b>Sale</b> today", "<p class=\"note\">Hello</p>", "<a href=\"https://example.com\">Home</a>", "<img src=\"cat.png\" alt=\"a cat\">", "<ul><li>One</li><li>Two</li></ul>", "<h2>Giới thiệu</h2>", "Use the <br> tag for a line break", "<script src=\"/static/app.js\"></script>"],
    "vietnamese": ["Tôi muốn mua áo sơ mi", "Giá từ 100-200k -- còn hàng không?", "Địa chỉ: 12/3 Lê Lợi (tầng 2)", "Chọn 1 trong 2; giao hôm nay", "Email: a.b@vku.udn.vn", "Khuyến mãi 50% & freeship", "Bạn's shop có mở cửa không?", "Mã đơn #A-102"],
}
# Kỹ thuật mà decoder KHÔNG được thiết kế riêng để xử lý.
UNSEEN = ["' oR/*x*/'a' LIKE 'a", "1'||(SELECT/**_**/1)||'", "-1' UniOn%0bSeLeCt 1,2-- -", "' OR 2>1#", "1 AnD 1 LIKE 1",
          "<iframe srcdoc=\"&amp;lt;script&amp;gt;alert(1)\">", "<a href=\"jav&#x09;ascript:alert(1)\">x</a>", "%c0%bcscript%c0%bealert(1)",
          "<details open ontoggle=top['al'+'ert'](1)>", "';eval(atob('YWxlcnQoMSk='))//", "1;EXEC('SEL'+'ECT 1')", "<math><mi xlink:href=javascript:alert(1)>"]


def table(header, rows):
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    return "\n".join(lines + ["| " + " | ".join(str(c) for c in r) + " |" for r in rows])


def pct(x):
    return f"{100 * x:.2f}%"


def test_metrics():
    data = load_raw()
    manifest = pd.read_csv(ROOT / "machine_learning/models/split_manifest.csv")
    test = data[data.id.isin(manifest.id[manifest.split == "test"])]
    model = hybrid.load_model()
    proba = model.predict_proba(test.payload)
    pred = model.classes_[proba.argmax(1)]
    rep = classification_report(test.label, pred, labels=LABELS, output_dict=True, zero_division=0)
    rows = [[k, pct(rep[k]["precision"]), pct(rep[k]["recall"]), pct(rep[k]["f1-score"]),
             f"{roc_auc_score(test.label == k, proba[:, list(model.classes_).index(k)]):.5f}",
             pct(np.mean(pred[test.label != k] == k))] for k in LABELS]
    cm = confusion_matrix(test.label, pred, labels=LABELS)
    return (f"{len(test)} mẫu giữ riêng (chia theo variant_group), accuracy {pct(np.mean(pred == test.label))}.\n\n"
            + table(["Lớp", "Precision", "Recall", "F1", "ROC-AUC", "FPR (một-với-phần-còn-lại)"], rows)
            + "\n\nConfusion matrix (hàng: thật, cột: dự đoán)\n\n"
            + table([""] + LABELS, [[name, *row] for name, row in zip(LABELS, cm)]))


def clean_metrics():
    rows, wrong, total = [], [], np.zeros(3, int)
    for group, items in HARD_CLEAN.items():
        actions = [hybrid.analyze(p, with_explanation=False)["action"] for p in items]
        blocked, flagged = actions.count("Blocked"), len(items) - actions.count("Allowed")
        total += (blocked, flagged, len(items))
        rows.append([group, len(items), pct(blocked / len(items)), pct(flagged / len(items))])
        wrong += [f"- `{p}` ({a})" for p, a in zip(items, actions) if a == "Blocked" and "`" not in p]
    rows.append(["tổng", total[2], pct(total[0] / total[2]), pct(total[1] / total[2])])
    return table(["Nhóm", "Số mẫu", "FPR chặn", "FPR gắn cờ"], rows) + "\n\nCác ca bị chặn nhầm:\n" + "\n".join(wrong)


def adversarial():
    saved = json.loads((ROOT / "reports/waf_evaluation.json").read_text(encoding="utf-8"))
    rows = [[k, v["rows"], pct(v["hybrid_block"]["recall"]), pct(v["hybrid_block"]["fpr"])]
            for k, v in saved.items() if "hybrid_block" in v]
    results = [hybrid.analyze(p, with_explanation=False)["action"] for p in UNSEEN]
    missed = [f"- `{p}` ({a})" for p, a in zip(UNSEEN, results) if a != "Blocked" and "`" not in p]
    return (table(["Bộ (từ evaluate_waf.py)", "Mẫu", "Recall chặn", "FPR chặn"], rows)
            + f"\n\nKỹ thuật ngoài phạm vi decoder: chặn {results.count('Blocked')}/{len(UNSEEN)}. Không bị chặn:\n" + "\n".join(missed))


def latency():
    payloads = ["xin chao", "' OR 1=1--", "I'm here", "<b>hi</b>", "a=1&b=" + "x" * 500]
    rows = []
    for name, explain in (("Chỉ phát hiện", False), ("Phát hiện + XAI", True)):
        ms = []
        for p in payloads * 40:
            tick = time.perf_counter()
            hybrid.analyze(p, with_explanation=explain)
            ms.append((time.perf_counter() - tick) * 1000)
        rows.append([name, *(f"{np.percentile(ms, q):.1f}" for q in (50, 95, 99))])
    return table(["Engine, 1 luồng (ms)", "p50", "p95", "p99"], rows)


def load_test(total=300):
    import tempfile
    logging.disable(logging.WARNING)
    with tempfile.TemporaryDirectory() as tmp:
        app = create_app({"DATABASE": f"{tmp}/bench.db", "TESTING": True, "AUTH_REQUIRED": False,
                          "RATE_LIMITS": {"analyze": (10**6, 60), "login": (10, 60)}})
        server = make_server("127.0.0.1", 0, app, threaded=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{server.server_port}/api/analyze"

        def one(i):
            data = json.dumps({"payload": ["hello", "' OR 1=1--", "I'm fine"][i % 3]}).encode()
            tick = time.perf_counter()
            try:
                urllib.request.urlopen(urllib.request.Request(url, data, {"Content-Type": "application/json"}), timeout=30).read()
                return (time.perf_counter() - tick) * 1000, True
            except OSError:
                return 0.0, False

        rows = []
        for users in (1, 10, 50):
            started = time.perf_counter()
            with ThreadPoolExecutor(users) as pool:
                out = list(pool.map(one, range(total)))
            ok = [ms for ms, good in out if good] or [0.0]
            rows.append([users, total, f"{total / (time.perf_counter() - started):.0f}",
                         f"{np.percentile(ok, 50):.0f}", f"{np.percentile(ok, 95):.0f}", sum(not g for _, g in out)])
        server.shutdown()
    logging.disable(logging.NOTSET)
    return table(["Đồng thời", "Request", "Req/s", "p50 ms", "p95 ms", "Lỗi"], rows)


def main():
    sections = [
        ("1. Model trên tập test giữ riêng", test_metrics()),
        ("2. False Positive trên dữ liệu sạch khó (cả hệ thống)", clean_metrics()),
        ("3. Chống lẩn tránh", adversarial()),
        ("4. Độ trễ", latency()),
        ("5. Chịu tải qua HTTP", load_test()),
        ("6. Giới hạn của các số đo", "\n".join([
            "- Bộ sạch khó do người phát triển tự viết, cỡ nhỏ: mỗi mẫu đổi FPR khoảng 2,5 điểm phần trăm.",
            "- Bộ mã hóa ở mục 3 khớp với decoder; Red Team đã được xem khi phát triển, không còn mù.",
            "- Chịu tải dùng máy chủ phát triển Werkzeug, client và server chung tiến trình; không phải năng lực production."])),
    ]
    head = f"# Báo cáo đánh giá AI-WAF\n\nSinh bởi `testing/full_report.py`. Python {platform.python_version()}, {platform.system()}.\n"
    (ROOT / "reports/ML_REPORT.md").write_text(
        head + "".join(f"\n## {title}\n\n{text}\n" for title, text in sections), encoding="utf-8")


if __name__ == "__main__":
    main()
