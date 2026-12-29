"""Evaluate the frozen selected pipeline; never train or select on test data."""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import joblib
os.environ.setdefault("MPLCONFIGDIR", str(ROOT / ".mpl-cache"))
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Patch
import numpy as np
import pandas as pd
from sklearn.metrics import ConfusionMatrixDisplay, classification_report, confusion_matrix
from threadpoolctl import threadpool_limits

from machine_learning.data import LABELS, load_saved_splits
from machine_learning.metrics import summarize
from preprocessing.preprocessing import transform


# String-only baseline. Never parse an XML document or resolve a URI.
XXE_RULE = re.compile(
    r"<!ENTITY\s+(?:%\s*)?[\w:.-]+\s+(?:SYSTEM|PUBLIC)\b"
    r"|<!DOCTYPE\s+[\w:.-]+\s+(?:SYSTEM|PUBLIC)\b"
    r"|<xi:include\b[^>]*\bhref\s*="
    r"""|<!ENTITY\s+[\w:.-]+\s+['"](?:&[\w:.-]+;){2,}""",
    re.I,
)


def compare_xxe(frame, prediction):
    """One-vs-rest on validation, including negatives from every other class."""
    actual = frame.label.eq("XXE")
    rows = []
    for method, detected in (
        ("model", prediction == "XXE"),
        ("rule", frame.payload.map(lambda raw: bool(XXE_RULE.search(transform(raw))))),
    ):
        tp = int((actual & detected).sum())
        fp = int((~actual & detected).sum())
        fn = int((actual & ~detected).sum())
        groups = frame.loc[actual, "variant_group"]
        group_recall = (actual & detected)[actual].groupby(groups).mean()
        rows.append(dict(method=method, tp=tp, fp=fp, fn=fn,
                         precision=tp / max(tp + fp, 1), recall=tp / (tp + fn),
                         f1=2 * tp / (2 * tp + fp + fn), groups=len(group_recall),
                         mean_group_recall=group_recall.mean()))
    return pd.DataFrame(rows)


def load_comparison(reports, metadata):
    """Attach supplemental scores only when inputs and settings match the frozen run."""
    original = pd.DataFrame(metadata["validation_comparison"]).assign(phase="selection")
    path = reports / "supplemental_validation.json"
    if not path.exists():
        return original
    extra = json.loads(path.read_text(encoding="utf-8"))
    for field in ("model_sha256", "manifest_sha256", "raw_sha256", "seed", "fit_rows",
                  "augmentation", "feature_names", "selection_rule"):
        if extra[field] != metadata[field]:
            raise ValueError(f"Supplemental comparison does not match {field}")
    added = pd.DataFrame(extra["validation_comparison"]).assign(phase="supplement")
    combined = pd.concat([original, added], ignore_index=True)
    if combined.model.duplicated().any() or combined.isna().any().any():
        raise ValueError("Duplicate or incomplete validation scores")
    return combined


def sealed_section(reports, metadata):
    """Render the group's single-run aggregate only for the matching model."""
    path = reports / "sealed_summary.json"
    if not path.exists():
        return []
    results = json.loads(path.read_text(encoding="utf-8"))
    if results["model_sha256"] != metadata["model_sha256"]:
        return []
    manifest = json.loads((ROOT / "testing/sealed_test_manifest.json").read_text(encoding="utf-8"))
    if (results["total"] != manifest["total"] or results["benign"] != manifest["expected_label"]["Benign"]
            or results["attacks"] + results["benign"] != results["total"]):
        raise ValueError("Sealed aggregate counts disagree with the published manifest")
    fn, attacks = results["false_negative"], results["attacks"]
    fp, benign = results["false_positive"], results["benign"]
    return [
        "## Bộ kiểm thử kín",
        "",
        f"{results['source']} trên model `{metadata['model_sha256'][:8]}`. "
        "Nhóm giữ nguyên model, ngưỡng quyết định và bộ đặc trưng sau lần chạy này.",
        "",
        "| Chỉ số | Kết quả |",
        "|---|---:|",
        f"| Độ chính xác phân loại 7 nhãn trên {results['total']} ca | {results['accuracy']:.1%} |",
        f"| Tấn công bị phân loại là Benign | {fn}/{attacks} ({fn/attacks:.2%}) |",
        f"| Mẫu Benign bị báo là tấn công | {fp}/{benign} ({fp/benign:.2%}) |",
        f"| Lớp có kết quả thấp nhất theo nhóm kiểm thử | {results['weakest_label']} ({results['reported_sqli_rate']:.1%}) |",
        "",
        "Độ chính xác 7 nhãn tính cả lỗi nhầm loại tấn công. Hai tỷ lệ bỏ sót và báo nhầm "
        "chỉ xét ranh giới giữa tấn công và Benign. "
        "Xem [số liệu nhóm cung cấp](sealed_summary.json) và [quy mô bộ kín](../testing/sealed_test_manifest.json).",
        "",
    ]


def write_summary(reports, metadata, summary, comparison, xxe):
    """Keep the handoff tied to this exact pipeline and its held-out splits."""
    test = summary["test"]
    lines = [
        "# Phân loại 7 nhãn cho bộ dữ liệu mở rộng",
        "",
        f"Model đã chốt là **{metadata['selected_model']}**. "
        f"Macro F1 trên test nội bộ đạt **{test['macro_f1']:.2%}**. "
        f"Tỷ lệ báo nhầm Benign là **{test['benign_fpr']:.2%}**.",
        "",
        "Báo cáo đánh giá hàm `predict`. Các quyết định chặn của web còn phụ thuộc vào luật và chính sách WAF.",
        "",
        "## Số mẫu và nhóm biến thể",
        "",
        "| Nhãn | Train (mẫu / nhóm) | Validation | Test |",
        "|---|---:|---:|---:|",
    ]
    for label in LABELS:
        cells = []
        for split in ("train", "validation", "test"):
            part = metadata["splits"][split]
            cells.append(f"{part['class_counts'][label]} / {part['class_groups'][label]}")
        lines.append("| " + " | ".join([label, *cells]) + " |")
    lines += [
        "",
        f"Tập huấn luyện sau tăng cường có {metadata['fit_rows']:,} dòng. "
        "Mỗi nhóm biến thể nằm trọn trong một tập. "
        "Xem [danh sách mẫu theo tập](../machine_learning/models/split_manifest.csv).",
        "",
        "## So sánh trên validation",
        "",
        f"Cả {len(comparison)} mô hình dùng chung {metadata['splits']['validation']['rows']:,} mẫu validation, "
        "TF-IDF ký tự và 20 đặc trưng thủ công. Điểm tổng hợp gồm 50% Macro F1, "
        "40% recall trung bình của 6 loại tấn công và 10% tỷ lệ nhận đúng Benign.",
        "",
        "| Mô hình | Vòng | Accuracy | Macro F1 | Recall 6 loại tấn công | FPR Benign | Điểm | p50 (ms) |",
        "|---|---|---:|---:|---:|---:|---:|---:|",
    ]
    for row in comparison.itertuples():
        phase = "Ban đầu" if row.phase == "selection" else "Bổ sung"
        lines.append(f"| {row.model} | {phase} | {row.accuracy:.2%} | {row.macro_f1:.2%} | "
                     f"{row.attack_macro_recall:.2%} | {row.benign_fpr:.2%} | "
                     f"{row.selection_score:.5f} | {row.latency_ms_p50:.2f} |")
    if "supplement" in comparison.phase.values:
        leader = comparison.loc[comparison.macro_f1.idxmax()]
        lines += [
            "",
            "Ở vòng đầu, Logistic Regression và Soft Voting chênh nhau dưới 0,002 điểm. "
            "Theo tiêu chí đặt trước, nhóm chọn Logistic Regression vì thời gian dự đoán trung vị thấp hơn. "
            "Ba thuật toán bổ sung chỉ dùng để đối chiếu sau khi chốt model. "
            "SVM được hiệu chỉnh sigmoid bằng 3 fold tách theo nhóm trong tập train.",
            "",
            f"Trong bảng đầy đủ, **{leader.model}** đạt Macro F1 cao nhất ({leader.macro_f1:.2%}) "
            f"với tỷ lệ báo nhầm Benign {leader.benign_fpr:.2%}. "
            "Các phép đo bổ sung chỉ dùng validation. Model kiểm thử kín vẫn là Logistic Regression.",
            "",
            "![So sánh các mô hình trên validation](model_comparison.png)",
            "",
            "Xem [bảng đầy đủ, gồm recall từng loại tấn công](model_comparison.csv).",
        ]
    lines += [
        "",
        "## Nhận diện XXE trên validation",
        "",
        "| Phương pháp | Đúng | Báo nhầm | Bỏ sót | Precision | Recall | F1 | Recall trung bình theo nhóm XXE |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for row in xxe.itertuples():
        lines.append(f"| {row.method} | {row.tp} | {row.fp} | {row.fn} | {row.precision:.2%} | "
                     f"{row.recall:.2%} | {row.f1:.2%} | {row.mean_group_recall:.2%} |")
    lines += [
        "",
        "Luật đối chiếu nhận diện khai báo thực thể ngoài, DTD ngoài, XInclude và tham chiếu "
        "thực thể lặp. Mọi lớp khác XXE đều tính là âm tính. "
        "Cột cuối cho mỗi nhóm XXE cùng trọng số, dù số biến thể khác nhau.",
        "",
        f"Chỉ có {xxe.iloc[0].groups} nhóm XXE trên validation. "
        "461 trong 531 mẫu XXE của bộ gốc do nhóm tự tạo. Kết quả có thể phụ thuộc khuôn sinh.",
        "",
        "## Kết quả test nội bộ",
        "",
        "![Ma trận nhầm lẫn](confusion_matrix.png)",
        "",
        "Xem [chỉ số từng nhãn](evaluation_report.csv) và [hướng dẫn chạy](../machine_learning/README.md).",
        "",
        *sealed_section(reports, metadata),
        f"SHA-256 của model `{metadata['model_sha256']}`",
    ]
    (reports / "ML_7_LABELS.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def load_experiment():
    model_dir = ROOT / "machine_learning" / "models"
    metadata, splits = load_saved_splits(model_dir)
    model = joblib.load(model_dir / "best_model.pkl")
    if set(model.classes_) != set(LABELS):
        raise ValueError("Model label set does not match the dataset")
    return model, metadata, splits


def plot_comparison(reports, comparison, selected):
    """Align percentages by model and separate the initial and supplemental rounds."""
    fig, axes = plt.subplots(1, 3, figsize=(13.5, 6), sharey=True)
    fig.subplots_adjust(left=.188, right=.98, top=.78, bottom=.16, wspace=.17)
    initial, extra, frozen = "#385681", "#96724a", "#007868"
    colors = [frozen if row.model == selected else extra if row.phase == "supplement" else initial
              for row in comparison.itertuples()]
    y = np.arange(len(comparison))
    axes[0].set_yticks(y, comparison.model, fontsize=10)
    axes[0].invert_yaxis()
    for ax, (metric, title, maximum) in zip(axes, [
        ("macro_f1", "Macro F1", 100),
        ("attack_macro_recall", "Recall trung bình 6 loại tấn công", 100),
        ("benign_fpr", "Báo nhầm Benign • thấp hơn tốt hơn", 35),
    ]):
        values = comparison[metric] * 100
        scale = max(maximum, np.ceil(values.max() / 5) * 5)
        ax.barh(y, values, height=.49, color=colors)
        for i, value in enumerate(values):
            ax.text(scale * 1.27, i, f"{value:.2f}%", ha="right", va="center", color="#172f48")
        split = (comparison.phase == "selection").sum()
        if 0 < split < len(comparison):
            ax.axhline(split - .5, color="#bccada", linewidth=1)
        ax.set_xlim(0, scale * 1.3)
        ax.set_xticks(np.arange(0, scale + 1, 25 if scale == 100 else 10))
        ax.set_title(title, fontsize=11, pad=14, loc="left", weight="bold", color="#172f48")
        ax.tick_params(length=0, pad=7)
        ax.tick_params(axis="x", labelsize=9, colors="#51637b")
        ax.spines[:].set_visible(False)
        ax.set_axisbelow(True)
        ax.grid(axis="x", color="#e6ecf3")
    fig.text(.025, .923, "Phân loại 7 nhãn trên tập validation", fontsize=18,
             weight="bold", color="#172f48")
    fig.legend(handles=[Patch(color=frozen, label=f"Model đã chốt ({selected})"),
                        Patch(color=initial, label="Ứng viên ban đầu"),
                        Patch(color=extra, label="Đối chiếu bổ sung")],
               loc="lower left", bbox_to_anchor=(.018, .018), frameon=False, ncol=3)
    fig.savefig(reports / "model_comparison.png", dpi=160)
    plt.close(fig)


def main():
    model, metadata, splits = load_experiment()
    reports = ROOT / "reports"
    reports.mkdir(parents=True, exist_ok=True)
    comparison = load_comparison(reports, metadata)
    rows, summary = [], {}
    with threadpool_limits(limits=2):
        for name in ("validation", "test"):
            frame = splits[name]
            prediction = model.predict(frame.payload)
            if name == "validation":
                xxe = compare_xxe(frame, prediction)
                xxe.to_csv(reports / "xxe_validation.csv", index=False)
            metrics = classification_report(frame.label, prediction, labels=LABELS,
                                            output_dict=True, zero_division=0)
            for label in LABELS + ["macro avg", "weighted avg"]:
                row = metrics[label]
                rows.append({"split": name, "model": metadata["selected_model"], "label": label,
                             "precision": row["precision"], "recall": row["recall"],
                             "f1": row["f1-score"], "support": int(row["support"]),
                             "groups": frame.loc[frame.label == label, "variant_group"].nunique()
                             if label in LABELS else frame.variant_group.nunique()})
            summary[name] = summarize(frame.label, prediction)
            # This score is defined only for validation-based selection.
            if name == "test":
                summary[name].pop("selection_score")
                matrix = confusion_matrix(frame.label, prediction, labels=LABELS)
                pd.DataFrame(matrix, index=LABELS, columns=LABELS).to_csv(reports / "confusion_matrix.csv", index_label="actual")
                fig, ax = plt.subplots(figsize=(9, 8), layout="constrained")
                ConfusionMatrixDisplay(matrix, display_labels=LABELS).plot(
                    ax=ax, cmap="Blues", colorbar=False, values_format="d", xticks_rotation=30)
                ax.set_title(f"Held-out test | {metadata['selected_model']}\nGroups disjoint from train and validation", pad=16)
                fig.savefig(reports / "confusion_matrix.png", dpi=180)
                plt.close(fig)
                pd.DataFrame({"id": frame.id, "variant_group": frame.variant_group,
                              "expected_label": frame.label, "predicted_label": prediction}).to_csv(
                                  reports / "test_predictions.csv", index=False)
    pd.DataFrame(rows).to_csv(reports / "evaluation_report.csv", index=False)
    comparison.to_csv(reports / "model_comparison.csv", index=False)
    write_summary(reports, metadata, summary, comparison, xxe)
    plot_comparison(reports, comparison, metadata["selected_model"])
    result = {"selected_model": metadata["selected_model"],
              "model_sha256": metadata["model_sha256"],
              "selection_rule": metadata["selection_rule"], **summary}
    (reports / "evaluation_summary.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
