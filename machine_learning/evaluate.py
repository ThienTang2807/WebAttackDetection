"""Evaluate the frozen selected pipeline; never train or select on test data."""
from __future__ import annotations

import json
import os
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
import numpy as np
import pandas as pd
from sklearn.metrics import ConfusionMatrixDisplay, classification_report, confusion_matrix
from threadpoolctl import threadpool_limits

from machine_learning.data import LABELS, check_splits, load_raw, raw_hashes, sha256
from machine_learning.metrics import summarize


def load_experiment():
    model_dir = ROOT / "machine_learning" / "models"
    metadata = json.loads((model_dir / "training_metadata.json").read_text(encoding="utf-8"))
    model_path, manifest_path = model_dir / "best_model.pkl", model_dir / "split_manifest.csv"
    if metadata["raw_sha256"] != raw_hashes():
        raise ValueError("Raw data changed since training. Retrain before evaluation.")
    if metadata["model_sha256"] != sha256(model_path):
        raise ValueError("Model does not match training metadata")
    if metadata["manifest_sha256"] != sha256(manifest_path):
        raise ValueError("Split manifest does not match training metadata")
    data = load_raw()
    manifest = pd.read_csv(manifest_path, dtype=str, keep_default_na=False)
    if manifest.id.duplicated().any() or set(manifest.id) != set(data.id):
        raise ValueError("Split manifest must contain each raw sample exactly once")
    if set(manifest.split) != {"train", "validation", "test"}:
        raise ValueError("Invalid split names")
    joined = data.merge(manifest, on=["id", "label", "variant_group"], validate="one_to_one")
    if len(joined) != len(data):
        raise ValueError("Split labels/groups changed")
    splits = {name: part for name, part in joined.groupby("split")}
    check_splits(splits)
    return joblib.load(model_path), metadata, splits


def main():
    model, metadata, splits = load_experiment()
    reports = ROOT / "reports"
    reports.mkdir(parents=True, exist_ok=True)
    rows, summary = [], {}
    with threadpool_limits(limits=2):
        for name in ("validation", "test"):
            frame = splits[name]
            prediction = model.predict(frame.payload)
            metrics = classification_report(frame.label, prediction, labels=LABELS,
                                            output_dict=True, zero_division=0)
            for label in LABELS + ["macro avg", "weighted avg"]:
                row = metrics[label]
                rows.append({"split": name, "model": metadata["selected_model"], "label": label,
                             "precision": row["precision"], "recall": row["recall"],
                             "f1": row["f1-score"], "support": int(row["support"])})
            summary[name] = summarize(frame.label, prediction)
            # This score is defined only for validation-based selection.
            if name == "test":
                summary[name].pop("selection_score")
                matrix = confusion_matrix(frame.label, prediction, labels=LABELS)
                pd.DataFrame(matrix, index=LABELS, columns=LABELS).to_csv(reports / "confusion_matrix.csv", index_label="actual")
                fig, ax = plt.subplots(figsize=(7, 6), layout="constrained")
                ConfusionMatrixDisplay(matrix, display_labels=LABELS).plot(ax=ax, cmap="Blues", colorbar=False, values_format="d")
                ax.set_title(f"Held-out test | {metadata['selected_model']}\nGroups disjoint from train and validation", pad=16)
                fig.savefig(reports / "confusion_matrix.png", dpi=180)
                plt.close(fig)
                pd.DataFrame({"id": frame.id, "variant_group": frame.variant_group,
                              "expected_label": frame.label, "predicted_label": prediction}).to_csv(
                                  reports / "test_predictions.csv", index=False)
    pd.DataFrame(rows).to_csv(reports / "evaluation_report.csv", index=False)
    comparison = pd.DataFrame(metadata["validation_comparison"])
    comparison.to_csv(reports / "model_comparison.csv", index=False)
    fig, axes = plt.subplots(1, 2, figsize=(13, 6), layout="constrained", gridspec_kw={"width_ratios": [2, 1]})
    positions, width = np.arange(len(comparison)), 0.24
    for offset, (key, label, color) in enumerate([
        ("macro_f1", "Macro F1", "#2563eb"),
        ("recall_sqli", "SQLi recall", "#0891b2"),
        ("recall_xss", "XSS recall", "#7c3aed"),
    ]):
        axes[0].bar(positions + (offset - 1) * width, comparison[key] * 100,
                    width, label=label, color=color)
    axes[0].set_ylim(0, 108)
    axes[0].set_ylabel("Percent (higher is better)")
    axes[0].legend(loc="lower left")
    bars = axes[1].bar(positions, comparison.benign_fpr * 100, color="#e07a39")
    axes[1].bar_label(bars, fmt="%.2f%%", padding=3, fontsize=9)
    axes[1].set_ylim(0, max(3, comparison.benign_fpr.max() * 125))
    axes[1].set_ylabel("Benign false positive % (lower is better)")
    for ax in axes:
        ax.set_xticks(positions, comparison.model, rotation=28, ha="right", fontsize=9)
        ax.grid(axis="y", alpha=0.18)
        ax.set_axisbelow(True)
        ax.spines[["top", "right"]].set_visible(False)
    fig.suptitle(f"Validation comparison | Selected: {metadata['selected_model']}\nTest and Red Team are not used for model selection", fontsize=14)
    fig.savefig(reports / "model_comparison.png", dpi=180)
    plt.close(fig)
    result = {"selected_model": metadata["selected_model"],
              "model_sha256": metadata["model_sha256"],
              "selection_rule": metadata["selection_rule"], **summary}
    (reports / "evaluation_summary.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
