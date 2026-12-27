"""Validation selection criteria fixed before looking at held-out test data."""
import numpy as np
from sklearn.metrics import accuracy_score, f1_score, recall_score

from machine_learning.data import LABELS


def summarize(y_true, y_pred):
    truth, predicted = np.asarray(y_true), np.asarray(y_pred)
    recall = dict(zip(LABELS, recall_score(truth, predicted, labels=LABELS, average=None, zero_division=0)))
    result = {
        "macro_f1": float(f1_score(truth, predicted, labels=LABELS, average="macro", zero_division=0)),
        **{f"recall_{label.lower()}": float(r) for label, r in recall.items() if label != "Benign"},
        "attack_macro_recall": float(np.mean([r for label, r in recall.items() if label != "Benign"])),
        "benign_fpr": float(np.mean(predicted[truth == "Benign"] != "Benign")),
        "accuracy": float(accuracy_score(truth, predicted)),
    }
    result["selection_score"] = (
        0.5 * result["macro_f1"] + 0.4 * result["attack_macro_recall"]
        + 0.1 * (1 - result["benign_fpr"]))
    return result
