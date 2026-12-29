"""Optional seven-class cascade. The normal backend continues to use the released LR."""
from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache

import joblib
import numpy as np

from machine_learning.data import LABELS, ROOT, sha256

RELEASE = ROOT / "machine_learning/models"
EXPERIMENT = ROOT / "machine_learning/adaptive_models"


@dataclass(frozen=True)
class Policy:
    threshold: float
    svm_weight: float
    min_svm_benign: float = 0.90

    def __post_init__(self):
        if not all(0 <= v <= 1 for v in (self.threshold, self.svm_weight, self.min_svm_benign)):
            raise ValueError("Invalid routing, blending or Benign threshold")

    def route(self, primary):
        return (primary.max(axis=1) < self.threshold) & (self.svm_weight > 0)

    def blend(self, primary, mask, expert_rows, benign_index):
        """expert_rows contains just the routed rows, in primary class order."""
        result = primary.copy()
        first = primary[mask]
        mixed = (1 - self.svm_weight) * first + self.svm_weight * expert_rows
        # A weak Benign vote must not dismiss an existing attack warning.
        keep = ((first.argmax(axis=1) != benign_index) & (mixed.argmax(axis=1) == benign_index)
                & (expert_rows[:, benign_index] < self.min_svm_benign))
        mixed[keep] = first[keep]
        result[mask] = mixed
        return result


def probabilities(model, payloads):
    values = np.asarray(model.predict_proba(payloads), dtype=float)
    if (values.shape != (len(payloads), len(LABELS)) or not np.isfinite(values).all()
            or (values < 0).any() or (values > 1).any()
            or not np.allclose(values.sum(axis=1), 1.0)):
        raise ValueError("Invalid model probabilities")
    return values


class AdaptiveEnsemble:
    """Evaluate LR first and batch the uncertain rows into one call to the expert."""

    def __init__(self, primary, expert, policy: Policy):
        self.primary, self.expert, self.policy = primary, expert, policy
        self.classes_ = np.asarray(primary.classes_)
        for model in (primary, expert):
            if len(model.classes_) != len(LABELS) or set(model.classes_) != set(LABELS):
                raise ValueError("Expected exactly the seven project labels")
        self.expert_order = [list(expert.classes_).index(label) for label in self.classes_]
        self.benign_index = list(self.classes_).index("Benign")

    def expert_probabilities(self, payloads):
        return probabilities(self.expert, payloads)[:, self.expert_order]

    def predict_with_routing(self, payloads):
        if isinstance(payloads, str):
            raise TypeError("Pass a sequence of payloads, not a single string")
        batch = np.asarray(list(payloads), dtype=object)
        if not len(batch):
            return np.empty((0, len(LABELS))), np.empty(0, dtype=bool)
        primary = probabilities(self.primary, batch)
        mask = self.policy.route(primary)
        if mask.any():
            expert_rows = self.expert_probabilities(batch[mask])
            return self.policy.blend(primary, mask, expert_rows, self.benign_index), mask
        return primary, mask

    def predict_proba(self, payloads):
        return self.predict_with_routing(payloads)[0]

    def predict(self, payloads):
        return self.classes_[self.predict_proba(payloads).argmax(axis=1)]


@lru_cache(maxsize=1)
def load_adaptive():
    """Load only locally trained, trusted artifacts. Refuse stale model/policy pairs."""
    path = EXPERIMENT / "policy.json"
    primary, expert = RELEASE / "best_model.pkl", EXPERIMENT / "svm.pkl"
    if not all(p.is_file() for p in (path, primary, expert)):
        raise RuntimeError("Chưa có đủ model. Chạy python machine_learning/train_adaptive.py")
    config = json.loads(path.read_text(encoding="utf-8"))
    if config["model_sha256"] != sha256(primary) or config["svm_sha256"] != sha256(expert):
        raise ValueError("Adaptive policy does not match the LR and SVM artifacts")
    policy = Policy(**config["policy"])
    return AdaptiveEnsemble(joblib.load(primary), joblib.load(expert), policy)
