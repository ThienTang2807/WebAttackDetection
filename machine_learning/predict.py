"""Backend contract: predict(payload) -> {label, confidence}."""
from __future__ import annotations

import argparse
import json
import sys
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import joblib
import numpy as np

from machine_learning.data import LABELS

MODEL_PATH = ROOT / "machine_learning" / "models" / "best_model.pkl"


@lru_cache(maxsize=1)
def load_model():
    if not MODEL_PATH.is_file() or MODEL_PATH.stat().st_size == 0:
        raise RuntimeError("Chua co model. Chay: python machine_learning/train.py")
    # Only load the trusted local artifact shipped/trained with this project.
    model = joblib.load(MODEL_PATH)
    if set(model.classes_) != set(LABELS) or not callable(getattr(model, "predict_proba", None)):
        raise ValueError(f"Expected model probabilities for {LABELS}")
    return model


def predict(payload: str) -> dict:
    if not isinstance(payload, str):
        raise TypeError("payload must be a string")
    if not payload.strip():
        raise ValueError("payload must not be empty")
    model = load_model()
    probabilities = np.asarray(model.predict_proba([payload])[0], dtype=float)
    if (probabilities.shape != (len(LABELS),) or not np.isfinite(probabilities).all()
            or (probabilities < 0).any() or (probabilities > 1).any()
            or not np.isclose(probabilities.sum(), 1.0)):
        raise ValueError("Invalid model probabilities")
    index = int(np.argmax(probabilities))
    return {"label": str(model.classes_[index]), "confidence": float(probabilities[index])}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("payload")
    args = parser.parse_args()
    print(json.dumps(predict(args.payload), ensure_ascii=False))
