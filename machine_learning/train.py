"""Train a baseline, or compare five models using group-held-out validation.

python machine_learning/train.py
python machine_learning/train.py --compare
"""
from __future__ import annotations

import argparse
import importlib.metadata
import json
import platform
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import joblib
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.naive_bayes import ComplementNB
from sklearn.pipeline import Pipeline
from sklearn.svm import LinearSVC
from sklearn.utils.class_weight import compute_sample_weight
from threadpoolctl import threadpool_limits

from machine_learning.data import augment_training, check_splits, load_raw, raw_hashes, sha256, split_data
from machine_learning.metrics import summarize
from machine_learning.pipeline import make_features
from preprocessing.feature_extraction import FEATURE_NAMES

SELECTION_RULE = "0.5*macro_f1 + 0.2*recall_sqli + 0.2*recall_xss + 0.1*(1-benign_fpr); validation only"


def candidates(seed, compare):
    models = {"Logistic Regression": LogisticRegression(
        C=4.0, max_iter=2000, class_weight="balanced", random_state=seed)}
    if compare:
        models.update({
            "Random Forest": RandomForestClassifier(
                n_estimators=200, class_weight="balanced", n_jobs=2, random_state=seed),
            "Extra Trees": ExtraTreesClassifier(
                n_estimators=200, class_weight="balanced", n_jobs=2, random_state=seed),
            "Complement Naive Bayes": ComplementNB(alpha=0.5),
            "Calibrated Linear SVM": LinearSVC(
                C=1.0, class_weight="balanced", max_iter=10000, dual="auto", random_state=seed),
        })
    return models


def train(compare=False, seed=2026, augment=False, output_dir=None):
    data = load_raw()
    splits = split_data(data, seed)
    train_set, validation = splits["train"], splits["validation"]
    if augment:
        train_set = augment_training(train_set)
        check_splits({**splits, "train": train_set})
    X, y = train_set.payload.to_numpy(), train_set.label.to_numpy()
    print(json.dumps({name: {"rows": len(part), "groups": part.variant_group.nunique(),
                              "classes": part.label.value_counts().to_dict()}
                      for name, part in splits.items()}, indent=2), flush=True)
    features = make_features()
    with threadpool_limits(limits=2):
        X_train = features.fit_transform(X, y)
        X_validation = features.transform(validation.payload)
        rows, best, best_key = [], None, (-1, -1)
        for name, estimator in candidates(seed, compare).items():
            started = time.perf_counter()
            print(f"Training {name} ...", flush=True)
            if name == "Calibrated Linear SVM":
                # Calibrate inside TRAIN only. Fit preprocessing separately in
                # each fold so vocabulary/scaling never sees calibration rows.
                folds = list(StratifiedGroupKFold(n_splits=3, shuffle=True, random_state=seed + 2).split(
                    X, y, train_set.variant_group))
                calibrated = CalibratedClassifierCV(
                    Pipeline([("features", make_features()), ("classifier", estimator)]),
                    method="sigmoid", cv=folds, n_jobs=1, ensemble=True)
                calibrated.fit(X, y)
                pipeline = Pipeline([("calibrated", calibrated)])
                prediction = pipeline.predict(validation.payload)
            else:
                kwargs = {}
                if name == "Complement Naive Bayes":
                    kwargs["sample_weight"] = compute_sample_weight("balanced", y)
                estimator.fit(X_train, y, **kwargs)
                pipeline = Pipeline([("features", features), ("classifier", estimator)])
                prediction = estimator.predict(X_validation)
            row = {"model": name, **summarize(validation.label, prediction),
                   "fit_seconds": round(time.perf_counter() - started, 3)}
            rows.append(row)
            print(json.dumps(row), flush=True)
            key = (row["selection_score"], row["macro_f1"])
            if key > best_key:
                best, best_key, best_name = pipeline, key, name

    model_dir = Path(output_dir) if output_dir else ROOT / "machine_learning" / "models"
    model_dir.mkdir(parents=True, exist_ok=True)
    model_path = model_dir / "best_model.pkl"
    # Serialize a real pipeline with all fitted preprocessing, never just estimator.
    temporary = model_path.with_suffix(".tmp")
    joblib.dump(best, temporary, compress=3)
    temporary.replace(model_path)
    manifest = pd.concat([part[["id", "label", "variant_group"]].assign(split=name)
                          for name, part in splits.items()], ignore_index=True)
    manifest_path = model_dir / "split_manifest.csv"
    manifest.to_csv(manifest_path, index=False)
    metadata = {
        "trained_at": datetime.now(timezone.utc).isoformat(), "seed": seed,
        "selected_model": best_name, "selection_rule": SELECTION_RULE,
        "fit_split": "train only; validation selects model; test untouched",
        "augmentation": "URL quote + quote_plus, training rows only" if augment else "none",
        "fit_rows": len(train_set),
        "raw_sha256": raw_hashes(), "model_sha256": sha256(model_path),
        "manifest_sha256": sha256(manifest_path), "feature_names": list(FEATURE_NAMES),
        "python": platform.python_version(),
        "versions": {name: importlib.metadata.version(name) for name in
                     ("scikit-learn", "numpy", "scipy", "pandas", "joblib", "matplotlib", "Flask")},
        "splits": {name: {"rows": len(part), "groups": int(part.variant_group.nunique()),
                          "class_counts": part.label.value_counts().to_dict()}
                   for name, part in splits.items()},
        "validation_comparison": rows,
    }
    (model_dir / "training_metadata.json").write_text(
        json.dumps(metadata, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Saved {best_name}: {model_path}", flush=True)
    return best


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compare", action="store_true", help="Compare all five candidates on validation")
    parser.add_argument("--seed", type=int, default=2026)
    parser.add_argument("--augment", action="store_true", help="Add URL encodings derived only from train rows")
    parser.add_argument("--output-dir", type=Path, help="Separate artifact directory for a candidate experiment")
    args = parser.parse_args()
    train(compare=args.compare, seed=args.seed, augment=args.augment, output_dir=args.output_dir)


if __name__ == "__main__":
    main()
