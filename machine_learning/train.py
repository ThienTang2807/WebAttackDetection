"""Train a baseline, or compare models using group-held-out validation.

python machine_learning/train.py --supplement
python machine_learning/train.py --compare --output-dir machine_learning/experiments/trial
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
import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import (ExtraTreesClassifier, RandomForestClassifier,
                              StackingClassifier, VotingClassifier)
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.naive_bayes import ComplementNB
from sklearn.pipeline import Pipeline
from sklearn.svm import LinearSVC
from sklearn.tree import DecisionTreeClassifier
from sklearn.utils.class_weight import compute_sample_weight
from threadpoolctl import threadpool_limits

from machine_learning.data import (augment_training, check_splits, load_raw, load_saved_splits,
                                   raw_hashes, sha256, split_data)
from machine_learning.metrics import summarize
from machine_learning.pipeline import make_features
from preprocessing.feature_extraction import FEATURE_NAMES

SELECTION_RULE = "0.5*macro_f1 + 0.4*attack_macro_recall + 0.1*(1-benign_fpr); validation only; within 0.002 of best counts as tie, lowest latency wins"
AUGMENTATION = "URL, form, double-URL, Base64, HTML entity, unicode escape, SQL comment; training rows only"


def candidates(seed, compare):
    models = {"Logistic Regression": LogisticRegression(
        C=4.0, max_iter=2000, class_weight="balanced", random_state=seed)}
    if compare:
        models.update({
            "Decision Tree": DecisionTreeClassifier(class_weight="balanced", random_state=seed),
            "Random Forest": RandomForestClassifier(
                n_estimators=200, class_weight="balanced", n_jobs=2, random_state=seed),
            "Extra Trees": ExtraTreesClassifier(
                n_estimators=200, class_weight="balanced", n_jobs=2, random_state=seed),
            "Complement Naive Bayes": ComplementNB(alpha=0.5),
            "Calibrated Linear SVM": LinearSVC(
                C=1.0, class_weight="balanced", max_iter=10000, dual="auto", random_state=seed),
        })
        trees = ExtraTreesClassifier(
            n_estimators=100, class_weight="balanced", n_jobs=1, random_state=seed)
        linear = LogisticRegression(C=4.0, max_iter=2000, class_weight="balanced", random_state=seed)
        models["Soft Voting (LR+ET)"] = VotingClassifier(
            [("lr", linear), ("et", trees)], voting="soft")
        # cv được gán trong train() bằng fold theo variant_group.
        models["Stacking (LR+ET+CNB)"] = StackingClassifier(
            [("lr", linear), ("et", ExtraTreesClassifier(n_estimators=50, class_weight="balanced",
                                        n_jobs=1, random_state=seed)), ("nb", ComplementNB(alpha=0.5))],
            final_estimator=LogisticRegression(max_iter=2000), stack_method="predict_proba")
    return models


def fit_calibrated_svm(estimator, train_set, seed):
    """Keep the vocabulary, scaler and classifier inside each group calibration fold."""
    X, y = train_set.payload.to_numpy(), train_set.label.to_numpy()
    folds = list(StratifiedGroupKFold(n_splits=3, shuffle=True, random_state=seed + 2).split(
        X, y, train_set.variant_group))
    calibrated = CalibratedClassifierCV(
        Pipeline([("features", make_features()), ("classifier", estimator)]),
        method="sigmoid", cv=folds, n_jobs=1, ensemble=True)
    calibrated.fit(X, y)
    return Pipeline([("calibrated", calibrated)])


def choose_thresholds(labels, probabilities, classes):
    """Chọn ngưỡng theo ngân sách FPR trên VALIDATION (không nhìn test)."""
    p_attack = 1 - probabilities[:, list(classes).index("Benign")]
    benign = np.sort(p_attack[np.asarray(labels) == "Benign"])
    def threshold(budget):
        return float(min(0.99, max(0.30, np.nextafter(benign[int((1 - budget) * (len(benign) - 1))], 1))))
    return {"monitor_threshold": round(threshold(0.02), 4) , "block_threshold": round(max(threshold(0.003), threshold(0.02)), 4)}


def fit_candidates(train_set, validation, seed, compare, only):
    """Fit on training rows and score on validation. No access to the test split or model files."""
    X, y = train_set.payload.to_numpy(), train_set.label.to_numpy()
    features = make_features()
    with threadpool_limits(limits=2):
        X_train = features.fit_transform(X, y)
        X_validation = features.transform(validation.payload)
        rows, fitted = [], {}
        for name, estimator in candidates(seed, compare).items():
            if only and name not in only:
                continue
            started = time.perf_counter()
            print(f"Training {name} ...", flush=True)
            if name.startswith("Stacking"):
                estimator.set_params(cv=list(StratifiedGroupKFold(
                    n_splits=3, shuffle=True, random_state=seed + 2).split(X, y, train_set.variant_group)))
            if name == "Calibrated Linear SVM":
                pipeline = fit_calibrated_svm(estimator, train_set, seed)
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
            timings = []
            for sample in validation.payload.sample(n=min(40, len(validation)), random_state=seed):
                tick = time.perf_counter()
                pipeline.predict_proba([sample])
                timings.append((time.perf_counter() - tick) * 1000)
            row["latency_ms_p50"] = round(float(np.median(timings)), 2)
            rows.append(row)
            print(json.dumps(row), flush=True)
            fitted[name] = pipeline

    if not rows:
        raise ValueError("No matching models. Check --compare and --models.")
    return rows, fitted, features


def supplement():
    """Record additional validation scores without selecting or saving a classifier."""
    model_dir = ROOT / "machine_learning" / "models"
    meta, splits = load_saved_splits(model_dir)
    if (meta["augmentation"] != AUGMENTATION
            or meta["feature_names"] != list(FEATURE_NAMES)
            or meta["selection_rule"] != SELECTION_RULE):
        raise ValueError("Feature, augmentation or scoring settings differ from the original comparison")
    train_set = augment_training(splits["train"])
    check_splits({**splits, "train": train_set})
    if len(train_set) != meta["fit_rows"]:
        raise ValueError("Training row count changed after augmentation")
    names = ["Decision Tree", "Random Forest", "Calibrated Linear SVM"]
    rows, _, _ = fit_candidates(train_set, splits["validation"], meta["seed"], True, names)
    if {row["model"] for row in rows} != set(names):
        raise ValueError("Incomplete supplemental comparison")
    result = {key: meta[key] for key in ("model_sha256", "manifest_sha256", "raw_sha256",
                                       "seed", "augmentation", "fit_rows", "feature_names", "selection_rule")}
    result["versions"] = {name: importlib.metadata.version(name) for name in meta["versions"]}
    result["validation_comparison"] = rows
    report = ROOT / "reports" / "supplemental_validation.json"
    report.parent.mkdir(parents=True, exist_ok=True)
    report.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"Saved validation scores only: {report}", flush=True)


def train(compare=False, seed=2026, augment=False, output_dir=None, only=None):
    release_dir = ROOT / "machine_learning" / "models"
    model_dir = Path(output_dir) if output_dir else release_dir
    if model_dir.resolve() == release_dir.resolve() and (release_dir / "best_model.pkl").exists():
        if output_dir:
            raise ValueError("Use a separate --output-dir to preserve the evaluated pipeline")
        model_dir = ROOT / "machine_learning" / "experiments" / "latest"
    print(f"Training output: {model_dir}", flush=True)
    splits = split_data(load_raw(), seed)
    train_set, validation = splits["train"], splits["validation"]
    if augment:
        train_set = augment_training(train_set)
        check_splits({**splits, "train": train_set})
    rows, fitted, features = fit_candidates(train_set, validation, seed, compare, only)
    top = max(row["selection_score"] for row in rows)
    best_name = min((row for row in rows if top - row["selection_score"] <= 0.002),
                    key=lambda row: row["latency_ms_p50"])["model"]
    best = fitted[best_name]
    model_dir.mkdir(parents=True, exist_ok=True)
    model_path = model_dir / "best_model.pkl"
    # Serialize a real pipeline with all fitted preprocessing, never just estimator.
    temporary = model_path.with_suffix(".tmp")
    joblib.dump(best, temporary, compress=3)
    temporary.replace(model_path)
    # Baseline XAI: trung bình đặc trưng đã scale của mẫu Benign trong TRAIN.
    manual = features.transform(train_set.payload[train_set.label == "Benign"])[:, -len(FEATURE_NAMES):]
    config = choose_thresholds(validation.label, best.predict_proba(validation.payload), best.classes_)
    config["feature_baseline"] = [float(v) for v in np.asarray(manual.mean(axis=0)).ravel()]
    (model_dir / "engine_config.json").write_text(json.dumps(config, indent=2), encoding="utf-8")
    manifest = pd.concat([part[["id", "label", "variant_group"]].assign(split=name)
                          for name, part in splits.items()], ignore_index=True)
    manifest_path = model_dir / "split_manifest.csv"
    manifest.to_csv(manifest_path, index=False, lineterminator="\n")
    metadata = {
        "trained_at": datetime.now(timezone.utc).isoformat(), "seed": seed,
        "selected_model": best_name, "selection_rule": SELECTION_RULE,
        "fit_split": "train only; validation selects model; test untouched",
        "augmentation": AUGMENTATION if augment else "none",
        "fit_rows": len(train_set),
        "raw_sha256": raw_hashes(), "model_sha256": sha256(model_path),
        "manifest_sha256": sha256(manifest_path), "feature_names": list(FEATURE_NAMES),
        "python": platform.python_version(),
        "versions": {name: importlib.metadata.version(name) for name in
                     ("scikit-learn", "numpy", "scipy", "pandas", "joblib", "matplotlib", "Flask")},
        "splits": {name: {"rows": len(part), "groups": int(part.variant_group.nunique()),
                          "class_counts": part.label.value_counts().to_dict(),
                          "class_groups": part.groupby("label").variant_group.nunique().to_dict()}
                   for name, part in splits.items()},
        "validation_comparison": rows,
    }
    (model_dir / "training_metadata.json").write_text(
        json.dumps(metadata, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Saved {best_name}: {model_path}", flush=True)
    return best


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--supplement", action="store_true",
                        help="Run only the three additional comparisons and save metrics under reports/")
    parser.add_argument("--compare", action="store_true", help="Compare all candidates on validation")
    parser.add_argument("--seed", type=int, default=2026)
    parser.add_argument("--augment", action="store_true", help="Add URL encodings derived only from train rows")
    parser.add_argument("--output-dir", type=Path, help="Separate artifact directory for a candidate experiment")
    parser.add_argument("--models", nargs="+", help="Train only these candidates (use with --compare)")
    args = parser.parse_args()
    if args.supplement:
        if len(sys.argv) != 2:
            parser.error("--supplement uses the frozen experiment settings and takes no other options")
        supplement()
        return
    train(compare=args.compare, seed=args.seed, augment=args.augment, output_dir=args.output_dir, only=args.models)


if __name__ == "__main__":
    main()
