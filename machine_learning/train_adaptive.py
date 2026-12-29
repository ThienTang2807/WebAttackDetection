"""Build a separate LR + calibrated SVM experiment using the archived group split."""
from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import asdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold
from threadpoolctl import threadpool_limits

from machine_learning.adaptive import AdaptiveEnsemble, EXPERIMENT, Policy, RELEASE, probabilities
from machine_learning.data import augment_training, check_splits, sha256
from machine_learning.evaluate import load_experiment
from machine_learning.metrics import summarize
from machine_learning.pipeline import normalized_text
from machine_learning.train import candidates, fit_calibrated_svm
from preprocessing.feature_extraction import FEATURE_NAMES

REPORTS = ROOT / "reports/advanced"
SVM_NAME = "Calibrated Linear SVM"
THRESHOLDS = (0.50, 0.60, 0.70, 0.80, 0.85, 0.90, 0.925, 0.95, 0.975, 0.99)
WEIGHTS = (0.25, 0.50, 0.65, 0.80)
MAX_ROUTED = 0.15
RECALL_TOLERANCE = 0.005
TIE = 0.0005


def prepare_data():
    """Check the archived experiment and reproduce the augmentation in manifest order."""
    primary, meta, splits = load_experiment()
    if (meta["selected_model"] != "Logistic Regression"
            or meta["augmentation"] == "none" or meta["feature_names"] != list(FEATURE_NAMES)):
        raise ValueError("Expected the archived LR pipeline and feature configuration")
    manifest = pd.read_csv(RELEASE / "split_manifest.csv", dtype=str, keep_default_na=False)
    for split in ("train", "validation"):
        ids = manifest.loc[manifest.split == split, "id"]
        splits[split] = splits[split].set_index("id", drop=False).loc[ids].reset_index(drop=True)
    train = augment_training(splits["train"])
    check_splits({**splits, "train": train})
    if len(train) != meta["fit_rows"]:
        raise ValueError("Training augmentation changed")
    validation = splits["validation"]
    keys = validation.payload.map(normalized_text)
    if validation.groupby(keys).variant_group.nunique().gt(1).any():
        raise ValueError("Normalized duplicates across validation groups")
    overlap = keys.isin(set(train.payload.map(normalized_text)))
    return primary, meta, train, validation.loc[~overlap].reset_index(drop=True)


def select_policy(y, primary, expert, classes, *, guarded=True):
    """Select on tuning rows only. Always allow falling back to LR alone."""
    benign = list(classes).index("Benign")
    lr = classes[primary.argmax(axis=1)]
    baseline = summarize(y, lr)
    attacks = y != "Benign"
    misses = (lr[attacks] == "Benign").sum()
    options = [(baseline["selection_score"], 0, Policy(0, 0))]
    for threshold in THRESHOLDS:
        for weight in WEIGHTS:
            policy = Policy(threshold, weight) if guarded else Policy(threshold, weight, 0)
            mask = policy.route(primary)
            if not mask.any() or mask.mean() > MAX_ROUTED:
                continue
            blended = policy.blend(primary, mask, expert[mask], benign)
            predicted = classes[blended.argmax(axis=1)]
            if guarded and (predicted[attacks] == "Benign").sum() > misses:
                continue
            metrics = summarize(y, predicted)
            if metrics["benign_fpr"] > baseline["benign_fpr"]:
                continue
            if any(metrics[key] < baseline[key] - RECALL_TOLERANCE
                   for key in ("attack_macro_recall", "recall_sqli", "recall_xss")):
                continue
            options.append((metrics["selection_score"], int(mask.sum()), policy))
    top = max(row[0] for row in options)
    return min((row for row in options if top - row[0] <= TIE),
               key=lambda row: (row[1], -row[0]))[2]


def crossfit_gate(y, groups, primary, expert, classes, seed, *, guarded=True):
    """Each group's predictions use a gate selected without that group."""
    predictions = np.empty_like(primary)
    routed = np.zeros(len(y), dtype=bool)
    folds = []
    cv = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=seed)
    for tune, held in cv.split(primary, y, groups):
        policy = select_policy(y[tune], primary[tune], expert[tune], classes, guarded=guarded)
        mask = policy.route(primary[held])
        predictions[held] = policy.blend(primary[held], mask, expert[held[mask]], list(classes).index("Benign"))
        routed[held] = mask
        folds.append({"held_rows": len(held), "routed": int(mask.sum()), **asdict(policy)})
    return predictions, routed, folds


def benchmark(models, payloads, seed):
    """Warm up and time real single-item calls, alternating order on identical inputs."""
    samples = payloads.sample(n=min(512, len(payloads)), random_state=seed).tolist()
    elapsed = {name: [] for name in models}
    order = list(models)
    for name in order:
        for payload in samples[:8]:
            models[name].predict_proba([payload])
    for payload in samples:
        order = order[1:] + order[:1]
        for name in order:
            start = time.perf_counter_ns()
            models[name].predict_proba([payload])
            elapsed[name].append((time.perf_counter_ns() - start) / 1e6)
    return {name: {"mean_ms": round(float(np.mean(times)), 3),
                   "p50_ms": round(float(np.percentile(times, 50)), 3),
                   "p95_ms": round(float(np.percentile(times, 95)), 3)}
            for name, times in elapsed.items()}


def compare(primary, expert, validation, seed):
    y = validation.label.to_numpy()
    payloads = validation.payload.to_numpy()
    ensemble = AdaptiveEnsemble(primary, expert, Policy(0, 0))
    classes = ensemble.classes_
    # Cache both matrices only for offline selection, never for live inference.
    first = probabilities(primary, payloads)
    second = ensemble.expert_probabilities(payloads)
    groups = validation.variant_group.to_numpy()
    plain, plain_routed, _ = crossfit_gate(y, groups, first, second, classes, seed, guarded=False)
    oof, routed, folds = crossfit_gate(y, groups, first, second, classes, seed)
    policy = select_policy(y, first, second, classes)
    final = AdaptiveEnsemble(primary, expert, policy)
    actual, mask = final.predict_with_routing(payloads)
    np.testing.assert_array_equal(mask, policy.route(first))
    expected = policy.blend(first, mask, second[mask], ensemble.benign_index)
    np.testing.assert_allclose(actual, expected, atol=1e-10)
    scores = []
    for name, values, calls in (("Logistic Regression", first, 0), (SVM_NAME, second, len(y)),
                                ("Cascade (no guard)", plain, int(plain_routed.sum())),
                                ("Adaptive Ensemble", oof, int(routed.sum()))):
        pred = classes[values.argmax(axis=1)]
        scores.append({"model": name, "rows": len(y), "svm_calls": calls,
                       "benign_flagged": int(((pred != "Benign") & (y == "Benign")).sum()),
                       "attacks_missed": int(((pred == "Benign") & (y != "Benign")).sum()),
                       **summarize(y, pred)})
    print(pd.DataFrame(scores).to_string(index=False), flush=True)
    timings = benchmark({"Logistic Regression": primary, SVM_NAME: expert,
                         "Adaptive Ensemble": final}, validation.payload, seed)
    return policy, scores, folds, timings, int(mask.sum())


def run(reuse_svm=False):
    primary, meta, train, validation = prepare_data()
    print(f"Train {len(train)} / Validation {len(validation)}", flush=True)
    info = {key: meta[key] for key in ("model_sha256", "manifest_sha256", "seed")}
    path = EXPERIMENT / "svm.pkl"
    config = EXPERIMENT / "policy.json"
    if reuse_svm:
        saved = json.loads(config.read_text(encoding="utf-8"))
        if any(saved[key] != value for key, value in info.items()) or saved["svm_sha256"] != sha256(path):
            raise ValueError("The SVM belongs to a different experiment")
        expert = joblib.load(path)
    else:
        print("Fitting SVM on train with group calibration ...", flush=True)
        estimator = candidates(meta["seed"], True)[SVM_NAME]
        expert = fit_calibrated_svm(estimator, train, meta["seed"])
    policy, scores, folds, timings, final_calls = compare(primary, expert, validation, meta["seed"])
    EXPERIMENT.mkdir(parents=True, exist_ok=True)
    if not reuse_svm:
        tmp = path.with_suffix(".tmp")
        joblib.dump(expert, tmp, compress=3)
        tmp.replace(path)
    info.update(svm_sha256=sha256(path), policy=asdict(policy))
    config.write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8")
    REPORTS.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(scores).to_csv(REPORTS / "adaptive_validation.csv", index=False, lineterminator="\n")
    details = {**info, "validation_excluded": meta["splits"]["validation"]["rows"] - len(validation),
               "groups": int(validation.variant_group.nunique()), "folds": folds,
               "final_svm_calls": final_calls, "timings": timings}
    (REPORTS / "adaptive_run.json").write_text(json.dumps(details, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(details, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reuse-svm", action="store_true", help="Reuse the verified experimental SVM")
    with threadpool_limits(limits=2):
        run(parser.parse_args().reuse_svm)
