"""Real artifact and HTTP/form integration checks (no fake predictor)."""
import sys
import json
import subprocess
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app import create_app
from machine_learning.data import (LABELS, RAW_FILES, augment_training, check_splits,
                                   load_raw, load_saved_splits, split_data)
from machine_learning.pipeline import ManualFeatures, make_features
from machine_learning.predict import predict
from preprocessing.feature_extraction import FEATURE_NAMES, to_vector

CASES = [
    ("xin chao", "Benign"),
    ("' OR 1=1--", "SQLi"),
    ("<script>alert(1)</script>", "XSS"),
]


@pytest.mark.parametrize("payload,expected", CASES + [
    (";whoami", "CMDi"),
    ("../../etc/passwd", "PathTraversal"),
    ("{{7*7}}", "SSTI"),
    ('<!DOCTYPE doc SYSTEM "https://lab.example/example.dtd"><doc/>', "XXE"),
])
def test_predict_seven_labels(payload, expected):
    assert predict(payload)["label"] == expected


@pytest.mark.parametrize("payload,expected", CASES)
def test_real_predict_api_and_form(tmp_path, payload, expected):
    result = predict(payload)
    assert result["label"] == expected
    assert isinstance(result["confidence"], float)
    assert 0 <= result["confidence"] <= 1
    app = create_app({"TESTING": True, "DATABASE": str(tmp_path / "real.db"),
                      "AUTH_REQUIRED": False})
    client = app.test_client()
    response = client.post("/api/analyze", json={"payload": payload})
    assert response.status_code == 200
    assert response.get_json()["label"] == expected
    assert client.get("/").status_code == 200
    with client.session_transaction() as session:
        csrf = session["csrf"]
    response = client.post("/analyze", data={"payload": payload, "csrf": csrf})
    assert response.status_code == 200
    assert expected in response.text
    if expected == "XSS":
        assert "<script>" not in response.text
        assert "&lt;script&gt;" in response.text


def test_raw_groups_are_disjoint_and_split_reproducible():
    data = load_raw()
    assert len(RAW_FILES) == 8
    assert data.label.value_counts().to_dict() == {
        "Benign": 16950, "SQLi": 7500, "XSS": 2936, "CMDi": 2011,
        "PathTraversal": 3750, "SSTI": 1002, "XXE": 531,
    }
    assert data.loc[data.label == "XXE", "variant_group"].nunique() == 56
    metadata, saved = load_saved_splits(ROOT / "machine_learning/models")
    recreated = split_data(data, metadata["seed"])
    assert sum(map(len, saved.values())) == len(data)
    for name in saved:
        assert set(saved[name].label) == set(LABELS)
        # Row order affects the deterministic sample used by augmentation.
        assert saved[name].id.tolist() == recreated[name].id.tolist()
    # split_data also checks group, ID and exact-payload overlaps.


def test_original_encoding_features_and_train_only_vocabulary():
    payload = "%253Cscript%253Ealert(1)%253C/script%253E"
    vector = ManualFeatures().transform([payload])
    np.testing.assert_array_equal(vector[0], to_vector(payload))
    assert vector.shape == (1, len(FEATURE_NAMES))
    assert vector[0, FEATURE_NAMES.index("pct_encoded_count")] > 0
    features = make_features().fit(["hello world", "hello friend"])
    vocabulary = features.transformer_list[0][1].vocabulary_.copy()
    features.transform(["zzzzquuxzzzz", payload])
    assert features.transformer_list[0][1].vocabulary_ == vocabulary
    assert "zz" not in vocabulary


@pytest.mark.parametrize("value,error", [(None, TypeError), (42, TypeError), ("  ", ValueError)])
def test_predict_rejects_invalid_input(value, error):
    with pytest.raises(error):
        predict(value)


def test_redteam_is_separate_from_all_raw_data():
    raw = load_raw()
    redteam = pd.read_csv(ROOT / "testing" / "redteam_cases.csv", dtype=str, keep_default_na=False)
    assert len(redteam) == 942
    assert not set(raw.variant_group) & set(redteam.variant_group)
    assert not set(raw.payload) & set(redteam.payload)


def test_saved_pipeline_loads_in_fresh_process_from_another_directory(tmp_path):
    process = subprocess.run(
        [sys.executable, str(ROOT / "machine_learning" / "predict.py"), "xin chao"],
        cwd=tmp_path, capture_output=True, text=True, check=True)
    assert json.loads(process.stdout) == predict("xin chao")


def test_augmentation_keeps_parent_groups_inside_train():
    splits = split_data(load_raw())
    augmented = augment_training(splits["train"])
    assert set(augmented.variant_group) == set(splits["train"].variant_group)
    assert len(augmented) > len(splits["train"])
    check_splits({**splits, "train": augmented})
    public_cases = pd.read_csv(ROOT / "testing/redteam_cases.csv", dtype=str, keep_default_na=False)
    assert not set(augmented.payload).intersection(public_cases.payload)


def test_new_labels_round_trip_through_saved_model():
    from machine_learning.predict import load_model

    manifest = pd.read_csv(ROOT / "machine_learning/models/split_manifest.csv")
    validation = load_raw().merge(manifest.loc[manifest.split == "validation", ["id"]], on="id")
    model = load_model()
    assert set(model.classes_) == set(LABELS)
    for label in ("CMDi", "PathTraversal", "SSTI", "XXE"):
        samples = validation.loc[validation.label == label, "payload"].iloc[:10]
        batch = model.predict(samples)
        results = [predict(payload) for payload in samples]
        assert [row["label"] for row in results] == batch.tolist()
        assert label in batch
        assert all(0 <= row["confidence"] <= 1 for row in results)


def test_redteam_records_new_predictions_even_on_old_benchmark():
    from testing.run_redteam import normalize, outcome, summarize

    pairs = [("Benign", "CMDi"), ("SQLi", "SSTI"), ("XXE", "Benign"),
             ("PathTraversal", "PathTraversal")]
    rows = []
    for expected, predicted in pairs:
        label, _ = normalize({"label": predicted, "confidence": 0.8})
        rows.append(dict(expected_label=expected, predicted_label=label,
                         sample_type="test", outcome=outcome(expected, label)))
    summary = summarize(rows)
    assert summary["false_positive"] == summary["false_negative"] == 1
    assert summary["wrong_attack_type"] == 1
    assert summary["confusion_matrix"]["PathTraversal"]["PathTraversal"] == 1
    assert summary["per_class"]["XSS"]["recall"] is None


def test_sealed_manifest_rejects_unrelated_file_before_prediction():
    from testing.run_redteam import verify_sealed

    with pytest.raises(SystemExit, match="manifest"):
        verify_sealed(ROOT / "testing/redteam_cases.csv", [])


def test_comparisons_and_sealed_result_are_bound_to_the_frozen_run():
    from machine_learning.evaluate import load_comparison, sealed_section

    reports = ROOT / "reports"
    meta = json.loads((ROOT / "machine_learning/models/training_metadata.json").read_text(encoding="utf-8"))
    scores = load_comparison(reports, meta)
    assert scores.model.is_unique
    assert set(scores.loc[scores.phase == "supplement", "model"]) == {
        "Decision Tree", "Random Forest", "Calibrated Linear SVM"}
    assert set(scores.loc[scores.phase == "selection", "model"]) == {
        row["model"] for row in meta["validation_comparison"]}
    assert sealed_section(reports, meta)
    assert not sealed_section(reports, {**meta, "model_sha256": "unrelated"})
    with pytest.raises(ValueError, match="manifest_sha256"):
        load_comparison(reports, {**meta, "manifest_sha256": "other-split"})
