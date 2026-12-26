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
from machine_learning.data import augment_training, check_splits, load_raw, split_data
from machine_learning.pipeline import ManualFeatures, make_features
from machine_learning.predict import predict
from preprocessing.feature_extraction import FEATURE_NAMES, to_vector

CASES = [
    ("xin chao", "Benign"),
    ("' OR 1=1--", "SQLi"),
    ("<script>alert(1)</script>", "XSS"),
]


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
    first, second = split_data(data), split_data(data)
    assert sum(map(len, first.values())) == len(data)
    for name in first:
        assert first[name].id.tolist() == second[name].id.tolist()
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
