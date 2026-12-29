"""Routing, group separation and the opt-in inference contract."""
import json
import sys
from pathlib import Path

import numpy as np
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from machine_learning import adaptive, train_adaptive
from machine_learning.adaptive import AdaptiveEnsemble, Policy
from machine_learning.data import LABELS
from machine_learning.predict import predict, predict_adaptive


class RecordedModel:
    def __init__(self, rows, labels=LABELS):
        self.classes_ = np.array(labels)
        self.rows = rows
        self.calls = []

    def predict_proba(self, payloads):
        self.calls.append(list(payloads))
        return np.asarray([self.rows[p] for p in payloads])


def test_route_only_uncertain_rows_and_align_expert_columns():
    certain = [0.9, 0.1, 0, 0, 0, 0, 0]
    primary = RecordedModel({"a": certain, "b": [0.4, 0.6, 0, 0, 0, 0, 0],
                             "c": [0, 0.3, 0.7, 0, 0, 0, 0]})
    expert = RecordedModel({"b": [0, 0, 0, 0, 0, 0, 1], "c": [0, 0, 0, 0, 0, 1, 0]},
                           LABELS[::-1])
    model = AdaptiveEnsemble(primary, expert, Policy(0.9, 0.75))
    assert model.predict(["a"]).tolist() == ["Benign"]
    assert expert.calls == []
    values, mask = model.predict_with_routing(["b", "a", "c"])
    assert expert.calls == [["b", "c"]]
    assert mask.tolist() == [True, False, True]
    np.testing.assert_allclose(values[:, :3], [[0.85, 0.15, 0], certain[:3], [0, 0.825, 0.175]])
    assert model.predict_proba([]).shape == (0, 7)


def test_invalid_policy_labels_and_probabilities_fail_closed():
    with pytest.raises(ValueError):
        Policy(0.95, float("nan"))
    primary = RecordedModel({"a": [0.5, 0.5, 0, 0, 0, 0, 0]})
    with pytest.raises(ValueError, match="labels"):
        AdaptiveEnsemble(primary, RecordedModel({}, LABELS[:-1]), Policy(0.9, 0.5))
    bad = RecordedModel({"a": [float("nan")] * 7})
    with pytest.raises(ValueError, match="probabilities"):
        AdaptiveEnsemble(primary, bad, Policy(0.9, 0.5)).predict(["a"])


def test_policy_respects_budget_and_falls_back_to_lr():
    classes = np.array(LABELS)
    y = np.repeat(classes, 10)
    perfect = np.repeat(np.eye(7), 10, axis=0)
    first = perfect.copy()
    first[0, :2] = [0.4, 0.6]
    chosen = train_adaptive.select_policy(y, first, perfect, classes)
    routed = chosen.route(first)
    assert routed.sum() == 1
    assert chosen.blend(first, routed, perfect[routed], benign_index=0)[0].argmax() == 0
    assert train_adaptive.select_policy(y, first, first, classes) == Policy(0, 0)
    first[:15, :2] = [0.4, 0.6]
    assert train_adaptive.select_policy(y, first, perfect, classes) == Policy(0, 0)


def test_crossfit_holds_out_whole_groups(monkeypatch):
    groups = np.repeat(np.arange(35), 2)
    y = np.repeat(LABELS, 10)
    first = np.column_stack([groups, np.zeros((len(y), 6))])
    held = []

    def record(labels, primary, expert, classes, *, guarded):
        missing = set(groups) - set(primary[:, 0])
        assert len(primary) + 2 * len(missing) == len(y)
        held.extend(missing)
        return Policy(0, 0)

    monkeypatch.setattr(train_adaptive, "select_policy", record)
    values, mask, folds = train_adaptive.crossfit_gate(y, groups, first, first, LABELS, 2026)
    assert len(folds) == 5 and sorted(held) == list(range(35))
    np.testing.assert_array_equal(values, first)
    assert not mask.any()


def test_guard_keeps_attack_distribution_until_benign_evidence_is_strong():
    classes = LABELS[::-1]
    primary = RecordedModel({"a": [0, 0, 0, 0, 0, 0.6, 0.4],
                             "b": [0, 0, 0, 0, 0, 0.6, 0.4]}, classes)
    expert = RecordedModel({"a": [0.89, 0.11, 0, 0, 0, 0, 0],
                            "b": [0.90, 0.10, 0, 0, 0, 0, 0]})
    model = AdaptiveEnsemble(primary, expert, Policy(0.8, 0.65))
    values = model.predict_proba(["a", "b"])
    np.testing.assert_allclose(values[0], primary.rows["a"])
    assert model.classes_[values[1].argmax()] == "Benign"
    np.testing.assert_allclose(values.sum(axis=1), 1.0)


def test_mismatched_svm_is_rejected_before_loading(tmp_path, monkeypatch):
    config = json.loads((adaptive.EXPERIMENT / "policy.json").read_text())
    (tmp_path / "policy.json").write_text(json.dumps(config))
    (tmp_path / "svm.pkl").write_bytes(b"wrong artifact")
    monkeypatch.setattr(adaptive, "EXPERIMENT", tmp_path)
    with pytest.raises(ValueError, match="does not match"):
        adaptive.load_adaptive.__wrapped__()


def test_shipped_model_opt_in_and_original_contract():
    for payload, label in [("xin chao", "Benign"), ("' OR 1=1--", "SQLi"),
                           ("<script>alert(1)</script>", "XSS")]:
        result = predict_adaptive(payload)
        assert set(result) == {"label", "confidence"}
        assert result["label"] == label and 0 <= result["confidence"] <= 1
        assert isinstance(predict_adaptive(payload, details=True)["used_svm"], bool)
        assert predict(payload)["label"] == label
    assert not predict_adaptive("xin chao", details=True)["used_svm"]
    routed = predict_adaptive("a/b", details=True)
    assert routed["used_svm"] and routed["label"] == "Benign"
    with pytest.raises(ValueError):
        predict_adaptive(" ")
    with pytest.raises(TypeError):
        predict_adaptive(None)
