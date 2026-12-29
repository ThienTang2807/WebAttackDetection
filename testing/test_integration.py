"""Tích hợp 7 nhãn: engine -> SQLite -> giao diện chi tiết cảnh báo."""
import sqlite3
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import create_app  # noqa: E402
from backend import database  # noqa: E402
from engine import hybrid  # noqa: E402
from soc.event_analysis import LABELS  # noqa: E402
from soc.playbook import get_playbook  # noqa: E402

CASES = [("{{7*7}}", "SSTI"), ("../../../../etc/passwd", "PathTraversal"), (";whoami", "CMDi"),
         ('<!DOCTYPE d [<!ENTITY x SYSTEM "file:///etc/passwd">]><d>&x;</d>', "XXE"),
         ('<!DOCTYPE doc SYSTEM "https://lab.example/example.dtd"><doc/>', "XXE")]


@pytest.fixture
def app(tmp_path):
    return create_app({"TESTING": True, "DATABASE": str(tmp_path / "i.db"), "AUTH_REQUIRED": False})


@pytest.mark.parametrize("payload,label", CASES)
def test_label_is_kept_from_api_to_database(app, payload, label):
    result = app.test_client().post("/api/analyze", json={"payload": payload}).get_json()
    assert result["label"] == label and result["action"] != "Allowed"
    assert database.history(app.config["DATABASE"])[0]["label"] == label
    assert database.stats(app.config["DATABASE"])[label] == 1


def test_confidence_is_probability_of_the_label():
    result = hybrid.analyze("{{7*7}}")
    model = hybrid.load_model()
    expected = model.predict_proba(["{{7*7}}"])[0][list(model.classes_).index("SSTI")]
    assert result["confidence"] == round(float(expected), 4)
    assert result["attack_probability"] >= result["confidence"]


def test_detail_status_and_incidents(app):
    client = app.test_client()
    client.get("/")
    with client.session_transaction() as session:
        headers = {"X-CSRF-Token": session["csrf"]}
    client.post("/api/analyze", json={"payload": "%7B%7B7*7%7D%7D"})
    detail = client.get("/ui/events/1").get_json()
    assert detail["event"]["label"] == "SSTI" and detail["trace"]
    assert "corroboration" in detail["reason"] and detail["playbook"]["cwe"] == "CWE-1336"
    assert client.get("/ui/incidents").get_json()["incidents"][0]["event_ids"] == [1]
    url, body = "/ui/events/1/status", {"alert_status": "false_positive"}
    assert client.post(url, json=body).status_code == 400  # thiếu CSRF
    assert client.post(url, json=body, headers=headers).status_code == 200
    assert client.post(url, json={"alert_status": "resolved"}, headers=headers).status_code == 409
    assert client.post(url, json={"alert_status": []}, headers=headers).status_code == 409
    assert client.get("/ui/events/999").status_code == 404
    assert "Báo nhầm" in client.get("/history").text


def test_detail_requires_login(tmp_path):
    secured = create_app({"TESTING": True, "DATABASE": str(tmp_path / "x.db"), "AUTH_REQUIRED": True})
    for url in ("/ui/events/1", "/ui/incidents"):
        assert secured.test_client().get(url).status_code == 401


def test_three_label_database_is_migrated(tmp_path):
    path = str(tmp_path / "old.db")
    with sqlite3.connect(path) as conn:
        conn.execute("CREATE TABLE analysis_history (id INTEGER PRIMARY KEY AUTOINCREMENT, "
                     "created_at TEXT NOT NULL DEFAULT '2026-01-01T00:00:00Z', payload TEXT NOT NULL, "
                     "label TEXT NOT NULL CHECK (label IN ('Benign','SQLi','XSS')), confidence REAL, "
                     "alert_status TEXT, risk_score INTEGER)")
        conn.execute("INSERT INTO analysis_history (id, payload, label, confidence, alert_status, "
                     "risk_score) VALUES (7, 'a', 'XSS', 0.9, 'reviewed', 80)")
    conn.close()
    database.init_db(path)
    database.init_db(path)  # chạy lại không đổi gì
    row = database.get_event(path, 7)
    assert (row["label"], row["alert_status"], row["risk_score"]) == ("XSS", "reviewed", 80)
    assert database.save(path, "{{7*7}}", "SSTI", 0.99) == 8


def test_every_attack_label_has_playbook():
    assert all(get_playbook(label) for label in LABELS if label != "Benign")
