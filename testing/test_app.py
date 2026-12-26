"""Kiểm thử đầu-cuối bằng model GIẢ (không đo độ chính xác)."""
import sys
from pathlib import Path

import numpy as np
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import create_app  # noqa: E402
from backend import database  # noqa: E402
from engine import hybrid  # noqa: E402


class Stub:
    classes_ = ["Benign", "SQLi", "XSS"]

    def predict_proba(self, rows):
        return np.array([[0.05, 0.05, 0.9] if "<script" in r else
                         [0.05, 0.9, 0.05] if "' OR" in r else
                         [0.9, 0.05, 0.05] for r in rows])


@pytest.fixture
def app(tmp_path, monkeypatch):
    monkeypatch.setattr(hybrid, "load_model", Stub)
    return create_app({"DATABASE": str(tmp_path / "t.db"), "TESTING": True,
                       "AUTH_REQUIRED": False})


@pytest.mark.parametrize("payload,label", [
    ("xin chao", "Benign"), ("' OR 1=1--", "SQLi"),
    ("<script>alert(1)</script>", "XSS")])
def test_api(app, payload, label):
    res = app.test_client().post("/api/analyze", json={"payload": payload})
    assert res.get_json()["label"] == label


@pytest.mark.parametrize("body", [{}, {"payload": "  "}, {"payload": 5},
                                  {"payload": "a" * 4097}, [1],
                                  {"payload": "\ud800"}])
def test_bad_input(app, body):
    assert app.test_client().post("/api/analyze", json=body).status_code == 400


def test_pages_escape_payload(app):
    client = app.test_client()
    client.get("/")
    with client.session_transaction() as sess:
        token = sess["csrf"]
    res = client.post("/analyze", data={
        "csrf": token, "payload": "<script>alert(1)</script>"})
    for page in (res.text, client.get("/history").text):
        assert "<script>" not in page and "&lt;script&gt;" in page


def test_csrf(app):
    res = app.test_client().post("/analyze", data={"payload": "a"})
    assert res.status_code == 400


def test_redaction(app):
    app.test_client().post("/api/analyze",
                           json={"payload": "user=a&password=123456"})
    saved = database.history(app.config["DATABASE"])[0]["payload"]
    assert "123456" not in saved


def test_no_model(app, monkeypatch):
    def broken():
        raise RuntimeError("no model")
    monkeypatch.setattr(hybrid, "load_model", broken)
    res = app.test_client().post("/api/analyze", json={"payload": "a"})
    assert res.status_code == 503
