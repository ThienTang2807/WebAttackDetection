"""Kiểm thử Anti-Evasion, Hybrid Engine, XAI, Auth, Rate Limit, CEF, middleware."""
import base64
import sys
from pathlib import Path

import pytest
from werkzeug.security import generate_password_hash

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import create_app  # noqa: E402
from backend import database  # noqa: E402
from demo_protected_app import app as protected  # noqa: E402
from engine import hybrid  # noqa: E402
from preprocessing.preprocessing import preprocess  # noqa: E402
from soc.events import request_context, to_cef  # noqa: E402

ATTACK = "' OR 1=1--"


@pytest.mark.parametrize("encoded", [
    "%2527%2520OR%25201%253D1--",
    base64.b64encode(ATTACK.encode()).decode(),
    "&#39; OR 1&#61;1--",
    "\\u0027 OR 1\\x3d1--",
    base64.b64encode(b"%27%20OR%201%3D1--").decode(),
])
def test_evasion_is_decoded_and_blocked(encoded):
    assert preprocess(encoded).text == ATTACK
    result = hybrid.analyze(encoded)
    assert result["action"] == "Blocked" and result["label"] == "SQLi"
    assert result["obfuscation_depth"] >= 1


def test_sql_comment_obfuscation():
    result = hybrid.analyze("1 UN/**/ION SEL/**/ECT null,null")
    assert "Union-based" in result["matched_techniques"]


@pytest.mark.parametrize("value", ["cGFzc3dvcmQxMjM0", "page=2&copy=1", "internationalization"])
def test_harmless_values_are_not_rewritten(value):
    assert preprocess(value).text == value


def test_ml_explanation_points_at_evidence():
    result = hybrid.analyze("<img src=x onerror=alert(1)>", fast_path=False)
    assert result["highlighted_tokens"]
    for token in result["highlighted_tokens"]:
        assert result["normalized_payload"][token["start"]:token["end"]] == token["token"]
    assert result["severity"] in {"High", "Critical"}


@pytest.fixture
def secured(tmp_path):
    return create_app({
        "TESTING": True, "DATABASE": str(tmp_path / "s.db"), "AUTH_REQUIRED": True,
        "API_KEYS": ["k" * 32], "ADMIN_USER": "analyst",
        "ADMIN_PASSWORD_HASH": generate_password_hash("correct horse"),
        "RATE_LIMITS": {"analyze": (3, 60), "login": (5, 60)}})


def test_auth_rate_limit_and_workflow(secured):
    client = secured.test_client()
    body = {"payload": ATTACK, "context": {"src_ip": "203.0.113.9"}}
    assert client.post("/api/analyze", json=body).status_code == 401
    ok = client.post("/api/analyze", json=body, headers={"X-API-Key": "k" * 32})
    assert ok.status_code == 200
    assert client.get("/api/soc/events").status_code == 401
    token = client.post("/api/auth/token", json={
        "username": "analyst", "password": "correct horse"}).get_json()["access_token"]
    auth = {"Authorization": f"Bearer {token}"}
    row = client.get("/api/soc/events", headers=auth).get_json()["events"][0]
    assert row["src_ip"] == "203.0.113.9" and row["peer_ip"] == "127.0.0.1"
    assert client.patch(f"/api/soc/events/{row['id']}", headers=auth,
                        json={"alert_status": "reviewed"}).status_code == 200
    client.post("/api/analyze", json=body)
    # Đổi IP khai báo / X-Forwarded-For không vượt được rate limit.
    limited = client.post("/api/analyze", json=body, headers={"X-Forwarded-For": "1.2.3.4"})
    assert limited.status_code == 429 and "Retry-After" in limited.headers
    assert client.get("/history").status_code == 302


def test_cef_injection_is_escaped():
    context = request_context({"src_ip": "not-an-ip", "user_agent": "a\nCEF:0|x"}, "127.0.0.1", "")
    line = to_cef({"label": "XSS", "severity": "High", "endpoint": "a=b\nc", **{
        "src_ip": context["src_ip"], "user_agent": context["user_agent"]}})
    assert "\n" not in line and "a\\=b\\nc" in line and context["src_ip"] == "127.0.0.1"


def test_redacts_encoded_secret():
    assert "hunter2" not in database.redact("password%3Dhunter2")


@pytest.mark.parametrize("url,status", [
    ("/search?q=ao+so+mi", 200), ("/search?q=%27%20OR%201%3D1--", 403),
    ("/search?q=%3Cscript%3Ealert(1)%3C/script%3E", 403)])
def test_middleware(url, status):
    assert protected.test_client().get(url).status_code == status


def test_plain_word_is_monitored_not_blocked():
    assert hybrid.analyze("sleep")["action"] != "Blocked"
