import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import create_app  # noqa: E402
from backend import database  # noqa: E402


def test_dashboard_shop_and_csrf(tmp_path):
    app = create_app({"TESTING": True, "DATABASE": str(tmp_path / "d.db"), "AUTH_REQUIRED": False})
    client = app.test_client()
    assert client.get("/").status_code == 200
    assert client.post("/ui/shop/search", json={"q": "laptop"}).status_code == 400  # thiếu CSRF
    with client.session_transaction() as sess:
        headers = {"X-CSRF-Token": sess["csrf"]}
    assert client.post("/ui/shop/search", json={"q": "laptop"}, headers=headers).status_code == 200
    assert client.post("/ui/shop/search", json={"q": "' OR 1=1 --"}, headers=headers).status_code == 403
    client.post("/ui/shop/login", json={"username": "an", "password": "s3cretPass"}, headers=headers)
    assert "s3cretPass" not in str(database.history(app.config["DATABASE"]))
    res = client.post("/ui/analyze", json={"payload": "%2527"}, headers=headers).get_json()
    assert [s["output"] for s in res["trace"]] == ["%27", "'"]
