"""Điểm khởi chạy ứng dụng phát hiện SQLi/XSS."""
import os
import secrets
from pathlib import Path
from typing import Any

from flask import Flask, Response

from backend.database import init_db
from backend.routes import bp

ROOT = Path(__file__).resolve().parent


def create_app(config: dict[str, Any] | None = None) -> Flask:
    """Tạo và cấu hình ứng dụng Flask."""
    app = Flask(__name__, template_folder="frontend/templates",
                static_folder="frontend/static")
    app.config.update(
        SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
        DATABASE=str(ROOT / "instance" / "history.db"),
        MAX_CONTENT_LENGTH=64 * 1024,
        SESSION_COOKIE_SAMESITE="Strict",
    )
    app.config.update(config or {})
    init_db(app.config["DATABASE"])
    app.register_blueprint(bp)

    @app.after_request
    def security_headers(response: Response) -> Response:
        response.headers["Content-Security-Policy"] = "default-src 'self'"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        return response

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5000, debug=False)
