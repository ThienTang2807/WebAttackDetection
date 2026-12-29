"""Điểm khởi chạy ứng dụng phát hiện tấn công Web (7 nhãn)."""
import logging
import os
import secrets
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

from flask import Flask, Response

from backend.database import init_db
from backend.dashboard import ui
from backend.routes import bp
from engine import hybrid
from security.ratelimit import SlidingWindow

ROOT = Path(__file__).resolve().parent


def _setup_event_log(path: Path) -> None:
    """JSON Lines xoay vòng, sẵn sàng cho Filebeat/Wazuh thu thập."""
    log = logging.getLogger("soc.events")
    for handler in list(log.handlers):
        log.removeHandler(handler)
        handler.close()
    handler = RotatingFileHandler(path, maxBytes=5_000_000, backupCount=3,
                                  encoding="utf-8", delay=True)
    handler.setFormatter(logging.Formatter("%(message)s"))
    log.addHandler(handler)
    log.setLevel(logging.INFO)


def create_app(config: dict[str, Any] | None = None) -> Flask:
    """Tạo và cấu hình ứng dụng Flask."""
    app = Flask(__name__, template_folder="frontend/templates",
                static_folder="frontend/static")
    app.config.update(
        SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
        DATABASE=str(ROOT / "instance" / "history.db"),
        MAX_CONTENT_LENGTH=64 * 1024,
        SESSION_COOKIE_SAMESITE="Strict",
        AUTH_REQUIRED=os.environ.get("WAF_AUTH_REQUIRED", "1") != "0",
        API_KEYS=[k for k in os.environ.get("WAF_API_KEYS", "").split(",") if k],
        ADMIN_USER=os.environ.get("WAF_ADMIN_USER", "analyst"),
        ADMIN_PASSWORD_HASH=os.environ.get("WAF_ADMIN_PASSWORD_HASH", ""),
        JWT_TTL=1800,
        RATE_LIMITS={"analyze": (60, 60), "login": (10, 60)},
    )
    app.config.update(config or {})
    init_db(app.config["DATABASE"])
    app.extensions["limiter"] = SlidingWindow()
    _setup_event_log(Path(app.config["DATABASE"]).parent / "soc_events.jsonl")
    app.register_blueprint(bp)
    app.register_blueprint(ui)
    if not app.config.get("TESTING"):
        try:  # nạp model lúc khởi động để request đầu tiên không chịu cold start
            hybrid.analyze("warmup", fast_path=False)
        except Exception:
            logging.getLogger(__name__).exception("Chưa nạp được model")

    @app.after_request
    def security_headers(response: Response) -> Response:
        response.headers["Content-Security-Policy"] = "default-src 'self'"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        return response

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5000, debug=False)
