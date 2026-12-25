"""Các route giao diện và API."""
import logging
import secrets
import sqlite3
import uuid
from typing import Any

from flask import (Blueprint, abort, current_app, jsonify, render_template,
                   request, session)

from backend import database, detection
from soc.logging import record_analysis

bp = Blueprint("main", __name__)
logger = logging.getLogger(__name__)
MAX_LEN = 4096


def validate(value: Any) -> str:
    """Kiểm tra đầu vào; giữ nguyên chuỗi gốc (không strip, không decode)."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Vui lòng nhập URL hoặc payload.")
    if len(value) > MAX_LEN:
        raise ValueError(f"Đầu vào dài quá {MAX_LEN} ký tự.")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("Đầu vào chứa ký tự không hợp lệ.") from exc
    return value


def process(payload: str) -> dict[str, Any]:
    result = detection.analyze(payload)
    request_id = uuid.uuid4().hex
    session_id = session.setdefault("sid", uuid.uuid4().hex)
    event_id = None
    try:
        event_id = record_analysis(
            current_app.config["DATABASE"], payload,
            request_id=request_id, session_id=session_id,
            **result)["event_id"]
    except sqlite3.Error:
        logger.exception("Không lưu được lịch sử")
    detection.alert(database.redact(payload), **result, event_id=event_id,
                    request_id=request_id, session_id=session_id)
    return result


def csrf_token() -> str:
    return session.setdefault("csrf", secrets.token_hex(16))


@bp.get("/")
def index() -> str:
    return render_template("index.html", csrf=csrf_token())


@bp.post("/analyze")
def analyze_form():
    sent = request.form.get("csrf", "")
    if not secrets.compare_digest(sent.encode(), csrf_token().encode()):
        abort(400)
    payload = request.form.get("payload", "").replace("\r\n", "\n")
    try:
        result = process(validate(payload))
    except (ValueError, detection.ModelUnavailable) as exc:
        code = 400 if isinstance(exc, ValueError) else 503
        return render_template("index.html", csrf=csrf_token(),
                               error=str(exc), payload=payload), code
    return render_template("result.html", payload=payload, **result)


@bp.post("/api/analyze")
def analyze_api():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error="Body phải là JSON object."), 400
    try:
        return jsonify(process(validate(data.get("payload"))))
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    except detection.ModelUnavailable as exc:
        return jsonify(error=str(exc)), 503


@bp.get("/history")
def history_page() -> str:
    path = current_app.config["DATABASE"]
    return render_template("history.html", rows=database.history(path),
                           stats=database.stats(path))
