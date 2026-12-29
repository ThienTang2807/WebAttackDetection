"""Các route giao diện và API."""
import hashlib
import logging
import secrets
import sqlite3
import uuid
from typing import Any

from flask import (Blueprint, abort, current_app, g, jsonify, redirect, render_template,
                   request, session, url_for)

from backend import database, detection
from security.auth import check_admin, issue_token, require_analyst, require_api_key
from security.ratelimit import rate_limit
from soc import events
from soc.event_analysis import summarize_events
from soc.logging import record_analysis, update_alert

bp = Blueprint("main", __name__)
logger = logging.getLogger(__name__)
event_logger = logging.getLogger("soc.events")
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


def process(payload: str, declared: Any = None,
            stored: str | None = None) -> dict[str, Any]:
    result = detection.analyze(payload)
    request_id = uuid.uuid4().hex
    session_id = session.setdefault("sid", uuid.uuid4().hex)
    context = events.request_context(declared, request.remote_addr or "",
                                     request.headers.get("User-Agent", ""))
    meta = {**context,
            **{k: result.get(k) for k in ("action", "severity", "risk_score", "attack_probability",
                                          "detection_source", "obfuscation_depth")},
            "techniques": result.get("matched_techniques", []),
            "inference_ms": result.get("inference_time_ms")}
    event_id = None
    try:
        event_id = record_analysis(
            current_app.config["DATABASE"], stored or payload, result["label"], result["confidence"],
            request_id=request_id, session_id=session_id, meta=meta)["event_id"]
    except sqlite3.Error:
        logger.exception("Không lưu được lịch sử")
    # Log cấu trúc: chỉ hash của payload, không ghi nội dung thô.
    event_logger.info(events.to_json({
        "event_id": event_id, "request_id": request_id, "label": result["label"],
        "payload_sha256": hashlib.sha256((stored or payload).encode()).hexdigest(), **meta}))
    detection.alert(database.redact(stored or payload), result["label"], result["confidence"],
                    event_id=event_id, request_id=request_id, session_id=session_id)
    return {**result, "request_id": request_id}


def csrf_token() -> str:
    return session.setdefault("csrf", secrets.token_hex(16))


def check_csrf() -> None:
    sent = request.form.get("csrf", "")
    if not secrets.compare_digest(sent.encode(), csrf_token().encode()):
        abort(400)


def needs_login() -> bool:
    return current_app.config["AUTH_REQUIRED"] and not session.get("analyst")


def highlight_segments(text: str, tokens: list[dict]) -> list[tuple[str, bool]]:
    """Cắt chuỗi thành đoạn (nội dung, có_tô); Jinja tự escape từng đoạn."""
    marked = [False] * len(text)
    for token in tokens:
        for i in range(token["start"], min(token["end"], len(text))):
            marked[i] = True
    segments: list[tuple[str, bool]] = []
    for char, flag in zip(text, marked):
        if segments and segments[-1][1] == flag:
            segments[-1] = (segments[-1][0] + char, flag)
        else:
            segments.append((char, flag))
    return segments


@bp.get("/")
def index():
    if needs_login():
        return redirect(url_for("main.login"))
    return render_template("dashboard.html", csrf=csrf_token())


@bp.route("/login", methods=["GET", "POST"])
@rate_limit("login")
def login():
    error = None
    if request.method == "POST":
        check_csrf()
        user = request.form.get("username", "")
        if check_admin(user, request.form.get("password", "")):
            session.clear()  # chống session fixation
            session["analyst"] = user
            return redirect(url_for("main.index"))
        error = "Sai tài khoản hoặc mật khẩu."
    return render_template("login.html", csrf=csrf_token(), error=error), 401 if error else 200


@bp.post("/analyze")
@rate_limit("analyze")
def analyze_form():
    if needs_login():
        return redirect(url_for("main.login"))
    check_csrf()
    payload = request.form.get("payload", "").replace("\r\n", "\n")
    try:
        result = process(validate(payload), {"endpoint": "/analyze"})
    except (ValueError, detection.ModelUnavailable) as exc:
        code = 400 if isinstance(exc, ValueError) else 503
        return render_template("index.html", csrf=csrf_token(),
                               error=str(exc), payload=payload), code
    segments = highlight_segments(result.get("normalized_payload", payload),
                                  result.get("highlighted_tokens", []))
    return render_template("result.html", payload=payload, segments=segments, r=result)


@bp.post("/api/analyze")
@rate_limit("analyze")  # đặt trước auth để chặn cả brute-force API key
@require_api_key
def analyze_api():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error="Body phải là JSON object."), 400
    try:
        return jsonify(process(validate(data.get("payload")), data.get("context")))
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    except detection.ModelUnavailable as exc:
        return jsonify(error=str(exc)), 503


@bp.post("/api/auth/token")
@rate_limit("login")
def token():
    data = request.get_json(silent=True)
    data = data if isinstance(data, dict) else {}
    user, password = data.get("username"), data.get("password")
    if not (isinstance(user, str) and isinstance(password, str) and check_admin(user, password)):
        return jsonify(error="Sai tài khoản hoặc mật khẩu."), 401
    return jsonify(access_token=issue_token(user), token_type="Bearer",
                   expires_in=current_app.config["JWT_TTL"])


@bp.get("/api/soc/events")
@require_analyst
def soc_events():
    rows = database.history(current_app.config["DATABASE"], limit=500)
    if request.args.get("format") == "cef":
        body = "\n".join(events.to_cef(r) for r in rows if r["label"] != "Benign")
        return body, 200, {"Content-Type": "text/plain; charset=utf-8"}
    return jsonify(events=rows, summary=summarize_events(rows))


@bp.patch("/api/soc/events/<int:event_id>")
@require_analyst
def soc_update(event_id: int):
    data = request.get_json(silent=True)
    status = data.get("alert_status") if isinstance(data, dict) else None
    if status not in database.TRANSITIONS or not update_alert(
            current_app.config["DATABASE"], event_id, status, g.analyst):
        return jsonify(error="Không thể chuyển trạng thái."), 409
    return jsonify(event_id=event_id, alert_status=status)


@bp.get("/history")
def history_page():
    if needs_login():
        return redirect(url_for("main.login"))
    path = current_app.config["DATABASE"]
    return render_template("history.html", rows=database.history(path),
                           stats=database.stats(path))
