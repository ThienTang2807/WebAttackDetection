"""API cho Mini-SOC (xác thực bằng session + CSRF) và trang mục tiêu giả lập."""
import secrets

from flask import Blueprint, current_app, jsonify, request, session

from backend import database, detection
from backend.routes import csrf_token, needs_login, process, validate
from engine import hybrid
from preprocessing.preprocessing import decoding_trace
from security.ratelimit import rate_limit
from soc.event_analysis import correlate_alerts, explain_decision
from soc.logging import update_alert
from soc.playbook import get_playbook

ui = Blueprint("ui", __name__, url_prefix="/ui")
PRODUCTS = ("Laptop Dell", "Chuột Logitech", "Bàn phím cơ", "Màn hình 24 inch", "Tai nghe Sony")


@ui.before_request
def guard():
    if needs_login():
        return jsonify(error="Cần đăng nhập."), 401
    sent = request.headers.get("X-CSRF-Token", "")
    if request.method == "POST" and not secrets.compare_digest(sent.encode(), csrf_token().encode()):
        return jsonify(error="CSRF token không hợp lệ."), 400
    return None


@ui.errorhandler(ValueError)
def bad_input(exc):
    return jsonify(error=str(exc)), 400


@ui.errorhandler(detection.ModelUnavailable)
def unavailable(exc):
    return jsonify(error=str(exc)), 503


def body() -> dict:
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


@ui.post("/analyze")
@rate_limit("analyze")
def analyze():
    data = body()
    payload = validate(data.get("payload"))
    result = process(payload, {"src_ip": data.get("src_ip"), "endpoint": "/playground"})
    return jsonify({**result, "trace": decoding_trace(payload)})


@ui.get("/events")
def events():
    return jsonify(events=database.history(current_app.config["DATABASE"], limit=500))


@ui.get("/events/<int:event_id>")
def event_detail(event_id: int):
    event = database.get_event(current_app.config["DATABASE"], event_id)
    if event is None:
        return jsonify(error="Không tìm thấy sự kiện."), 404
    threshold = hybrid.load_config()["block_threshold"]
    return jsonify(event=event, reason=explain_decision(event, threshold),
                   trace=decoding_trace(event["payload"]),
                   playbook=get_playbook(event["label"]))


@ui.get("/incidents")
def incidents():
    rows = database.history(current_app.config["DATABASE"], limit=500)
    return jsonify(incidents=[{k: v for k, v in incident.items() if k != "events"}
                              for incident in correlate_alerts(rows)[:50]])


@ui.post("/events/<int:event_id>/status")
def event_status(event_id: int):
    status = body().get("alert_status")
    if status not in tuple(database.TRANSITIONS) or not update_alert(
            current_app.config["DATABASE"], event_id, status, session.get("analyst")):
        return jsonify(error="Không thể chuyển trạng thái."), 409
    return jsonify(event_id=event_id, alert_status=status)


@ui.post("/shop/<action>")
@rate_limit("analyze")
def shop(action: str):
    """Trang mục tiêu: mọi trường nhập đều qua WAF trước khi tới 'ứng dụng'."""
    fields = {"search": ("q",), "login": ("username", "password")}.get(action)
    if not fields:
        return jsonify(error="Không tồn tại."), 404
    data = body()
    values = {name: validate(data.get(name)) for name in fields}
    for name, value in values.items():
        result = process(value, {"src_ip": data.get("src_ip"), "endpoint": f"/shop/{action}"},
                         stored="password=[REDACTED]" if name == "password" else None)
        if result["action"] == "Blocked":
            return jsonify(blocked=True, field=name, label=result["label"],
                           severity=result["severity"], risk_score=result["risk_score"],
                           request_id=result["request_id"]), 403
    if action == "login":  # ứng dụng giả: không có tài khoản hay SQL thật
        return jsonify(blocked=False, message="Sai tài khoản hoặc mật khẩu (ứng dụng giả lập).")
    found = [p for p in PRODUCTS if values["q"].lower() in p.lower()]
    return jsonify(blocked=False, message=", ".join(found) or "Không tìm thấy sản phẩm.")
