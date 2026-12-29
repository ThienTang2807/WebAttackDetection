"""Biến engine thành WAF thật: chèn trước mọi route của một ứng dụng Flask."""
from __future__ import annotations

from flask import Flask, jsonify, request

from engine import hybrid

MAX_FIELDS = 30


def _values():
    """Các vị trí đầu vào cần soi: path, query, form, JSON, một số header/cookie."""
    yield "path", request.path
    for name, source in (("query", request.args), ("form", request.form), ("cookie", request.cookies)):
        for key, value in source.items(multi=True) if hasattr(source, "getlist") else source.items():
            yield f"{name}:{key}", value
    body = request.get_json(silent=True)
    stack = [body]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
        elif isinstance(item, str):
            yield "json", item
    for header in ("User-Agent", "Referer"):
        yield f"header:{header}", request.headers.get(header, "")


def protect(app: Flask, on_event=None) -> Flask:
    """on_event(payload, result, location) dùng để ghi log SOC."""
    @app.before_request
    def inspect():
        values = [(loc, v) for loc, v in _values() if v.strip() and v != "/"]
        if len(values) > MAX_FIELDS or any(len(v) > 4096 for _, v in values):
            return jsonify(error="Request vượt giới hạn kiểm tra."), 413  # fail closed
        for location, value in values:
            if location.startswith("header:User-Agent"):
                # UA hợp lệ có nhiều ký tự lạ: chỉ áp signature mạnh, tránh FP của ML.
                pre = hybrid.preprocess(value)
                if not any(h.rule.level == "strong" for h in hybrid.rules.scan(pre.text, pre.squashed)):
                    continue
            result = hybrid.analyze(value, with_explanation=False)
            if result["action"] != "Allowed" and on_event:
                on_event(value, result, location)
            if result["action"] == "Blocked":
                return jsonify(error="Bị chặn bởi AI-WAF.", severity=result["severity"]), 403
        return None
    return app
