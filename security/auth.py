"""API Key cho client máy, JWT cho analyst. Bí mật chỉ đọc từ cấu hình/biến môi trường."""
from __future__ import annotations

import hashlib
import hmac
import time
from functools import wraps

import jwt
from flask import current_app, g, jsonify, request
from werkzeug.security import check_password_hash

ALGORITHM = "HS256"


def _digest(value: str) -> bytes:
    return hashlib.sha256(value.encode("utf-8", "surrogatepass")).digest()


def valid_api_key(candidate: str) -> bool:
    found = False
    for key in current_app.config["API_KEYS"]:  # so sánh thời gian hằng
        found |= hmac.compare_digest(_digest(candidate), _digest(key))
    return found


def check_admin(username: str, password: str) -> bool:
    stored = current_app.config["ADMIN_PASSWORD_HASH"]
    if not stored:
        return False  # fail closed: chưa cấu hình thì không ai đăng nhập được
    ok = check_password_hash(stored, password)
    return hmac.compare_digest(_digest(username), _digest(current_app.config["ADMIN_USER"])) and ok


def issue_token(username: str) -> str:
    now = int(time.time())
    return jwt.encode({"sub": username, "role": "analyst", "iat": now,
                       "exp": now + current_app.config["JWT_TTL"]},
                      current_app.config["SECRET_KEY"], algorithm=ALGORITHM)


def require_api_key(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if current_app.config["AUTH_REQUIRED"] and not valid_api_key(request.headers.get("X-API-Key", "")):
            return jsonify(error="API key không hợp lệ."), 401
        return view(*args, **kwargs)
    return wrapper


def require_analyst(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        scheme, _, token = request.headers.get("Authorization", "").partition(" ")
        try:
            if scheme != "Bearer":
                raise jwt.InvalidTokenError
            claims = jwt.decode(token, current_app.config["SECRET_KEY"], algorithms=[ALGORITHM],
                                options={"require": ["exp", "sub"]})
        except jwt.InvalidTokenError:
            return jsonify(error="Token không hợp lệ hoặc đã hết hạn."), 401
        if claims.get("role") != "analyst":
            return jsonify(error="Không đủ quyền."), 403
        g.analyst = claims["sub"]
        return view(*args, **kwargs)
    return wrapper
