"""Sliding-window rate limit trong bộ nhớ (1 tiến trình). Nhiều worker cần Redis."""
from __future__ import annotations

import math
import threading
import time
from collections import OrderedDict, deque
from functools import wraps

from flask import current_app, jsonify, request

MAX_CLIENTS = 10_000


class SlidingWindow:
    def __init__(self) -> None:
        self._hits: OrderedDict[str, deque] = OrderedDict()
        self._lock = threading.Lock()

    def retry_after(self, key: str, limit: int, window: float) -> int:
        """0 nếu được phép, ngược lại là số giây phải chờ."""
        now = time.monotonic()
        with self._lock:
            queue = self._hits.setdefault(key, deque())
            self._hits.move_to_end(key)
            while len(self._hits) > MAX_CLIENTS:  # chặn tấn công làm đầy bộ nhớ
                self._hits.popitem(last=False)
            while queue and now - queue[0] >= window:
                queue.popleft()
            if len(queue) >= limit:
                return max(1, math.ceil(window - (now - queue[0])))
            queue.append(now)
            return 0


def rate_limit(name: str):
    """Giới hạn theo địa chỉ TCP thật; KHÔNG tin X-Forwarded-For hay IP do client khai."""
    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            limit, window = current_app.config["RATE_LIMITS"][name]
            wait = current_app.extensions["limiter"].retry_after(
                f"{name}:{request.remote_addr}", limit, window)
            if wait:
                return jsonify(error="Quá nhiều request."), 429, {"Retry-After": str(wait)}
            return view(*args, **kwargs)
        return wrapper
    return decorator
