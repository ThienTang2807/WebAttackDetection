"""Tiền xử lý chuỗi URL/payload (Văn Khánh).

Quy tắc:
- Giữ nguyên chuỗi gốc (`original`) để đối chiếu.
- Giải mã URL (%xx) và HTML entity (&lt;, &#x27;...) lặp tối đa MAX_DECODE_ROUNDS
  lần, dừng sớm khi chuỗi không đổi nữa. Giới hạn số vòng để không giải mã vô hạn.
- Gộp mọi khoảng trắng liên tiếp (space, tab, xuống dòng) thành một dấu cách, cắt đầu cuối.
- KHÔNG đổi chữ hoa/thường ở đây. Việc so khớp không phân biệt hoa thường
  được làm trong feature_extraction.
- KHÔNG đổi '+' thành khoảng trắng: trong SQL '+' thường là toán tử nối chuỗi.

Hàm `transform(payload)` trả về chuỗi đã chuẩn hóa, dùng chung cho train và inference.
"""
from __future__ import annotations

import html
import re
import urllib.parse
from dataclasses import dataclass

MAX_DECODE_ROUNDS = 3
_WHITESPACE = re.compile(r"\s+")


@dataclass(frozen=True)
class Preprocessed:
    original: str      # chuỗi gốc, không sửa
    text: str          # chuỗi đã giải mã và gộp khoảng trắng
    decode_rounds: int  # số vòng giải mã thực sự làm thay đổi chuỗi


def _decode_once(value: str) -> str:
    return html.unescape(urllib.parse.unquote(value))


def preprocess(payload: str) -> Preprocessed:
    """Chuẩn hóa một chuỗi đầu vào. Ném TypeError nếu đầu vào không phải chuỗi."""
    if not isinstance(payload, str):
        raise TypeError(f"payload phải là str, nhận được {type(payload).__name__}")

    current = payload
    rounds = 0
    for _ in range(MAX_DECODE_ROUNDS):
        decoded = _decode_once(current)
        if decoded == current:
            break
        current = decoded
        rounds += 1

    text = _WHITESPACE.sub(" ", current).strip()
    return Preprocessed(original=payload, text=text, decode_rounds=rounds)


def transform(payload: str) -> str:
    """Trả về chuỗi đã chuẩn hóa. Hàm này là giao diện chính để model gọi."""
    return preprocess(payload).text
