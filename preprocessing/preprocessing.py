"""Anti-Evasion Engine: giải mã đệ quy và chuẩn hóa payload.

Một "lớp" (round) là một vòng làm chuỗi thay đổi. Trong mỗi vòng áp dụng lần lượt:
URL -> HTML entity -> \\uXXXX/\\xNN/%uXXXX -> SQL hex -> Unicode NFKC -> Base64.
`depth` (độ sâu mã hóa) là số vòng thực sự làm thay đổi chuỗi.

Comment SQL:
- `/**/`, `/*!50000 ... */` được chuẩn hóa (xem `text` và `squashed`).
- `--` và `#` được GIỮ NGUYÊN: cắt bỏ phần sau chúng sẽ cho kẻ tấn công chỗ giấu payload.
"""
from __future__ import annotations

import base64
import binascii
import html
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass

MAX_DECODE_ROUNDS = 8        # chặn vòng lặp vô hạn / "decoding bomb"
MAX_OUTPUT = 16_384

_WHITESPACE = re.compile(r"\s+")
_INVISIBLE = re.compile("[\x00\u200b-\u200f\u2060\ufeff]")
# Entity có tên bắt buộc có ';' để không phá query string kiểu "&copy=1".
_ENTITY = re.compile(r"&(?:#\d{1,7};?|#[xX][0-9a-fA-F]{1,6};?|[a-zA-Z][a-zA-Z0-9]{1,31};)")
_ESCAPE = re.compile(r"(?:\\u|%u)([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})")
_SQL_HEX = re.compile(r"\b0x((?:[0-9a-fA-F]{2}){4,})\b")
_B64_WHOLE = re.compile(r"^\s*([A-Za-z0-9+/_-]{8,}={0,2})\s*$")
_B64_PARAM = re.compile(r"(?<==)([A-Za-z0-9+/_-]{8,}={0,2})(?=$|[&;])")
# Chỉ chấp nhận kết quả Base64 khi nó trông giống mã tấn công (tránh giải mã nhầm token, ID).
_LOOKS_LIKE_CODE = re.compile(
    r"(?i)<[a-z!/]|javascript:|\balert\s*\(|\bunion\b.{0,40}\bselect\b|\bselect\b.{0,80}\bfrom\b"
    r"|\bsleep\s*\(|['\"\)]\s*(?:or|and)\b|\bor\b\s+\d+\s*=|;\s*drop\b|'\s*--|(?:%[0-9a-f]{2}){3}")
_VERSION_COMMENT = re.compile(r"/\*!\d*(.*?)\*/", re.S)
_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.S)


@dataclass(frozen=True)
class Preprocessed:
    original: str            # chuỗi gốc
    decoded: str             # đã giải mã, còn comment
    text: str                # chuẩn hóa cho ML: comment -> dấu cách
    squashed: str            # comment bị xóa hẳn (bắt UN/**/ION) - dùng cho rule
    depth: int               # độ sâu mã hóa
    layers: tuple[str, ...]  # các kỹ thuật đã giải, theo thứ tự
    inline_comments: int
    truncated: bool          # còn mã hóa sau MAX_DECODE_ROUNDS

    @property
    def decode_rounds(self) -> int:
        return self.depth


def _escape_char(match: re.Match) -> str:
    code = int(match.group(1) or match.group(2), 16)
    return match.group(0) if 0xD800 <= code <= 0xDFFF else chr(code)


def _sql_hex(match: re.Match) -> str:
    try:
        text = bytes.fromhex(match.group(1)).decode("ascii")
    except UnicodeDecodeError:
        return match.group(0)
    return f"'{text}'" if text.isprintable() else match.group(0)


def _b64(match: re.Match) -> str:
    token = match.group(1).replace("-", "+").replace("_", "/").rstrip("=")
    try:
        text = base64.b64decode(token + "=" * (-len(token) % 4), validate=True).decode("utf-8")
    except (binascii.Error, ValueError):
        return match.group(0)
    printable = all(c.isprintable() or c in "\r\n\t" for c in text)
    if not printable:
        return match.group(0)
    # Soi cả bản đã bỏ lớp mã hóa bên trong (Base64 bọc URL/HTML encoding).
    peeled = html.unescape(urllib.parse.unquote(text))
    return text if _LOOKS_LIKE_CODE.search(peeled) else match.group(0)


def _base64_layer(value: str) -> str:
    whole = _B64_WHOLE.match(value)
    if whole:
        return _b64(whole)
    return _B64_PARAM.sub(_b64, value)


DECODERS = (
    ("url", urllib.parse.unquote),
    ("html_entity", lambda v: _ENTITY.sub(lambda m: html.unescape(m.group(0)), v)),
    ("unicode_escape", lambda v: _ESCAPE.sub(_escape_char, v)),
    ("sql_hex", lambda v: _SQL_HEX.sub(_sql_hex, v)),
    ("unicode_nfkc", lambda v: unicodedata.normalize("NFKC", v)),
    ("base64", _base64_layer),
)


def _collapse(value: str) -> str:
    return _WHITESPACE.sub(" ", value).strip()


def preprocess(payload: str) -> Preprocessed:
    """Giải mã đệ quy và chuẩn hóa. Ném TypeError nếu đầu vào không phải chuỗi."""
    if not isinstance(payload, str):
        raise TypeError(f"payload phải là str, nhận được {type(payload).__name__}")
    current, depth, layers = payload, 0, []
    truncated = False
    while True:
        value, applied = current, []
        for name, decoder in DECODERS:
            decoded = decoder(value)[:MAX_OUTPUT]
            if decoded != value:
                applied.append(name)
                value = decoded
        if not applied:
            break
        if depth == MAX_DECODE_ROUNDS:
            truncated = True
            break
        current, depth = value, depth + 1
        layers.extend(applied)

    current = _INVISIBLE.sub("", current)
    comments = len(_BLOCK_COMMENT.findall(current))
    unwrapped = _VERSION_COMMENT.sub(r" \1 ", current)  # MySQL thực thi /*! ... */
    return Preprocessed(
        original=payload, decoded=current,
        text=_collapse(_BLOCK_COMMENT.sub(" ", unwrapped)),
        squashed=_collapse(_BLOCK_COMMENT.sub("", unwrapped)),
        depth=depth, layers=tuple(layers), inline_comments=comments, truncated=truncated)


def transform(payload: str) -> str:
    """Chuỗi đã chuẩn hóa, dùng chung cho train và inference."""
    return preprocess(payload).text


def decoding_trace(payload: str) -> list[dict]:
    """Từng bước giải mã (cùng thứ tự với preprocess) để hiển thị khi demo."""
    current, steps = payload, []
    for round_no in range(1, MAX_DECODE_ROUNDS + 1):
        changed = False
        for name, decoder in DECODERS:
            decoded = decoder(current)[:MAX_OUTPUT]
            if decoded != current:
                steps.append({"round": round_no, "decoder": name, "output": decoded})
                current, changed = decoded, True
        if not changed:
            break
    return steps
