"""Trích xuất đặc trưng thủ công từ payload (Văn Khánh).

Giao diện:
    FEATURE_NAMES             danh sách tên đặc trưng, theo đúng thứ tự của vector
    extract_features(payload) -> dict[str, float]
    to_vector(payload)        -> list[float], độ dài luôn bằng len(FEATURE_NAMES)

Đặc trưng được tính trên chuỗi đã qua preprocess(). Các đặc trưng đếm mã hóa
(pct_encoded, html_entities) được tính trên chuỗi GỐC vì đó là dấu hiệu của
chính đầu vào. Mô tả chi tiết xem docs/feature_specification.md.
"""
from __future__ import annotations

import re

from preprocessing.preprocessing import preprocess

SPECIAL_CHARS = "'\"<>();-#/*=%&|`\\{}[]:"

SQL_KEYWORDS = (
    "select", "union", "insert", "update", "delete", "drop", "from", "where",
    "sleep", "benchmark", "waitfor", "information_schema", "substr",
    "concat", "group_concat", "order by", "having", "load_file", "exec",
)
XSS_KEYWORDS = (
    "script", "onerror", "onload", "onclick", "onmouseover", "alert",
    "javascript:", "iframe", "svg", "img", "document.cookie", "eval",
)

_TAG = re.compile(r"<\s*/?\s*[a-z][^>]*>")
_TAUTOLOGY = re.compile(r"['\"]?\s*\b(or|and)\b\s*['\"]?[\w]*['\"]?\s*=\s*['\"]?[\w]*")
_PCT_ENCODED = re.compile(r"%[0-9a-fA-F]{2}")
_HTML_ENTITY = re.compile(r"&(#\d+|#x[0-9a-fA-F]+|[a-zA-Z]+);")
_ESCAPED = re.compile(r"(?:\\u|%u)[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}")

FEATURE_NAMES: tuple[str, ...] = (
    "length",
    "num_tokens",
    "digit_ratio",
    "upper_ratio",
    "special_ratio",
    "quote_count",
    "paren_count",
    "comment_count",
    "semicolon_count",
    "has_html_tag",
    "has_tautology",
    "has_js_scheme",
    "sql_keyword_hits",
    "xss_keyword_hits",
    "pct_encoded_count",
    "html_entity_count",
    "obfuscation_depth",
    "base64_layers",
    "escape_count",
    "inline_comment_count",
)


def _ratio(count: int, total: int) -> float:
    return count / total if total else 0.0


def extract_features(payload: str) -> dict[str, float]:
    pre = preprocess(payload)
    text = pre.text
    lower = text.lower()
    n = len(text)
    letters = sum(c.isalpha() for c in text)

    features = {
        "length": float(n),
        "num_tokens": float(len(text.split())),
        "digit_ratio": _ratio(sum(c.isdigit() for c in text), n),
        "upper_ratio": _ratio(sum(c.isupper() for c in text), letters),
        "special_ratio": _ratio(sum(c in SPECIAL_CHARS for c in text), n),
        "quote_count": float(text.count("'") + text.count('"')),
        "paren_count": float(text.count("(") + text.count(")")),
        "comment_count": float(pre.decoded.count("--") + pre.decoded.count("/*") + pre.decoded.count("#")),
        "semicolon_count": float(text.count(";")),
        "has_html_tag": float(bool(_TAG.search(lower))),
        "has_tautology": float(bool(_TAUTOLOGY.search(lower))),
        "has_js_scheme": float("javascript:" in lower),
        "sql_keyword_hits": float(sum(kw in lower for kw in SQL_KEYWORDS)),
        "xss_keyword_hits": float(sum(kw in lower for kw in XSS_KEYWORDS)),
        "pct_encoded_count": float(len(_PCT_ENCODED.findall(pre.original))),
        "html_entity_count": float(len(_HTML_ENTITY.findall(pre.original))),
        "obfuscation_depth": float(pre.depth),
        "base64_layers": float(pre.layers.count("base64")),
        "escape_count": float(len(_ESCAPED.findall(pre.original))),
        "inline_comment_count": float(pre.inline_comments),
    }
    return features


def to_vector(payload: str) -> list[float]:
    feats = extract_features(payload)
    return [feats[name] for name in FEATURE_NAMES]
