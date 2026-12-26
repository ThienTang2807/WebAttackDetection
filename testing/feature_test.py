"""Kiểm thử tiền xử lý và trích xuất đặc trưng (Văn Khánh).

    python -m pytest testing/feature_test.py
"""
import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from preprocessing.feature_extraction import FEATURE_NAMES, extract_features, to_vector  # noqa: E402
from preprocessing.preprocessing import MAX_DECODE_ROUNDS, preprocess, transform  # noqa: E402


# --- Giải mã URL / HTML / khoảng trắng -------------------------------------

def test_url_encoding_is_decoded():
    assert transform("%27%20OR%201%3D1") == "' OR 1=1"


def test_double_url_encoding_is_decoded_in_two_rounds():
    pre = preprocess("%253Cscript%253E")
    assert pre.text == "<script>"
    assert pre.decode_rounds == 2


def test_decoding_stops_after_max_rounds():
    # Nhiều lớp hơn giới hạn: dừng và đánh dấu truncated
    pre = preprocess("%" + "25" * MAX_DECODE_ROUNDS + "2527")
    assert pre.depth == MAX_DECODE_ROUNDS and pre.truncated


def test_html_entities_are_decoded():
    assert transform("&lt;script&gt;alert(1)&lt;/script&gt;") == "<script>alert(1)</script>"


def test_numeric_html_entity_is_decoded():
    assert transform("&#x27;&#39;") == "''"


def test_plus_is_kept_as_sql_operator():
    assert transform("1+1") == "1+1"
    assert transform("1+%7C%7C+2") == "1+||+2"


def test_whitespace_is_collapsed_and_trimmed():
    assert transform("  a \t\n  b  ") == "a b"


def test_case_is_preserved_by_transform():
    assert transform("SeLeCt * FROM users") == "SeLeCt * FROM users"


def test_original_is_kept_unchanged():
    raw = "%3Cb%3E"
    assert preprocess(raw).original == raw


def test_non_string_input_is_rejected():
    with pytest.raises(TypeError):
        transform(None)  # type: ignore[arg-type]


# --- Đặc trưng ---------------------------------------------------------------

def test_vector_length_matches_feature_names():
    assert len(to_vector("x")) == len(FEATURE_NAMES)


def test_empty_string_gives_zero_vector_without_division_error():
    vec = to_vector("")
    assert len(vec) == len(FEATURE_NAMES)
    assert all(v == 0.0 for v in vec)


def test_extraction_is_deterministic():
    p = "' OR '1'='1' --"
    assert to_vector(p) == to_vector(p)


def test_sqli_tautology_is_flagged():
    feats = extract_features("' OR '1'='1' --")
    assert feats["has_tautology"] == 1.0
    assert feats["quote_count"] >= 4
    assert feats["comment_count"] == 1.0


def test_sql_keywords_are_counted_case_insensitively():
    feats = extract_features("1 UNION SELECT user FROM users")
    assert feats["sql_keyword_hits"] >= 3  # union, select, from


def test_xss_tag_is_flagged():
    feats = extract_features("<script>alert(1)</script>")
    assert feats["has_html_tag"] == 1.0
    assert feats["xss_keyword_hits"] >= 2  # script, alert


def test_javascript_scheme_is_flagged():
    assert extract_features("javascript:alert(1)")["has_js_scheme"] == 1.0


def test_pct_and_entity_counts_use_original_input():
    feats = extract_features("%3Cscript%3E&lt;")
    assert feats["pct_encoded_count"] == 2.0
    assert feats["html_entity_count"] == 1.0


def test_benign_plain_text_has_no_attack_flags():
    feats = extract_features("xin chao ban")
    assert feats["has_tautology"] == 0.0
    assert feats["has_html_tag"] == 0.0
    assert feats["sql_keyword_hits"] == 0.0
    assert feats["xss_keyword_hits"] == 0.0


def test_ratios_are_within_zero_one():
    for p in ["abc123", "%%%%", "ÂÂ--''", "    ", "<>"]:
        feats = extract_features(p)
        for name in ("digit_ratio", "upper_ratio", "special_ratio"):
            assert 0.0 <= feats[name] <= 1.0, (p, name)
