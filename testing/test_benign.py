"""Dữ liệu hợp lệ không bị chặn (dùng model thật)."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from engine import hybrid  # noqa: E402


@pytest.mark.parametrize("payload", [
    "xin chao", "laptop dell", "I'm looking for a men's jacket, size L", "O'Brien",
    "Please select a union representative", "https://example.com/products?page=2",
    "Hướng dẫn đăng nhập", "12345", "user@example.com"])
def test_benign_is_allowed(payload):
    result = hybrid.analyze(payload)
    assert (result["label"], result["action"]) == ("Benign", "Allowed")
    assert result["matched_techniques"] == []
