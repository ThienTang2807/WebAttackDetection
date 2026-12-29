"""SQLi, kể cả dạng mã hóa/chèn comment, phải bị chặn đúng nhãn."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from engine import hybrid  # noqa: E402


@pytest.mark.parametrize("payload", [
    "' OR 1=1--", "' UNION SELECT null,null--", "1 AND SLEEP(5)",
    "1; DROP TABLE users", "1 UN/**/ION SEL/**/ECT null,version()",
    "%2527%2520OR%25201%253D1--", "JyBPUiAxPTEtLQ=="])
def test_sqli_is_blocked(payload):
    result = hybrid.analyze(payload)
    assert (result["label"], result["action"]) == ("SQLi", "Blocked")
