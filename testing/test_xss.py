"""XSS, kể cả dạng mã hóa, phải bị chặn đúng nhãn."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from engine import hybrid  # noqa: E402


@pytest.mark.parametrize("payload", [
    "<script>alert(1)</script>", "<img src=x onerror=alert(1)>", "javascript:alert(1)",
    '"><svg onload=alert(1)>', "&#60;img src=x onerror=alert(1)&#62;",
    "%253Cscript%253Ealert(1)%253C%252Fscript%253E"])
def test_xss_is_blocked(payload):
    result = hybrid.analyze(payload)
    assert (result["label"], result["action"]) == ("XSS", "Blocked")
