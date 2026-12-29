"""Nạp playbook xử lý sự cố. Mặc định soc/soc_playbook.json, đổi bằng WAF_PLAYBOOK."""
import json
import logging
import os
from pathlib import Path
from typing import Any

DEFAULT_PATH = Path(__file__).with_name("soc_playbook.json")
logger = logging.getLogger(__name__)


def get_playbook(label: str) -> dict[str, Any] | None:
    """Trả về {mitre, cwe, steps} của một nhãn; None nếu không có hoặc file sai định dạng."""
    path = Path(os.environ.get("WAF_PLAYBOOK") or DEFAULT_PATH)
    try:
        entry = json.loads(path.read_text(encoding="utf-8-sig"))[label]
        return {"cwe": str(entry["cwe"]),
                "mitre": [{"id": str(m["id"]), "name": str(m["name"])} for m in entry["mitre"]],
                "steps": [str(step) for step in entry["steps"]]}
    except KeyError:
        if label != "Benign":
            logger.warning("Playbook thiếu dữ liệu cho nhãn %s", label)
    except (OSError, ValueError, TypeError):
        logger.warning("Không đọc được playbook: %s", path, exc_info=True)
    return None
