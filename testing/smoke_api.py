"""Smoke test the running local API and save exact HTTP results.

Start python app.py, then run python testing/smoke_api.py.
"""
import json
import os
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CASES = [("xin chao", "Benign"), ("' OR 1=1--", "SQLi"),
         ("<script>alert(1)</script>", "XSS")]


def main():
    results = []
    for payload, expected in CASES:
        request = urllib.request.Request(
            "http://127.0.0.1:5000/api/analyze",
            data=json.dumps({"payload": payload}).encode("utf-8"),
            headers={"Content-Type": "application/json",
                     "X-API-Key": os.environ.get("WAF_API_KEY", "")}, method="POST")
        with urllib.request.urlopen(request, timeout=30) as response:
            status, result = response.status, json.load(response)
        if status != 200 or result["label"] != expected or result["action"] != ("Allowed" if expected == "Benign" else "Blocked"):
            raise AssertionError((payload, status, result))
        results.append({"payload": payload, "expected": expected,
                        "http_status": status, **result})
    output = ROOT / "reports" / "api_smoke_results.json"
    output.parent.mkdir(exist_ok=True)
    output.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
