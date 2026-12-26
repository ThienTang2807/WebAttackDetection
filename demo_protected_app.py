"""Demo: một ứng dụng bất kỳ được AI-WAF bảo vệ.  python demo_protected_app.py
Thử: curl "http://127.0.0.1:5001/search?q=%27%20OR%201%3D1--"
"""
from flask import Flask, request

from security.middleware import protect

app = protect(Flask(__name__), on_event=lambda p, r, loc: print("WAF", loc, r["action"], r["severity"]))


@app.get("/search")
def search():
    return {"you_searched": request.args.get("q", "")}


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001)
