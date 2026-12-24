# Web Attack Detection (SQLi / XSS)

Cần Python 3.10 trở lên.

```bash
python -m venv .venv
.venv\Scripts\activate        # Windows (Linux: source .venv/bin/activate)
pip install -r requirements.txt
python app.py                  # http://127.0.0.1:5000
python -m pytest testing/test_app.py
```

Khi chưa có model, trang phân tích trả lỗi 503 "Model chưa được tích hợp".

## API
`POST /api/analyze` với `{"payload": "xin chao"}` trả về
`{"label": "Benign", "confidence": 0.9}` (ví dụ định dạng).

## Hợp đồng tích hợp (đề xuất)
Xem docstring trong `backend/detection.py`.

## Lưu trữ
Bảng `analysis_history(id, created_at, payload, label, confidence)`.
Giá trị password/token/cookie/api_key dạng `key=value` được che trước khi lưu
(không bao phủ mọi định dạng, ví dụ JSON hay header).

Chỉ chạy cục bộ, chưa có đăng nhập; không đưa lên Internet.
