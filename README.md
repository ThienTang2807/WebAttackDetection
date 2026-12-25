# Web Attack Detection (SQLi / XSS)

Cần Python 3.11 trở lên; môi trường đã kiểm thử: Python 3.12.10.

```bash
python -m venv .venv
.venv\Scripts\activate        # Windows (Linux: source .venv/bin/activate)
python -m pip install -r requirements.txt
python app.py                  # http://127.0.0.1:5000
python -m pytest testing/test_app.py
```

Đã có pipeline thật tại `machine_learning/models/best_model.pkl`, gồm TF-IDF ký tự,
17 đặc trưng Văn Khánh và bộ phân loại. Backend tự gọi
`machine_learning.predict.predict`, không cần sửa route.
Hướng dẫn train, predict, đánh giá và bàn giao: [machine_learning/README.md](machine_learning/README.md).
Kết quả thực nghiệm và hạn chế: [reports/ML_REPORT.md](reports/ML_REPORT.md).
Nếu thiếu/hỏng model, API vẫn trả 503 thay vì giả lập kết quả.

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
