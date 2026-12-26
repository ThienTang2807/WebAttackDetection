# Web Attack Detection

Cần Python 3.11 trở lên; môi trường đã kiểm thử: Python 3.12.10.

```bash
python -m venv .venv
.venv\Scripts\activate        # Windows (Linux: source .venv/bin/activate)
python -m pip install -r requirements.txt
python app.py                  # http://127.0.0.1:5000
python -m pytest testing/test_app.py
```

Pipeline tại `machine_learning/models/best_model.pkl` dùng TF-IDF ký tự và 20 đặc trưng thủ công.
Hàm `machine_learning.predict.predict` nhận 7 nhãn, gồm Benign, SQLi, XSS, CMDi, PathTraversal, SSTI và XXE.
Xem [hướng dẫn bàn giao](machine_learning/README.md) và [kết quả ML 7 nhãn](reports/ML_7_LABELS.md).

Web trên nhánh này gọi `engine/hybrid.py` và vẫn chỉ chọn giữa SQLi và XSS khi phát hiện tấn công.
Các loại mới có thể bị gán sai nhãn trên web cho đến khi nhóm cập nhật engine, SQLite và SOC.
Hãy dùng hàm Python khi đánh giá model 7 nhãn. [Báo cáo WAF cũ](reports/ML_REPORT.md) dùng 3 nhãn.
Nếu thiếu/hỏng model, API vẫn trả 503 thay vì giả lập kết quả.

## Cấu hình bảo mật (bắt buộc)
```bash
export SECRET_KEY=$(python -c "import secrets;print(secrets.token_hex(32))")
export WAF_API_KEYS=$(python -c "import secrets;print(secrets.token_urlsafe(32))")
export WAF_ADMIN_PASSWORD_HASH=$(python -c "from werkzeug.security import generate_password_hash as g;import getpass;print(g(getpass.getpass()))")
python app.py
```
Thiếu key/mật khẩu thì mọi truy cập cần xác thực đều bị từ chối. Chỉ khi demo cục bộ: `WAF_AUTH_REQUIRED=0`.
PowerShell: `$env:WAF_API_KEYS="..."`.

## API
- `POST /api/analyze` (header `X-API-Key`): `{"payload": "...", "context": {"src_ip": "...", "method": "GET", "endpoint": "/search"}}`
- `POST /api/auth/token`: trả JWT cho analyst
- `GET /api/soc/events` (`?format=cef`), `PATCH /api/soc/events/<id>` `{"alert_status": "reviewed"}`

## Kiểm thử và đánh giá
```bash
python -m pytest testing/test_app.py testing/test_ml.py testing/test_soc.py testing/feature_test.py testing/test_upgrade.py
python testing/evaluate_waf.py
python demo_protected_app.py     # WAF chặn request thật ở cổng 5001
```
Kiến trúc, kết quả và hạn chế: [docs/UPGRADE.md](docs/UPGRADE.md).
Chỉ chạy cục bộ/lab; muốn đưa lên mạng cần HTTPS, WSGI server và kho rate limit dùng chung.

## Mini-SOC Dashboard
Chạy `python app.py`, mở http://127.0.0.1:5000 và đăng nhập (tài khoản mặc định `analyst`).
Ba tab: Playground, Giám sát SOC, Trang mục tiêu giả lập.

```bash
python testing/full_report.py    # sinh lại reports/ML_REPORT.md
python -m pytest testing/test_app.py testing/test_ml.py testing/test_soc.py testing/feature_test.py testing/test_upgrade.py testing/test_dashboard.py
```
Hạn chế đã biết: HTML hợp lệ dễ bị chặn nhầm (xem mục 2 của `reports/ML_REPORT.md`).
