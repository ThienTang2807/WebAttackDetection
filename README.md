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

**Dữ liệu và cách chia tập.** Tám CSV trong [dataset/raw](dataset/raw) chứa 34.680 mẫu.
[split_manifest.csv](machine_learning/models/split_manifest.csv) lưu `id`, `label`, `variant_group`
và `split` để khôi phục 20.807 mẫu train, 6.936 validation và 6.937 test.
Pipeline biến đổi payload trong bộ nhớ. Ba file rỗng trong `dataset/processed/` đã được bỏ.
Xem [cách đọc lại từng tập](machine_learning/README.md#khôi-phục-dữ-liệu).

**Bản đánh giá hiện tại.** [Báo cáo 7 nhãn](reports/ML_7_LABELS.md) tách 4 mô hình ở vòng chọn ban đầu
và 3 thuật toán đối chiếu bổ sung. Model Logistic Regression đã kiểm thử kín có SHA-256 bắt đầu bằng `d3dd4eec`.
Chạy `python machine_learning/evaluate.py` để tạo lại báo cáo từ các kết quả đã lưu.

Web và API (`engine/hybrid.py`) hiển thị đủ 7 nhãn. `confidence` là xác suất của nhãn đang hiển thị;
`attack_probability` = 1 − P(Benign) dùng để tính rủi ro và quyết định hành động. Cả hai là `null`
khi chặn bằng rule. `instance/history.db` cũ (CHECK 3 nhãn) được tự chuyển đổi khi khởi động, giữ nguyên
dữ liệu; nên sao lưu file trước lần chạy đầu. [Báo cáo WAF cũ](reports/ML_REPORT.md) dùng 3 nhãn.
Nếu thiếu/hỏng model, API trả 503 thay vì giả lập kết quả.

## Cấu hình bảo mật (bắt buộc)

### Windows (PowerShell)
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt

$env:SECRET_KEY = python -c "import secrets;print(secrets.token_hex(32))"
$env:WAF_API_KEYS = python -c "import secrets;print(secrets.token_urlsafe(32))"
# Nhập mật khẩu tự chọn khi được hỏi (ký tự gõ vào không hiện ra), rồi Enter
$env:WAF_ADMIN_PASSWORD_HASH = python -c "from werkzeug.security import generate_password_hash as g;import getpass;print(g(getpass.getpass()))"
python app.py
```
Mở http://127.0.0.1:5000, đăng nhập tài khoản `analyst` với mật khẩu vừa nhập.
Nếu PowerShell chặn `Activate.ps1`, chạy trước: `Set-ExecutionPolicy -Scope Process RemoteSigned`.
Các biến `$env:` chỉ tồn tại trong cửa sổ PowerShell đó; mở cửa sổ mới phải đặt lại.

### Linux / macOS
```bash
export SECRET_KEY=$(python -c "import secrets;print(secrets.token_hex(32))")
export WAF_API_KEYS=$(python -c "import secrets;print(secrets.token_urlsafe(32))")
export WAF_ADMIN_PASSWORD_HASH=$(python -c "from werkzeug.security import generate_password_hash as g;import getpass;print(g(getpass.getpass()))")
python app.py
```
Thiếu key/mật khẩu thì mọi truy cập cần xác thực đều bị từ chối. Chỉ khi demo cục bộ:
`$env:WAF_AUTH_REQUIRED="0"` (PowerShell) hoặc `export WAF_AUTH_REQUIRED=0`.

## API
- `POST /api/analyze` (header `X-API-Key`): `{"payload": "...", "context": {"src_ip": "...", "method": "GET", "endpoint": "/search"}}`
- `POST /api/auth/token`: trả JWT cho analyst
- `GET /api/soc/events` (`?format=cef`), `PATCH /api/soc/events/<id>` `{"alert_status": "reviewed"}` (hoặc `resolved`, `false_positive`)

## Kiểm thử và đánh giá
```bash
python -m pytest testing
python testing/evaluate_waf.py
python demo_protected_app.py     # WAF chặn request thật ở cổng 5001
```
Kiến trúc, kết quả và hạn chế: [docs/UPGRADE.md](docs/UPGRADE.md).
Chỉ chạy cục bộ/lab; muốn đưa lên mạng cần HTTPS, WSGI server và kho rate limit dùng chung.

## Mini-SOC Dashboard
Chạy `python app.py`, mở http://127.0.0.1:5000 và đăng nhập (tài khoản mặc định `analyst`).
Ba tab: Playground, Giám sát SOC, Trang mục tiêu giả lập.
Tab SOC có chi tiết cảnh báo (lý do, trace giải mã, hướng xử lý, MITRE/CWE) và nhóm cảnh báo cùng IP
trong 5 phút. Playbook nằm ở `soc/soc_playbook.json`; dùng file khác bằng biến `WAF_PLAYBOOK`.

```bash
python testing/full_report.py    # đo hệ thống hiện tại, ghi reports/WAF_CURRENT.md
python -m pytest testing
```
Bản lưu [AI-WAF 3 nhãn](reports/ML_REPORT.md) ghi nhận một số trường hợp HTML hợp lệ bị chặn nhầm.
