# Bàn giao phần Bảo Quốc

## Chạy ngay

Từ thư mục gốc dự án (nơi có `app.py`), dùng Python 3.12:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app.py
```

Mở http://127.0.0.1:5000. Đã kèm model thật, không bắt buộc train lại.
Nếu PowerShell không cho kích hoạt môi trường, gọi trực tiếp
`.venv\Scripts\python.exe` thay cho `python`; không cần thay đổi execution policy.
`requirements-lock.txt` lưu toàn bộ phiên bản môi trường đã kiểm thử trên Windows/Python 3.12.
Cài bằng `python -m pip install -r requirements-lock.txt` nếu cần tái lập đúng môi trường.

## Hợp đồng cho Tăng Thiện

```python
from machine_learning.predict import predict

print(predict("xin chao"))
print(predict("' OR 1=1--"))
print(predict("<script>alert(1)</script>"))
# {"label": "Benign" | "SQLi" | "XSS", "confidence": float 0..1}
```

Hàm nhận payload **gốc**; không gọi tiền xử lý bên ngoài trước khi predict.
Model được nạp một lần mỗi tiến trình. Khởi động lại Flask sau khi thay model.
Đường dẫn model tính theo vị trí module, không phụ thuộc thư mục làm việc.
`backend/detection.py` đã tự import đúng hàm này; không cần đổi frontend hay API.
Chuỗi rỗng gây `ValueError`, kiểu khác chuỗi gây `TypeError`.
API có sẵn kiểm tra độ dài tối đa 4.096 ký tự.

```powershell
python machine_learning/predict.py "xin chao"
Invoke-RestMethod -Uri http://127.0.0.1:5000/api/analyze -Method Post -ContentType 'application/json' -Body '{"payload":"xin chao"}'
python testing/smoke_api.py
```

`confidence` là xác suất do bộ phân loại trả về, không phải cam kết payload an toàn.
Extra Trees chưa hiệu chỉnh xác suất; 1.0 không đồng nghĩa chắc chắn đúng.
Chỉ nạp file pickle/joblib do nhóm tạo và tin cậy. Khi bàn giao phải giữ cả các module
`machine_learning/pipeline.py` và `preprocessing/`, không chỉ chép file `.pkl`.

## Train và so sánh

**Tái tạo model đang bàn giao:**

```powershell
python machine_learning/train.py --compare --augment
python machine_learning/evaluate.py
```

Model cuối là Extra Trees với biến thể mã hóa URL chỉ sinh từ train (33.954 dòng
sau tăng cường, vẫn 4.083 nhóm train gốc). Quyết định thay model dựa trên validation,
lưu trong `reports/augmentation_decision.json`. `reports/augmentation_comparison.csv`
so sánh cả 10 cấu hình trước/sau tăng cường. Bản trên Git chỉ kèm model cuối.

```powershell
# Bản đầu tiên: Logistic Regression balanced + TF-IDF ký tự + 17 đặc trưng
python machine_learning/train.py

# So sánh LR, Random Forest, Extra Trees, Complement NB, SVM hiệu chỉnh
python machine_learning/train.py --compare

# Thử biến thể mã hóa URL chỉ sinh từ tập train, lưu riêng để so sánh
python machine_learning/train.py --compare --augment --output-dir machine_learning/experiments/url_augmentation
```

Mặc định seed 2026. Ba CSV đầu vào được cố định trong `dataset/raw/`.
Không đọc `testing/redteam_cases.csv` trong train. Chia nhóm bằng
`StratifiedGroupKFold`: khoảng 60% train, 20% validation, 20% test.
Kiểm tra không trùng ID, payload tuyệt đối hoặc `variant_group` giữa ba tập.
`sample_type`, `source`, `label`, ID và nhóm không được đưa vào đặc trưng.

TF-IDF dùng ký tự 2–5 gram, tối đa 40.000 từ vựng, min_df=2; giải mã bằng
`preprocessing.transform` rồi lowercase cho nhánh văn bản. Nhánh thủ công gọi
`to_vector` trên payload gốc và dùng `StandardScaler(with_mean=False)`.
Vectorizer và scaler chỉ fit trên train. Giữ nguyên toàn bộ 17 đặc trưng của Văn Khánh.
Các mô hình có hỗ trợ dùng `class_weight="balanced"`; Complement NB dùng
`compute_sample_weight("balanced", y)` tương đương khi fit.

SVM hiệu chỉnh sigmoid bằng 3 fold **theo nhóm bên trong train**. Mỗi fold fit lại
cả TF-IDF/scaler trên phần train của fold, không học vocabulary từ phần calibration.

Điểm chọn cố định trước khi xem test:

```text
0.50 * Macro F1 + 0.20 * Recall SQLi + 0.20 * Recall XSS + 0.10 * (1 - Benign FPR)
```

Mọi chỉ số chọn model đều từ validation. Khi bằng điểm dùng Macro F1.
Không chọn theo Accuracy; không refit trên test/Red Team hoặc gộp validation vào train.
`--augment` chỉ tạo thêm dạng percent-encoding và form-encoding từ mẫu train;
mọi biến thể giữ nhóm cha để calibration cũng không rò rỉ dữ liệu.

Mỗi lần train ghi `best_model.pkl`, `training_metadata.json` và `split_manifest.csv`
vào thư mục output. Nếu không có `--output-dir`, ghi vào `machine_learning/models/`.
Metadata lưu phiên bản, seed, danh sách 17 đặc trưng, số mẫu và SHA-256 dữ liệu/model/split.

## Đánh giá và kiểm thử

```powershell
python machine_learning/evaluate.py
python -m pytest testing -q
python testing/run_redteam.py --update-report
```

`evaluate.py` dùng đúng manifest đã lưu, kiểm tra hash và đánh giá pipeline đã chốt;
không huấn luyện lại. Tạo:

- `reports/evaluation_report.csv`: Precision, Recall, F1, support theo lớp và macro/weighted.
- `reports/confusion_matrix.png` và `.csv`: confusion matrix trên test.
- `reports/model_comparison.png` và `.csv`: so sánh trên validation.
- `reports/evaluation_summary.json`, `reports/test_predictions.csv`.

Red Team tạo `testing/redteam_results.csv`, `testing/redteam_summary.json` và cập nhật
phần kết quả trong `docs/pentest_report.md`. Bộ này chỉ dùng kiểm thử/chẩn đoán;
không chép ca hay nhóm của nó vào train. Sau khi đã dùng Red Team để định hướng cải tiến,
các lần chạy lại là kiểm thử hồi quy, cần một bộ độc lập mới để đánh giá tổng quát hóa.

`testing/test_app.py` là bộ test backend cũ dùng model giả. `testing/test_ml.py` bổ sung
kiểm thử bằng **model thật**, cả API lẫn form có CSRF, escape XSS, nhóm chia tách,
từ vựng không fit khi predict, và nạp model ở tiến trình/thư mục khác.
`testing/smoke_api.py` gửi HTTP thật tới server cục bộ và lưu `reports/api_smoke_results.json`.

Tham khảo API: [StratifiedGroupKFold](https://scikit-learn.org/stable/modules/generated/sklearn.model_selection.StratifiedGroupKFold.html),
[CalibratedClassifierCV](https://scikit-learn.org/stable/modules/generated/sklearn.calibration.CalibratedClassifierCV.html).
