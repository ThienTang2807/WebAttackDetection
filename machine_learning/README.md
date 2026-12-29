# Bảo Quốc · Phân loại 7 nhãn

Dùng Python 3.12 từ thư mục gốc của repo. Cài thư viện bằng `python -m pip install -r requirements.txt`.
Model đã có trong `machine_learning/models/best_model.pkl`.

## Thử Adaptive Ensemble

Nhánh thử nghiệm dùng Logistic Regression đã chốt và một Linear SVM hiệu chỉnh xác suất.
Đã có sẵn [SVM và cấu hình](adaptive_models/) để nhóm chạy ngay sau khi cài thư viện.
Hàm `predict()` và web vẫn dùng cấu hình cũ. Để dùng mô hình kết hợp, gọi riêng
`predict_adaptive()` hoặc thêm cờ `--adaptive`.

```powershell
python machine_learning/predict.py --adaptive "xin chao"
python machine_learning/predict.py --adaptive "a/b"
python -m pytest testing/test_adaptive.py -q
```

```python
from machine_learning.predict import predict_adaptive

print(predict_adaptive("xin chao"))
print(predict_adaptive("xin chao", details=True))
```

Mặc định hàm trả `label` và `confidence`. Khi bật `details=True`, trường `used_svm`
cho biết yêu cầu có đi qua SVM hay chỉ qua Logistic Regression. Với bản đi kèm,
`xin chao` chỉ dùng Logistic Regression và `a/b` dùng thêm SVM.
Xem [cách chọn ngưỡng và kết quả kiểm tra chéo](../reports/advanced/ADAPTIVE.md).

Để đo lại với SVM đi kèm, chạy `python machine_learning/train_adaptive.py --reuse-svm`.
Để huấn luyện lại SVM từ tập train, bỏ cờ `--reuse-svm`. Hai lệnh chọn lại quy tắc kết hợp,
cập nhật `adaptive_models/policy.json` và số liệu CSV, JSON trong `reports/advanced/`.
Chỉ lệnh huấn luyện lại mới thay `adaptive_models/svm.pkl`. Khởi động lại tiến trình Python
sau khi thay các file này. Chỉ nạp file pickle từ nguồn tin cậy.

## Dự đoán với model đã chốt

```python
from machine_learning.predict import predict

print(predict("xin chao"))
```

Hàm nhận chuỗi gốc và trả về `label` và `confidence` trong khoảng 0–1. Bảy nhãn là
`Benign`, `SQLi`, `XSS`, `CMDi`, `PathTraversal`, `SSTI` và `XXE`.
Confidence là xác suất của lớp đứng đầu theo model, chưa được hiệu chỉnh trên lưu lượng thực.
Giữ các module preprocessing và pipeline cùng model. Khởi động lại tiến trình sau khi thay model.

## Khôi phục dữ liệu

Tám CSV trong [dataset/raw](../dataset/raw) chứa 34.680 payload gốc. File
[split_manifest.csv](models/split_manifest.csv) đánh dấu từng mẫu thuộc train, validation hay test.
Để tránh lưu lặp payload, dự án bỏ ba CSV rỗng trong `dataset/processed/` và khôi phục từng tập bằng
các cột `id`, `label` và `variant_group`. Chạy đoạn sau tại thư mục gốc dự án.

```python
from machine_learning.data import ROOT, load_saved_splits

metadata, splits = load_saved_splits(ROOT / "machine_learning" / "models")
for name in ("train", "validation", "test"):
    print(name, len(splits[name]), splits[name].variant_group.nunique())
```

| Tập | Số mẫu gốc | Số nhóm |
|---|---:|---:|
| Train | 20.807 | 5.469 |
| Validation | 6.936 | 1.824 |
| Test | 6.937 | 1.822 |

Hàm trên kiểm tra SHA-256 của các file raw, manifest và model. Mỗi mẫu phải khớp đúng một dòng trong manifest.
Chỉ tập train được tăng cường, từ 20.807 lên 69.088 mẫu. Các biến thể mới vẫn thuộc nhóm gốc.

## Tạo lại bảng so sánh và báo cáo

```powershell
python machine_learning/evaluate.py
python -m pytest testing -q
```

Lệnh đánh giá ghép bốn kết quả ban đầu trong [training_metadata.json](models/training_metadata.json)
với ba kết quả đối chiếu trong [supplemental_validation.json](../reports/supplemental_validation.json).
Cột `phase` của [model_comparison.csv](../reports/model_comparison.csv) phân biệt vòng chọn model
(`selection`) và vòng bổ sung (`supplement`).

Để đo lại riêng ba thuật toán bổ sung, chạy hai lệnh sau. Lệnh đầu chỉ lưu điểm validation và thông tin thí nghiệm trong `reports/`.

```powershell
python machine_learning/train.py --supplement
python machine_learning/evaluate.py
```

Decision Tree và Random Forest dùng trọng số lớp cân bằng. Random Forest có 200 cây.
Linear SVM dùng hiệu chỉnh sigmoid trên ba fold chia theo nhóm trong tập train.
Mỗi fold có bộ TF-IDF và scaler riêng. Thời gian dự đoán p50 là trung vị của 40 lượt dự đoán đơn lẻ, có thể thay đổi theo máy.

## Tái lập vòng chọn model ban đầu

```powershell
python machine_learning/train.py --compare --augment --models 'Logistic Regression' 'Extra Trees' 'Complement Naive Bayes' 'Soft Voting (LR+ET)' --output-dir machine_learning/experiments/original
```

Khi đã có model bàn giao, lệnh train thông thường mặc định ghi vào `machine_learning/experiments/latest/`.
Kết quả bộ kín chỉ áp dụng cho model đã chốt. Một lần train khác có thể cho thời gian chạy và model khác.

- `data.py` chỉ đọc 8 CSV trong `dataset/raw/`. Cả hai file Benign dùng chung nhãn. Trình đọc giữ chuỗi rỗng, ký tự NUL và trường có nhiều dòng.
- Chia theo `variant_group` với seed 2026. Kiểm tra giao nhau về mã mẫu, nhóm và chuỗi gốc. Mẫu tăng cường giữ nhóm của mẫu train gốc.
- Pipeline dùng TF-IDF ký tự 2–5 gram và 20 đặc trưng thủ công. Các đặc trưng thủ công nhận payload gốc. Vectorizer và scaler chỉ fit trên train.
- Điểm validation gồm 50% Macro F1 của 7 lớp, 40% recall trung bình của 6 loại tấn công và 10% tỷ lệ Benign dự đoán đúng. Trong phạm vi 0,002 điểm so với vị trí đầu, chọn độ trễ trung vị thấp nhất.
- Xem số dòng và số nhóm trong `models/training_metadata.json`. Kết quả từng lớp nằm trong [evaluation_report.csv](../reports/evaluation_report.csv). [xxe_validation.csv](../reports/xxe_validation.csv) so sánh nhận diện XXE với tất cả các lớp còn lại. Luật so sánh chỉ dò chuỗi, không mở tài nguyên XML.
- Xem [báo cáo 7 lớp](../reports/ML_7_LABELS.md) để biết model chốt. Các báo cáo AI-WAF và Red Team 3 lớp trước đây thuộc phiên bản cũ.

## Kết quả đã chốt

Đã chốt Logistic Regression với TF-IDF ký tự và 20 đặc trưng. Điểm validation của Soft Voting cao hơn 0,00096, trong phạm vi hòa 0,002 đã đặt trước. Logistic Regression có độ trễ trung vị 2,81 ms so với 13,46 ms của Soft Voting trên máy thử nghiệm.

Giữ XXE trong model 7 lớp. Trên 10 nhóm XXE của validation, model bỏ sót 2 mẫu và luật bỏ sót 7. F1 lần lượt đạt 98,11% và 96,12%. Luật có ít hơn một báo nhầm. Luật chỉ dùng để so sánh.

Trên test nội bộ, model nhận đúng 107/107 mẫu XXE nhưng gán nhầm 40 mẫu Benign thành XXE, khiến precision XXE chỉ đạt 72,79%. Cần xem lại các cảnh báo XML hợp lệ trước khi dùng nhãn này để tự động chặn. Tất cả các lớp cộng lại có 164/3.390 mẫu Benign bị báo nhầm.

Đức Hoàng đã chạy bộ kín **một lần** trên model SHA-256 `d3dd4eecb6860db29a010b1450fb1174f5a2f4f5249a90a4cde01d34d55b7d25`.
Xem [thống kê 641 ca](../reports/ML_7_LABELS.md#bộ-kiểm-thử-kín). Việc tạo lại báo cáo chỉ dùng số liệu tổng hợp.
Dữ liệu kín nằm ngoài repo và không tham gia huấn luyện, chọn model hay điều chỉnh ngưỡng.

## Bàn giao cho Thiện

Đầu vào kiểm thử model là `machine_learning.predict:predict`. API đi qua `engine/hybrid.py`. Khi tích hợp, cần chọn loại tấn công từ mọi lớp ngoài Benign trong `model.classes_`. Các lớp mới cũng cần được hỗ trợ trong CHECK của SQLite kể cả database cũ, danh sách nhãn SOC và biểu đồ. Phần web cần được kiểm thử riêng sau khi cập nhật. Khi Khánh thay đổi bộ đặc trưng, phải train lại và ghi nhận phiên bản mới.
