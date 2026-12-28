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

## Tái lập thí nghiệm

```powershell
python machine_learning/train.py --compare --augment --models 'Logistic Regression' 'Extra Trees' 'Complement Naive Bayes' 'Soft Voting (LR+ET)'
python machine_learning/evaluate.py
python -m pytest testing -q
```

Chạy train mặc định chỉ tạo Logistic Regression. Dùng `--output-dir` cho thí nghiệm riêng để tránh ghi đè model đã chốt.
Lệnh so sánh trên huấn luyện 4 ứng viên. Máy khác có thể đo độ trễ khác nhau và chọn khác khi các model gần bằng điểm.

- `data.py` chỉ đọc 8 CSV trong `dataset/raw/`. Cả hai file Benign dùng chung nhãn. Trình đọc giữ chuỗi rỗng, ký tự NUL và trường có nhiều dòng.
- Chia theo `variant_group` với seed 2026. Kiểm tra giao nhau về mã mẫu, nhóm và chuỗi gốc. Mẫu tăng cường giữ nhóm của mẫu train gốc.
- Pipeline dùng TF-IDF ký tự 2–5 gram và 20 đặc trưng hiện có trên nhánh ban-upgrade. Các đặc trưng thủ công nhận payload gốc. Vectorizer và scaler chỉ fit trên train.
- Điểm validation gồm 50% Macro F1 của 7 lớp, 40% recall trung bình của 6 loại tấn công và 10% tỷ lệ Benign dự đoán đúng. Trong phạm vi 0,002 điểm so với vị trí đầu, chọn độ trễ trung vị thấp nhất.
- Xem số dòng và số nhóm trong `models/training_metadata.json`. Kết quả từng lớp nằm trong [evaluation_report.csv](../reports/evaluation_report.csv). [xxe_validation.csv](../reports/xxe_validation.csv) so sánh nhận diện XXE với tất cả các lớp còn lại. Luật so sánh chỉ dò chuỗi, không mở tài nguyên XML.
- Xem [báo cáo 7 lớp](../reports/ML_7_LABELS.md) để biết model chốt. Các báo cáo AI-WAF và Red Team 3 lớp trước đây thuộc phiên bản cũ.

## Bàn giao cho Đức Hoàng

Đã chốt Logistic Regression với TF-IDF ký tự và 20 đặc trưng. Điểm validation của Soft Voting cao hơn 0,00096, trong phạm vi hòa 0,002 đã đặt trước. Logistic Regression có độ trễ trung vị 2,81 ms so với 13,46 ms của Soft Voting trên máy thử nghiệm.

Giữ XXE trong model 7 lớp. Trên 10 nhóm XXE của validation, model bỏ sót 2 mẫu và luật bỏ sót 7. F1 lần lượt đạt 98,11% và 96,12%. Luật có ít hơn một báo nhầm. Luật chỉ dùng để so sánh.

Trên test nội bộ, model nhận đúng 107/107 mẫu XXE nhưng gán nhầm 40 mẫu Benign thành XXE, khiến precision XXE chỉ đạt 72,79%. Cần xem lại các cảnh báo XML hợp lệ trước khi dùng nhãn này để tự động chặn. Tất cả các lớp cộng lại có 164/3.390 mẫu Benign bị báo nhầm.

Dùng đúng commit đã chốt và đối chiếu SHA-256 của model trước khi chạy. Bộ kín 641 ca do Đức Hoàng giữ ngoài repo. Người giữ bộ kín chạy một lần trên máy của mình với tên file gốc.

```powershell
python testing/run_redteam.py --cases "D:\private\redteam_multi_sealed.csv"
```

Thay thư mục ví dụ bằng thư mục chứa dữ liệu. Script so khớp hash, số dòng và số ca từng nhãn với manifest trước khi dự đoán. Kết quả mặc định nằm trong `testing/sealed_results/`, được Git bỏ qua. Chỉ chia sẻ thống kê tổng hợp. Không đưa file kín hay dự đoán từng dòng lên repo.

## Bàn giao cho Thiện

Đầu vào kiểm thử model là `machine_learning.predict:predict`. API của ban-upgrade đi qua `engine/hybrid.py`. Khi tích hợp, cần chọn loại tấn công từ mọi lớp ngoài Benign trong `model.classes_`. Các lớp mới cũng cần được hỗ trợ trong CHECK của SQLite kể cả database cũ, danh sách nhãn SOC và biểu đồ. Phần web cần được kiểm thử riêng sau khi cập nhật. Khi Khánh thay đổi bộ đặc trưng, phải train lại và ghi nhận phiên bản mới.
